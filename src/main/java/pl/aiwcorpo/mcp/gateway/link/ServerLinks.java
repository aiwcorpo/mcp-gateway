package pl.aiwcorpo.mcp.gateway.link;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import pl.aiwcorpo.mcp.gateway.jwt.InternalTokenIssuer;
import pl.aiwcorpo.mcp.gateway.jwt.UuidV7;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.tls.ServerCertificate;
import pl.aiwcorpo.mcp.gateway.tls.ServerTls;
import pl.aiwcorpo.mcp.gateway.upstream.BoundedInputStream;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Everything the gateway does to reach a server outside its MCP endpoint (C14, CC-249): the address check, the TLS probe, the pull of
 * {@code /.well-known/mcp-manifest} and the push of {@code /.well-known/mcp-policy-data}. The well-known paths are at the origin of the
 * {@code internalUrl} unless the connection options of the server put them next to its MCP endpoint ({@link WellKnown}). Behind an
 * intermediary gateway or reverse proxy the internal JWT goes in the configured header and the token of the intermediary in
 * {@code Authorization} ({@link IntermediaryTokens}), only over {@code https} and only when the connection is approved or its certificate
 * validates as {@code ca}. The name is resolved and every address judged right before each connection, so a name that
 * now resolves to a refused address is not connected to. The HTTP client resolves the name again when it connects (a window that is
 * not closed): for {@code ca} and {@code pinned} the TLS handshake stops a rebinding name from being trusted, {@code plain} accepts the
 * window. Every request carries a new token of the right purpose and no client certificate.
 *
 * <p>Clients are cached only for the approved trust: one per {@code ca} and per {@code plain}, one per approved pinned fingerprint. A
 * pull before the approval of a connection trusts a fingerprint that the server chose, so it gets a client of its own that is closed
 * after the request; a server that presents a new certificate at every handshake must not leave a client and a selector thread behind
 * for each. The headers of a response are bound by the request timeout; the body gets the rest of the same budget, after which the
 * stream is closed under the reader, so a server that sends one byte at a time cannot hold a caller.
 */
public final class ServerLinks {

    private static final Logger log = LoggerFactory.getLogger(ServerLinks.class);
    private static final int MAX_MANIFEST_BYTES = 1024 * 1024;
    private static final int MAX_ACK_BYTES = 64 * 1024;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(10);
    private static final ScheduledExecutorService DEADLINES = Executors.newSingleThreadScheduledExecutor(
            Thread.ofPlatform().daemon().name("server-link-deadline").factory());

    /** Why a pull or a push did not reach the server's answer. */
    public enum Failure {
        ADDRESS_REFUSED, TLS_HANDSHAKE_FAILED, UNREACHABLE, REJECTED, INVALID,
        /** The token of the intermediary could not be had: nothing was sent. */
        TOKEN_FAILED,
        /** The server answered 401 to a pull that went without the token of the intermediary because the connection is not approved yet. */
        TOKEN_WITHHELD
    }

    /**
     * The server a request is for: {@code key} names it for the token cache (the serverId, or null for an address that is not in the registry
     * yet), {@code options} are its connection options.
     */
    public record Target(String key, URI internalUrl, ConnectionOptions options) {
        public static Target plain(URI internalUrl) {
            return new Target(null, internalUrl, ConnectionOptions.DEFAULT);
        }

        public String tokenKey() {
            return key != null ? key : "contact|" + internalUrl;
        }
    }

    /** The result of a pull: the manifest and the certificate the connection was made with, or a failure. */
    public record Pull(JsonNode manifest, Optional<ServerCertificate> certificate, Failure failure, String message) {
        public boolean succeeded() {
            return failure == null;
        }

        static Pull failed(Failure failure, String message) {
            return new Pull(null, Optional.empty(), failure, message);
        }
    }

    /** The result of a push; {@code ack} is the answer of the server when it gave one. */
    public record Push(boolean delivered, int status, JsonNode ack, Failure failure) {
    }

    private final AddressPolicy addresses;
    private final ServerTls tls;
    private final InternalTokenIssuer tokens;
    private final JsonMapper json;
    private final IntermediaryTokens intermediary;
    private final Duration requestTimeout;
    private final Map<String, HttpClient> clients = new ConcurrentHashMap<>();

    public ServerLinks(AddressPolicy addresses, ServerTls tls, InternalTokenIssuer tokens, JsonMapper json) {
        this(addresses, tls, tokens, json, DEFAULT_REQUEST_TIMEOUT);
    }

    /** @param requestTimeout the budget of one pull or push, the headers and the body together */
    public ServerLinks(AddressPolicy addresses, ServerTls tls, InternalTokenIssuer tokens, JsonMapper json, Duration requestTimeout) {
        this(addresses, tls, tokens, json, requestTimeout, new IntermediaryTokens(BoundSecrets.unconfigured(json), addresses, tls, json));
    }

    public ServerLinks(AddressPolicy addresses, ServerTls tls, InternalTokenIssuer tokens, JsonMapper json, IntermediaryTokens intermediary) {
        this(addresses, tls, tokens, json, DEFAULT_REQUEST_TIMEOUT, intermediary);
    }

    public ServerLinks(AddressPolicy addresses, ServerTls tls, InternalTokenIssuer tokens, JsonMapper json, Duration requestTimeout,
                       IntermediaryTokens intermediary) {
        this.requestTimeout = requestTimeout;
        this.addresses = addresses;
        this.tls = tls;
        this.tokens = tokens;
        this.json = json;
        this.intermediary = intermediary;
    }

    public IntermediaryTokens intermediaryTokens() {
        return intermediary;
    }

    public AddressPolicy addresses() {
        return addresses;
    }

    public ServerTls tls() {
        return tls;
    }

    /** The host of an address as the address policy wants it: without the brackets of an IPv6 literal. */
    public static String hostOf(URI url) {
        String host = url.getHost();
        return host != null && host.startsWith("[") ? host.substring(1, host.length() - 1) : host;
    }

    public static int portOf(URI url) {
        return url.getPort() != -1 ? url.getPort() : "https".equals(url.getScheme()) ? 443 : 80;
    }

    /** Empty when the host of the address may be connected to now: it is resolved and every address judged, right before a connection. */
    public Optional<AddressPolicy.Refusal> checkAddress(URI url) {
        return addresses.check(hostOf(url));
    }

    /**
     * The HTTP client for the APPROVED trust of a server, shared by the servers that use it: one per {@code ca}, one per {@code plain}, one
     * per approved pinned fingerprint. Never call it with a fingerprint the server chose before the approval.
     */
    public HttpClient client(String tlsMode, String fingerprint) {
        return clients.computeIfAbsent(cacheKey(tlsMode, fingerprint), key -> tls.client(tlsMode, fingerprint, CONNECT_TIMEOUT));
    }

    private static String cacheKey(String tlsMode, String fingerprint) {
        return ServerTls.PINNED.equals(tlsMode) ? tlsMode + "|" + fingerprint : tlsMode;
    }

    /**
     * Forgets the client of a pinned fingerprint that no approval holds any more. The client is only dropped from the cache, not shut down:
     * another server may still hold it through its upstream client, and a client that nothing references is released with its selector thread.
     */
    public void evict(String tlsMode, String fingerprint) {
        if (ServerTls.PINNED.equals(tlsMode) && fingerprint != null) {
            clients.remove(cacheKey(tlsMode, fingerprint));
        }
    }

    int cachedClients() {
        return clients.size();
    }


    /** The address check that refused a connection. */
    public static final class AddressRefused extends IOException {
        private final transient AddressPolicy.Refusal refusal;

        AddressRefused(AddressPolicy.Refusal refusal) {
            super(refusal.message());
            this.refusal = refusal;
        }

        public AddressPolicy.Refusal refusal() {
            return refusal;
        }
    }

    /** A handshake that reads the certificate of an {@code https} address; the address is checked first ({@link AddressRefused}). */
    public ServerTls.Presented probe(URI url) throws IOException {
        Optional<AddressPolicy.Refusal> refusal = checkAddress(url);
        if (refusal.isPresent()) {
            throw new AddressRefused(refusal.get());
        }
        return tls.probe(hostOf(url), portOf(url), CONNECT_TIMEOUT);
    }

    /** {@code GET} of the manifest under the approved trust, without an internal JWT: the server serves its manifest openly (C14). */
    Pull pullManifest(URI internalUrl, String tlsMode, String fingerprint) {
        return pullManifest(Target.plain(internalUrl), tlsMode, fingerprint);
    }

    /** The token of an intermediary, when the target has one, goes with the pull: the connection is approved. */
    public Pull pullManifest(Target target, String tlsMode, String fingerprint) {
        return pull(target, client(tlsMode, fingerprint), true);
    }

    Pull pullManifestBeforeApproval(URI internalUrl, String tlsMode, String fingerprint) {
        return pullManifestBeforeApproval(Target.plain(internalUrl), tlsMode, fingerprint);
    }

    /**
     * The same pull before the connection is approved, under what a probe proposes. A pinned fingerprint here is whatever the server presented,
     * so the client is built for this one request and closed after it; {@code ca} and {@code plain} hold nothing the server chose and use the
     * shared client. The token of an intermediary goes only under {@code ca}: a certificate that the server chose is no place for it.
     */
    public Pull pullManifestBeforeApproval(Target target, String tlsMode, String fingerprint) {
        if (!ServerTls.PINNED.equals(tlsMode)) {
            return pull(target, client(tlsMode, fingerprint), true);
        }
        Optional<AddressPolicy.Refusal> refusal = checkAddress(target.internalUrl());
        if (refusal.isPresent()) {
            return Pull.failed(Failure.ADDRESS_REFUSED, refusal.get().message());
        }
        try (HttpClient once = tls.client(tlsMode, fingerprint, CONNECT_TIMEOUT)) {
            return pull(target, once, false);
        }
    }

    /** The token of the intermediary, or the failure that stops the request; null token and null failure when none is configured or it may not leave. */
    private record Bearer(String token, Failure failure, String message) {
        static final Bearer NONE = new Bearer(null, null, null);
    }

    private Bearer bearer(Target target, boolean mayLeave) {
        ConnectionOptions options = target.options();
        if (!options.hasIntermediary() || !LinkHeaders.tokenMayLeave(target.internalUrl().getScheme(), mayLeave, false)) {
            return Bearer.NONE;
        }
        IntermediaryTokens.Token token = intermediary.token(target.tokenKey(), options.intermediaryRef(), target.internalUrl());
        return token.present() ? new Bearer(token.value(), null, null)
                : new Bearer(null, Failure.TOKEN_FAILED, "no token of the intermediary: " + token.failure());
    }

    private Pull pull(Target target, HttpClient http, boolean tokenMayLeave) {
        URI internalUrl = target.internalUrl();
        Optional<AddressPolicy.Refusal> refusal = checkAddress(internalUrl);
        if (refusal.isPresent()) {
            return Pull.failed(Failure.ADDRESS_REFUSED, refusal.get().message());
        }
        Bearer bearer = bearer(target, tokenMayLeave);
        if (bearer.failure() != null) {
            return Pull.failed(bearer.failure(), bearer.message());
        }
        String requestId = UuidV7.next();
        HttpRequest.Builder builder = HttpRequest.newBuilder(WellKnown.of(internalUrl, target.options(), WellKnown.MANIFEST)).timeout(requestTimeout)
                .header("X-Request-Id", requestId).header("Accept", "application/json");
        LinkHeaders.authentication(LinkHeaders.Request.MANIFEST, target.options().jwtHeader(), null, bearer.token()).forEach(builder::header);
        try {
            long deadline = System.nanoTime() + requestTimeout.toNanos();
            HttpResponse<InputStream> response = http.send(builder.GET().build(), HttpResponse.BodyHandlers.ofInputStream());
            byte[] body = readBody(response, MAX_MANIFEST_BYTES, deadline);
            if (response.statusCode() == 401 && target.options().hasIntermediary()) {
                if (bearer.token() == null) {
                    intermediary.note(target.tokenKey(), "intermediary_token_withheld_until_approval");
                    return Pull.failed(Failure.TOKEN_WITHHELD, "the intermediary asks for its token, which waits for the approval of the connection");
                }
                intermediary.unauthorized(target.tokenKey(), bearer.token(), unauthorizedBody(body));
            }
            if (response.statusCode() != 200) {
                return Pull.failed(Failure.REJECTED, "GET /.well-known/mcp-manifest answered " + response.statusCode());
            }
            return new Pull(json.readTree(body), ServerTls.leafOf(response.sslSession()), null, null);
        } catch (JacksonException | BoundedInputStream.LimitExceededException e) {
            return Pull.failed(Failure.INVALID, "the manifest is not a JSON document of a size the gateway takes");
        } catch (IOException e) {
            log.warn("manifest of {} not fetched: {}", hostOf(internalUrl), describe(e));
            return Pull.failed(tlsFailure(e) ? Failure.TLS_HANDSHAKE_FAILED : Failure.UNREACHABLE,
                    tlsFailure(e) ? "the TLS handshake with the server failed" : "the server could not be reached");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Pull.failed(Failure.UNREACHABLE, "interrupted");
        }
    }

    private JsonNode unauthorizedBody(byte[] body) {
        try {
            return body.length == 0 ? null : json.readTree(body);
        } catch (JacksonException e) {
            return null;
        }
    }

    /**
     * Whether the answer to a push says that the server did not take the data because it holds a higher revision than the one pushed
     * (vectors policy-data-push/ack-*); {@code accepted: false} with the same or a lower revision is the periodic push of unchanged data.
     */
    public static boolean serverHoldsNewer(JsonNode ack, long pushedRevision) {
        return ack != null && !ack.path("accepted").asBoolean(true) && ack.path("revision").asLong(0) > pushedRevision;
    }

    /**
     * Reads the body of a response up to {@code maxBytes} and no later than {@code deadlineNanos} ({@link System#nanoTime}): at the deadline the
     * stream is closed under the reader, which ends the read with an {@link IOException}.
     */
    static byte[] readBody(HttpResponse<InputStream> response, int maxBytes, long deadlineNanos) throws IOException {
        InputStream raw = response.body();
        AtomicBoolean expired = new AtomicBoolean();
        ScheduledFuture<?> guard = DEADLINES.schedule(() -> {
            expired.set(true);
            try {
                raw.close();
            } catch (IOException e) {
                // the reader sees the closed stream either way
            }
        }, Math.max(0, deadlineNanos - System.nanoTime()), TimeUnit.NANOSECONDS);
        try (InputStream in = new BoundedInputStream(raw, maxBytes)) {
            return in.readAllBytes();
        } catch (IOException e) {
            if (expired.get() && !(e instanceof BoundedInputStream.LimitExceededException)) {
                throw new IOException("the body did not arrive in time", e);
            }
            throw e;
        } finally {
            guard.cancel(false);
        }
    }

    /**
     * {@code POST /.well-known/mcp-policy-data} under the approved trust; {@code revision} is the revision of {@code body} and of the token.
     * An answer {@code accepted: false} with a revision above the one pushed means that the server holds data this gateway does not have: that
     * is not a delivery, it is logged, and the caller treats it like a push that failed.
     */
    Push pushPolicyData(URI internalUrl, String serverId, String tlsMode, String fingerprint, long revision, JsonNode body) {
        return pushPolicyData(new Target(serverId, internalUrl, ConnectionOptions.DEFAULT), serverId, tlsMode, fingerprint, revision, body);
    }

    /** The internal JWT goes in the header of the options and the token of an intermediary, when there is one, in {@code Authorization}. */
    public Push pushPolicyData(Target target, String serverId, String tlsMode, String fingerprint, long revision, JsonNode body) {
        URI internalUrl = target.internalUrl();
        if (checkAddress(internalUrl).isPresent()) {
            return new Push(false, 0, null, Failure.ADDRESS_REFUSED);
        }
        Bearer bearer = bearer(target, true);
        if (bearer.failure() != null) {
            return new Push(false, 0, null, bearer.failure());
        }
        String requestId = UuidV7.next();
        String jwt = tokens.forPolicyData(serverId, requestId, revision);
        HttpRequest.Builder builder = HttpRequest.newBuilder(WellKnown.of(internalUrl, target.options(), WellKnown.POLICY_DATA)).timeout(requestTimeout);
        LinkHeaders.authentication(LinkHeaders.Request.POLICY_DATA, target.options().jwtHeader(), jwt, bearer.token()).forEach(builder::header);
        HttpRequest request = builder.header("X-Request-Id", requestId).header("Content-Type", "application/json")
                .header("Accept", "application/json").POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body))).build();
        try {
            long deadline = System.nanoTime() + requestTimeout.toNanos();
            HttpResponse<InputStream> response = client(tlsMode, fingerprint).send(request, HttpResponse.BodyHandlers.ofInputStream());
            byte[] answer = readBody(response, MAX_ACK_BYTES, deadline);
            if (response.statusCode() == 401 && bearer.token() != null) {
                intermediary.unauthorized(target.tokenKey(), bearer.token(), unauthorizedBody(answer));
            }
            if (response.statusCode() != 200) {
                log.warn("policy data of {} was refused with {}", serverId, response.statusCode());
                return new Push(false, response.statusCode(), null, Failure.REJECTED);
            }
            JsonNode ack = answer.length == 0 ? null : json.readTree(answer);
            if (serverHoldsNewer(ack, revision)) {
                log.warn("{} answered the policy data of revision {} with accepted false and revision {}: it holds data this gateway does not have",
                        serverId, revision, ack.path("revision").asLong());
                return new Push(false, 200, ack, Failure.REJECTED);
            }
            return new Push(true, 200, ack, null);
        } catch (JacksonException | BoundedInputStream.LimitExceededException e) {
            return new Push(false, 200, null, Failure.INVALID);
        } catch (IOException e) {
            log.warn("policy data of {} not pushed: {}", serverId, describe(e));
            return new Push(false, 0, null, tlsFailure(e) ? Failure.TLS_HANDSHAKE_FAILED : Failure.UNREACHABLE);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Push(false, 0, null, Failure.UNREACHABLE);
        }
    }

    /** What the connector answered to the push of a configuration: {@code body} is the JSON of a {@code 200} or of a {@code 400}, null for other answers. */
    public record ConfigPush(boolean reached, int status, JsonNode body, Failure failure) {
        public boolean accepted() {
            return reached && status == 200 && body != null;
        }

        /** The connector refused the body ({@code 400 config_rejected}); {@code body.reason} says why. */
        public boolean rejected() {
            return reached && status == 400;
        }
    }

    /** What the connector answered to the pull of a manifest: the document, or the status and the error it answered with. */
    public record ConnectorManifest(JsonNode manifest, int status, JsonNode error, Failure failure) {
        public boolean ready() {
            return failure == null && status == 200 && manifest != null;
        }

        /** {@code 503 catalog_pending}: the connector has not built the catalog yet. */
        public boolean catalogPending() {
            return failure == null && status == 503 && "catalog_pending".equals(error == null ? null : error.path("error").asString(null));
        }
    }

    /**
     * {@code POST} of the configuration of a foreign server to the connector, with the token of the purpose {@code connector-config} whose
     * {@code prv} is the revision of the body. The leg uses the trust the operator set for the connector ({@code tlsMode}), never the connection of
     * a server.
     */
    public ConfigPush pushConnectorConfig(Target target, String tlsMode, String serverId, long revision, JsonNode body) {
        return sendConnectorConfig("POST", target, tlsMode, serverId, revision, body);
    }

    /** {@code DELETE} of the configuration; the connector answers {@code 204} also when it held nothing. */
    public ConfigPush deleteConnectorConfig(Target target, String tlsMode, String serverId, long lastRevision) {
        return sendConnectorConfig("DELETE", target, tlsMode, serverId, lastRevision, null);
    }

    private ConfigPush sendConnectorConfig(String method, Target target, String tlsMode, String serverId, long revision, JsonNode body) {
        URI internalUrl = target.internalUrl();
        if (checkAddress(internalUrl).isPresent()) {
            return new ConfigPush(false, 0, null, Failure.ADDRESS_REFUSED);
        }
        String requestId = UuidV7.next();
        String jwt = tokens.forConnectorConfig(serverId, requestId, revision);
        HttpRequest.Builder builder = HttpRequest.newBuilder(WellKnown.of(internalUrl, target.options(), WellKnown.CONNECTOR_CONFIG)).timeout(requestTimeout);
        LinkHeaders.authentication(LinkHeaders.Request.CONNECTOR_CONFIG, target.options().jwtHeader(), jwt, null).forEach(builder::header);
        builder.header("X-Request-Id", requestId).header("Accept", "application/json");
        HttpRequest request = body == null ? builder.DELETE().build()
                : builder.header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body))).build();
        try {
            long deadline = System.nanoTime() + requestTimeout.toNanos();
            HttpResponse<InputStream> response = client(tlsMode, null).send(request, HttpResponse.BodyHandlers.ofInputStream());
            byte[] answer = readBody(response, MAX_ACK_BYTES, deadline);
            int status = response.statusCode();
            boolean expected = body == null ? status == 204 : status == 200 || status == 400;
            if (!expected) {
                log.warn("the configuration of {} was answered with {} by the connector ({})", serverId, status, method);
                return new ConfigPush(true, status, null, Failure.REJECTED);
            }
            JsonNode parsed = answer.length == 0 ? null : json.readTree(answer);
            return new ConfigPush(true, status, parsed, null);
        } catch (JacksonException | BoundedInputStream.LimitExceededException e) {
            return new ConfigPush(true, 200, null, Failure.INVALID);
        } catch (IOException e) {
            log.warn("the configuration of {} not sent to the connector ({}): {}", serverId, method, describe(e));
            return new ConfigPush(false, 0, null, tlsFailure(e) ? Failure.TLS_HANDSHAKE_FAILED : Failure.UNREACHABLE);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new ConfigPush(false, 0, null, Failure.UNREACHABLE);
        }
    }

    /** {@code GET} of the manifest the connector built for a foreign server; no token is sent, the manifest is served openly (C14). */
    public ConnectorManifest pullConnectorManifest(Target target, String tlsMode) {
        URI internalUrl = target.internalUrl();
        if (checkAddress(internalUrl).isPresent()) {
            return new ConnectorManifest(null, 0, null, Failure.ADDRESS_REFUSED);
        }
        HttpRequest request = HttpRequest.newBuilder(WellKnown.of(internalUrl, target.options(), WellKnown.MANIFEST)).timeout(requestTimeout)
                .header("X-Request-Id", UuidV7.next()).header("Accept", "application/json").GET().build();
        try {
            long deadline = System.nanoTime() + requestTimeout.toNanos();
            HttpResponse<InputStream> response = client(tlsMode, null).send(request, HttpResponse.BodyHandlers.ofInputStream());
            byte[] answer = readBody(response, MAX_MANIFEST_BYTES, deadline);
            JsonNode parsed = answer.length == 0 ? null : json.readTree(answer);
            int status = response.statusCode();
            if (status == 200) {
                return new ConnectorManifest(parsed, status, null, null);
            }
            return new ConnectorManifest(null, status, parsed, status == 503 || status == 409 ? null : Failure.REJECTED);
        } catch (JacksonException | BoundedInputStream.LimitExceededException e) {
            return new ConnectorManifest(null, 200, null, Failure.INVALID);
        } catch (IOException e) {
            log.warn("manifest of a foreign server not fetched from the connector: {}", describe(e));
            return new ConnectorManifest(null, 0, null, tlsFailure(e) ? Failure.TLS_HANDSHAKE_FAILED : Failure.UNREACHABLE);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new ConnectorManifest(null, 0, null, Failure.UNREACHABLE);
        }
    }

    /** The class of a failure and what its root cause says, for the log: no address or secret is in either. */
    private static String describe(Throwable error) {
        Throwable root = error;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        return error.getClass().getSimpleName() + (root == error ? "" : " caused by " + root.getClass().getSimpleName() + ": " + root.getMessage());
    }

    /** Whether a failure of the connection is a failure of TLS (the certificate, the protocol) and not of the network. */
    public static boolean tlsFailure(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause() == cause ? null : cause.getCause()) {
            if (cause instanceof javax.net.ssl.SSLException) {
                return true;
            }
        }
        return false;
    }
}
