package pl.aiwcorpo.mcp.gateway.link;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.tls.ServerTls;
import pl.aiwcorpo.mcp.gateway.upstream.BoundedInputStream;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The token that an intermediary gateway or reverse proxy in front of a server wants in {@code Authorization}: OAuth 2.0 client credentials
 * (RFC 6749, 4.4) against the {@code tokenUrl} of the secret file of the operator. The token endpoint is reached only over {@code https} under
 * the {@code ca} trust, after the address check, without redirects, within 5 s and with an answer of at most 64 KiB.
 *
 * <p>The token is cached per server for {@code min(expires_in, 3600) - 30} s, at least 10 s. The fetch is single-flight per server: parallel
 * requests wait on one fetch, and after a failed one the next comes no sooner than 10 s later, the requests meanwhile get no token. A
 * {@code 401} from the server clears the cache unless it is a refusal of the internal JWT by the receiver of the server, which a wrong
 * header name or a replay would turn into one fetch per call at the identity provider of the intermediary.
 */
public final class IntermediaryTokens {

    private static final Logger log = LoggerFactory.getLogger(IntermediaryTokens.class);

    static final int MAX_RESPONSE_BYTES = 64 * 1024;
    static final long FAILURE_BACKOFF_SECONDS = 10;
    private static final Duration FETCH_TIMEOUT = Duration.ofSeconds(5);
    private static final Pattern ACCESS_TOKEN = Pattern.compile("^[!-~]{1,8192}$");
    private static final List<String> RECEIVER_REASONS = List.of("missing_token", "malformed", "alg_not_allowed", "unknown_kid", "bad_signature",
            "wrong_issuer", "wrong_audience", "expired", "not_yet_valid", "lifetime_too_long", "replayed_jti", "replay", "request_id_mismatch",
            "invalid_claims", "test_key_not_allowed", "jwks_unavailable", "wrong_purpose", "service_token_not_allowed", "tool_missing",
            "tool_not_allowed", "tool_mismatch", "resource_missing", "resource_not_allowed", "resource_mismatch", "classification_missing",
            "replay_store_unavailable");

    /** The answer of the token endpoint as the rule sees it; {@code body} is null when it is not a JSON object. */
    record Answer(int status, boolean redirect, long bodyBytes, JsonNode body) {
    }

    /** {@code expiresIn} is set for an accepted answer; {@code accepted} false is {@code intermediary_token_rejected}. */
    record Decision(boolean accepted, int expiresIn) {
    }

    /** What a request does when it needs the token. */
    enum Plan { USE_CACHE, WAIT_FOR_FETCH, FAIL_WITHOUT_TOKEN, FETCH }

    /** A token to send, or the reason there is none ({@code lastTokenError}, one of the values of the contract). */
    public record Token(String value, String failure) {
        public boolean present() {
            return value != null;
        }
    }

    private static final class Entry {
        String token;
        long fetchedAtNanos;
        int expiresIn;
        long failedAtNanos;
        boolean failed;
        String ref;
        String origin;
    }

    private final BoundSecrets secrets;
    private final AddressPolicy addresses;
    private final ServerTls tls;
    private final JsonMapper json;
    private final LongSupplier nanos;
    private final Map<String, Entry> entries = new ConcurrentHashMap<>();
    private final Map<String, String> lastErrors = new ConcurrentHashMap<>();
    private volatile HttpClient http;

    public IntermediaryTokens(BoundSecrets secrets, AddressPolicy addresses, ServerTls tls, JsonMapper json) {
        this(secrets, addresses, tls, json, System::nanoTime);
    }

    IntermediaryTokens(BoundSecrets secrets, AddressPolicy addresses, ServerTls tls, JsonMapper json, LongSupplier nanos) {
        this.secrets = secrets;
        this.addresses = addresses;
        this.tls = tls;
        this.json = json;
        this.nanos = nanos;
    }

    public BoundSecrets secrets() {
        return secrets;
    }

    /** Why the last fetch for the server failed on this instance, or null. */
    public String lastError(String key) {
        return lastErrors.get(key);
    }

    /** Notes a failure that is not a failed fetch ({@code intermediary_token_withheld_until_approval}). */
    public void note(String key, String error) {
        lastErrors.put(key, error);
    }

    public void forget(String key) {
        entries.remove(key);
        lastErrors.remove(key);
    }

    /**
     * The token for the server. {@code key} is the {@code serverId}, or an address for a server that is not in the registry yet. Blocks while
     * another request fetches.
     */
    public Token token(String key, String intermediaryRef, URI internalUrl) {
        Entry entry = entries.computeIfAbsent(key, k -> new Entry());
        String origin = BoundSecrets.originOf(internalUrl);
        synchronized (entry) {
            if (entry.token != null && !(Objects.equals(entry.ref, intermediaryRef) && origin.equals(entry.origin))) {
                // Another replica may have changed the file reference or the address of the server, and the token belongs to the old ones.
                entry.token = null;
                entry.failed = false;
            }
            Plan plan = plan(entry.token == null ? null : new int[] {entry.expiresIn}, entry.token == null ? 0 : secondsSince(entry.fetchedAtNanos),
                    false, entry.failed ? secondsSince(entry.failedAtNanos) : -1);
            switch (plan) {
                case USE_CACHE:
                    return new Token(entry.token, null);
                case FAIL_WITHOUT_TOKEN:
                    return new Token(null, lastErrors.getOrDefault(key, "intermediary_token_rejected"));
                default:
                    break;
            }
            String failure = fetch(entry, key, intermediaryRef, internalUrl);
            if (failure != null) {
                entry.failed = true;
                entry.failedAtNanos = nanos.getAsLong();
                entry.token = null;
                lastErrors.put(key, failure);
                return new Token(null, failure);
            }
            entry.failed = false;
            entry.ref = intermediaryRef;
            entry.origin = origin;
            lastErrors.remove(key);
            return new Token(entry.token, null);
        }
    }

    /**
     * A {@code 401} of the server to a request that carried {@code sent}: that token goes unless the body is a refusal of the internal JWT by
     * the receiver. A newer token, fetched meanwhile, stays.
     */
    public void unauthorized(String key, String sent, JsonNode body) {
        if (sent != null && clearsCache(body)) {
            Entry entry = entries.get(key);
            if (entry != null) {
                synchronized (entry) {
                    if (sent.equals(entry.token)) {
                        entry.token = null;
                    }
                }
            }
        }
    }

    private long secondsSince(long atNanos) {
        return Duration.ofNanos(nanos.getAsLong() - atNanos).toSeconds();
    }

    private String fetch(Entry entry, String key, String ref, URI internalUrl) {
        BoundSecrets.Read read = secrets.intermediary(ref);
        URI tokenUrl;
        try {
            tokenUrl = read.found() ? new URI(read.secret().tokenUrl()) : null;
        } catch (URISyntaxException e) {
            return "intermediary_secret_invalid";
        }
        String fileState = !read.found() ? read.reason().endsWith("_missing") ? "missing" : "invalid"
                : read.secret().bound(internalUrl) ? "valid" : "unbound";
        Optional<String> refused = gate(fileState, () -> addresses.check(ServerLinks.hostOf(tokenUrl)).isPresent());
        if (refused.isPresent()) {
            return refused.get();
        }
        BoundSecrets.IntermediarySecret secret = read.secret();
        List<String> form = new ArrayList<>();
        form.add("grant_type=client_credentials");
        addField(form, "scope", secret.scope());
        addField(form, "audience", secret.audience());
        addField(form, "resource", secret.resource());
        String basic = Base64.getEncoder().encodeToString((URLEncoder.encode(secret.clientId(), StandardCharsets.UTF_8) + ":"
                + URLEncoder.encode(secret.clientSecret(), StandardCharsets.UTF_8)).getBytes(StandardCharsets.UTF_8));
        HttpRequest request;
        try {
            request = HttpRequest.newBuilder(tokenUrl).timeout(FETCH_TIMEOUT)
                    .header("Authorization", "Basic " + basic).header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Accept", "application/json").POST(HttpRequest.BodyPublishers.ofString(String.join("&", form))).build();
        } catch (IllegalArgumentException e) {
            return "intermediary_secret_invalid";
        }
        try {
            long deadline = nanos.getAsLong() + FETCH_TIMEOUT.toNanos();
            HttpResponse<InputStream> response = client().send(request, HttpResponse.BodyHandlers.ofInputStream());
            byte[] body = ServerLinks.readBody(response, MAX_RESPONSE_BYTES, deadline);
            JsonNode answer = parse(body);
            Decision decision = decide(new Answer(response.statusCode(), response.statusCode() >= 300 && response.statusCode() < 400, body.length,
                    answer));
            if (!decision.accepted()) {
                return "intermediary_token_rejected";
            }
            entry.token = answer.get("access_token").asString();
            entry.expiresIn = decision.expiresIn();
            entry.fetchedAtNanos = nanos.getAsLong();
            return null;
        } catch (BoundedInputStream.LimitExceededException e) {
            return "intermediary_token_rejected";
        } catch (IllegalArgumentException e) {
            return "intermediary_secret_invalid";
        } catch (IOException e) {
            log.warn("the token of the intermediary of {} was not fetched: {}", key, e.getClass().getSimpleName());
            return "intermediary_unreachable";
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "intermediary_unreachable";
        }
    }

    private JsonNode parse(byte[] body) {
        try {
            return json.readTree(body);
        } catch (JacksonException e) {
            return null;
        }
    }

    private static void addField(List<String> form, String name, String value) {
        if (value != null && !value.isEmpty()) {
            form.add(name + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8));
        }
    }

    private HttpClient client() {
        HttpClient shared = http;
        if (shared == null) {
            synchronized (this) {
                if (http == null) {
                    http = tls.client(ServerTls.CA, null, Duration.ofSeconds(5));
                }
                shared = http;
            }
        }
        return shared;
    }

    /**
     * An answer is accepted when it is a {@code 200} JSON object of at most 64 KiB with {@code access_token} (1 to 8192 characters of visible
     * ASCII), {@code token_type} Bearer in any case and {@code expires_in} an integer from 1 to 86400 (absent means 60).
     */
    static Decision decide(Answer answer) {
        Decision rejected = new Decision(false, 0);
        if (answer.redirect() || answer.bodyBytes() > MAX_RESPONSE_BYTES || answer.status() != 200) {
            return rejected;
        }
        JsonNode body = answer.body();
        if (body == null || !body.isObject() || !body.path("access_token").isString()
                || !ACCESS_TOKEN.matcher(body.get("access_token").asString()).matches()
                || !body.path("token_type").isString() || !"bearer".equalsIgnoreCase(body.get("token_type").asString())) {
            return rejected;
        }
        int expiresIn = 60;
        if (body.has("expires_in")) {
            JsonNode value = body.get("expires_in");
            if (!value.isIntegralNumber() || !value.canConvertToInt() || value.asInt() < 1 || value.asInt() > 86400) {
                return rejected;
            }
            expiresIn = value.asInt();
        }
        return new Decision(true, expiresIn);
    }

    /** How long a token of {@code expiresIn} seconds is used: {@code min(expiresIn, 3600) - 30} s, at least 10 s. */
    static long ttlSeconds(int expiresIn) {
        return Math.max(10, Math.min(expiresIn, 3600) - 30);
    }

    /**
     * @param cached  {expiresIn} of a cached token, or null
     * @param waiting another request is fetching now
     * @param sinceFailure seconds since the last failed fetch, or a negative number when there was none
     */
    static Plan plan(int[] cached, long ageSeconds, boolean waiting, long sinceFailure) {
        if (cached != null && ageSeconds < ttlSeconds(cached[0])) {
            return Plan.USE_CACHE;
        }
        if (waiting) {
            return Plan.WAIT_FOR_FETCH;
        }
        if (sinceFailure >= 0 && sinceFailure < FAILURE_BACKOFF_SECONDS) {
            return Plan.FAIL_WITHOUT_TOKEN;
        }
        return Plan.FETCH;
    }

    /** Whether a {@code 401} with this body clears the cache of the token. */
    static boolean clearsCache(JsonNode body) {
        String reason = null;
        if (body != null && body.isObject()) {
            JsonNode named = body.path("reason").isString() ? body.get("reason") : body.path("error");
            reason = named.isString() ? named.asString() : null;
        }
        if ("intermediary_token_missing".equals(reason) || "intermediary_token_invalid".equals(reason)) {
            return true;
        }
        return reason == null || !RECEIVER_REASONS.contains(reason);
    }

    /** The reason a fetch is not made: the state of the file ({@code missing}, {@code invalid}, {@code unbound}, {@code valid}) and the address of the token endpoint. */
    static Optional<String> gate(String fileState, java.util.function.BooleanSupplier addressRefused) {
        return switch (fileState) {
            case "missing" -> Optional.of("intermediary_secret_missing");
            case "invalid" -> Optional.of("intermediary_secret_invalid");
            case "unbound" -> Optional.of("intermediary_secret_unbound");
            default -> addressRefused.getAsBoolean() ? Optional.of("intermediary_address_refused") : Optional.empty();
        };
    }
}
