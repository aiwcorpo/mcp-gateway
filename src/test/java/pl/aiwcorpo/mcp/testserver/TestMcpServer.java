package pl.aiwcorpo.mcp.testserver;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.regex.Pattern;

import javax.net.ssl.SSLContext;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * MCP server for gateway tests and the M1 demo in the place of mcp-jira, built as the starter builds a server (CC-249): Streamable HTTP
 * (2025-03-26 .. 2025-11-25, sessions) over TLS with any certificate or over plain http, no client certificate, internal JWT (C2) of the right
 * purpose on every request, {@code GET /.well-known/mcp-manifest} and {@code POST /.well-known/mcp-policy-data} (C14) with the fail-closed
 * gate of the policy data, the credential from C3 forwarded to Jira, one C8 audit line per tools/call on stdout. Records every request for
 * assertions.
 */
public final class TestMcpServer implements AutoCloseable {

    public static final List<String> PROTOCOL_VERSIONS = List.of("2025-11-25", "2025-06-18", "2025-03-26");
    private static final Pattern UUID_V7 = Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$");
    private static final Pattern ISSUE_KEY = Pattern.compile("^[A-Z][A-Z0-9]{1,9}-[0-9]{1,9}$");
    private static final Pattern PROJECT_KEY = Pattern.compile("^[A-Z][A-Z0-9]{1,9}$");
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final SecureRandom RANDOM = new SecureRandom();

    /** One HTTP request as the server saw it. Header names are lower case. */
    public record RecordedRequest(String httpMethod, Map<String, List<String>> headers, String body, String rpcMethod,
                                  String toolName, int status, String rejectReason, String sub, String sessionId) {
        public String header(String name) {
            List<String> values = headers.get(name.toLowerCase(Locale.ROOT));
            return values == null || values.isEmpty() ? null : values.getFirst();
        }
    }

    public record Config(String serverId, String path, String issuer, boolean allowTestKeys, boolean devstackProfile, URI jiraUrl,
                         InternalJwtVerifier.KeySource keys, boolean adapterReceiver) {
        /** A native server: the claims of the classification of an adapter are refused. */
        public Config(String serverId, String path, String issuer, boolean allowTestKeys, boolean devstackProfile, URI jiraUrl,
                      InternalJwtVerifier.KeySource keys) {
            this(serverId, path, issuer, allowTestKeys, devstackProfile, jiraUrl, keys, false);
        }

        /** The sidecar of an adapter in front of a foreign server: takes mcp_risk and mcp_action and refuses a call without them. */
        public Config asAdapter() {
            return new Config(serverId, path, issuer, allowTestKeys, devstackProfile, jiraUrl, keys, true);
        }

        public Config(String serverId, String path, String issuer, boolean allowTestKeys, URI jiraUrl,
                      InternalJwtVerifier.KeySource keys) {
            this(serverId, path, issuer, allowTestKeys, false, jiraUrl, keys);
        }
    }

    private record Session(String sub, String protocolVersion) {
    }

    private final Config config;
    private final HttpServer server;
    private final InternalJwtVerifier verifier;
    private final HttpClient jira;
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final List<RecordedRequest> recorded = new CopyOnWriteArrayList<>();
    private final List<RecordedRequest> manifestReads = new CopyOnWriteArrayList<>();
    private final List<RecordedRequest> policyPushes = new CopyOnWriteArrayList<>();
    private volatile pl.aiwcorpo.mcp.manifest.PolicyDataGate.Data heldPolicyData;
    private volatile java.util.Set<String> heldAllowedClients;
    private volatile java.util.Set<String> heldAllowedAgentClients;
    private volatile boolean policyPushFails;
    private volatile boolean policyPushIgnored;
    private final List<String> wellKnownPaths = new CopyOnWriteArrayList<>();
    private volatile String jwtHeader = "authorization";
    private volatile int manifestStatus = 200;
    private volatile JsonNode servedManifest;

    /** @param sslContext the certificate the server presents; null serves plain http (a server in the Docker network of the platform) */
    public TestMcpServer(Config config, SSLContext sslContext, InetSocketAddress address) throws IOException {
        this.config = Objects.requireNonNull(config);
        this.verifier = new InternalJwtVerifier(config.issuer(), config.serverId(), config.allowTestKeys(),
                config.devstackProfile(), config.keys(), java.time.Clock.systemUTC()).asAdapterReceiver(config.adapterReceiver());
        this.jira = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3))
                .followRedirects(HttpClient.Redirect.NEVER).build();
        if (sslContext == null) {
            this.server = HttpServer.create(address, 0);
        } else {
            HttpsServer https = HttpsServer.create(address, 0);
            https.setHttpsConfigurator(new HttpsConfigurator(sslContext) {
                @Override
                public void configure(HttpsParameters params) {
                    params.setSSLParameters(sslContext.getDefaultSSLParameters());
                }
            });
            this.server = https;
        }
        server.createContext(config.path(), this::handle);
        server.createContext("/.well-known/", exchange -> handleWellKnown(exchange, ""));
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
    }

    public TestMcpServer start() {
        server.start();
        return this;
    }

    /**
     * The header the internal JWT is read from, as the starter setting of C14: with a name other than Authorization the value is the bare
     * compact JWS and Authorization is left to the token of an intermediary.
     */
    public void jwtHeader(String name) {
        jwtHeader = name.toLowerCase(Locale.ROOT);
    }

    /** Serves the well-known documents also under {@code base}, next to an MCP endpoint at {@code base/<last segment>}. */
    public void wellKnownUnder(String base) {
        server.createContext(base + "/.well-known/", exchange -> handleWellKnown(exchange, base));
    }

    /** The paths of the requests to the well-known documents, in the order they arrived. */
    public List<String> wellKnownPaths() {
        return List.copyOf(wellKnownPaths);
    }

    private String internalJwt(Map<String, List<String>> headers) {
        if ("authorization".equals(jwtHeader)) {
            return first(headers, "authorization");
        }
        String bare = first(headers, jwtHeader);
        return bare == null ? null : "Bearer " + bare;
    }

    public int port() {
        return server.getAddress().getPort();
    }

    public List<RecordedRequest> requests() {
        return List.copyOf(recorded);
    }

    /** The reads of {@code GET /.well-known/mcp-manifest}: the gateway makes one at every check of the definitions of a running server (its policies). */
    public List<RecordedRequest> manifestReads() {
        return List.copyOf(manifestReads);
    }

    /** The pushes of {@code POST /.well-known/mcp-policy-data} the server received, valid or not. */
    public List<RecordedRequest> policyPushes() {
        return List.copyOf(policyPushes);
    }

    /** The revision of the policy data the server holds, or -1 when it holds none (as after a restart). */
    public long heldRevision() {
        return heldPolicyData == null ? -1 : heldPolicyData.revision();
    }

    /** Forgets the policy data, as a restart does: the next tools/call is refused as policy_data_stale until the gateway pushes. */
    public void forgetPolicyData() {
        heldPolicyData = null;
        heldAllowedClients = null;
        heldAllowedAgentClients = null;
    }

    /** {@code POST /.well-known/mcp-policy-data} answers 503 while this is on: a push that does not reach the server. */
    public void failPolicyPush(boolean value) {
        policyPushFails = value;
    }

    /** Pushes are answered 200 but the data is not kept: a server that stays behind whatever the gateway sends. */
    public void holdPolicyDataBehind() {
        policyPushIgnored = true;
    }

    public void holdPolicyDataBehind(boolean value) {
        policyPushIgnored = value;
    }

    /** {@code GET /.well-known/mcp-manifest} answers this status instead of 200 (503: not built yet). */
    public void manifestStatus(int status) {
        manifestStatus = status;
    }

    /** From now on the manifest endpoint serves this document instead of the one of the server (null: its own again). */
    public void serveManifest(JsonNode manifest) {
        servedManifest = manifest;
    }

    public void clearRequests() {
        recorded.clear();
        manifestReads.clear();
        policyPushes.clear();
    }

    /** Forgets every session, as after a restart; clients must initialize again (404 on the old id). */
    public void dropSessions() {
        sessions.clear();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            Map<String, List<String>> headers = lowerCase(exchange.getRequestHeaders());
            String body = new String(exchange.getRequestBody().readNBytes(1 << 20), StandardCharsets.UTF_8);
            switch (exchange.getRequestMethod()) {
                case "POST" -> post(exchange, headers, body);
                case "DELETE" -> delete(exchange, headers, body);
                default -> {
                    record(exchange, headers, body, null, null, 405, null, null, null);
                    send(exchange, 405, null, null);
                }
            }
        }
    }

    private volatile Map<String, String> descriptionOverrides = Map.of();
    private volatile boolean servesPrimitives;
    private volatile String contractsVersion = "8.0.0";
    private volatile boolean resourcesDrifted;
    private volatile boolean resourceReadFails;
    private volatile ObjectNode resourceReadResult;
    private volatile boolean resourceListsFail;
    private volatile long resourceListDelayMillis;
    private volatile String promptText = "Summarize the issue";
    private volatile ObjectNode fixedToolResult;

    /**
     * From now on the manifest of this server holds a static resource ({@code runbook}), a template ({@code issue}) and a prompt
     * ({@code summarize_issue}) under {@code contractsVersion} 8.0.0 (CC-258), and the server answers {@code resources/list},
     * {@code resources/templates/list} and {@code resources/read} as the wrapper of the starter will.
     */
    public void servePrimitives(boolean value) {
        servesPrimitives = value;
    }

    /** The {@code contractsVersion} the manifest reports; null leaves it out, as a server of 7.x does. */
    public void reportContractsVersion(String version) {
        contractsVersion = version;
    }

    /** {@code resources/list} and {@code resources/templates/list} present another description than the manifest: a server that drifted. */
    public void driftResources(boolean value) {
        resourcesDrifted = value;
    }

    /** {@code resources/read} answers an error of the server while this is on. */
    public void failResourceRead(boolean value) {
        resourceReadFails = value;
    }

    /** {@code resources/read} answers this result whatever the URI, or its own text when null (a blob, two items, a wrong uri). */
    public void answerResourceReadWith(ObjectNode result) {
        resourceReadResult = result;
    }

    /** The text before the marker in the message of the prompt: a changed text is another hash, which the manifest then carries. */
    public void changePromptText(String text) {
        promptText = text;
    }

    /** Every {@code tools/call} answers this result as it is (links and embedded resources included), or its own answer when null. */
    public void answerCallsWith(ObjectNode result) {
        fixedToolResult = result;
    }

    /** {@code resources/list} and {@code resources/templates/list} answer after this many milliseconds: a server that hangs. */
    public void slowResourceLists(long millis) {
        resourceListDelayMillis = millis;
    }

    /** {@code resources/list} and {@code resources/templates/list} answer 503 while this is on. */
    public void failResourceLists(boolean value) {
        resourceListsFail = value;
    }

    /** From now on {@code tools/list} describes the tool differently while the manifest stays: a server that drifted. */
    public void describeDifferently(String tool, String description) {
        Map<String, String> next = new java.util.HashMap<>(descriptionOverrides);
        next.put(tool, description);
        descriptionOverrides = Map.copyOf(next);
    }

    public void describeAsApproved() {
        descriptionOverrides = Map.of();
        hiddenTools = java.util.Set.of();
        toolListFails = false;
        toolListDelayMillis = 0;
        reportedVersion = "0.1.0";
    }

    private volatile java.util.Set<String> hiddenTools = java.util.Set.of();
    private volatile boolean toolListFails;
    private volatile long toolListDelayMillis;
    private volatile long toolCallDelayMillis;
    private volatile ObjectNode reportedError;
    private final java.util.concurrent.atomic.AtomicInteger callsInFlight = new java.util.concurrent.atomic.AtomicInteger();
    private final java.util.concurrent.atomic.AtomicInteger mostCallsInFlight = new java.util.concurrent.atomic.AtomicInteger();
    private final Object callsInFlightChanged = new Object();
    private volatile java.util.concurrent.CountDownLatch toolCallGate;
    private volatile int extraTools;
    private volatile int fillerNumbers;
    private volatile boolean driftedPolicies;
    private volatile boolean narrowedProjectScopes;
    private volatile Map<String, String> additionalGroups = Map.of();
    private volatile boolean updateTool;
    private volatile boolean updateToolInManifest;
    private volatile String reportedVersion = "0.1.0";

    /** From now on {@code tools/list} leaves this tool out: a server that dropped it. */
    public void hide(String tool) {
        java.util.Set<String> next = new java.util.HashSet<>(hiddenTools);
        next.add(tool);
        hiddenTools = java.util.Set.copyOf(next);
    }

    /** {@code tools/list} answers 503 while this is on: a server that cannot be read. */
    public void failToolList(boolean value) {
        toolListFails = value;
    }

    /** {@code tools/list} answers after this many milliseconds: a server that is slow. */
    public void slowToolList(long millis) {
        toolListDelayMillis = millis;
    }

    /** Every {@code tools/call} answers this tool error (the C10 object as the server writes it), or the tool's own answer when null. */
    public void reportError(ObjectNode error) {
        reportedError = error;
    }

    /** {@code tools/call} answers after this many milliseconds: a system that is slow. */
    public void slowToolCalls(long millis) {
        toolCallDelayMillis = millis;
    }

    /**
     * From now on a {@code tools/call} is held, once it counts as in flight, until the returned action is run: the calls a test admitted stay
     * admitted for exactly as long as it wants, whatever the speed of the machine. A call held for more than two minutes is let go.
     */
    public Runnable holdToolCalls() {
        java.util.concurrent.CountDownLatch gate = new java.util.concurrent.CountDownLatch(1);
        toolCallGate = gate;
        return () -> {
            toolCallGate = null;
            gate.countDown();
        };
    }

    /** Returns when this many {@code tools/call} requests are in flight at once; false if they are not there after the timeout. */
    public boolean awaitCallsInFlight(int count, Duration timeout) throws InterruptedException {
        long deadline = System.nanoTime() + timeout.toNanos();
        synchronized (callsInFlightChanged) {
            while (callsInFlight.get() < count) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) {
                    return false;
                }
                callsInFlightChanged.wait(remaining / 1_000_000, (int) (remaining % 1_000_000));
            }
        }
        return true;
    }

    /** Every {@code tools/call} answer carries a {@code structuredContent} array of this many numbers: a long answer of few bytes per token. */
    public void answerWithNumbers(int count) {
        fillerNumbers = count;
    }

    /** The {@code tools/call} requests this server has in flight now. */
    public int callsInFlight() {
        return callsInFlight.get();
    }

    /** The most {@code tools/call} requests this server has had in flight at once since the start. */
    public int mostCallsInFlight() {
        return mostCallsInFlight.get();
    }

    /** Lists and serves the UPDATE tool {@code add_comment}, which only answers: tests count its executions in {@link #requests()}. */
    public void updateTool(boolean enabled) {
        updateTool = enabled;
    }

    /**
     * The manifest names {@code add_comment} whether or not {@code tools/list} lists it. The gateway pulls the manifest again and again, so a tool
     * that only the list of a test leaves out must stay in it, or the registry would drop what an administrator approved.
     */
    public void updateToolInManifest(boolean enabled) {
        updateToolInManifest = enabled;
    }

    /** Serves {@code count} more READ_ONLY tools named {@code bulk_tool_NNN}, in the list and in the manifest: a long list to page. */
    public void extraTools(int count) {
        extraTools = count;
    }

    /** The manifest names {@code mcp-<system>-<suffix>} as the additional group of the tool (CC-242); a null suffix takes it away. */
    public void additionalGroup(String tool, String suffix) {
        Map<String, String> next = new java.util.HashMap<>(additionalGroups);
        if (suffix == null) {
            next.remove(tool);
        } else {
            next.put(tool, suffix);
        }
        additionalGroups = Map.copyOf(next);
    }

    /** From now on the manifest this server serves has one more policy file: a server whose policies changed after they were approved. */
    public void driftPolicies(boolean drifted) {
        driftedPolicies = drifted;
    }

    /**
     * From now on the manifest declares a narrower {@code scopePattern} for {@code <System>::Project}: project keys of two or three
     * characters only, so a granted scope such as {@code <System>::Project/PROJ} no longer fits.
     */
    public void narrowProjectScopes(boolean narrowed) {
        narrowedProjectScopes = narrowed;
    }

    /** The {@code serverInfo.version} of the next {@code initialize} (a value the server controls). */
    public void reportVersion(String version) {
        reportedVersion = version;
    }

    private void handleWellKnown(HttpExchange exchange, String base) throws IOException {
        try (exchange) {
            Map<String, List<String>> headers = lowerCase(exchange.getRequestHeaders());
            String body = new String(exchange.getRequestBody().readNBytes(1 << 20), StandardCharsets.UTF_8);
            String requested = exchange.getRequestURI().getPath();
            wellKnownPaths.add(requested);
            String path = requested.substring(base.length());
            String method = exchange.getRequestMethod();
            if ("GET".equals(method) && "/.well-known/mcp-manifest".equals(path)) {
                manifest(exchange, headers, body);
            } else if ("POST".equals(method) && "/.well-known/mcp-policy-data".equals(path)) {
                policyData(exchange, headers, body);
            } else {
                send(exchange, 404, null, null);
            }
        }
    }

    /** {@code GET /.well-known/mcp-manifest} (C14): the definitions as they are, with their hashes. Open: no token is asked for or looked at. */
    private void manifest(HttpExchange exchange, Map<String, List<String>> headers, String body) throws IOException {
        if (manifestStatus != 200) {
            manifestReads.add(new RecordedRequest("GET", headers, body, null, null, manifestStatus, null, null, null));
            send(exchange, manifestStatus, null, null);
            return;
        }
        manifestReads.add(new RecordedRequest("GET", headers, body, null, null, 200, null, null, null));
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        JsonNode served = servedManifest != null ? servedManifest : config.adapterReceiver() ? adapterManifest() : manifest();
        send(exchange, 200, "application/json", JSON.writeValueAsString(served));
    }

    /**
     * {@code POST /.well-known/mcp-policy-data} (C14): replaces the data held with a strictly newer revision and says what the gate now
     * decides. The data is kept in memory only.
     */
    private void policyData(HttpExchange exchange, Map<String, List<String>> headers, String body) throws IOException {
        InternalJwtVerifier.Result auth = verifier.verify(internalJwt(headers), first(headers, "x-request-id"),
                InternalJwtVerifier.RequestRule.forHttp("POST", "/.well-known/mcp-policy-data"));
        if (!auth.valid()) {
            policyPushes.add(new RecordedRequest("POST", headers, body, null, null, 401, auth.reason(), null, null));
            send(exchange, 401, null, null);
            return;
        }
        JsonNode data;
        try {
            data = JSON.readTree(body);
        } catch (RuntimeException e) {
            data = null;
        }
        if (data == null || !data.path("revision").isIntegralNumber() || !data.path("scopeMapping").isArray()) {
            policyPushes.add(new RecordedRequest("POST", headers, body, null, null, 400, "invalid_body", null, null));
            send(exchange, 400, null, null);
            return;
        }
        if (policyPushFails) {
            policyPushes.add(new RecordedRequest("POST", headers, body, null, null, 503, null, null, null));
            send(exchange, 503, null, null);
            return;
        }
        long offered = data.path("revision").asLong();
        pl.aiwcorpo.mcp.manifest.PolicyDataGate.Data held = heldPolicyData;
        if (policyPushIgnored) {
            ObjectNode ignored = JSON.createObjectNode();
            ignored.put("revision", held == null ? 0 : held.revision());
            ignored.put("accepted", false);
            ignored.put("gate", "policy_data_stale");
            policyPushes.add(new RecordedRequest("POST", headers, body, null, null, 200, null, null, null));
            send(exchange, 200, "application/json", JSON.writeValueAsString(ignored));
            return;
        }
        boolean accepted = pl.aiwcorpo.mcp.manifest.PolicyDataGate.acceptRevision(
                held == null ? java.util.OptionalLong.empty() : java.util.OptionalLong.of(held.revision()), offered);
        if (accepted) {
            heldPolicyData = new pl.aiwcorpo.mcp.manifest.PolicyDataGate.Data(offered,
                    java.util.Optional.ofNullable(data.path("approvedPoliciesHash").asString(null)), true);
            heldAllowedClients = stringSet(data.path("allowedClients"));
            heldAllowedAgentClients = stringSet(data.path("allowedAgentClients"));
        }
        pl.aiwcorpo.mcp.manifest.PolicyDataGate.Data now = heldPolicyData;
        pl.aiwcorpo.mcp.manifest.PolicyDataGate.Decision gate = pl.aiwcorpo.mcp.manifest.PolicyDataGate.decide(ownPoliciesHash(), now,
                java.util.OptionalLong.of(now.revision()));
        ObjectNode ack = JSON.createObjectNode();
        ack.put("revision", now.revision());
        ack.put("accepted", accepted);
        ack.put("gate", gate.allowed() ? "ok" : gate.reason());
        policyPushes.add(new RecordedRequest("POST", headers, body, null, null, 200, null, null, null));
        send(exchange, 200, "application/json", JSON.writeValueAsString(ack));
    }

    private static java.util.Set<String> stringSet(JsonNode array) {
        java.util.Set<String> out = new java.util.HashSet<>();
        array.forEach(item -> out.add(item.asString()));
        return java.util.Set.copyOf(out);
    }

    /** The hash of the policies this server's own manifest declares; the gate compares it with what the gateway approved. */
    private String ownPoliciesHash() {
        return manifest().path("policiesHash").asString(null);
    }

    /** The manifest of this server as a build of its reviewed commit would write it: what {@code GET /mcp-manifest} serves. */
    public ObjectNode manifest() {
        String system = config.serverId().replaceFirst("^mcp-", "");
        ObjectNode credential = JSON.createObjectNode();
        credential.put("required", true);
        credential.putArray("acceptedTypes").add("user-secret");
        ObjectNode manifest = JSON.createObjectNode();
        manifest.put("serverId", config.serverId());
        manifest.put("version", "1.0.0");
        manifest.put("system", system);
        manifest.put("internalUrl", (server instanceof HttpsServer ? "https" : "http") + "://localhost:" + port() + config.path());
        manifest.set("credential", credential);
        pl.aiwcorpo.mcp.gateway.support.Fragments.apply(manifest, system);
        String namespace = pl.aiwcorpo.mcp.gateway.support.Fragments.namespace(system);
        if (narrowedProjectScopes) {
            for (JsonNode type : manifest.get("resourceTypes")) {
                if ((namespace + "::Project").equals(type.path("type").asString())) {
                    ((ObjectNode) type).put("scopePattern", "^[A-Z][A-Z0-9_]{1,2}$");
                }
            }
            manifest.put("policiesHash", pl.aiwcorpo.mcp.gateway.support.Fragments.hash((ObjectNode) manifest.get("policies"),
                    (ArrayNode) manifest.get("resourceTypes")));
        }
        if (driftedPolicies) {
            ObjectNode policies = (ObjectNode) manifest.get("policies");
            policies.withArray("files").addObject().put("name", "zz-drift.cedar").put("text", "@id(\"" + system + "-drift\") forbid (principal, "
                    + "action == " + namespace + "::Action::\"read\", resource) when { context.client == \"nobody\" };");
            manifest.put("policiesHash", pl.aiwcorpo.mcp.gateway.support.Fragments.hash(policies, (ArrayNode) manifest.get("resourceTypes")));
        }
        ArrayNode tools = manifest.putArray("tools");
        for (JsonNode definition : toolDefinitions(Map.of(), true)) {
            String name = definition.path("name").asString();
            boolean destructive = "delete_issue".equals(name);
            boolean update = "add_comment".equals(name);
            ObjectNode entry = tools.addObject();
            entry.put("name", name);
            entry.put("risk", destructive ? "DESTRUCTIVE" : update ? "UPDATE" : "READ_ONLY");
            entry.put("action", destructive ? "delete" : update ? "update" : "read");
            entry.putArray("resourceRefs").addObject().put("argument", "search_issues".equals(name) ? "project" : "issueKey")
                    .put("type", namespace + ("search_issues".equals(name) ? "::Project" : "::Issue"));
            if (additionalGroups.containsKey(name)) {
                entry.put("additionalGroup", "mcp-" + system + "-" + additionalGroups.get(name));
            }
            entry.set("definition", definition);
            entry.put("definitionHash", pl.aiwcorpo.mcp.manifest.DefinitionHash.compute(JSON.writeValueAsString(definition),
                    JSON.writeValueAsString(entry), system, JSON.writeValueAsString(credential)));
        }
        if (contractsVersion != null) {
            manifest.put("contractsVersion", contractsVersion);
        }
        if (servesPrimitives) {
            addPrimitives(manifest, system, namespace, credential);
        }
        return manifest;
    }

    private static final String RUNBOOK_TEXT = "Escalation runbook.";

    private ObjectNode runbookDefinition(String system, boolean listing) {
        ObjectNode definition = JSON.createObjectNode();
        definition.put("name", "runbook");
        definition.put("title", "Runbook");
        definition.put("description", listing && resourcesDrifted ? "A description the manifest never had." : RUNBOOK_TEXT);
        definition.put("uri", system + "://docs/runbook");
        definition.put("mimeType", "text/markdown");
        return definition;
    }

    private ObjectNode issueTemplateDefinition(String system, boolean listing) {
        ObjectNode definition = JSON.createObjectNode();
        definition.put("name", "issue");
        definition.put("title", "Issue");
        definition.put("description", listing && resourcesDrifted ? "A description the manifest never had." : "One issue of the system.");
        definition.put("uriTemplate", system + "://issue/{issueKey}");
        definition.put("mimeType", "text/plain");
        return definition;
    }

    /** The entries CC-258 adds to a manifest, each with the hash of its kind. */
    private void addPrimitives(ObjectNode manifest, String system, String namespace, ObjectNode credential) {
        String credentialJson = JSON.writeValueAsString(credential);
        ObjectNode runbook = manifest.putArray("resources").addObject();
        runbook.put("name", "runbook");
        runbook.set("definition", runbookDefinition(system, false));
        runbook.put("definitionHash", pl.aiwcorpo.mcp.manifest.DefinitionHash.computePrimitive("resource", JSON.writeValueAsString(runbook.get("definition")),
                JSON.writeValueAsString(runbook), system, credentialJson));

        ObjectNode template = manifest.putArray("resourceTemplates").addObject();
        template.put("name", "issue");
        template.set("definition", issueTemplateDefinition(system, false));
        template.putArray("variables").addObject().put("name", "issueKey").put("type", namespace + "::Issue");
        template.put("definitionHash", pl.aiwcorpo.mcp.manifest.DefinitionHash.computePrimitive("resourceTemplate",
                JSON.writeValueAsString(template.get("definition")), JSON.writeValueAsString(template), system, credentialJson));

        ObjectNode prompt = manifest.putArray("prompts").addObject();
        prompt.put("name", "summarize_issue");
        ObjectNode definition = prompt.putObject("definition");
        definition.put("name", "summarize_issue");
        definition.put("title", "Summarize an issue");
        definition.put("description", "Summarize one issue for a handover.");
        definition.putArray("arguments").addObject().put("name", "issueKey").put("description", "Issue key, e.g. ABC-123.").put("required", true);
        prompt.putArray("argumentRules").addObject().put("name", "issueKey").put("maxLength", 32)
                .put("pattern", "^[A-Z][A-Z0-9]{1,7}-[0-9]{1,6}$").put("type", namespace + "::Issue");
        prompt.putArray("messages").addObject().put("role", "user").put("text", promptText + " <issue_key>{{issueKey}}</issue_key> for a handover.");
        prompt.put("definitionHash", pl.aiwcorpo.mcp.manifest.DefinitionHash.computePrimitive("prompt", JSON.writeValueAsString(definition),
                JSON.writeValueAsString(prompt), system, credentialJson));
    }

    /**
     * The manifest an adapter in front of this server serves (CC-193): {@code source: adapter}, entries without risk and action
     * and without resource references, hashes without them.
     */
    public ObjectNode adapterManifest() {
        ObjectNode manifest = manifest();
        manifest.put("source", "adapter");
        String system = config.serverId().replaceFirst("^mcp-", "");
        manifest.putArray("resourceTypes");
        manifest.remove("policies");
        manifest.remove("policiesHash");
        for (JsonNode tool : manifest.path("tools")) {
            ObjectNode entry = (ObjectNode) tool;
            entry.remove("risk");
            entry.remove("action");
            entry.putArray("resourceRefs");
            entry.put("definitionHash", pl.aiwcorpo.mcp.manifest.DefinitionHash.compute(JSON.writeValueAsString(entry.get("definition")),
                    JSON.writeValueAsString(entry), system, JSON.writeValueAsString(manifest.get("credential"))));
        }
        return manifest;
    }

    private static String sessionIdOf(Map<String, List<String>> headers) {
        return first(headers, "mcp-session-id");
    }

    private void delete(HttpExchange exchange, Map<String, List<String>> headers, String body) throws IOException {
        String rid = first(headers, "x-request-id");
        InternalJwtVerifier.Result auth = verifier.verify(internalJwt(headers), rid,
                InternalJwtVerifier.RequestRule.forJsonRpc("session/delete", null));
        String sessionId = first(headers, "mcp-session-id");
        if (!auth.valid()) {
            record(exchange, headers, body, null, null, 401, auth.reason(), null, sessionId);
            send(exchange, 401, null, null);
            return;
        }
        String sub = (String) auth.claims().get("sub");
        Session session = sessionId == null ? null : sessions.get(sessionId);
        int status = session != null && session.sub().equals(sub) ? 204 : 404;
        if (status == 204) {
            sessions.remove(sessionId);
        }
        record(exchange, headers, body, null, null, status, null, sub, sessionId);
        send(exchange, status, null, null);
    }

    private void post(HttpExchange exchange, Map<String, List<String>> headers, String body) throws IOException {
        long started = System.nanoTime();
        JsonNode message;
        try {
            message = JSON.readTree(body);
        } catch (RuntimeException e) {
            record(exchange, headers, body, null, null, 400, "parse_error", null, null);
            send(exchange, 400, null, null);
            return;
        }
        String method = message.path("method").asString(null);
        String toolName = "tools/call".equals(method) ? message.path("params").path("name").asString(null) : null;
        String rid = first(headers, "x-request-id");
        String resourceUri = "resources/read".equals(method) ? message.path("params").path("uri").asString(null) : null;
        InternalJwtVerifier.Result auth = verifier.verify(internalJwt(headers), rid,
                resourceUri != null ? InternalJwtVerifier.RequestRule.forResourceRead(resourceUri)
                        : InternalJwtVerifier.RequestRule.forJsonRpc(method == null ? "" : method, toolName));
        String sessionId = first(headers, "mcp-session-id");
        if (!auth.valid()) {
            record(exchange, headers, body, method, toolName, 401, auth.reason(), null, sessionId);
            if ("tools/call".equals(method)) {
                audit(rid, Map.of(), toolName, "denied", "unauthenticated", started);
            }
            send(exchange, 401, null, null);
            return;
        }
        String sub = (String) auth.claims().get("sub");

        if (("tools/call".equals(method) || "resources/read".equals(method)) && !config.adapterReceiver()) {
            // The fail-closed gate (C14), for a resources/read as for a tools/call (CC-259): data that is behind decides nothing, and this refusal comes before any other.
            long required = auth.claims().get("prv") instanceof Number number ? number.longValue() : 0;
            pl.aiwcorpo.mcp.manifest.PolicyDataGate.Data held = heldPolicyData;
            pl.aiwcorpo.mcp.manifest.PolicyDataGate.Decision gate = pl.aiwcorpo.mcp.manifest.PolicyDataGate.decide(ownPoliciesHash(), held,
                    java.util.OptionalLong.of(required));
            if (!gate.allowed() && "policy_data_stale".equals(gate.reason())) {
                ObjectNode stale = JSON.createObjectNode();
                stale.put("error", "policy_data_stale");
                if (held == null) {
                    stale.putNull("heldRevision");
                } else {
                    stale.put("heldRevision", held.revision());
                }
                stale.put("requiredRevision", required);
                record(exchange, headers, body, method, toolName, 409, "policy_data_stale", sub, sessionIdOf(headers));
                send(exchange, 409, "application/json", JSON.writeValueAsString(stale));
                return;
            }
            if (!gate.allowed()) {
                record(exchange, headers, body, method, toolName, 200, gate.reason(), sub, sessionIdOf(headers));
                if ("tools/call".equals(method)) {
                    audit(rid, auth.claims(), toolName, "error", "upstream_unavailable", started);
                    send(exchange, 200, "application/json", response(message.get("id"),
                            toolError("upstream_unavailable", "The server cannot evaluate this call now.")));
                } else {
                    send(exchange, 200, "application/json", rpcError(message.get("id"), -32603, "Internal error", "upstream_unavailable"));
                }
                return;
            }
            java.util.Set<String> clients = heldAllowedClients;
            java.util.Set<String> agentClients = heldAllowedAgentClients;
            if (clients != null && !ClientGate.allows((String) auth.claims().get("pty"), (String) auth.claims().get("azp"), clients,
                    agentClients == null ? java.util.Set.of() : agentClients)) {
                record(exchange, headers, body, method, toolName, 200, "policy_forbid", sub, sessionIdOf(headers));
                if ("tools/call".equals(method)) {
                    audit(rid, auth.claims(), toolName, "denied", "access_denied", started);
                    send(exchange, 200, "application/json", response(message.get("id"), toolError("access_denied", "You are not allowed to use this tool.")));
                } else {
                    send(exchange, 200, "application/json", rpcError(message.get("id"), -32602, "Invalid params", "policy_forbid"));
                }
                return;
            }
        }

        if ("initialize".equals(method)) {
            String requested = message.path("params").path("protocolVersion").asString("");
            String version = PROTOCOL_VERSIONS.contains(requested) ? requested : PROTOCOL_VERSIONS.getFirst();
            String newSession = randomId();
            sessions.put(newSession, new Session(sub, version));
            ObjectNode result = JSON.createObjectNode();
            result.put("protocolVersion", version);
            result.putObject("capabilities").putObject("tools").put("listChanged", false);
            result.putObject("serverInfo").put("name", config.serverId() + "-test").put("version", reportedVersion);
            record(exchange, headers, body, method, null, 200, null, sub, newSession);
            exchange.getResponseHeaders().add("Mcp-Session-Id", newSession);
            send(exchange, 200, "application/json", response(message.get("id"), result));
            return;
        }

        Session session = sessionId == null ? null : sessions.get(sessionId);
        if (sessionId == null) {
            record(exchange, headers, body, method, toolName, 400, "session_missing", sub, null);
            send(exchange, 400, null, null);
            return;
        }
        if (session == null || !session.sub().equals(sub)) {
            record(exchange, headers, body, method, toolName, 404, session == null ? "session_unknown" : "session_of_other_user",
                    sub, sessionId);
            send(exchange, 404, null, null);
            return;
        }
        String headerVersion = first(headers, "mcp-protocol-version");
        if (headerVersion != null && !headerVersion.equals(session.protocolVersion())) {
            record(exchange, headers, body, method, toolName, 400, "protocol_version_mismatch", sub, sessionId);
            send(exchange, 400, null, null);
            return;
        }

        if (!message.has("id")) {
            record(exchange, headers, body, method, null, 202, null, sub, sessionId);
            send(exchange, 202, null, null);
            return;
        }
        JsonNode id = message.get("id");
        switch (method == null ? "" : method) {
            case "ping" -> {
                record(exchange, headers, body, method, null, 200, null, sub, sessionId);
                send(exchange, 200, "application/json", response(id, JSON.createObjectNode()));
            }
            case "tools/list" -> {
                if (toolListDelayMillis > 0) {
                    try {
                        Thread.sleep(toolListDelayMillis);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                if (toolListFails) {
                    record(exchange, headers, body, method, null, 503, null, sub, sessionId);
                    send(exchange, 503, null, null);
                    return;
                }
                record(exchange, headers, body, method, null, 200, null, sub, sessionId);
                ObjectNode result = JSON.createObjectNode();
                ArrayNode listed = JSON.createArrayNode();
                toolDefinitions(descriptionOverrides, false).forEach(definition -> {
                    if (!hiddenTools.contains(definition.path("name").asString())) {
                        listed.add(definition);
                    }
                });
                result.set("tools", listed);
                send(exchange, 200, "application/json", response(id, result));
            }
            case "tools/call" -> {
                record(exchange, headers, body, method, toolName, 200, null, sub, sessionId);
                int inFlight = callsInFlight.incrementAndGet();
                mostCallsInFlight.accumulateAndGet(inFlight, Math::max);
                synchronized (callsInFlightChanged) {
                    callsInFlightChanged.notifyAll();
                }
                ObjectNode result;
                try {
                    java.util.concurrent.CountDownLatch gate = toolCallGate;
                    if (gate != null) {
                        try {
                            gate.await(2, java.util.concurrent.TimeUnit.MINUTES);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    if (toolCallDelayMillis > 0) {
                        try {
                            Thread.sleep(toolCallDelayMillis);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    ObjectNode reported = reportedError;
                    ObjectNode fixed = fixedToolResult;
                    result = fixed != null ? fixed.deepCopy() : reported != null ? toolResult(reported, true)
                            : callTool(toolName, message.path("params").path("arguments"), headers);
                    if (fillerNumbers > 0) {
                        ArrayNode numbers = result.putArray("structuredContent");
                        for (int i = 0; i < fillerNumbers; i++) {
                            numbers.add(1);
                        }
                    }
                } finally {
                    callsInFlight.decrementAndGet();
                }
                String errorCode = result.path("isError").asBoolean(false) ? errorCodeOf(result) : null;
                audit(rid, auth.claims(), toolName, errorCode == null ? "ok" : "error", errorCode, started);
                String accept = first(headers, "accept");
                if (accept != null && accept.contains("text/event-stream")) {
                    sendEventStream(exchange, id, result);
                } else {
                    send(exchange, 200, "application/json", response(id, result));
                }
            }
            case "resources/list", "resources/templates/list" -> {
                record(exchange, headers, body, method, null, resourceListsFail ? 503 : 200, null, sub, sessionId);
                if (resourceListDelayMillis > 0) {
                    try {
                        Thread.sleep(resourceListDelayMillis);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                if (resourceListsFail) {
                    send(exchange, 503, null, null);
                    return;
                }
                String system = config.serverId().replaceFirst("^mcp-", "");
                ObjectNode result = JSON.createObjectNode();
                if ("resources/list".equals(method)) {
                    ArrayNode listed = result.putArray("resources");
                    if (servesPrimitives) {
                        listed.add(runbookDefinition(system, true));
                    }
                } else {
                    ArrayNode listed = result.putArray("resourceTemplates");
                    if (servesPrimitives) {
                        listed.add(issueTemplateDefinition(system, true));
                    }
                }
                send(exchange, 200, "application/json", response(id, result));
            }
            case "resources/read" -> {
                record(exchange, headers, body, method, null, 200, null, sub, sessionId);
                send(exchange, 200, "application/json", resourceRead(id, message.path("params").path("uri").asString("")));
            }
            default -> {
                record(exchange, headers, body, method, null, 200, null, sub, sessionId);
                ObjectNode error = JSON.createObjectNode();
                error.put("jsonrpc", "2.0");
                error.set("id", id);
                error.putObject("error").put("code", -32601).put("message", "Method not found");
                send(exchange, 200, "application/json", JSON.writeValueAsString(error));
            }
        }
    }

    private static String rpcError(JsonNode id, int code, String message, String error) {
        ObjectNode response = JSON.createObjectNode();
        response.put("jsonrpc", "2.0");
        response.set("id", id);
        ObjectNode body = response.putObject("error");
        body.put("code", code).put("message", message);
        body.putObject("data").put("error", error);
        return JSON.writeValueAsString(response);
    }

    /** The answer to a {@code resources/read}: the text of the runbook or of an issue, or whatever a test made the server answer. */
    private String resourceRead(JsonNode id, String uri) {
        if (resourceReadFails) {
            return rpcError(id, -32603, "Internal error", "internal_error");
        }
        ObjectNode result = resourceReadResult;
        if (result == null) {
            result = JSON.createObjectNode();
            String system = config.serverId().replaceFirst("^mcp-", "");
            String text = uri.equals(system + "://docs/runbook") ? RUNBOOK_TEXT : "Issue " + uri.substring(uri.lastIndexOf('/') + 1) + ": text of the issue.";
            result.putArray("contents").addObject().put("uri", uri).put("mimeType", "text/plain").put("text", text);
        }
        return response(id, result);
    }

    private ObjectNode callTool(String name, JsonNode arguments, Map<String, List<String>> headers) {
        String credential = first(headers, "x-mcp-credential");
        String credentialType = first(headers, "x-mcp-credential-type");
        if (credential == null || credentialType == null) {
            return toolError("internal_error", "No credential was injected.");
        }
        return switch (name) {
            case "get_issue" -> {
                String key = arguments.path("issueKey").asString("");
                if (!ISSUE_KEY.matcher(key).matches()) {
                    yield toolError("invalid_argument", "issueKey must look like ABC-123.");
                }
                yield jiraGet("/rest/api/2/issue/" + key + "?fields=summary,status", credential, credentialType,
                        json -> {
                            ObjectNode out = JSON.createObjectNode();
                            out.put("key", json.path("key").asString(key));
                            out.put("summary", json.path("fields").path("summary").asString(""));
                            return out;
                        });
            }
            case "search_issues" -> {
                String project = arguments.path("project").asString("");
                if (!PROJECT_KEY.matcher(project).matches()) {
                    yield toolError("invalid_argument", "project must be a Jira project key.");
                }
                String jql = URLEncoder.encode("project = " + project, StandardCharsets.UTF_8);
                yield jiraGet("/rest/api/2/search?fields=summary&jql=" + jql, credential, credentialType, json -> {
                    ObjectNode out = JSON.createObjectNode();
                    ArrayNode keys = out.putArray("issues");
                    for (JsonNode issue : json.path("issues")) {
                        keys.addObject().put("key", issue.path("key").asString())
                                .put("summary", issue.path("fields").path("summary").asString(""));
                    }
                    return out;
                });
            }
            case "add_comment" -> {
                ObjectNode out = JSON.createObjectNode();
                out.put("commented", arguments.path("issueKey").asString(""));
                yield toolResult(out, false);
            }
            case "delete_issue" -> {
                String key = arguments.path("issueKey").asString("");
                if (arguments.has("confirmation_code")) {
                    yield toolError("internal_error", "The confirmation code reached the server.");
                }
                if (!ISSUE_KEY.matcher(key).matches()) {
                    yield toolError("invalid_argument", "issueKey must look like ABC-123.");
                }
                ObjectNode out = JSON.createObjectNode();
                out.put("deleted", key);
                yield toolResult(out, false);
            }
            default -> toolError("invalid_argument", "Unknown tool.");
        };
    }

    private ObjectNode jiraGet(String path, String credential, String credentialType,
                               java.util.function.Function<JsonNode, ObjectNode> mapper) {
        if (config.jiraUrl() == null) {
            ObjectNode out = JSON.createObjectNode();
            out.put("credentialType", credentialType);
            out.put("credentialScheme", credential.substring(0, Math.max(0, credential.indexOf(' '))));
            return toolResult(out, false);
        }
        String scheme = credential.substring(0, Math.max(0, credential.indexOf(' ')));
        if (!"Bearer".equals(scheme)) {
            return toolError("internal_error", "Unsupported credential scheme.");
        }
        try {
            HttpResponse<String> response = jira.send(HttpRequest.newBuilder(config.jiraUrl().resolve(path))
                    .timeout(Duration.ofSeconds(5)).header("Authorization", credential)
                    .header("Accept", "application/json").GET().build(), HttpResponse.BodyHandlers.ofString());
            return switch (response.statusCode()) {
                case 200 -> toolResult(mapper.apply(JSON.readTree(response.body())), false);
                case 401, 403, 404 -> toolError("not_found_or_denied", "The resource does not exist or you have no access.");
                default -> toolError("upstream_unavailable", "Jira did not answer.");
            };
        } catch (IOException e) {
            return toolError("upstream_unavailable", "Jira did not answer.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return toolError("upstream_unavailable", "Jira did not answer.");
        }
    }

    private ArrayNode toolDefinitions(Map<String, String> overrides, boolean forManifest) {
        ArrayNode tools = JSON.createArrayNode();
        tools.add(tool("get_issue", "Get issue", overrides.getOrDefault("get_issue", "Returns the key and summary of one Jira issue."),
                "issueKey", "Issue key, e.g. ABC-123.", true));
        tools.add(tool("search_issues", "Search issues", overrides.getOrDefault("search_issues", "Lists issues of one Jira project."),
                "project", "Project key, e.g. ABC.", true));
        tools.add(tool("delete_issue", "Delete issue", overrides.getOrDefault("delete_issue", "Deletes one Jira issue."),
                "issueKey", "Issue key, e.g. ABC-123.", false));
        if (updateTool || (forManifest && updateToolInManifest)) {
            tools.add(tool("add_comment", "Add comment", "Adds a comment to a Jira issue.", "issueKey", "Issue key, e.g. ABC-123.", false));
        }
        for (int i = 1; i <= extraTools; i++) {
            tools.add(tool(String.format("bulk_tool_%03d", i), "Bulk tool", "One of many tools that only fill a long list.",
                    "issueKey", "Issue key, e.g. ABC-123.", true));
        }
        return tools;
    }

    private static ObjectNode tool(String name, String title, String description, String argument, String argumentDescription,
                                   boolean readOnly) {
        ObjectNode tool = JSON.createObjectNode();
        tool.put("name", name);
        tool.put("title", title);
        tool.put("description", description);
        ObjectNode schema = tool.putObject("inputSchema");
        schema.put("type", "object");
        schema.putObject("properties").putObject(argument).put("type", "string").put("maxLength", 64)
                .put("description", argumentDescription);
        schema.putArray("required").add(argument);
        schema.put("additionalProperties", false);
        tool.putObject("annotations").put("readOnlyHint", readOnly).put("destructiveHint", !readOnly);
        return tool;
    }

    private static ObjectNode toolResult(ObjectNode payload, boolean isError) {
        ObjectNode result = JSON.createObjectNode();
        result.putArray("content").addObject().put("type", "text").put("text", JSON.writeValueAsString(payload));
        result.put("isError", isError);
        return result;
    }

    private static ObjectNode toolError(String code, String message) {
        ObjectNode payload = JSON.createObjectNode();
        payload.put("error", code);
        payload.put("message", message);
        return toolResult(payload, true);
    }

    private static String errorCodeOf(ObjectNode result) {
        try {
            return JSON.readTree(result.path("content").path(0).path("text").asString("{}")).path("error").asString(null);
        } catch (RuntimeException e) {
            return "internal_error";
        }
    }

    private void audit(String rid, Map<String, Object> claims, String tool, String outcome, String errorCode, long startedNanos) {
        if (rid == null || !UUID_V7.matcher(rid).matches()) {
            return;
        }
        ObjectNode event = JSON.createObjectNode();
        event.put("ts", Instant.now().toString());
        event.put("requestId", rid);
        event.put("component", "server");
        event.put("componentId", config.serverId());
        event.put("event", "tool_call");
        putIfPresent(event, "sub", claims.get("sub"));
        putIfPresent(event, "username", claims.get("usr"));
        putIfPresent(event, "client", claims.get("azp"));
        event.put("server", config.serverId());
        if (tool != null && tool.matches("^[a-z][a-z0-9]*(_[a-z0-9]+)*$") && tool.length() <= 64) {
            event.put("tool", tool);
        }
        event.put("outcome", outcome);
        if (errorCode != null) {
            event.put("errorCode", errorCode);
        }
        event.put("latencyMs", (System.nanoTime() - startedNanos) / 1_000_000);
        System.out.println(JSON.writeValueAsString(event));
    }

    private static void putIfPresent(ObjectNode node, String field, Object value) {
        if (value instanceof String s && !s.isEmpty()) {
            node.put(field, s);
        }
    }

    private static String response(JsonNode id, JsonNode result) {
        ObjectNode response = JSON.createObjectNode();
        response.put("jsonrpc", "2.0");
        response.set("id", id);
        response.set("result", result);
        return JSON.writeValueAsString(response);
    }

    private static void sendEventStream(HttpExchange exchange, JsonNode id, ObjectNode result) throws IOException {
        ObjectNode log = JSON.createObjectNode();
        log.put("jsonrpc", "2.0");
        log.put("method", "notifications/message");
        log.putObject("params").put("level", "info").put("data", "working");
        String body = "event: message\ndata: " + JSON.writeValueAsString(log) + "\n\n"
                + "event: message\ndata: " + response(id, result) + "\n\n";
        send(exchange, 200, "text/event-stream", body);
    }

    private static void send(HttpExchange exchange, int status, String contentType, String body) throws IOException {
        byte[] bytes = body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        if (contentType != null) {
            exchange.getResponseHeaders().set("Content-Type", contentType);
        }
        exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        }
    }

    private void record(HttpExchange exchange, Map<String, List<String>> headers, String body, String rpcMethod,
                        String toolName, int status, String reason, String sub, String sessionId) {
        recorded.add(new RecordedRequest(exchange.getRequestMethod(), headers, body, rpcMethod, toolName, status, reason,
                sub, sessionId));
    }

    private static Map<String, List<String>> lowerCase(Headers headers) {
        Map<String, List<String>> out = new HashMap<>();
        headers.forEach((k, v) -> out.computeIfAbsent(k.toLowerCase(Locale.ROOT), x -> new ArrayList<>()).addAll(v));
        return out;
    }

    private static String first(Map<String, List<String>> headers, String name) {
        List<String> values = headers.get(name);
        return values == null || values.isEmpty() ? null : values.getFirst();
    }

    private static String randomId() {
        byte[] bytes = new byte[24];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
