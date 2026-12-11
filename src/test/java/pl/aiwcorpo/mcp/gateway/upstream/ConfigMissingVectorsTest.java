package pl.aiwcorpo.mcp.gateway.upstream;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.jwt.InternalTokenIssuer;
import pl.aiwcorpo.mcp.gateway.jwt.SigningKeys;
import pl.aiwcorpo.mcp.gateway.jwt.UuidV7;
import pl.aiwcorpo.mcp.gateway.link.ConnectionOptions;
import pl.aiwcorpo.mcp.gateway.registry.ServerConfig;
import pl.aiwcorpo.mcp.gateway.server.CredentialPolicy;
import pl.aiwcorpo.mcp.gateway.server.McpServer;
import pl.aiwcorpo.mcp.gateway.server.Primitives;
import pl.aiwcorpo.mcp.gateway.support.Vectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The sequence of the gateway when the connector answers 409 config_missing or 503 connection_not_approved ({@code config-missing/}), run
 * through the real {@link UpstreamSessions} against a stand-in that answers the request under test from a queue. The two vectors for the
 * pull of the manifest belong to the registry's loop and are not run here.
 */
class ConfigMissingVectorsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final GatewayUser ALICE = new GatewayUser("6f1c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", "alice", "claude-code",
            List.of("mcp-jira-read"), "raw");
    private static final java.util.Map<String, String> METHODS = java.util.Map.of("tools-call", "tools/call", "read", "resources/read",
            "list", "tools/list", "prompts-get", "prompts/get", "initialize", "initialize");

    @TestFactory
    List<DynamicTest> theGatewayRepushesOnce() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("config-missing")) {
            if ("manifest".equals(vector.document().path("input").path("request").asString())) {
                continue;
            }
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> run(vector.document())));
        }
        assertThat(tests).hasSize(14);
        return tests;
    }

    private static void run(JsonNode vector) throws Exception {
        JsonNode input = vector.path("input");
        JsonNode expected = vector.path("expected");
        boolean foreign = "foreign".equals(input.path("server").asString());
        boolean pushWorks = !"fails".equals(input.path("push").asString("ok"));
        int parallel = input.path("parallel").asInt(1);
        String method = METHODS.get(input.path("request").asString());
        List<String> actions = new ArrayList<>();
        AtomicInteger configPushes = new AtomicInteger();
        AtomicInteger policyDataPushes = new AtomicInteger();
        try (Stub stub = new Stub(method, input.path("answers"), parallel, configPushes)) {
            InternalTokenIssuer tokens = new InternalTokenIssuer(SigningKeys.load(null, null, false, false), "https://mcp-gateway.internal",
                    Duration.ofSeconds(30), () -> 1L, Clock.systemUTC());
            UpstreamSessions sessions = new UpstreamSessions(
                    mcp -> new StreamableHttpClient(mcp.internalUrl(), HttpClient.newHttpClient(), JSON, Duration.ofSeconds(10), 1 << 20),
                    mcp -> {
                        policyDataPushes.incrementAndGet();
                        synchronized (actions) {
                            actions.add("push-policy-data");
                        }
                        return true;
                    },
                    mcp -> {
                        configPushes.incrementAndGet();
                        synchronized (actions) {
                            actions.add("push-config");
                        }
                        if (pushWorks) {
                            stub.configHeld = true;
                        }
                        return pushWorks;
                    }, tokens, JSON, Duration.ofMinutes(5), Clock.systemUTC(), "mcp-gateway", "test");
            McpServer target = new McpServer("mcp-jira", "jira", URI.create("http://127.0.0.1:" + stub.http.getAddress().getPort() + "/mcp"), "1.0.0",
                    true, new CredentialPolicy(false, Set.of(), List.of(), false, null), java.util.Map.of(), false,
                    new ServerConfig.Connection("ca", null, null, null, List.of(), null, null, null), Primitives.NONE, ConnectionOptions.DEFAULT,
                    foreign, true);
            boolean initializeUnderTest = "initialize".equals(method);
            ExecutorService pool = Executors.newFixedThreadPool(parallel);
            List<Future<String>> results = new ArrayList<>();
            for (int i = 0; i < parallel; i++) {
                int id = 7 + i;
                results.add(pool.submit(() -> {
                    ObjectNode request = JSON.createObjectNode();
                    request.put("jsonrpc", "2.0");
                    request.put("id", id);
                    request.put("method", initializeUnderTest ? "tools/list" : method);
                    request.putObject("params");
                    try {
                        sessions.call(target, UuidV7.next(), ALICE, UuidV7.next(), request, "tools/call".equals(method) ? "get_issue" : null, null, true);
                        return "ok";
                    } catch (UpstreamException e) {
                        return "upstream_unavailable:" + e.reason();
                    }
                }));
            }
            List<String> outcomes = new ArrayList<>();
            for (Future<String> future : results) {
                outcomes.add(future.get(30, TimeUnit.SECONDS));
            }
            pool.shutdown();

            String description = vector.path("description").asString();
            String result = expected.path("result").asString();
            assertThat(outcomes).as("results: " + description).allSatisfy(outcome -> assertThat(outcome.startsWith("ok") ? "ok" : "upstream_unavailable")
                    .isEqualTo(result));
            if (expected.has("auditReason")) {
                assertThat(outcomes).allSatisfy(outcome -> assertThat(outcome).isEqualTo("upstream_unavailable:" + expected.path("auditReason").asString()));
            }
            assertThat(configPushes.get()).as("config pushes: " + description).isEqualTo(foreign ? expected.path("configPushes").asInt(0) : 0);
            assertThat(policyDataPushes.get()).as("policy data pushes: " + description).isEqualTo(foreign ? expected.path("policyDataPushes").asInt(0) : 0);
            if (expected.path("actions").toString().contains("push-config")) {
                assertThat(actions.indexOf("push-config")).as("config before policy data: " + description).isLessThan(actions.indexOf("push-policy-data"));
            }
            boolean retried = expected.path("actions").toString().contains("retry");
            assertThat(stub.received.get()).as("requests under test: " + description).isEqualTo(parallel * (foreign && retried ? 2 : 1));
            if (retried && expected.has("retryNewSession")) {
                assertThat(stub.initializes.get() > parallel).as("new session: " + description).isEqualTo(expected.path("retryNewSession").asBoolean());
            }
            if (retried && expected.path("retryNewJti").asBoolean(false)) {
                assertThat(Set.copyOf(stub.jtis)).as("jti: " + description).hasSameSizeAs(stub.jtis);
            }
        }
    }

    /** Answers the request under test from the queue and every other request normally. */
    private static final class Stub implements AutoCloseable {
        final HttpServer http;
        final String method;
        final ConcurrentLinkedQueue<String> answers = new ConcurrentLinkedQueue<>();
        final AtomicInteger received = new AtomicInteger();
        final AtomicInteger initializes = new AtomicInteger();
        final List<String> jtis = Collections.synchronizedList(new ArrayList<>());
        final int parallel;
        final CountDownLatch together;
        final AtomicInteger configPushes;
        volatile boolean configHeld;

        Stub(String method, JsonNode answers, int parallel, AtomicInteger configPushes) throws IOException {
            this.method = method;
            answers.forEach(answer -> this.answers.add(answer.asString()));
            this.parallel = parallel;
            this.together = new CountDownLatch(parallel > 1 ? parallel : 0);
            this.configPushes = configPushes;
            this.http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext("/mcp", this::handle);
            http.setExecutor(Executors.newCachedThreadPool());
            http.start();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try (exchange) {
                JsonNode message = JSON.readTree(exchange.getRequestBody().readAllBytes());
                String requested = message.path("method").asString("");
                String authorization = exchange.getRequestHeaders().getFirst("Authorization");
                String claims = authorization == null ? "{}" : new String(Base64.getUrlDecoder().decode(authorization.substring("Bearer ".length()).split("\\.")[1]),
                        StandardCharsets.UTF_8);
                if ("initialize".equals(requested)) {
                    initializes.incrementAndGet();
                }
                if (requested.equals(method)) {
                    received.incrementAndGet();
                    jtis.add(JSON.readTree(claims).path("jti").asString());
                    String answer = parallel > 1 ? parallelAnswer() : answers.isEmpty() ? "ok" : answers.poll();
                    switch (answer) {
                        case "config_missing" -> {
                            send(exchange, 409, JSON.createObjectNode().put("error", "config_missing"));
                            return;
                        }
                        case "policy_data_stale" -> {
                            send(exchange, 409, JSON.createObjectNode().put("error", "policy_data_stale"));
                            return;
                        }
                        case "connection_not_approved" -> {
                            send(exchange, 503, JSON.createObjectNode().put("error", "connection_not_approved"));
                            return;
                        }
                        default -> { }
                    }
                }
                switch (requested) {
                    case "initialize" -> {
                        exchange.getResponseHeaders().add("Mcp-Session-Id", "s-" + initializes.get());
                        send(exchange, 200, rpc(message.get("id"), JSON.createObjectNode().put("protocolVersion", "2025-11-25")));
                    }
                    case "notifications/initialized" -> send(exchange, 202, null);
                    default -> send(exchange, 200, rpc(message.get("id"), JSON.createObjectNode().put("isError", false)));
                }
            }
        }

        private String parallelAnswer() {
            together.countDown();
            try {
                together.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return configHeld ? "ok" : "config_missing";
        }

        private static ObjectNode rpc(JsonNode id, ObjectNode result) {
            ObjectNode out = JSON.createObjectNode();
            out.put("jsonrpc", "2.0");
            out.set("id", id);
            out.set("result", result);
            return out;
        }

        private static void send(HttpExchange exchange, int status, JsonNode body) throws IOException {
            byte[] bytes = body == null ? new byte[0] : JSON.writeValueAsBytes(body);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
            if (bytes.length > 0) {
                exchange.getResponseBody().write(bytes);
            }
        }

        @Override
        public void close() {
            http.stop(0);
        }
    }
}
