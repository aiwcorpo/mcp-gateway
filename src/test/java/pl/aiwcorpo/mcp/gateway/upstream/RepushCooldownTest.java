package pl.aiwcorpo.mcp.gateway.upstream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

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
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * What the gateway does when the connector answers 409 config_missing to a call, with a clock the test moves: one push and one retry per
 * call, no second push within the cooldown of three seconds, and a push again once it has passed.
 */
class RepushCooldownTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final GatewayUser ALICE = new GatewayUser("6f1c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", "alice", "claude-code",
            List.of("mcp-jira-read"), "raw");

    private final AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-11-27T09:30:00Z"));
    private final Clock clock = new Clock() {
        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now.get();
        }
    };
    private final AtomicInteger toolCalls = new AtomicInteger();
    private final AtomicInteger configPushes = new AtomicInteger();
    private final AtomicInteger policyDataPushes = new AtomicInteger();
    private volatile boolean configHeld;
    private volatile boolean pushHelps;
    private HttpServer connector;
    private UpstreamSessions sessions;
    private McpServer foreign;

    @BeforeEach
    void start() throws IOException {
        connector = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        connector.createContext("/mcp", this::handle);
        connector.setExecutor(Executors.newCachedThreadPool());
        connector.start();
        InternalTokenIssuer tokens = new InternalTokenIssuer(SigningKeys.load(null, null, false, false), "https://mcp-gateway.internal",
                Duration.ofSeconds(30), () -> 1L, Clock.systemUTC());
        sessions = new UpstreamSessions(mcp -> new StreamableHttpClient(mcp.internalUrl(), HttpClient.newHttpClient(), JSON, Duration.ofSeconds(10), 1 << 20),
                mcp -> {
                    policyDataPushes.incrementAndGet();
                    return true;
                }, mcp -> {
                    configPushes.incrementAndGet();
                    configHeld = pushHelps;
                    return true;
                }, tokens, JSON, Duration.ofMinutes(5), clock, "mcp-gateway", "test");
        foreign = new McpServer("mcp-wiki", "wiki", URI.create("http://127.0.0.1:" + connector.getAddress().getPort() + "/mcp"), "1.0.0", true,
                new CredentialPolicy(false, Set.of(), List.of(), false, null), java.util.Map.of(), false,
                new ServerConfig.Connection("ca", null, null, null, List.of(), null, null, null), Primitives.NONE, ConnectionOptions.DEFAULT, true, true);
    }

    @AfterEach
    void stop() {
        connector.stop(0);
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            JsonNode message = JSON.readTree(exchange.getRequestBody().readAllBytes());
            String method = message.path("method").asString("");
            ObjectNode answer = JSON.createObjectNode().put("jsonrpc", "2.0");
            answer.set("id", message.get("id"));
            int status = 200;
            switch (method) {
                case "initialize" -> {
                    exchange.getResponseHeaders().add("Mcp-Session-Id", "s-" + System.nanoTime());
                    answer.putObject("result").put("protocolVersion", "2025-11-25");
                }
                case "notifications/initialized" -> status = 202;
                default -> {
                    toolCalls.incrementAndGet();
                    if (configHeld) {
                        answer.putObject("result").put("isError", false);
                    } else {
                        status = 409;
                        answer = JSON.createObjectNode().put("error", "config_missing");
                    }
                }
            }
            byte[] bytes = status == 202 ? new byte[0] : JSON.writeValueAsBytes(answer);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
            if (bytes.length > 0) {
                exchange.getResponseBody().write(bytes);
            }
        }
    }

    private JsonNode call() throws UpstreamException {
        ObjectNode request = JSON.createObjectNode();
        request.put("jsonrpc", "2.0");
        request.put("id", 7);
        request.put("method", "tools/call");
        request.putObject("params");
        return sessions.call(foreign, UuidV7.next(), ALICE, UuidV7.next(), request, "get_page", null, false);
    }

    @Test
    void aPushThatHelpsGivesOnePushOneRetryAndTheAnswer() throws Exception {
        pushHelps = true;

        JsonNode answer = call();

        assertThat(answer.path("result").path("isError").asBoolean(true)).isFalse();
        assertThat(configPushes.get()).isEqualTo(1);
        assertThat(policyDataPushes.get()).as("the policy data follows the configuration").isEqualTo(1);
        assertThat(toolCalls.get()).as("the call and its one retry, on a write as well: the connector refused before it did anything").isEqualTo(2);
    }

    @Test
    void aPushThatDoesNotHelpIsFollowedByOneRetryOnly() {
        pushHelps = false;

        assertThatThrownBy(this::call).isInstanceOfSatisfying(UpstreamException.class,
                e -> assertThat(e.reason()).isEqualTo("config_missing"));

        assertThat(configPushes.get()).isEqualTo(1);
        assertThat(toolCalls.get()).as("no chain of pushes and retries").isEqualTo(2);
    }

    @Test
    void withinTheCooldownTheNextCallFailsAtOnceWithoutAnotherPush() throws Exception {
        pushHelps = false;
        assertThatThrownBy(this::call).isInstanceOf(UpstreamException.class);

        now.set(now.get().plusMillis(2900));
        assertThatThrownBy(this::call).isInstanceOfSatisfying(UpstreamException.class, e -> assertThat(e.reason()).isEqualTo("config_missing"));

        assertThat(configPushes.get()).as("2.9 s after the push: still no new one").isEqualTo(1);
        assertThat(toolCalls.get()).as("the second call went once and was not retried").isEqualTo(3);
    }

    @Test
    void afterTheCooldownTheConfigurationIsPushedAgain() throws Exception {
        pushHelps = false;
        assertThatThrownBy(this::call).isInstanceOf(UpstreamException.class);

        now.set(now.get().plusSeconds(3));
        pushHelps = true;
        JsonNode answer = call();

        assertThat(answer.path("result").path("isError").asBoolean(true)).isFalse();
        assertThat(configPushes.get()).as("3 s after the push the cooldown is over").isEqualTo(2);
        assertThat(toolCalls.get()).isEqualTo(2 + 2);
    }

    @Test
    void aServerThatIsNotForeignGetsNoPushAndNoRetry() {
        McpServer native_ = new McpServer("mcp-wiki", "wiki", foreign.internalUrl(), "1.0.0", true,
                new CredentialPolicy(false, Set.of(), List.of(), false, null), java.util.Map.of(), false,
                new ServerConfig.Connection("ca", null, null, null, List.of(), null, null, null), Primitives.NONE, ConnectionOptions.DEFAULT, false, true);
        ObjectNode request = JSON.createObjectNode();
        request.put("jsonrpc", "2.0");
        request.put("id", 7);
        request.put("method", "tools/call");
        request.putObject("params");

        assertThatThrownBy(() -> sessions.call(native_, UuidV7.next(), ALICE, UuidV7.next(), request, "get_page", null, false))
                .isInstanceOf(UpstreamException.class);

        assertThat(configPushes.get()).isZero();
        assertThat(toolCalls.get()).isEqualTo(1);
    }
}
