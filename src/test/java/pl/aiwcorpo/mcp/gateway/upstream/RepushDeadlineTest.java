package pl.aiwcorpo.mcp.gateway.upstream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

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

/** The one retry after a push of the connector configuration belongs to the call that met config_missing and ends at that call's deadline. */
class RepushDeadlineTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final GatewayUser ALICE = new GatewayUser("6f1c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", "alice", "claude-code",
            List.of("mcp-jira-read"), "raw");
    private static final Duration TIMEOUT = Duration.ofMillis(1500);

    /** Answers initialize at once; tools/call after {@code delayMillis}: 409 config_missing for the first, 200 for the next. */
    private static final class Connector implements AutoCloseable {
        final HttpServer http;
        final AtomicInteger calls = new AtomicInteger();
        final long delayMillis;

        Connector(long delayMillis) throws IOException {
            this.delayMillis = delayMillis;
            http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext("/mcp", this::handle);
            http.setExecutor(Executors.newCachedThreadPool());
            http.start();
        }

        private void handle(HttpExchange exchange) throws IOException {
            try (exchange) {
                JsonNode message = JSON.readTree(exchange.getRequestBody().readAllBytes());
                switch (message.path("method").asString("")) {
                    case "initialize" -> {
                        exchange.getResponseHeaders().add("Mcp-Session-Id", "s-" + calls.get());
                        reply(exchange, 200, rpc(message.get("id"), JSON.createObjectNode().put("protocolVersion", "2025-11-25")));
                    }
                    case "notifications/initialized" -> reply(exchange, 202, null);
                    default -> {
                        boolean first = calls.incrementAndGet() == 1;
                        pause(delayMillis);
                        if (first) {
                            reply(exchange, 409, JSON.createObjectNode().put("error", "config_missing"));
                        } else {
                            reply(exchange, 200, rpc(message.get("id"), JSON.createObjectNode().put("isError", false)));
                        }
                    }
                }
            }
        }

        @Override
        public void close() {
            http.stop(0);
        }
    }

    private static void pause(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static ObjectNode rpc(JsonNode id, ObjectNode result) {
        ObjectNode out = JSON.createObjectNode();
        out.put("jsonrpc", "2.0");
        out.set("id", id);
        out.set("result", result);
        return out;
    }

    private static void reply(HttpExchange exchange, int status, JsonNode body) throws IOException {
        byte[] bytes = body == null ? new byte[0] : JSON.writeValueAsBytes(body);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            exchange.getResponseBody().write(bytes);
        }
    }

    private static UpstreamSessions sessions(long pushMillis) {
        InternalTokenIssuer tokens = new InternalTokenIssuer(SigningKeys.load(null, null, false, false), "https://mcp-gateway.internal",
                Duration.ofSeconds(30), () -> 1L, Clock.systemUTC());
        return new UpstreamSessions(mcp -> new StreamableHttpClient(mcp.internalUrl(), HttpClient.newHttpClient(), JSON, TIMEOUT, 1 << 20),
                mcp -> true, mcp -> {
                    pause(pushMillis);
                    return true;
                }, tokens, JSON, Duration.ofMinutes(5), Clock.systemUTC(), "mcp-gateway", "test");
    }

    private static McpServer foreign(Connector connector) {
        return new McpServer("mcp-jira", "jira", URI.create("http://127.0.0.1:" + connector.http.getAddress().getPort() + "/mcp"), "1.0.0",
                true, new CredentialPolicy(false, Set.of(), List.of(), false, null), java.util.Map.of(), false,
                new ServerConfig.Connection("ca", null, null, null, List.of(), null, null, null), Primitives.NONE, ConnectionOptions.DEFAULT,
                true, true);
    }

    private static ObjectNode toolCall() {
        ObjectNode request = JSON.createObjectNode();
        request.put("jsonrpc", "2.0");
        request.put("id", 7);
        request.put("method", "tools/call");
        request.putObject("params");
        return request;
    }

    @Test
    void theRetryEndsAtTheDeadlineOfTheCallNotAtANewOne() throws Exception {
        try (Connector connector = new Connector(500)) {
            UpstreamSessions sessions = sessions(600);
            long started = System.nanoTime();

            assertThatThrownBy(() -> sessions.call(foreign(connector), UuidV7.next(), ALICE, UuidV7.next(), toolCall(), "get_issue", null, true))
                    .isInstanceOf(UpstreamException.class);

            Duration elapsed = Duration.ofNanos(System.nanoTime() - started);
            assertThat(connector.calls.get()).as("the retry was sent, but had only what the first pass and the push left").isEqualTo(2);
            assertThat(elapsed).as("500 ms for the 409, 600 ms for the push, then 400 ms left of 1500 for an answer that takes 500")
                    .isLessThan(TIMEOUT.plusMillis(300));
        }
    }

    @Test
    void theRetrySucceedsWhenTheDeadlineLeavesRoomForIt() throws Exception {
        try (Connector connector = new Connector(100)) {
            UpstreamSessions sessions = sessions(100);

            JsonNode answer = sessions.call(foreign(connector), UuidV7.next(), ALICE, UuidV7.next(), toolCall(), "get_issue", null, true);

            assertThat(answer.path("result").path("isError").asBoolean(true)).isFalse();
            assertThat(connector.calls.get()).isEqualTo(2);
        }
    }

    @Test
    void aPushThatSpendsTheWholeDeadlineLeavesNoRetry() throws Exception {
        try (Connector connector = new Connector(50)) {
            UpstreamSessions sessions = sessions(TIMEOUT.toMillis());

            assertThatThrownBy(() -> sessions.call(foreign(connector), UuidV7.next(), ALICE, UuidV7.next(), toolCall(), "get_issue", null, true))
                    .isInstanceOf(UpstreamException.class);

            assertThat(connector.calls.get()).as("no request after the deadline").isEqualTo(1);
        }
    }
}
