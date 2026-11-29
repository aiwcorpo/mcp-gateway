package pl.aiwcorpo.mcp.gateway.support;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import pl.aiwcorpo.mcp.gateway.support.Manifests.Tool;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * Stands in for the connector over plain http on the loopback interface: it keeps the configuration a gateway pushes (and forgets it on
 * {@code DELETE}), answers the push with the acknowledgement of the contract, and serves a manifest for the server of that configuration
 * until a test makes it lose it. Every request is recorded.
 */
public final class ConnectorStub implements AutoCloseable {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    public record Seen(String method, String path, String authorization, String body) {
    }

    private final HttpServer http;
    private final Map<String, ObjectNode> held = new ConcurrentHashMap<>();
    private final Map<String, AtomicInteger> toolCalls = new ConcurrentHashMap<>();
    private final List<Seen> seen = new CopyOnWriteArrayList<>();

    /** The digest of the trust policy the gateway computes; a test sets it to the gateway's own, or to another one. */
    public volatile String trustDigest = "sha256:" + "0".repeat(64);
    /** What the connector saw at the foreign server: ok, unreachable, address_refused or tls_handshake_failed. */
    public volatile String foreignStatus = "ok";
    /** The certificate the connector reports for the foreign server, as JSON text. */
    public volatile String certificate = "null";
    /** The status of the answer to a push and, for 400, the reason in it. */
    public volatile int configStatus = 200;
    public volatile String configReason = "foreign_url_invalid";
    /** How many pulls are answered {@code 503 catalog_pending} before the manifest is ready. */
    public final AtomicInteger catalogPending = new AtomicInteger();
    /** The pulls that fail with a status other than 200 and 503, for a test of an unusable answer; 0 serves the manifest. */
    public volatile int manifestStatus = 0;
    /** The time a push takes before it is answered. */
    public volatile long configDelayMillis;
    /** The tools of the manifest of every server. */
    public volatile List<Tool> tools = List.of(Tool.readOnly("get_page"), Tool.update("update_page"));
    /** The next calls of tools/call that are answered {@code 409 config_missing} with the configuration dropped, as after a restart. */
    public final AtomicInteger dropConfigOnCall = new AtomicInteger();

    public ConnectorStub() throws IOException {
        http = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        http.createContext("/s/", this::handle);
        http.setExecutor(Executors.newCachedThreadPool());
        http.start();
    }

    public String url() {
        return "http://127.0.0.1:" + http.getAddress().getPort();
    }

    public List<Seen> seen() {
        return seen;
    }

    public void clear() {
        seen.clear();
        held.clear();
        toolCalls.clear();
        catalogPending.set(0);
        dropConfigOnCall.set(0);
        foreignStatus = "ok";
        certificate = "null";
        configStatus = 200;
        manifestStatus = 0;
        configDelayMillis = 0;
    }

    /** The configuration the connector holds for the server, or null. */
    public ObjectNode held(String serverId) {
        return held.get(serverId);
    }

    public void forget(String serverId) {
        held.remove(serverId);
    }

    public long count(String method, String pathEnd) {
        return seen.stream().filter(s -> s.method().equals(method) && s.path().endsWith(pathEnd)).count();
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            String path = exchange.getRequestURI().getPath();
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(new Seen(exchange.getRequestMethod(), path, exchange.getRequestHeaders().getFirst("Authorization"), body));
            String[] parts = path.split("/");
            String serverId = parts.length > 2 ? parts[2] : "";
            String rest = path.substring(("/s/" + serverId).length());
            switch (rest) {
                case "/.well-known/mcp-connector-config" -> config(exchange, serverId, body);
                case "/.well-known/mcp-manifest" -> manifest(exchange, serverId);
                case "/mcp" -> mcp(exchange, serverId, body);
                default -> reply(exchange, 404, null);
            }
        }
    }

    private void config(HttpExchange exchange, String serverId, String body) throws IOException {
        if ("DELETE".equals(exchange.getRequestMethod())) {
            held.remove(serverId);
            reply(exchange, 204, null);
            return;
        }
        pause(configDelayMillis);
        if (configStatus != 200) {
            reply(exchange, configStatus, JSON.createObjectNode().put("error", "config_rejected").put("reason", configReason));
            return;
        }
        ObjectNode pushed = (ObjectNode) JSON.readTree(body);
        ObjectNode current = held.get(serverId);
        long revision = pushed.path("revision").asLong();
        long kept = current == null ? revision : Math.max(revision, current.path("revision").asLong());
        if (current == null || revision >= current.path("revision").asLong()) {
            held.put(serverId, pushed);
        }
        ObjectNode ack = JSON.createObjectNode();
        ack.put("revision", kept);
        ack.put("accepted", true);
        ack.put("configId", pushed.path("configId").asString());
        ack.put("trustDigest", trustDigest);
        ObjectNode foreign = ack.putObject("foreign");
        foreign.put("status", foreignStatus);
        foreign.put("checkedAt", "2026-11-27T09:30:00Z");
        foreign.set("certificate", JSON.readTree(certificate));
        ack.putObject("catalog").put("status", "ready").putNull("builtAt").put("skipped", 0);
        ack.put("discovery", "none");
        reply(exchange, 200, ack);
    }

    private void manifest(HttpExchange exchange, String serverId) throws IOException {
        ObjectNode configuration = held.get(serverId);
        if (configuration == null) {
            reply(exchange, 409, JSON.createObjectNode().put("error", "config_missing"));
        } else if (catalogPending.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
            reply(exchange, 503, JSON.createObjectNode().put("error", "catalog_pending"));
        } else if (manifestStatus != 0) {
            reply(exchange, manifestStatus, JSON.createObjectNode().put("error", "internal_error"));
        } else {
            reply(exchange, 200, Manifests.adapter(serverId, configuration.path("system").asString(), "0.1.0", tools.toArray(Tool[]::new)));
        }
    }

    private void mcp(HttpExchange exchange, String serverId, String body) throws IOException {
        JsonNode message = JSON.readTree(body);
        String method = message.path("method").asString("");
        if ("tools/call".equals(method)) {
            toolCalls.computeIfAbsent(serverId, k -> new AtomicInteger()).incrementAndGet();
            if (dropConfigOnCall.getAndUpdate(n -> Math.max(0, n - 1)) > 0) {
                held.remove(serverId);
            }
            if (held.get(serverId) == null) {
                reply(exchange, 409, JSON.createObjectNode().put("error", "config_missing"));
                return;
            }
        }
        ObjectNode answer = JSON.createObjectNode();
        answer.put("jsonrpc", "2.0");
        answer.set("id", message.get("id"));
        switch (method) {
            case "initialize" -> {
                exchange.getResponseHeaders().add("Mcp-Session-Id", "s-" + System.nanoTime());
                answer.putObject("result").put("protocolVersion", "2025-11-25");
                reply(exchange, 200, answer);
            }
            case "notifications/initialized" -> reply(exchange, 202, null);
            default -> {
                answer.putObject("result").put("isError", false).putArray("content").addObject().put("type", "text").put("text", "done");
                reply(exchange, 200, answer);
            }
        }
    }

    public int toolCalls(String serverId) {
        AtomicInteger calls = toolCalls.get(serverId);
        return calls == null ? 0 : calls.get();
    }

    private static void pause(long millis) {
        if (millis > 0) {
            try {
                Thread.sleep(millis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    private static void reply(HttpExchange exchange, int status, JsonNode body) throws IOException {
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
