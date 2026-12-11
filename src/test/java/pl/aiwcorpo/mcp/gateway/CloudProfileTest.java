package pl.aiwcorpo.mcp.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;

import io.lettuce.core.RedisClient;
import io.lettuce.core.RedisURI;
import pl.aiwcorpo.mcp.gateway.support.BrokerStub;
import pl.aiwcorpo.mcp.gateway.support.GatewayProcess;
import pl.aiwcorpo.mcp.gateway.support.GatewayTestEnvironment;
import pl.aiwcorpo.mcp.gateway.support.TestPki;
import pl.aiwcorpo.mcp.testserver.JwksKeySource;
import pl.aiwcorpo.mcp.testserver.TestMcpServer;
import pl.aiwcorpo.mcp.testserver.Tls;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * A gateway of the profile cloud (mcp-contracts 9.0.0) as a process of its own next to the shared one, against the same servers, broker and
 * database: the confirmation levels with a floor of destructive and a choice of the user that only raises, the always-confirm mark and the
 * switch of the user choice. A configuration the profile does not allow stops the start.
 */
class CloudProfileTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient HTTP = HttpClient.newHttpClient();
    private static final String LEVEL = "/admin/v1/me/confirmation-level";
    private static final String ADMIN_SUB = "3b0d6f2e-91c4-4d7a-8a52-6c1e4f7a9d10";
    private static final String KEY_PREFIX = "gw:cloud:";
    private static final List<String> PERSON_GROUPS = List.of("mcp-jira-read", "mcp-jira-write", "mcp-jira-destructive");
    private static GatewayTestEnvironment env;
    private static Path dir;
    private static Path jwks;
    private static String database;
    private static BrokerStub broker;
    private static TestMcpServer jira;
    private static GatewayProcess cloud;

    /**
     * The servers of the shared environment trust the keys of the shared gateway only, so this gateway gets a broker stand-in and a server
     * of its own that fetch its keys, and a database of its own with that server in the registry.
     */
    @BeforeAll
    static void start() throws Exception {
        env = GatewayTestEnvironment.get();
        dir = Files.createTempDirectory("mcp-gateway-cloud");
        int internalPort = GatewayProcess.freePort();
        JwksKeySource keys = new JwksKeySource(URI.create("https://localhost:" + internalPort + "/.well-known/jwks.json"),
                env.noClientCertificateTls, Duration.ZERO);
        TestPki pki = env.pki;
        broker = new BrokerStub(Tls.fromPkcs12(pki.issue("cloud-broker.p12", "mcp-credential-broker",
                List.of("mcp-credential-broker.internal"), true, false), pki.truststore(), TestPki.PASSWORD), keys);
        broker.grant("cloud-pat", 60);
        jira = new TestMcpServer(new TestMcpServer.Config("mcp-jira", "/mcp", "https://mcp-gateway.internal", false, null, keys),
                Tls.fromPkcs12(pki.issue("cloud-jira.p12", "mcp-jira", List.of("127.0.0.1", "localhost"), true, false),
                        pki.truststore(), TestPki.PASSWORD), new java.net.InetSocketAddress("127.0.0.1", 0));
        jira.updateTool(true);
        jira.start();
        database = env.isolatedDatabase("cloud", Map.of("mcp-jira", "https://127.0.0.1:" + jira.port() + "/mcp"));
        jwks = dir.resolve("internal-jwt.jwks");
        Files.writeString(jwks, new JWKSet(List.of(
                new ECKeyGenerator(Curve.P_256).keyID("cloud-key-a").algorithm(JWSAlgorithm.ES256).keyUse(KeyUse.SIGNATURE).generate()))
                .toString(false));
        RedisClient client = RedisClient.create(RedisURI.builder().withHost(env.redis.getHost()).withPort(env.redis.getMappedPort(6379))
                .withAuthentication("admin", GatewayTestEnvironment.REDIS_ADMIN_PASSWORD.toCharArray()).build());
        try (var connection = client.connect()) {
            connection.sync().set(KEY_PREFIX + "conf:epoch", Long.toString(System.currentTimeMillis() - 3_600_000L));
        } finally {
            client.shutdown();
        }
        cloud = GatewayProcess.start("cloud", dir, cloudProperties(), GatewayProcess.freePort(), internalPort);
        String probe = userToken(person());
        await().atMost(Duration.ofSeconds(60)).pollInterval(Duration.ofMillis(500)).until(() -> !tools(probe).isEmpty());
    }

    private static Map<String, String> cloudProperties() {
        Map<String, String> properties = new LinkedHashMap<>(env.properties());
        properties.remove("gateway.internal-endpoint.port");
        properties.put("spring.datasource.url", database);
        properties.put("gateway.broker.url", "https://127.0.0.1:" + broker.port());
        properties.put("gateway.redis.key-prefix", KEY_PREFIX);
        properties.put("gateway.internal-jwt.keys-file", jwks.toString());
        properties.put("gateway.internal-jwt.active-kid", "cloud-key-a");
        properties.put("MCP_DEPLOYMENT_PROFILE", "cloud");
        return properties;
    }

    @AfterAll
    static void stop() throws Exception {
        if (cloud != null) {
            cloud.close();
        }
        if (jira != null) {
            jira.close();
        }
        if (broker != null) {
            broker.close();
        }
    }

    private static TestMcpServer.RecordedRequest lastToolCall(TestMcpServer server) {
        return server.requests().stream().filter(r -> "tools/call".equals(r.rpcMethod())).reduce((a, b) -> b).orElseThrow();
    }

    private static JsonNode toolError(HttpResponse<String> response) {
        JsonNode result = JSON.readTree(response.body()).path("result");
        return result.path("isError").asBoolean(false) ? JSON.readTree(result.path("content").get(0).path("text").asString())
                : JSON.createObjectNode();
    }

    private static String etag(HttpResponse<String> response) {
        return response.headers().firstValue("ETag").orElseThrow(() -> new AssertionError("no ETag in " + response.body()));
    }

    private static String person() {
        return UUID.randomUUID().toString();
    }

    private static String userToken(String sub) {
        return env.idp.token(sub, "u" + sub.substring(0, 8), PERSON_GROUPS);
    }

    private static String bffToken(String sub, List<String> groups, boolean fresh) {
        return fresh ? env.idp.adminToken(sub, "u" + sub.substring(0, 8), groups, 10L, List.of("pwd", "otp"), null)
                : env.idp.adminToken(sub, "u" + sub.substring(0, 8), groups, 4000L, List.of("pwd"), null);
    }

    private static HttpResponse<String> mcp(String token, String method, String name, String params) throws Exception {
        String body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" + method + "\",\"params\":" + params.replaceFirst("\\}$",
                (params.equals("{}") ? "" : ",") + "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
                        + "\"io.modelcontextprotocol/clientCapabilities\":{}}}") + "}";
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + cloud.port() + "/s/mcp-jira/mcp"))
                .header("Content-Type", "application/json").header("Accept", "application/json, text/event-stream")
                .header("Authorization", "Bearer " + token).header("MCP-Protocol-Version", "2026-07-28").header("Mcp-Method", method)
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (name != null) {
            request.header("Mcp-Name", name);
        }
        return HTTP.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpResponse<String> bff(String method, String path, String token, String body, Map<String, String> headers)
            throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create("https://localhost:" + cloud.internalPort() + path))
                .header("Content-Type", "application/json").header("Authorization", "Bearer " + token);
        headers.forEach(builder::header);
        builder.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        return HttpClient.newBuilder().sslContext(env.bffTls).build().send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static Map<String, JsonNode> tools(String token) throws Exception {
        Map<String, JsonNode> out = new LinkedHashMap<>();
        HttpResponse<String> list = mcp(token, "tools/list", null, "{}");
        for (JsonNode tool : JSON.readTree(list.body()).path("result").path("tools")) {
            out.put(tool.path("name").asString(), tool);
        }
        return out;
    }

    private static boolean asksForACode(JsonNode tool) {
        return tool.path("inputSchema").path("properties").has("confirmation_code");
    }

    private static HttpResponse<String> comment(String token, String key) throws Exception {
        return mcp(token, "tools/call", "jira__add_comment", "{\"name\":\"jira__add_comment\",\"arguments\":{\"issueKey\":\"" + key + "\"}}");
    }

    private static long comments() {
        return jira.requests().stream().filter(r -> "tools/call".equals(r.rpcMethod()) && "add_comment".equals(r.toolName())).count();
    }

    @Test
    void aToolThatDestroysAsksForACodeAtTheLevelDestructiveAndAReadDoesNot() throws Exception {
        String token = userToken(person());
        Map<String, JsonNode> listed = tools(token);
        assertThat(listed).containsKeys("jira__get_issue", "jira__delete_issue");
        assertThat(asksForACode(listed.get("jira__delete_issue"))).as("DESTRUCTIVE at the level destructive").isTrue();
        assertThat(asksForACode(listed.get("jira__get_issue"))).isFalse();

        HttpResponse<String> call = mcp(token, "tools/call", "jira__get_issue", "{\"name\":\"jira__get_issue\",\"arguments\":{\"issueKey\":\"ABC-1\"}}");
        assertThat(JSON.readTree(call.body()).path("result").path("isError").asBoolean()).as(call.body()).isFalse();
    }

    @Test
    void aPersonOutsideTheGroupsGetsNoToolAndAMemberIsNoAdministrator() throws Exception {
        String outside = env.idp.token(person(), "outsider", List.of("other-group"));
        assertThat(tools(outside)).isEmpty();
        String member = bffToken(person(), PERSON_GROUPS, true);
        assertThat(bff("GET", "/admin/v1/settings/security", member, null, Map.of()).statusCode()).isEqualTo(403);
    }

    @Test
    void anUpdateRunsWithoutACodeUntilTheUserRaisesTheLevel() throws Exception {
        String sub = person();
        String token = userToken(sub);
        await().atMost(Duration.ofSeconds(10)).until(() -> tools(token).containsKey("jira__add_comment"));
        assertThat(asksForACode(tools(token).get("jira__add_comment"))).as("UPDATE at the level destructive").isFalse();

        long before = comments();
        HttpResponse<String> done = comment(token, "ABC-81");
        assertThat(JSON.readTree(done.body()).path("result").path("isError").asBoolean()).as(done.body()).isFalse();
        assertThat(comments()).isEqualTo(before + 1);
        await().atMost(Duration.ofSeconds(5)).until(() -> cloud.output().lines().anyMatch(line -> line.contains("\"event\":\"tool_call\"")
                && line.contains("\"reason\":\"confirmation_not_required\"") && line.contains(sub)));

        HttpResponse<String> raised = bff("PUT", LEVEL, bffToken(sub, PERSON_GROUPS, false), "{\"level\":\"writes\"}", Map.of());
        assertThat(raised.statusCode()).as("raising needs nothing: " + raised.body()).isEqualTo(200);
        assertThat(JSON.readTree(raised.body()).toString()).isEqualTo(
                "{\"floor\":\"destructive\",\"default\":\"destructive\",\"userChoice\":true,\"userLevel\":\"writes\",\"effectiveLevel\":\"writes\"}");
        await().atMost(Duration.ofSeconds(5)).until(() -> cloud.output().lines().anyMatch(line -> line.contains("\"reason\":\"confirmation_level_changed\"")
                && line.contains("\"levelBefore\":null") && line.contains("\"levelAfter\":\"writes\"") && line.contains(sub)));
        assertThat(asksForACode(tools(token).get("jira__add_comment"))).isTrue();
        assertThat(toolError(comment(token, "ABC-82")).path("error").asString()).isEqualTo("confirmation_required");
        assertThat(comments()).as("nothing is sent before the code").isEqualTo(before + 1);
    }

    @Test
    void loweringTheLevelNeedsAFreshMfaAndNobodyGoesBelowTheFloor() throws Exception {
        String sub = person();
        List<String> plan = PERSON_GROUPS;
        assertThat(bff("PUT", LEVEL, bffToken(sub, plan, false), "{\"level\":\"writes\"}", Map.of()).statusCode()).isEqualTo(200);

        HttpResponse<String> lower = bff("PUT", LEVEL, bffToken(sub, plan, false), "{\"level\":\"destructive\"}", Map.of());
        assertThat(lower.statusCode()).isEqualTo(401);
        assertThat(JSON.readTree(lower.body()).path("error").asString()).isEqualTo("step_up_required");
        HttpResponse<String> clear = bff("PUT", LEVEL, bffToken(sub, plan, false), "{\"level\":null}", Map.of());
        assertThat(clear.statusCode()).as("null falls back to the default, which is lower").isEqualTo(401);

        HttpResponse<String> below = bff("PUT", LEVEL, bffToken(sub, plan, true), "{\"level\":\"none\"}", Map.of());
        assertThat(below.statusCode()).isEqualTo(422);
        assertThat(JSON.readTree(below.body()).path("error").asString()).isEqualTo("confirmation_level_below_floor");
        assertThat(bff("PUT", LEVEL, bffToken(sub, plan, true), "{\"level\":\"all\"}", Map.of()).statusCode()).isEqualTo(400);

        HttpResponse<String> cleared = bff("PUT", LEVEL, bffToken(sub, plan, true), "{\"level\":null}", Map.of());
        assertThat(cleared.statusCode()).isEqualTo(200);
        JsonNode view = JSON.readTree(cleared.body());
        assertThat(view.path("userLevel").isNull()).isTrue();
        assertThat(view.path("effectiveLevel").asString()).isEqualTo("destructive");
        assertThat(JSON.readTree(bff("GET", LEVEL, bffToken(sub, plan, false), null, Map.of()).body()).path("userLevel").isNull()).isTrue();
    }

    @Test
    void theOffboardingPurgeRemovesTheStoredLevel() throws Exception {
        String sub = person();
        assertThat(bff("PUT", LEVEL, bffToken(sub, PERSON_GROUPS, false), "{\"level\":\"writes\"}", Map.of()).statusCode()).isEqualTo(200);
        HttpRequest purge = HttpRequest.newBuilder(URI.create("https://localhost:" + cloud.internalPort() + "/admin/v1/users/" + sub + "/purge"))
                .POST(HttpRequest.BodyPublishers.noBody()).build();
        assertThat(HttpClient.newBuilder().sslContext(env.offboardingTls).build().send(purge, HttpResponse.BodyHandlers.ofString()).statusCode())
                .isEqualTo(204);
        assertThat(JSON.readTree(bff("GET", LEVEL, bffToken(sub, PERSON_GROUPS, false), null, Map.of()).body()).path("userLevel")
                .isNull()).isTrue();
    }

    @Test
    void aToolTheAdministratorMarkedNeedsACodeAtTheLevelDestructive() throws Exception {
        String sub = person();
        String token = userToken(sub);
        List<String> admin = List.of("mcp-platform-admin");
        String mark = "/admin/v1/registry/servers/mcp-jira/tools/add_comment/always-confirm";
        await().atMost(Duration.ofSeconds(10)).until(() -> tools(token).containsKey("jira__add_comment"));
        HttpResponse<String> set = bff("PUT", mark, bffToken(ADMIN_SUB, admin, false), null, Map.of());
        try {
            assertThat(set.statusCode()).as(set.body()).isEqualTo(204);
            assertThat(asksForACode(tools(token).get("jira__add_comment"))).as("UPDATE at destructive, marked").isTrue();
            long before = comments();
            assertThat(toolError(comment(token, "ABC-91")).path("error").asString()).isEqualTo("confirmation_required");
            assertThat(comments()).as("nothing is sent before the code").isEqualTo(before);
        } finally {
            assertThat(bff("DELETE", mark, bffToken(ADMIN_SUB, admin, true), null, Map.of()).statusCode()).isEqualTo(204);
        }
        assertThat(asksForACode(tools(token).get("jira__add_comment"))).as("the mark is gone").isFalse();
    }

    @Test
    void switchingTheUserChoiceOffKeepsARaisedLevelAndFixesTheChoice() throws Exception {
        String sub = person();
        String token = userToken(sub);
        List<String> plan = PERSON_GROUPS;
        List<String> admin = List.of("mcp-platform-admin");
        String settings = "/admin/v1/settings/security";
        await().atMost(Duration.ofSeconds(10)).until(() -> tools(token).containsKey("jira__add_comment"));
        assertThat(bff("PUT", LEVEL, bffToken(sub, plan, false), "{\"level\":\"writes\"}", Map.of()).statusCode()).isEqualTo(200);

        HttpResponse<String> read = bff("GET", settings, bffToken(ADMIN_SUB, admin, false), null, Map.of());
        tools.jackson.databind.node.ObjectNode document = (tools.jackson.databind.node.ObjectNode) JSON.readTree(read.body());
        document.remove("bounds");
        document.remove("adminMfaOff");
        document.put("confirmationUserChoice", false);
        HttpResponse<String> off = bff("PUT", settings, bffToken(ADMIN_SUB, admin, false), document.toString(), Map.of("If-Match", etag(read)));
        try {
            assertThat(off.statusCode()).as("switching the choice off tightens: " + off.body()).isEqualTo(200);
            assertThat(asksForACode(tools(token).get("jira__add_comment"))).as("the raise to writes stays").isTrue();
            HttpResponse<String> fixed = bff("PUT", LEVEL, bffToken(sub, plan, true), "{\"level\":\"destructive\"}", Map.of());
            assertThat(fixed.statusCode()).isEqualTo(409);
            assertThat(JSON.readTree(fixed.body()).path("error").asString()).isEqualTo("confirmation_level_fixed");
            JsonNode view = JSON.readTree(bff("GET", LEVEL, bffToken(sub, plan, false), null, Map.of()).body());
            assertThat(view.path("userChoice").asBoolean()).isFalse();
            assertThat(view.path("userLevel").asString()).isEqualTo("writes");
            assertThat(view.path("effectiveLevel").asString()).isEqualTo("writes");
            String other = userToken(person());
            assertThat(asksForACode(tools(other).get("jira__add_comment"))).as("a user who chose nothing keeps the default").isFalse();
        } finally {
            HttpResponse<String> now = bff("GET", settings, bffToken(ADMIN_SUB, admin, false), null, Map.of());
            document.put("confirmationUserChoice", true);
            assertThat(bff("PUT", settings, bffToken(ADMIN_SUB, admin, true), document.toString(), Map.of("If-Match", etag(now))).statusCode())
                    .isEqualTo(200);
        }
    }

    @Test
    void anAdministratorWhoLowersTheDefaultLetsAnUpdateRunWithoutACode() throws Exception {
        String token = userToken(person());
        List<String> admin = List.of("mcp-platform-admin");
        String settings = "/admin/v1/settings/security";
        await().atMost(Duration.ofSeconds(10)).until(() -> tools(token).containsKey("jira__add_comment"));

        HttpResponse<String> read = bff("GET", settings, bffToken(ADMIN_SUB, admin, false), null, Map.of());
        tools.jackson.databind.node.ObjectNode document = (tools.jackson.databind.node.ObjectNode) JSON.readTree(read.body());
        document.remove("bounds");
        document.remove("adminMfaOff");
        document.put("confirmationDefault", "writes");
        HttpResponse<String> raised = bff("PUT", settings, bffToken(ADMIN_SUB, admin, false), document.toString(), Map.of("If-Match", etag(read)));
        assertThat(raised.statusCode()).as("raising the default tightens: " + raised.body()).isEqualTo(200);
        try {
            assertThat(asksForACode(tools(token).get("jira__add_comment"))).as("UPDATE at the default writes").isTrue();
            assertThat(toolError(comment(token, "ABC-101")).path("error").asString()).isEqualTo("confirmation_required");
        } finally {
            HttpResponse<String> now = bff("GET", settings, bffToken(ADMIN_SUB, admin, false), null, Map.of());
            document.put("confirmationDefault", "destructive");
            HttpResponse<String> lowered = bff("PUT", settings, bffToken(ADMIN_SUB, admin, true), document.toString(), Map.of("If-Match", etag(now)));
            assertThat(lowered.statusCode()).as("lowering with a fresh MFA: " + lowered.body()).isEqualTo(200);
        }
        long before = comments();
        assertThat(asksForACode(tools(token).get("jira__add_comment"))).isFalse();
        HttpResponse<String> done = comment(token, "ABC-102");
        assertThat(JSON.readTree(done.body()).path("result").path("isError").asBoolean()).as(done.body()).isFalse();
        assertThat(comments()).isEqualTo(before + 1);
    }

    @Test
    void anUnreadableSettingsStoreMakesAnUpdateAskForACode() throws Exception {
        String token = userToken(person());
        await().atMost(Duration.ofSeconds(10)).until(() -> tools(token).containsKey("jira__add_comment"));
        long before = comments();
        try (java.sql.Connection connection = java.sql.DriverManager.getConnection(database, "gateway", GatewayTestEnvironment.POSTGRES_PASSWORD);
             java.sql.Statement statement = connection.createStatement()) {
            statement.executeUpdate("ALTER TABLE security_settings RENAME TO security_settings_hidden");
            try {
                assertThat(asksForACode(tools(token).get("jira__add_comment"))).as("fail closed: the level is writes").isTrue();
                assertThat(toolError(comment(token, "ABC-111")).path("error").asString()).isEqualTo("confirmation_required");
                assertThat(comments()).as("nothing is sent before the code").isEqualTo(before);
            } finally {
                statement.executeUpdate("ALTER TABLE security_settings_hidden RENAME TO security_settings");
            }
        }
        assertThat(asksForACode(tools(token).get("jira__add_comment"))).as("readable again").isFalse();
    }

    @Test
    void aSettingTheProfileDoesNotAllowStopsTheStart() throws Exception {
        Path dir = Files.createTempDirectory("mcp-gateway-cloud-refused");
        Map<String, String> floorNone = cloudProperties();
        floorNone.put("MCP_CONFIRMATION_FLOOR", "none");
        floorNone.put("MCP_CONFIRMATION_DEFAULT", "none");
        assertThatThrownBy(() -> GatewayProcess.start("cloud-floor-none", dir, floorNone, GatewayProcess.freePort(), GatewayProcess.freePort()))
                .hasMessageContaining("confirmation_floor_below_minimum");
    }
}
