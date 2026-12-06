package pl.aiwcorpo.mcp.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;

import pl.aiwcorpo.mcp.gateway.jwt.UuidV7;
import pl.aiwcorpo.mcp.gateway.registry.RegistryService;
import pl.aiwcorpo.mcp.gateway.support.Contracts;
import pl.aiwcorpo.mcp.gateway.support.ConnectorStub;
import pl.aiwcorpo.mcp.gateway.tls.ServerTls;
import tools.jackson.databind.JsonNode;

/**
 * The foreign servers through the admin API, with the connector stood in by {@link ConnectorStub}: the add and its refusals in the order of the
 * contract (nothing stays after a refusal, the connector is told to forget), the fresh MFA, the ETag and If-Match of a change, a change racing
 * another, the look at the connector (its answer and not a probe of the foreign address), and the removal.
 */
class ForeignServerApiTest extends GatewayTestBase {

    private static final String FOREIGN = "/admin/v1/foreign-servers";
    private static final String WIKI = FOREIGN + "/mcp-wiki";
    private static final String SERVER = "/admin/v1/servers/mcp-wiki";
    private static final List<String> ADMIN = List.of("mcp-platform-admin");

    /** Loopback address that is neither the connector's (127.0.0.1) nor the gateway's: nothing listens there, and nothing may connect. */
    private static final String FOREIGN_URL = "http://[::1]:9/mcp";

    @Autowired
    ServerTls serverTls;

    @Autowired
    RegistryService registry;

    @BeforeEach
    void connectorAgrees() throws Exception {
        removeWiki();
        env.connector.clear();
        env.connector.trustDigest = serverTls.trustDigest();
    }

    @AfterEach
    void removeWiki() throws Exception {
        adminCall("DELETE", SERVER, null);
        for (String table : List.of("registry_tools", "registry_primitives", "registry_servers", "registry_risk_floor", "registry_policies",
                "registry_namespaces", "kill_switches", "kill_switches_primitive", "servers")) {
            jdbc.sql("DELETE FROM " + table + " WHERE server_id = 'mcp-wiki'").update();
        }
        jdbc.sql("UPDATE registry_changes SET version = version + 1 WHERE id = 1").update();
        registry.reloadChanged();
    }

    private String fresh() {
        return env.idp.adminToken(ADMIN_SUB, "a.admin", ADMIN, 10L, List.of("pwd", "otp"), null);
    }

    private String stale() {
        return env.idp.adminToken(ADMIN_SUB, "a.admin", ADMIN, 400L, List.of("pwd", "otp"), null);
    }

    private HttpResponse<String> call(String token, String method, String path, String body, Map<String, String> headers) throws Exception {
        return admin(env.bffTls, method, path, token, body, headers);
    }

    private static String addBody(String extra) {
        return "{\"system\":\"wiki\",\"foreignUrl\":\"" + FOREIGN_URL + "\",\"allowPlainHttp\":true,"
                + "\"auth\":{\"mode\":\"none\",\"noneAcknowledged\":true}" + extra + "}";
    }

    private HttpResponse<String> add(String body) throws Exception {
        return call(fresh(), "POST", FOREIGN, body, Map.of());
    }

    private String added() throws Exception {
        HttpResponse<String> created = add(addBody(""));
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        return etag(created);
    }

    private HttpResponse<String> patch(String etag, String body) throws Exception {
        return call(fresh(), "PATCH", WIKI, body, etag == null ? Map.of() : Map.of("If-Match", etag));
    }

    private static String reason(HttpResponse<String> response) {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(422);
        JsonNode body = JSON.readTree(response.body());
        assertThat(body.path("error").asString()).isEqualTo("server_rejected");
        return body.path("reason").asString();
    }

    private boolean stored() throws Exception {
        return adminCall("GET", WIKI, null).statusCode() == 200;
    }

    // --- the add -------------------------------------------------------------------------------------------

    @Test
    void anAddStoresTheServerPushesItsConfigurationAndPullsTheManifest(CapturedOutput output) throws Exception {
        String requestId = UuidV7.next();

        HttpResponse<String> created = call(fresh(), "POST", FOREIGN, addBody(",\"tools\":{\"stripPrefix\":\"wiki_\"}"), Map.of("X-Request-Id", requestId));

        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        assertThat(created.headers().firstValue("Location")).contains(WIKI);
        assertThat(created.headers().firstValue("ETag")).isPresent();
        JsonNode view = JSON.readTree(created.body());
        assertThat(Contracts.gatewayAdminErrors("ServerConfig", view)).isEmpty();
        assertThat(view.path("kind").asString()).isEqualTo("foreign");
        assertThat(view.path("adapter").asBoolean()).isTrue();
        assertThat(view.path("status").asString()).isEqualTo("pending_approval");
        assertThat(view.path("pendingConnection").path("reason").asString()).isEqualTo("first_connection");
        assertThat(view.path("pendingConnection").path("tlsMode").asString()).isEqualTo("plain");

        assertThat(env.connector.seen().stream().map(s -> s.method() + " " + s.path().substring(s.path().indexOf("/.well-known"))).toList())
                .startsWith("POST /.well-known/mcp-connector-config", "GET /.well-known/mcp-manifest");
        JsonNode pushed = env.connector.held("mcp-wiki");
        assertThat(pushed.path("foreign").path("url").asString()).isEqualTo(FOREIGN_URL);
        assertThat(pushed.path("system").asString()).isEqualTo("wiki");
        assertThat(pushed.path("tools").path("stripPrefix").asString()).isEqualTo("wiki_");
        assertThat(pushed.path("configId").asString()).hasSize(36);
        assertThat(env.connector.seen().getFirst().authorization()).as("the push carries a token of the gateway").startsWith("Bearer ");

        Map<String, Object> row = jdbc.sql("SELECT kind, config_id::text AS config_id, config_revision, last_push_at, foreign_observation::text AS seen "
                + "FROM servers WHERE server_id = 'mcp-wiki'").query().singleRow();
        assertThat(row.get("kind")).isEqualTo("foreign");
        assertThat(row.get("config_id")).isEqualTo(pushed.path("configId").asString());
        assertThat(((Number) row.get("config_revision")).longValue()).isEqualTo(pushed.path("revision").asLong());
        assertThat(row.get("last_push_at")).isNotNull();
        assertThat((String) row.get("seen")).contains("\"status\": \"ok\"");

        HttpResponse<String> read = adminCall("GET", WIKI, null);
        assertThat(read.statusCode()).isEqualTo(200);
        assertThat(etag(read)).isEqualTo(etag(created));
        assertThat(Contracts.gatewayAdminErrors("ForeignServerView", JSON.readTree(read.body()))).isEmpty();
        assertThat(JSON.readTree(read.body()).path("configId").asString()).isEqualTo(pushed.path("configId").asString());

        JsonNode event = auditEvents(output, requestId).stream().filter(e -> "foreign_server_created".equals(e.path("reason").asString())).findFirst()
                .orElseThrow();
        assertThat(event.path("allowPlainHttp").asBoolean()).isTrue();
        assertThat(Contracts.schemaErrors("schemas/audit-event.schema.json", event)).isEmpty();
        JsonNode tools = JSON.readTree(adminCall("GET", "/admin/v1/registry/servers", null).body());
        assertThat(tools.toString()).contains("get_page", "update_page");
    }

    @Test
    void anAddIsRefusedInTheOrderOfTheContractBeforeAnythingIsStoredOrPushed() throws Exception {
        for (String bad : List.of("{}", "{\"system\":\"wiki\",\"foreignUrl\":\"" + FOREIGN_URL + "\"}", addBody(",\"unknown\":1"),
                addBody(",\"allowPlainHttp\":\"yes\"").replace(",\"allowPlainHttp\":true", ""), "[]", "not json")) {
            assertThat(add(bad).statusCode()).as(bad).isEqualTo(400);
        }
        assertThat(reason(add(addBody("").replace(FOREIGN_URL, "http://127.0.0.1:9/mcp")))).as("the address of the connector").isEqualTo("address_refused");
        assertThat(reason(add(addBody("").replace(FOREIGN_URL, "http://169.254.169.254/mcp")))).isEqualTo("address_refused");
        assertThat(reason(add(addBody("").replace("\"allowPlainHttp\":true,", "")))).isEqualTo("plain_http_not_allowed");
        assertThat(reason(add(addBody("").replace("\"wiki\"", "\"gateway\"")))).isEqualTo("system_reserved");
        assertThat(reason(add("{\"system\":\"wiki\",\"foreignUrl\":\"" + FOREIGN_URL + "\",\"allowPlainHttp\":true,\"auth\":{\"mode\":\"none\"}}")))
                .isEqualTo("none_not_acknowledged");
        assertThat(reason(add(addBody("").replace("{\"mode\":\"none\",\"noneAcknowledged\":true}",
                "{\"mode\":\"user-secret\",\"header\":{\"name\":\"Host\",\"template\":\"Bearer {credential}\"}}")))).isEqualTo("header_name_not_allowed");
        assertThat(reason(add(addBody("").replace("{\"mode\":\"none\",\"noneAcknowledged\":true}",
                "{\"mode\":\"user-secret\",\"header\":{\"name\":\"Authorization\",\"template\":\"Bearer\"}}")))).isEqualTo("header_template_invalid");
        assertThat(reason(add(addBody("").replace("{\"mode\":\"none\",\"noneAcknowledged\":true}",
                "{\"mode\":\"user-secret\",\"header\":{\"name\":\"Authorization\",\"template\":\"Bearer {credential}\"}}"))))
                .as("a system the broker does not know").isEqualTo("credential_mode_not_configured");
        assertThat(reason(add(addBody(",\"discovery\":{\"headerName\":\"X-Space\",\"credentialRef\":\"absent\"}")))).isEqualTo("discovery_secret_missing");

        assertThat(stored()).as("nothing was stored").isFalse();
        assertThat(env.connector.seen()).as("the connector heard nothing of a refusal before the row").isEmpty();
    }

    @Test
    void anAddThatExistsIsAConflictAndTheFirstOneIsUntouched() throws Exception {
        String etag = added();
        String storedConfig = env.connector.seen().stream().filter(seen -> "POST".equals(seen.method()))
                .reduce((first, second) -> second).orElseThrow().body();
        env.connector.seen().clear();

        HttpResponse<String> again = add(addBody(""));

        assertThat(again.statusCode()).isEqualTo(409);
        assertThat(JSON.readTree(again.body()).path("error").asString()).isEqualTo("server_exists");
        assertThat(etag(adminCall("GET", WIKI, null))).isEqualTo(etag);
        // The loop of the checks may push the stored row again and read its manifest at any moment after the first add; only a call
        // that differs from those (another config, or a DELETE of the undo) would come from the refused add.
        assertThat(env.connector.seen()).allSatisfy(seen -> {
            if ("GET".equals(seen.method())) {
                assertThat(seen.path()).endsWith("/.well-known/mcp-manifest");
            } else {
                assertThat(seen.method()).isEqualTo("POST");
                assertThat(seen.body()).isEqualTo(storedConfig);
            }
        });
    }

    @Test
    void everyRefusalAfterTheRowWasStoredRemovesItAndTellsTheConnectorToForgetIt(CapturedOutput output) throws Exception {
        record Case(String name, Runnable arrange, String reason) {
        }
        List<Case> cases = List.of(
                new Case("config rejected", () -> {
                    env.connector.configStatus = 400;
                    env.connector.configReason = "foreign_url_invalid";
                }, "config_rejected"),
                new Case("connector answers 500", () -> env.connector.configStatus = 500, "connector_unreachable"),
                new Case("foreign unreachable", () -> env.connector.foreignStatus = "unreachable", "foreign_unreachable"),
                new Case("foreign tls", () -> env.connector.foreignStatus = "tls_handshake_failed", "foreign_tls_handshake_failed"),
                new Case("foreign address", () -> env.connector.foreignStatus = "address_refused", "foreign_address_refused"),
                new Case("policy digest", () -> env.connector.trustDigest = "sha256:" + "9".repeat(64), "connector_policy_mismatch"),
                new Case("catalog never ready", () -> env.connector.catalogPending.set(100), "foreign_catalog_pending"),
                new Case("manifest answer is an error", () -> env.connector.manifestStatus = 500, "manifest_unreachable"));
        for (Case refused : cases) {
            env.connector.clear();
            env.connector.trustDigest = serverTls.trustDigest();
            refused.arrange().run();
            String requestId = UuidV7.next();

            HttpResponse<String> answer = call(fresh(), "POST", FOREIGN, addBody(""), Map.of("X-Request-Id", requestId));

            assertThat(reason(answer)).as(refused.name()).isEqualTo(refused.reason());
            assertThat(stored()).as(refused.name() + ": no row").isFalse();
            // The loop of the checks may push a row it read a moment before the undo; that push is not part of the add, so only the add's own calls are judged.
            List<String> calls = env.connector.seen().stream().map(ConnectorStub.Seen::method).toList();
            assertThat(calls).as(refused.name() + ": the add pushed, then told the connector to forget").startsWith("POST").contains("DELETE");
            assertThat(calls.indexOf("DELETE")).as(refused.name()).isGreaterThan(calls.indexOf("POST"));
            JsonNode event = auditEvents(output, requestId).stream().filter(e -> refused.reason().equals(e.path("reason").asString())).findFirst()
                    .orElseThrow(() -> new AssertionError(refused.name() + ": no audit event"));
            assertThat(event.path("outcome").asString()).isEqualTo("denied");
            assertThat(Contracts.schemaErrors("schemas/audit-event.schema.json", event)).as(refused.name()).isEmpty();
            if ("config_rejected".equals(refused.reason())) {
                assertThat(JSON.readTree(answer.body()).path("connectorReason").asString()).isEqualTo("foreign_url_invalid");
                assertThat(event.path("connectorReason").asString()).isEqualTo("foreign_url_invalid");
            }
        }
        assertThat(jdbc.sql("SELECT count(*) FROM servers WHERE server_id = 'mcp-wiki'").query(Long.class).single()).isZero();
    }

    @Test
    void theAddWaitsOutACatalogThatIsReadyAfterAMoment() throws Exception {
        env.connector.catalogPending.set(1);

        HttpResponse<String> created = add(addBody(""));

        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        assertThat(env.connector.count("GET", "/.well-known/mcp-manifest")).as("the first answer was catalog_pending").isGreaterThanOrEqualTo(2);
    }

    // --- fresh MFA ------------------------------------------------------------------------------------------

    @Test
    void anAddAndAChangeNeedAFreshMfaExceptOneThatOnlySwitchesTheServerOff(CapturedOutput output) throws Exception {
        String requestId = UuidV7.next();
        HttpResponse<String> notFresh = call(stale(), "POST", FOREIGN, addBody(""), Map.of("X-Request-Id", requestId));
        assertThat(notFresh.statusCode()).isEqualTo(401);
        assertThat(JSON.readTree(notFresh.body()).path("error").asString()).isEqualTo("step_up_required");
        assertThat(auditEvents(output, requestId)).anySatisfy(e -> assertThat(e.path("reason").asString()).isEqualTo("step_up_required"));
        assertThat(env.connector.seen()).isEmpty();
        assertThat(call(env.idp.adminToken(ALICE_SUB, "alice", List.of("mcp-jira-read"), 10L, List.of("pwd", "otp"), null), "POST", FOREIGN, addBody(""), Map.of()).statusCode())
                .as("a user who is no administrator").isEqualTo(403);

        String etag = added();
        for (String change : List.of("{\"limits\":{\"maxConcurrentCalls\":10}}", "{\"auth\":{\"mode\":\"none\",\"noneAcknowledged\":true}}",
                "{\"enabled\":false,\"limits\":{\"maxConcurrentCalls\":10}}")) {
            HttpResponse<String> refused = call(stale(), "PATCH", WIKI, change, Map.of("If-Match", etag));
            assertThat(refused.statusCode()).as(change).isEqualTo(401);
            assertThat(JSON.readTree(refused.body()).path("error").asString()).isEqualTo("step_up_required");
        }
        assertThat(etag(adminCall("GET", WIKI, null))).as("nothing changed").isEqualTo(etag);

        HttpResponse<String> off = call(stale(), "PATCH", WIKI, "{\"enabled\":false}", Map.of("If-Match", etag));
        assertThat(off.statusCode()).as(off.body()).isEqualTo(200);
        assertThat(JSON.readTree(off.body()).path("enabled").asBoolean()).isFalse();
    }

    // --- ETag and If-Match ----------------------------------------------------------------------------------

    @Test
    void aChangeNeedsTheCurrentETagAndTheRefusalsComeInTheOrderOfTheContract(CapturedOutput output) throws Exception {
        String etag = added();
        String limits = "{\"limits\":{\"maxConcurrentCalls\":10}}";

        assertThat(patch("not-an-etag", limits).statusCode()).as("malformed If-Match").isEqualTo(400);
        assertThat(call(stale(), "PATCH", WIKI, limits, Map.of("If-Match", "bad")).statusCode()).as("before the MFA").isEqualTo(400);
        assertThat(call(fresh(), "PATCH", "/admin/v1/foreign-servers/Wiki", limits, Map.of("If-Match", etag)).statusCode()).isEqualTo(400);
        assertThat(patch(etag, "{}").statusCode()).as("an empty body").isEqualTo(400);
        assertThat(patch(etag, "{\"foreignUrl\":\"http://[::1]:10/mcp\"}").statusCode()).as("an address never changes").isEqualTo(400);
        assertThat(patch(etag, "{\"system\":\"other\"}").statusCode()).isEqualTo(400);
        assertThat(patch(etag, "{\"allowPlainHttp\":false}").statusCode()).isEqualTo(400);
        assertThat(patch(null, limits).statusCode()).as("no If-Match").isEqualTo(428);
        assertThat(patch("\"staleetag01\"", limits).statusCode()).as("not the current one").isEqualTo(412);
        assertThat(call(fresh(), "PATCH", FOREIGN + "/mcp-nothing", limits, Map.of("If-Match", etag)).statusCode()).isEqualTo(404);
        assertThat(patch(etag, "{\"auth\":{\"mode\":\"user-secret\",\"header\":{\"name\":\"Host\",\"template\":\"Bearer {credential}\"}}}")
                .statusCode()).as("after the ETag, the rules of the settings").isEqualTo(422);
        assertThat(etag(adminCall("GET", WIKI, null))).as("every refusal left the server as it was").isEqualTo(etag);

        String requestId = UuidV7.next();
        HttpResponse<String> changed = call(fresh(), "PATCH", WIKI, limits, Map.of("If-Match", etag, "X-Request-Id", requestId));

        assertThat(changed.statusCode()).as(changed.body()).isEqualTo(200);
        assertThat(etag(changed)).isNotEqualTo(etag);
        assertThat(etag(adminCall("GET", WIKI, null))).as("the ETag of the answer is the next one of the document").isEqualTo(etag(changed));
        assertThat(Contracts.gatewayAdminErrors("ForeignServerView", JSON.readTree(changed.body()))).isEmpty();
        assertThat(JSON.readTree(changed.body()).path("limits").path("maxConcurrentCalls").asInt()).isEqualTo(10);
        assertThat(env.connector.held("mcp-wiki").path("limits").path("maxConcurrentCalls").asInt()).as("pushed with the change").isEqualTo(10);
        JsonNode event = auditEvents(output, requestId).stream().filter(e -> "foreign_server_updated".equals(e.path("reason").asString())).findFirst()
                .orElseThrow();
        assertThat(event.path("changedFields")).extracting(JsonNode::asString).containsExactly("limits");
        assertThat(Contracts.schemaErrors("schemas/audit-event.schema.json", event)).isEmpty();
        assertThat(patch(etag, limits).statusCode()).as("the old ETag is stale now").isEqualTo(412);

        long pushes = env.connector.count("POST", "/.well-known/mcp-connector-config");
        HttpResponse<String> same = patch(etag(changed), limits);
        assertThat(same.statusCode()).isEqualTo(200);
        assertThat(etag(same)).as("a change that changes nothing keeps the ETag").isEqualTo(etag(changed));
        assertThat(env.connector.count("POST", "/.well-known/mcp-connector-config")).as("and pushes nothing").isEqualTo(pushes);
    }

    @Test
    void aRefusalOfAChangeIsAuditedAndAConnectorThatRefusesLeavesTheServerAsItWas(CapturedOutput output) throws Exception {
        String etag = added();
        String requestId = UuidV7.next();

        HttpResponse<String> refused = call(fresh(), "PATCH", WIKI, "{\"auth\":{\"mode\":\"user-secret\",\"header\":{\"name\":\"Authorization\","
                + "\"template\":\"Bearer {credential}\"}}}", Map.of("If-Match", etag, "X-Request-Id", requestId));

        assertThat(reason(refused)).as("the broker has no such mode for the system").isEqualTo("credential_mode_not_configured");
        assertThat(auditEvents(output, requestId)).anySatisfy(e -> {
            assertThat(e.path("reason").asString()).isEqualTo("credential_mode_not_configured");
            assertThat(e.path("outcome").asString()).isEqualTo("denied");
        });

        env.connector.configStatus = 400;
        env.connector.configReason = "limits_invalid";
        HttpResponse<String> rejected = patch(etag, "{\"limits\":{\"maxConcurrentCalls\":10}}");
        assertThat(reason(rejected)).isEqualTo("config_rejected");
        assertThat(JSON.readTree(rejected.body()).path("connectorReason").asString()).isEqualTo("limits_invalid");
        env.connector.configStatus = 500;
        assertThat(reason(patch(etag, "{\"limits\":{\"maxConcurrentCalls\":10}}"))).isEqualTo("connector_unreachable");
        assertThat(etag(adminCall("GET", WIKI, null))).isEqualTo(etag);
    }

    @Test
    void aForeignServerChangesOnlyItsEnabledFlagThroughTheServerApi() throws Exception {
        String etag = added();

        HttpResponse<String> managed = adminCall("PATCH", SERVER, "{\"credential\":{\"required\":false,\"acceptedTypes\":[],\"type\":null}}",
                Map.of("If-Match", etag));
        assertThat(reason(managed)).isEqualTo("foreign_server_managed");
        HttpResponse<String> mixed = adminCall("PATCH", SERVER, "{\"enabled\":false,\"wellKnownLocation\":\"origin\"}", Map.of("If-Match", etag));
        assertThat(mixed.statusCode()).isIn(400, 422);
        assertThat(etag(adminCall("GET", WIKI, null))).isEqualTo(etag);

        HttpResponse<String> off = adminCall("PATCH", SERVER, "{\"enabled\":false}", Map.of("If-Match", etag));
        assertThat(off.statusCode()).as(off.body()).isEqualTo(200);
        assertThat(JSON.readTree(adminCall("GET", WIKI, null).body()).path("enabled").asBoolean()).isFalse();
    }

    // --- two changes with the same ETag ---------------------------------------------------------------------

    @Test
    void ofTwoChangesWithTheSameETagOneWinsAndTheOtherGets412() throws Exception {
        String etag = added();
        env.connector.configDelayMillis = 400;
        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch together = new CountDownLatch(2);
        try {
            List<Callable<HttpResponse<String>>> changes = new ArrayList<>();
            for (String body : List.of("{\"limits\":{\"maxConcurrentCalls\":11}}", "{\"limits\":{\"maxConcurrentCalls\":22}}")) {
                changes.add(() -> {
                    together.countDown();
                    together.await();
                    return patch(etag, body);
                });
            }
            List<Future<HttpResponse<String>>> answers = pool.invokeAll(changes);
            List<Integer> statuses = new ArrayList<>();
            HttpResponse<String> winner = null;
            for (Future<HttpResponse<String>> answer : answers) {
                HttpResponse<String> response = answer.get();
                statuses.add(response.statusCode());
                if (response.statusCode() == 200) {
                    winner = response;
                }
            }
            assertThat(statuses).containsExactlyInAnyOrder(200, 412);
            int won = JSON.readTree(winner.body()).path("limits").path("maxConcurrentCalls").asInt();

            env.connector.configDelayMillis = 0;
            HttpResponse<String> read = adminCall("GET", WIKI, null);
            assertThat(JSON.readTree(read.body()).path("limits").path("maxConcurrentCalls").asInt()).isEqualTo(won);
            assertThat(etag(read)).isEqualTo(etag(winner));
            await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> {
                long stored = jdbc.sql("SELECT config_revision FROM servers WHERE server_id = 'mcp-wiki'").query(Long.class).single();
                assertThat(env.connector.held("mcp-wiki").path("revision").asLong()).as("the connector holds the revision that is stored").isEqualTo(stored);
                assertThat(env.connector.held("mcp-wiki").path("limits").path("maxConcurrentCalls").asInt()).as("and the settings of the winner").isEqualTo(won);
            });
        } finally {
            pool.shutdownNow();
        }
    }

    // --- the look at the connector -------------------------------------------------------------------------

    @Test
    void aRefreshPushesAgainAndReadsTheCertificateFromTheAnswerOfTheConnector() throws Exception {
        env.connector.certificate = certificate("ab", true);
        HttpResponse<String> created = add(addBody("").replace("http://[::1]:9/mcp", "https://[::1]:9/mcp"));
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        JsonNode proposed = JSON.readTree(created.body()).path("pendingConnection");
        assertThat(proposed.path("fingerprint").asString()).as("the certificate of the answer of the push").isEqualTo("sha256:" + "ab".repeat(32));
        assertThat(proposed.path("tlsMode").asString()).as("it validates as a CA").isEqualTo("ca");
        assertThat(proposed.path("sans").get(0).asString()).isEqualTo("wiki.corp.local");

        env.connector.certificate = certificate("cd", false);
        long pushes = env.connector.count("POST", "/.well-known/mcp-connector-config");

        HttpResponse<String> refreshed = adminCall("POST", SERVER + "/refresh", null);

        assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
        JsonNode view = JSON.readTree(refreshed.body());
        assertThat(view.path("lastError").isNull()).as("the foreign address is not probed: nothing listens there").isTrue();
        assertThat(view.path("status").asString()).as("the leg waits for the approval of the administrator").isEqualTo("pending_approval");
        assertThat(view.path("pendingConnection").path("fingerprint").asString()).isEqualTo("sha256:" + "cd".repeat(32));
        assertThat(view.path("pendingConnection").path("tlsMode").asString()).isEqualTo("pinned");
        assertThat(env.connector.count("POST", "/.well-known/mcp-connector-config")).isGreaterThan(pushes);
        JsonNode held = env.connector.held("mcp-wiki");
        assertThat(jdbc.sql("SELECT config_revision FROM servers WHERE server_id = 'mcp-wiki'").query(Long.class).single()).isEqualTo(held.path("revision").asLong());

        env.connector.foreignStatus = "tls_handshake_failed";
        assertThat(lastError()).isEqualTo("foreign_tls_handshake_failed");
        env.connector.foreignStatus = "address_refused";
        assertThat(lastError()).isEqualTo("foreign_address_refused");
        env.connector.foreignStatus = "unreachable";
        assertThat(lastError()).isEqualTo("foreign_unreachable");
        env.connector.foreignStatus = "ok";
        env.connector.trustDigest = "sha256:" + "9".repeat(64);
        assertThat(lastError()).isEqualTo("connector_policy_mismatch");
        env.connector.trustDigest = serverTls.trustDigest();
        env.connector.configStatus = 500;
        assertThat(lastError()).isEqualTo("connector_unreachable");
        env.connector.configStatus = 200;
        assertThat(lastError()).as("recovered").isNull();
    }

    private static String certificate(String byte_, boolean validatesAsCa) {
        return "{\"fingerprint\":\"sha256:" + byte_.repeat(32) + "\",\"subject\":\"CN=wiki.corp.local\",\"issuer\":\"CN=Corp CA\","
                + "\"sans\":[\"wiki.corp.local\"],\"notAfter\":\"2027-05-01T00:00:00Z\",\"validatesAsCa\":" + validatesAsCa + "}";
    }

    @Test
    void aConnectorThatLostTheConfigurationIsPushedToAgainBeforeThePull() throws Exception {
        added();
        env.connector.forget("mcp-wiki");
        long pushes = env.connector.count("POST", "/.well-known/mcp-connector-config");

        HttpResponse<String> refreshed = adminCall("POST", SERVER + "/refresh", null);

        assertThat(refreshed.statusCode()).isEqualTo(200);
        assertThat(JSON.readTree(refreshed.body()).path("lastError").isNull()).isTrue();
        assertThat(env.connector.count("POST", "/.well-known/mcp-connector-config")).isGreaterThan(pushes);
        assertThat(env.connector.held("mcp-wiki")).isNotNull();
    }

    private String lastError() throws Exception {
        HttpResponse<String> refreshed = adminCall("POST", SERVER + "/refresh", null);
        assertThat(refreshed.statusCode()).as(refreshed.body()).isEqualTo(200);
        JsonNode error = JSON.readTree(refreshed.body()).path("lastError");
        return error.isNull() || error.isMissingNode() ? null : error.asString();
    }

    // --- removal --------------------------------------------------------------------------------------------

    @Test
    void removingAForeignServerTellsTheConnectorToForgetItAndTheAnswerDoesNotDependOnIt() throws Exception {
        added();
        long revision = env.connector.held("mcp-wiki").path("revision").asLong();
        env.connector.seen().clear();

        HttpResponse<String> deleted = adminCall("DELETE", SERVER, null);

        assertThat(deleted.statusCode()).isEqualTo(204);
        assertThat(env.connector.held("mcp-wiki")).isNull();
        assertThat(env.connector.seen()).singleElement().satisfies(s -> {
            assertThat(s.method()).isEqualTo("DELETE");
            assertThat(s.path()).endsWith("/s/mcp-wiki/.well-known/mcp-connector-config");
        });
        assertThat(stored()).isFalse();
        assertThat(adminCall("GET", WIKI, null).statusCode()).isEqualTo(404);
        assertThat(jdbc.sql("SELECT count(*) FROM registry_tools WHERE server_id = 'mcp-wiki'").query(Long.class).single()).isZero();
        assertThat(revision).isPositive();

        added();
        env.connector.configStatus = 500;
        assertThat(adminCall("DELETE", SERVER, null).statusCode()).as("a connector that does not answer does not keep the row").isEqualTo(204);
        assertThat(stored()).isFalse();
    }

    @Test
    void aServerThatIsNotForeignIsNotReadThroughTheForeignApi() throws Exception {
        assertThat(adminCall("GET", FOREIGN + "/mcp-jira", null).statusCode()).isEqualTo(404);
        assertThat(patch("\"staleetag01\"", "{\"limits\":{}}").statusCode()).isEqualTo(404);
    }
}
