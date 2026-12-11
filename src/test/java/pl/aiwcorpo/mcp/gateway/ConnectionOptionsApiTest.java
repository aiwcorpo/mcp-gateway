package pl.aiwcorpo.mcp.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import pl.aiwcorpo.mcp.gateway.jwt.UuidV7;
import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.support.Contracts;
import pl.aiwcorpo.mcp.gateway.support.Manifests;
import pl.aiwcorpo.mcp.gateway.support.TestPki;
import pl.aiwcorpo.mcp.testserver.TestMcpServer;
import pl.aiwcorpo.mcp.testserver.Tls;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The connection options of a server through the admin API: where its well-known documents are (add only), the header of the internal JWT
 * and the token of an intermediary (add and PATCH). Refusals in the order of the contract, fresh MFA and If-Match on a change, the audit
 * event of a change, the ETag, and the options in use on the wire: the manifest pull, the policy-data push and a tool call.
 */
class ConnectionOptionsApiTest extends GatewayTestBase {

    private static final String NOTES = "/admin/v1/servers/mcp-notes";
    private static final String CLIENT_SECRET = "test-client-secret-0001";
    private static final String BASIC = "Basic " + Base64.getEncoder().encodeToString(("platform-gateway:" + CLIENT_SECRET)
            .getBytes(StandardCharsets.US_ASCII));
    private static final String CUSTOM = "X-Gateway-Token";

    @Autowired
    PolicyService policies;

    private final List<TestMcpServer> started = new ArrayList<>();
    private final List<Path> secretFiles = new ArrayList<>();
    private TokenEndpoint tokens;
    private int mappingRound;

    @AfterEach
    void removeWhatTheTestAdded() throws Exception {
        adminCall("DELETE", NOTES, null);
        started.forEach(TestMcpServer::close);
        if (tokens != null) {
            tokens.close();
        }
        for (Path file : secretFiles) {
            Files.deleteIfExists(file);
        }
        jdbc.sql("UPDATE policy_state SET scope_mapping = '[]'::jsonb WHERE id = 1").update();
        policies.reload();
    }

    // --- add: refusals in the order of the contract ------------------------------------------------------------

    @Test
    void anAddIsRefusedInTheOrderOfTheContractAndNothingIsStoredOrFetched(CapturedOutput output) throws Exception {
        TestMcpServer notes = startNotes("/team/mcp");
        tokens = new TokenEndpoint();
        String address = "https://127.0.0.1:" + notes.port() + "/team/mcp";
        String origin = "https://127.0.0.1:" + notes.port();

        for (String bad : List.of("\"sideways\"", "5", "null", "true")) {
            assertThat(post(address, "\"wellKnownLocation\":" + bad).statusCode()).as("wellKnownLocation " + bad).isEqualTo(400);
        }
        for (String bad : List.of("5", "null", "[]", "{}")) {
            assertThat(post(address, "\"jwtHeader\":" + bad).statusCode()).as("jwtHeader " + bad).isEqualTo(400);
        }
        for (String bad : List.of("null", "\"proxy\"", "{}", "{\"credentialRef\":5}", "{\"credentialRef\":\"Proxy\"}", "{\"credentialRef\":\"1proxy\"}",
                "{\"credentialRef\":\"proxy_a\"}", "{\"credentialRef\":\"" + "a".repeat(64) + "\"}",
                "{\"credentialRef\":\"proxy\",\"tokenUrl\":\"https://x.test/token\"}")) {
            assertThat(post(address, "\"intermediary\":" + bad).statusCode()).as("intermediary " + bad).isEqualTo(400);
        }
        assertThat(post("https://169.254.169.254/mcp", "\"wellKnownLocation\":\"path\",\"jwtHeader\":\"Host\",\"intermediary\":5").statusCode())
                .as("a field of the wrong shape comes before every 422").isEqualTo(400);

        assertThat(reason(post("https://169.254.169.254/mcp", "\"wellKnownLocation\":\"path\",\"jwtHeader\":\"Host\",\"intermediary\":{\"credentialRef\":\"none\"}")))
                .as("the path of the address comes first, before the options and before the address rule").isEqualTo("internal_url_path_invalid");
        for (String url : List.of("https://127.0.0.1:9/mcp", "https://127.0.0.1:9/team/mcp/", "https://127.0.0.1:9/team/../mcp",
                "https://127.0.0.1:9/team/./mcp", "https://127.0.0.1:9/te%61m/mcp", "https://127.0.0.1:9/team/mcp?x=1", "https://127.0.0.1:9")) {
            assertThat(reason(post(url, "\"wellKnownLocation\":\"path\""))).as(url).isEqualTo("internal_url_path_invalid");
        }

        writeSecret("proxy", tokens.url(), origin);
        for (String name : List.of("Host", "Cookie", "Content-Type", "Foo", "Gateway-Token", "X-Gateway_Token", "X-MCP-Credential", "X-MCP-Token",
                "X-Forwarded-For", "X-Original-Url", "X-Request-Id", "x-real-ip", "X-" + "a".repeat(63))) {
            assertThat(reason(post(address, "\"jwtHeader\":\"" + name + "\",\"intermediary\":{\"credentialRef\":\"none\"}")))
                    .as("jwtHeader '" + name + "' is refused before the file of the intermediary is read").isEqualTo("jwt_header_not_allowed");
        }

        assertThat(reason(post(address, "\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"absent\"}")))
                .isEqualTo("intermediary_secret_missing");
        Files.writeString(secret("garbled"), "not json");
        Files.writeString(secret("rawsecret"), CLIENT_SECRET);
        Files.writeString(secret("wrongkind"), "{\"kind\":\"foreign\",\"tokenUrl\":\"" + tokens.url() + "\",\"clientId\":\"platform-gateway\","
                + "\"clientSecret\":\"" + CLIENT_SECRET + "\",\"origins\":[\"" + origin + "\"]}");
        Files.writeString(secret("extrafield"), "{\"kind\":\"intermediary\",\"tokenUrl\":\"" + tokens.url() + "\",\"clientId\":\"platform-gateway\","
                + "\"clientSecret\":\"" + CLIENT_SECRET + "\",\"origins\":[\"" + origin + "\"],\"note\":\"x\"}");
        Files.writeString(secret("plaintoken"), "{\"kind\":\"intermediary\",\"tokenUrl\":\"http://127.0.0.1:1/token\",\"clientId\":\"platform-gateway\","
                + "\"clientSecret\":\"" + CLIENT_SECRET + "\",\"origins\":[\"" + origin + "\"]}");
        for (String ref : List.of("garbled", "rawsecret", "wrongkind", "extrafield", "plaintoken")) {
            assertThat(reason(post(address, "\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"" + ref + "\"}")))
                    .as(ref).isEqualTo("intermediary_secret_invalid");
        }

        writeSecret("elsewhere", tokens.url(), "https://127.0.0.1:9");
        assertThat(reason(post(address, "\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"elsewhere\"}")))
                .isEqualTo("intermediary_secret_unbound");
        assertThat(reason(post(address, "\"intermediary\":{\"credentialRef\":\"proxy\"}"))).as("no jwtHeader: the JWT would use Authorization")
                .isEqualTo("jwt_header_conflict");
        for (String name : List.of("Authorization", "authorization", "AUTHORIZATION")) {
            assertThat(reason(post(address, "\"jwtHeader\":\"" + name + "\",\"intermediary\":{\"credentialRef\":\"proxy\"}"))).as(name)
                    .isEqualTo("jwt_header_conflict");
        }
        assertThat(reason(post(address, "\"jwtHeader\":\"Authorization\",\"intermediary\":{\"credentialRef\":\"elsewhere\"}")))
                .as("an unbound origin is named before the conflict of the header").isEqualTo("intermediary_secret_unbound");

        String linkLocal = "https://169.254.169.254/team/mcp";
        assertThat(reason(post(linkLocal, "\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"proxy\"}")))
                .as("the options are judged before the address is resolved").isEqualTo("intermediary_secret_unbound");
        writeSecret("linklocal", tokens.url(), "https://169.254.169.254");
        assertThat(reason(post(linkLocal, "\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"linklocal\"}")))
                .as("once the options pass the address rule still applies").isEqualTo("address_refused");

        String requestId = UuidV7.next();
        HttpResponse<String> refused = adminCall("POST", "/admin/v1/servers", "{\"internalUrl\":\"" + address + "\",\"jwtHeader\":\"Cookie\"}",
                Map.of("X-Request-Id", requestId));
        assertThat(refused.statusCode()).isEqualTo(422);
        assertThat(Contracts.gatewayAdminErrors("ServerRejected", JSON.readTree(refused.body()))).isEmpty();
        assertThat(auditEvents(output, requestId)).anySatisfy(event -> {
            assertThat(event.path("event").asString()).isEqualTo("admin_change");
            assertThat(event.path("reason").asString()).isEqualTo("jwt_header_not_allowed");
            assertThat(event.path("outcome").asString()).isEqualTo("denied");
            assertThat(Contracts.schemaErrors("schemas/audit-event.schema.json", event)).isEmpty();
        });

        assertThat(adminCall("GET", NOTES, null).statusCode()).as("nothing was stored").isEqualTo(404);
        assertThat(notes.wellKnownPaths()).as("the server was never asked for its manifest").isEmpty();
        assertThat(tokens.requests()).as("no token was fetched for a refused add").isEmpty();
    }

    @Test
    void anIntermediaryIsRefusedOverPlainHttpBeforeTheOriginIsCompared() throws Exception {
        TestMcpServer plain = env.startPlainServer("mcp-notes");
        started.add(plain);
        tokens = new TokenEndpoint();
        writeSecret("proxy", tokens.url(), "https://127.0.0.1:9");
        String body = "{\"internalUrl\":\"http://127.0.0.1:" + plain.port() + "/mcp\",\"allowPlainHttp\":true,\"jwtHeader\":\"" + CUSTOM
                + "\",\"intermediary\":{\"credentialRef\":\"proxy\"}}";

        HttpResponse<String> refused = adminCall("POST", "/admin/v1/servers", body);

        assertThat(refused.statusCode()).as(refused.body()).isEqualTo(422);
        assertThat(reason(refused)).as("plain http is named before the unbound origin").isEqualTo("intermediary_requires_tls");
        assertThat(adminCall("GET", NOTES, null).statusCode()).isEqualTo(404);

        HttpResponse<String> added = adminCall("POST", "/admin/v1/servers", "{\"internalUrl\":\"http://127.0.0.1:" + plain.port()
                + "/mcp\",\"allowPlainHttp\":true}");
        assertThat(added.statusCode()).as(added.body()).isEqualTo(201);
        HttpResponse<String> patched = adminCall("PATCH", NOTES, "{\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"proxy\"}}",
                Map.of("If-Match", etag(added)));
        assertThat(patched.statusCode()).isEqualTo(422);
        assertThat(reason(patched)).isEqualTo("intermediary_requires_tls");
        assertThat(etag(adminCall("GET", NOTES, null))).as("the server is as it was").isEqualTo(etag(added));
    }

    // --- PATCH: refusals in the order of the contract ----------------------------------------------------------

    @Test
    void aPatchIsRefusedInTheOrderOfTheContractAndTheServerStaysAsItWas(CapturedOutput output) throws Exception {
        TestMcpServer notes = startNotes("/mcp");
        tokens = new TokenEndpoint();
        String origin = "https://127.0.0.1:" + notes.port();
        writeSecret("proxy", tokens.url(), origin);
        HttpResponse<String> created = adminCall("POST", "/admin/v1/servers", addBody("https://127.0.0.1:" + notes.port() + "/mcp"));
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        String etag = etag(created);
        Map<String, String> match = Map.of("If-Match", etag);
        String useful = "{\"jwtHeader\":\"" + CUSTOM + "\"}";

        assertThat(patch(stale(), useful, Map.of("If-Match", "not an etag")).statusCode()).as("a malformed If-Match is read before the MFA").isEqualTo(400);
        assertThat(patch(stale(), "{\"wellKnownLocation\":\"path\"}", Map.of()).statusCode()).as("fresh MFA before the shape of the body").isEqualTo(401);
        assertThat(patch(stale(), useful, Map.of()).statusCode()).as("fresh MFA before If-Match").isEqualTo(401);

        for (String shape : List.of("{}", "{\"wellKnownLocation\":\"path\"}", "{\"wellKnownLocation\":\"origin\"}",
                "{\"jwtHeader\":\"" + CUSTOM + "\",\"tokenUrl\":\"https://x.test\"}", "{\"serverId\":\"mcp-other\"}")) {
            assertThat(patch(fresh(), shape, Map.of()).statusCode()).as("the set of fields comes before the 428: " + shape).isEqualTo(400);
            assertThat(patch(fresh(), shape, match).statusCode()).as(shape).isEqualTo(400);
        }
        assertThat(patch(fresh(), "{\"jwtHeader\":5}", Map.of()).statusCode()).as("a value is read under the lock, after If-Match is required")
                .isEqualTo(428);
        for (String shape : List.of("{\"jwtHeader\":5}", "{\"jwtHeader\":null}", "{\"intermediary\":\"proxy\"}", "{\"intermediary\":{}}",
                "{\"intermediary\":{\"credentialRef\":\"Bad_Ref\"}}", "{\"intermediary\":{\"credentialRef\":\"proxy\",\"clientSecret\":\"x\"}}")) {
            assertThat(patch(fresh(), shape, match).statusCode()).as(shape).isEqualTo(400);
        }
        assertThat(patch(fresh(), useful, Map.of()).statusCode()).as("If-Match is required").isEqualTo(428);
        assertThat(patch(fresh(), "{\"intermediary\":null}", Map.of()).statusCode()).isEqualTo(428);

        assertThat(patch(fresh(), "{\"jwtHeader\":\"Host\"}", Map.of("If-Match", "\"stale-version-0000\"")).statusCode())
                .as("a stale version is 412 whatever the options say").isEqualTo(412);
        assertThat(patch(fresh(), "{\"intermediary\":{\"credentialRef\":\"absent\"}}", Map.of("If-Match", "\"stale-version-0000\"")).statusCode())
                .isEqualTo(412);
        HttpResponse<String> unknown = admin(env.bffTls, "PATCH", "/admin/v1/servers/mcp-nothere", fresh(), useful, match);
        assertThat(unknown.statusCode()).as("no such server").isEqualTo(404);

        assertThat(reason(patch(fresh(), "{\"jwtHeader\":\"Host\",\"intermediary\":{\"credentialRef\":\"absent\"}}", match)))
                .as("the header comes before the file").isEqualTo("jwt_header_not_allowed");
        for (String name : List.of("Cookie", "Foo", "X-MCP-Token", "X-Forwarded-Host", "X-Gateway_Token")) {
            assertThat(reason(patch(fresh(), "{\"jwtHeader\":\"" + name + "\"}", match))).as(name).isEqualTo("jwt_header_not_allowed");
        }
        assertThat(reason(patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"absent\"}}", match)))
                .isEqualTo("intermediary_secret_missing");
        Files.writeString(secret("garbled"), "{");
        assertThat(reason(patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"garbled\"}}", match)))
                .isEqualTo("intermediary_secret_invalid");
        writeSecret("elsewhere", tokens.url(), "https://127.0.0.1:9");
        assertThat(reason(patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"elsewhere\"}}", match)))
                .isEqualTo("intermediary_secret_unbound");
        assertThat(reason(patch(fresh(), "{\"intermediary\":{\"credentialRef\":\"proxy\"}}", match)))
                .as("the server keeps Authorization for the JWT").isEqualTo("jwt_header_conflict");
        assertThat(reason(patch(fresh(), "{\"jwtHeader\":\"authorization\",\"intermediary\":{\"credentialRef\":\"proxy\"}}", match)))
                .isEqualTo("jwt_header_conflict");

        assertThat(etag(adminCall("GET", NOTES, null))).as("every refusal left the server untouched").isEqualTo(etag);
        assertThat(tokens.requests()).as("a refused change fetches no token").isEmpty();

        String requestId = UuidV7.next();
        HttpResponse<String> denied = patch(fresh(), "{\"jwtHeader\":\"Cookie\"}", Map.of("If-Match", etag, "X-Request-Id", requestId));
        assertThat(denied.statusCode()).isEqualTo(422);
        assertThat(Contracts.gatewayAdminErrors("ServerRejected", JSON.readTree(denied.body()))).isEmpty();
        assertThat(auditEvents(output, requestId)).anySatisfy(event -> {
            assertThat(event.path("reason").asString()).isEqualTo("jwt_header_not_allowed");
            assertThat(event.path("outcome").asString()).isEqualTo("denied");
            assertThat(event.path("server").asString()).isEqualTo("mcp-notes");
        });

        HttpResponse<String> done = patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"proxy\"}}", match);
        assertThat(done.statusCode()).as(done.body()).isEqualTo(200);
        HttpResponse<String> removeHeaderKeepToken = patch(fresh(), "{\"jwtHeader\":\"Authorization\"}", Map.of("If-Match", etag(done)));
        assertThat(removeHeaderKeepToken.statusCode()).isEqualTo(422);
        assertThat(reason(removeHeaderKeepToken)).as("the JWT cannot go back to Authorization while the intermediary needs it")
                .isEqualTo("jwt_header_conflict");
        assertThat(etag(adminCall("GET", NOTES, null))).isEqualTo(etag(done));
    }

    // --- PATCH: fresh MFA and If-Match -------------------------------------------------------------------------

    @Test
    void aChangeOfTheOptionsNeedsAFreshMfaAndTheCurrentETag(CapturedOutput output) throws Exception {
        TestMcpServer notes = startNotes("/mcp");
        tokens = new TokenEndpoint();
        writeSecret("proxy", tokens.url(), "https://127.0.0.1:" + notes.port());
        HttpResponse<String> created = adminCall("POST", "/admin/v1/servers", addBody("https://127.0.0.1:" + notes.port() + "/mcp"));
        assertThat(created.statusCode()).isEqualTo(201);
        String etag = etag(created);
        List<String> changes = List.of("{\"jwtHeader\":\"" + CUSTOM + "\"}", "{\"jwtHeader\":\"Authorization\"}", "{\"intermediary\":null}",
                "{\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"proxy\"}}",
                "{\"enabled\":false,\"jwtHeader\":\"" + CUSTOM + "\"}", "{\"enabled\":false,\"intermediary\":null}");

        for (String kind : List.of("stale", "missing", "password", "acr")) {
            String token = switch (kind) {
                case "stale" -> env.idp.adminToken(ADMIN_SUB, "a.admin", List.of("mcp-platform-admin"), 400L, List.of("pwd", "otp"), null);
                case "missing" -> env.idp.adminToken(ADMIN_SUB, "a.admin", List.of("mcp-platform-admin"), null, List.of("pwd", "otp"), null);
                case "password" -> env.idp.adminToken(ADMIN_SUB, "a.admin", List.of("mcp-platform-admin"), 10L, List.of("pwd"), null);
                default -> env.idp.adminToken(ADMIN_SUB, "a.admin", List.of("mcp-platform-admin"), 10L, null, "urn:not-listed");
            };
            String requestId = UuidV7.next();
            for (String change : changes) {
                HttpResponse<String> refused = patch(token, change, Map.of("If-Match", etag, "X-Request-Id", requestId));
                assertThat(refused.statusCode()).as(kind + " " + change + " " + refused.body()).isEqualTo(401);
                assertThat(JSON.readTree(refused.body()).path("error").asString()).isEqualTo("step_up_required");
            }
            assertThat(auditEvents(output, requestId).stream().filter(e -> "step_up_required".equals(e.path("reason").asString())).count())
                    .as(kind + ": every refusal is audited").isEqualTo(changes.size());
        }
        assertThat(etag(adminCall("GET", NOTES, null))).as("nothing changed").isEqualTo(etag);

        String old = env.idp.adminToken(ADMIN_SUB, "a.admin", List.of("mcp-platform-admin"), 4000L, List.of("pwd"), null);
        assertThat(patch(old, "{\"enabled\":false}", Map.of("If-Match", etag)).statusCode()).as("switching off needs no fresh MFA").isEqualTo(200);
        HttpResponse<String> current = adminCall("GET", NOTES, null);
        assertThat(patch(old, "{\"enabled\":false}", Map.of("If-Match", etag(current))).statusCode()).isEqualTo(200);

        assertThat(patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\"}", Map.of()).statusCode()).as("no If-Match").isEqualTo(428);
        assertThat(patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\"}", Map.of("If-Match", "\"stale-version-0000\"")).statusCode()).isEqualTo(412);
        assertThat(patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\"}", Map.of("If-Match", etag)).statusCode())
                .as("the ETag from before the last change").isEqualTo(412);

        HttpResponse<String> changed = patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\"}", Map.of("If-Match", etag(adminCall("GET", NOTES, null))));
        assertThat(changed.statusCode()).as(changed.body()).isEqualTo(200);
        assertThat(patch(fresh(), "{\"jwtHeader\":\"Authorization\"}", Map.of("If-Match", etag(created))).statusCode())
                .as("a second change with the old ETag").isEqualTo(412);
        assertThat(JSON.readTree(adminCall("GET", NOTES, null).body()).path("jwtHeader").asString()).isEqualTo(CUSTOM);
    }

    // --- audit ---------------------------------------------------------------------------------------------------

    @Test
    void aChangeOfTheOptionsIsAuditedByNameAndNeverByValue(CapturedOutput output) throws Exception {
        TestMcpServer notes = startNotes("/mcp");
        tokens = new TokenEndpoint();
        writeSecret("proxy", tokens.url(), "https://127.0.0.1:" + notes.port());
        HttpResponse<String> created = adminCall("POST", "/admin/v1/servers", addBody("https://127.0.0.1:" + notes.port() + "/mcp"));
        assertThat(created.statusCode()).isEqualTo(201);

        String both = UuidV7.next();
        HttpResponse<String> set = patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"proxy\"}}",
                Map.of("If-Match", etag(created), "X-Request-Id", both));
        assertThat(set.statusCode()).as(set.body()).isEqualTo(200);
        List<JsonNode> events = auditEvents(output, both);
        JsonNode optionsEvent = onlyReason(events, "server_connection_options_updated");
        assertThat(optionsEvent.path("event").asString()).isEqualTo("admin_change");
        assertThat(optionsEvent.path("outcome").asString()).isEqualTo("ok");
        assertThat(optionsEvent.path("server").asString()).isEqualTo("mcp-notes");
        assertThat(optionsEvent.path("sub").asString()).isEqualTo(ADMIN_SUB);
        assertThat(optionsEvent.path("jwtHeaderSet").asBoolean()).isTrue();
        assertThat(optionsEvent.path("intermediaryRef").asString()).isEqualTo("proxy");
        assertThat(Contracts.schemaErrors("schemas/audit-event.schema.json", optionsEvent)).isEmpty();
        assertThat(events.stream().map(e -> e.path("reason").asString())).as("a change of the options alone is not a change of credential or enabled")
                .doesNotContain("server_updated");

        String withSwitch = UuidV7.next();
        HttpResponse<String> disabled = patch(fresh(), "{\"enabled\":false,\"intermediary\":null}", Map.of("If-Match", etag(set), "X-Request-Id", withSwitch));
        assertThat(disabled.statusCode()).as(disabled.body()).isEqualTo(200);
        List<JsonNode> second = auditEvents(output, withSwitch);
        JsonNode removed = onlyReason(second, "server_connection_options_updated");
        assertThat(removed.path("jwtHeaderSet").asBoolean()).as("the header stays").isTrue();
        assertThat(removed.has("intermediaryRef")).isTrue();
        assertThat(removed.path("intermediaryRef").isNull()).as("null when the option was removed").isTrue();
        assertThat(Contracts.schemaErrors("schemas/audit-event.schema.json", removed)).isEmpty();
        JsonNode updated = onlyReason(second, "server_updated");
        assertThat(updated.path("changedFields").toString()).as("changedFields keeps its closed list of names").isEqualTo("[\"enabled\"]");
        assertThat(Contracts.schemaErrors("schemas/audit-event.schema.json", updated)).isEmpty();

        String reset = UuidV7.next();
        HttpResponse<String> back = patch(fresh(), "{\"jwtHeader\":\"Authorization\"}", Map.of("If-Match", etag(disabled), "X-Request-Id", reset));
        assertThat(back.statusCode()).as(back.body()).isEqualTo(200);
        JsonNode cleared = onlyReason(auditEvents(output, reset), "server_connection_options_updated");
        assertThat(cleared.path("jwtHeaderSet").asBoolean()).isFalse();
        assertThat(cleared.path("intermediaryRef").isNull()).isTrue();

        String noOp = UuidV7.next();
        HttpResponse<String> same = patch(fresh(), "{\"jwtHeader\":\"Authorization\",\"intermediary\":null}", Map.of("If-Match", etag(back), "X-Request-Id", noOp));
        assertThat(same.statusCode()).isEqualTo(200);
        List<JsonNode> quiet = auditEvents(output, noOp);
        assertThat(quiet.stream().map(e -> e.path("reason").asString())).as("nothing changed, so no event about the options")
                .doesNotContain("server_connection_options_updated");

        for (String line : output.getOut().split("\n")) {
            assertThat(line).as("no secret in the log").doesNotContain(CLIENT_SECRET);
        }
        for (JsonNode event : List.of(optionsEvent, removed, cleared)) {
            assertThat(event.propertyNames()).as("names, never values").doesNotContain("clientSecret", "tokenUrl", "token");
        }
    }

    // --- ETag ----------------------------------------------------------------------------------------------------

    @Test
    void theETagIsTheSameBeforeAndAfterANoOpAndInGetAndPatchAndDefaultsLeaveNoTrace() throws Exception {
        TestMcpServer notes = startNotes("/mcp");
        tokens = new TokenEndpoint();
        writeSecret("proxy", tokens.url(), "https://127.0.0.1:" + notes.port());
        String address = "https://127.0.0.1:" + notes.port() + "/mcp";

        HttpResponse<String> plain = adminCall("POST", "/admin/v1/servers", addBody(address));
        assertThat(plain.statusCode()).isEqualTo(201);
        String initial = etag(plain);
        assertThat(etag(adminCall("GET", NOTES, null))).isEqualTo(initial);
        assertDefaultView(JSON.readTree(plain.body()));
        assertThat(adminCall("DELETE", NOTES, null).statusCode()).isEqualTo(204);

        HttpResponse<String> explicit = adminCall("POST", "/admin/v1/servers", "{\"internalUrl\":\"" + address
                + "\",\"wellKnownLocation\":\"origin\",\"jwtHeader\":\"authorization\"}");
        assertThat(explicit.statusCode()).as(explicit.body()).isEqualTo(201);
        assertThat(etag(explicit)).as("options at their default are not in the document, so not in its ETag").isEqualTo(initial);
        assertDefaultView(JSON.readTree(explicit.body()));
        assertThat(Contracts.gatewayAdminErrors("ServerConfig", JSON.readTree(explicit.body()))).isEmpty();

        for (String noOp : List.of("{\"jwtHeader\":\"Authorization\"}", "{\"jwtHeader\":\"authorization\"}", "{\"intermediary\":null}",
                "{\"jwtHeader\":\"AUTHORIZATION\",\"intermediary\":null}", "{\"enabled\":true}")) {
            HttpResponse<String> response = patch(fresh(), noOp, Map.of("If-Match", initial));
            assertThat(response.statusCode()).as(noOp + " " + response.body()).isEqualTo(200);
            assertThat(etag(response)).as("a no-op: " + noOp).isEqualTo(initial);
            assertDefaultView(JSON.readTree(response.body()));
        }

        HttpResponse<String> custom = patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\"}", Map.of("If-Match", initial));
        assertThat(custom.statusCode()).as(custom.body()).isEqualTo(200);
        String withHeader = etag(custom);
        assertThat(withHeader).isNotEqualTo(initial);
        assertThat(JSON.readTree(custom.body()).path("jwtHeader").asString()).isEqualTo(CUSTOM);
        HttpResponse<String> read = adminCall("GET", NOTES, null);
        assertThat(etag(read)).as("the ETag of the PATCH is the one of the next GET").isEqualTo(withHeader);
        assertThat(JSON.readTree(read.body())).as("the same document").isEqualTo(JSON.readTree(custom.body()));
        HttpResponse<String> current = adminCall("GET", NOTES, null);
        String settled = etag(current);
        HttpResponse<String> again = patch(fresh(), "{\"jwtHeader\":\"" + JSON.readTree(current.body()).path("jwtHeader").asString() + "\"}",
                Map.of("If-Match", settled));
        assertThat(etag(again)).as("the same header again").isEqualTo(settled);

        HttpResponse<String> withToken = patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"proxy\"}}",
                Map.of("If-Match", etag(adminCall("GET", NOTES, null))));
        assertThat(withToken.statusCode()).as(withToken.body()).isEqualTo(200);
        String withBoth = etag(withToken);
        assertThat(etag(adminCall("GET", NOTES, null))).isEqualTo(withBoth);
        JsonNode view = JSON.readTree(withToken.body()).path("intermediary");
        assertThat(view.path("credentialRef").asString()).isEqualTo("proxy");
        assertThat(view.path("tokenUrl").asString()).isEqualTo(tokens.url());
        assertThat(view.path("clientId").asString()).isEqualTo("platform-gateway");
        assertThat(view.has("clientSecret")).as("never the secret").isFalse();
        assertThat(withToken.body()).doesNotContain(CLIENT_SECRET);
        assertThat(Contracts.gatewayAdminErrors("ServerConfig", JSON.readTree(withToken.body()))).isEmpty();
        HttpResponse<String> sameToken = patch(fresh(), "{\"intermediary\":{\"credentialRef\":\"proxy\"}}", Map.of("If-Match", withBoth));
        assertThat(etag(sameToken)).as("the same file again").isEqualTo(withBoth);

        HttpResponse<String> withoutToken = patch(fresh(), "{\"intermediary\":null}", Map.of("If-Match", withBoth));
        assertThat(etag(withoutToken)).as("removing the intermediary returns to the document without it").isEqualTo(withHeader);
        assertThat(JSON.readTree(withoutToken.body()).has("intermediary")).isFalse();
        HttpResponse<String> reset = patch(fresh(), "{\"jwtHeader\":\"Authorization\"}", Map.of("If-Match", etag(withoutToken)));
        assertThat(etag(reset)).as("back to the defaults: byte for byte the first document").isEqualTo(initial);
        assertDefaultView(JSON.readTree(reset.body()));
    }

    @Test
    void aServerAddedWithThePathLocationShowsItAndKeepsItInItsETag() throws Exception {
        TestMcpServer notes = startNotes("/team/mcp");
        String address = "https://127.0.0.1:" + notes.port() + "/team/mcp";
        HttpResponse<String> origin = adminCall("POST", "/admin/v1/servers", addBody(address));
        assertThat(origin.statusCode()).as(origin.body()).isEqualTo(201);
        assertThat(notes.wellKnownPaths()).as("the default is the origin").containsOnly("/.well-known/mcp-manifest");
        assertThat(adminCall("DELETE", NOTES, null).statusCode()).isEqualTo(204);

        HttpResponse<String> path = adminCall("POST", "/admin/v1/servers", "{\"internalUrl\":\"" + address + "\",\"wellKnownLocation\":\"path\"}");

        assertThat(path.statusCode()).as(path.body()).isEqualTo(201);
        JsonNode view = JSON.readTree(path.body());
        assertThat(view.path("wellKnownLocation").asString()).isEqualTo("path");
        assertThat(view.has("jwtHeader")).isFalse();
        assertThat(view.has("intermediary")).isFalse();
        assertThat(Contracts.gatewayAdminErrors("ServerConfig", view)).isEmpty();
        assertThat(etag(adminCall("GET", NOTES, null))).isEqualTo(etag(path));
        assertThat(etag(path)).as("the location is part of the document").isNotEqualTo(etag(origin));
        assertThat(notes.wellKnownPaths()).as("the manifest of the second add").endsWith("/team/.well-known/mcp-manifest");
        assertThat(patch(fresh(), "{\"wellKnownLocation\":\"origin\"}", Map.of("If-Match", etag(path))).statusCode())
                .as("the location is tied to the address: a PATCH that carries it is refused").isEqualTo(400);
    }

    // --- the options on the wire -------------------------------------------------------------------------------

    @Test
    void aServerWithoutOptionsIsPulledAtTheOriginAndPushedToWithTheJwtInAuthorization() throws Exception {
        TestMcpServer notes = startNotes("/mcp");
        HttpResponse<String> created = adminCall("POST", "/admin/v1/servers", addBody("https://127.0.0.1:" + notes.port() + "/mcp"));
        assertThat(created.statusCode()).isEqualTo(201);
        approveConnection(created);

        TestMcpServer.RecordedRequest push = pushAfterChange(notes);

        assertThat(notes.wellKnownPaths()).contains("/.well-known/mcp-manifest", "/.well-known/mcp-policy-data");
        TestMcpServer.RecordedRequest pull = notes.manifestReads().getFirst();
        assertThat(pull.header("authorization")).as("the manifest is read without the internal JWT").isNull();
        assertThat(push.header("authorization")).startsWith("Bearer ");
        assertThat(claims(push.header("authorization")).path("use").asString()).isEqualTo("policy-data");
        assertThat(push.header(CUSTOM)).isNull();
    }

    @Test
    void thePathLocationTheHeaderAndTheTokenOfTheIntermediaryAreUsedForThePullThePushAndTheCalls() throws Exception {
        TestMcpServer notes = startNotes("/team/mcp");
        notes.jwtHeader(CUSTOM);
        tokens = new TokenEndpoint();
        String origin = "https://127.0.0.1:" + notes.port();
        writeSecret("proxy", tokens.url(), origin);

        HttpResponse<String> created = adminCall("POST", "/admin/v1/servers", "{\"internalUrl\":\"" + origin + "/team/mcp\","
                + "\"wellKnownLocation\":\"path\",\"jwtHeader\":\"" + CUSTOM + "\",\"intermediary\":{\"credentialRef\":\"proxy\"}}");
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        JsonNode view = JSON.readTree(created.body());
        assertThat(view.path("wellKnownLocation").asString()).isEqualTo("path");
        assertThat(view.path("jwtHeader").asString()).isEqualTo(CUSTOM);
        assertThat(view.path("intermediary").path("credentialRef").asString()).isEqualTo("proxy");
        assertThat(view.path("intermediary").path("tokenUrl").asString()).isEqualTo(tokens.url());
        assertThat(view.path("intermediary").has("clientSecret")).isFalse();
        assertThat(created.body()).doesNotContain(CLIENT_SECRET);
        assertThat(Contracts.gatewayAdminErrors("ServerConfig", view)).isEmpty();

        assertThat(notes.wellKnownPaths()).as("the manifest of the add").containsOnly("/team/.well-known/mcp-manifest");
        TestMcpServer.RecordedRequest pull = notes.manifestReads().getFirst();
        assertThat(pull.header("authorization")).as("the token of the intermediary, a certificate that validates as ca is enough before the approval")
                .isEqualTo(tokens.bearer(pull));
        assertThat(pull.header(CUSTOM)).as("the internal JWT is not sent with the manifest request").isNull();
        assertThat(tokens.requests()).allSatisfy(request -> assertThat(request).isEqualTo(BASIC));

        approveEverything(created, notes);
        TestMcpServer.RecordedRequest push = pushAfterChange(notes);
        assertThat(notes.wellKnownPaths()).contains("/team/.well-known/mcp-policy-data").doesNotContain("/.well-known/mcp-manifest",
                "/.well-known/mcp-policy-data");
        assertThat(push.header("authorization")).as("the token of the intermediary in Authorization").isEqualTo(tokens.bearer(push));
        assertThat(push.header(CUSTOM)).as("the bare JWT in the configured header").isNotNull().doesNotStartWith("Bearer ").matches("^[\\w-]+\\.[\\w-]+\\.[\\w-]+$");
        JsonNode claims = claims("Bearer " + push.header(CUSTOM));
        assertThat(claims.path("use").asString()).isEqualTo("policy-data");
        assertThat(claims.path("aud").asString()).isEqualTo("mcp-notes");

        String sub = UUID.randomUUID().toString();
        HttpResponse<String> call = sendModern(env.idp.token(sub, "nora", List.of("mcp-notes-read", "mcp-notes-write")), "/mcp", "tools/call", "notes__get_issue",
                "{\"name\":\"notes__get_issue\",\"arguments\":{\"issueKey\":\"ABC-1\"}}");
        assertThat(JSON.readTree(call.body()).path("result").path("isError").asBoolean(false)).as(call.body()).isFalse();
        List<TestMcpServer.RecordedRequest> calls = notes.requests().stream().filter(r -> "tools/call".equals(r.rpcMethod())).toList();
        assertThat(calls).hasSize(1);
        assertThat(calls.getFirst().status()).isEqualTo(200);
        assertThat(calls.getFirst().header("authorization")).isEqualTo(tokens.bearer(calls.getFirst()));
        assertThat(calls.getFirst().header(CUSTOM)).isNotNull().doesNotStartWith("Bearer ");
        assertThat(tokens.issued()).as("the add and the registered server take one token each, then it is cached").isLessThanOrEqualTo(2);
    }

    @Test
    void aPatchOfTheOptionsChangesWhereTheNextPushLeavesWithoutARestart() throws Exception {
        TestMcpServer notes = startNotes("/mcp");
        tokens = new TokenEndpoint();
        writeSecret("proxy", tokens.url(), "https://127.0.0.1:" + notes.port());
        HttpResponse<String> created = adminCall("POST", "/admin/v1/servers", addBody("https://127.0.0.1:" + notes.port() + "/mcp"));
        assertThat(created.statusCode()).isEqualTo(201);
        approveConnection(created);
        TestMcpServer.RecordedRequest first = pushAfterChange(notes);
        assertThat(first.header("authorization")).startsWith("Bearer ");
        assertThat(first.header(CUSTOM)).isNull();

        notes.jwtHeader(CUSTOM);
        HttpResponse<String> header = patch(fresh(), "{\"jwtHeader\":\"" + CUSTOM + "\"}", Map.of("If-Match", etag(adminCall("GET", NOTES, null))));
        assertThat(header.statusCode()).as(header.body()).isEqualTo(200);
        TestMcpServer.RecordedRequest second = pushAfterChange(notes);
        assertThat(second.header(CUSTOM)).as("the JWT left in the new header").isNotNull();
        assertThat(second.header("authorization")).as("and Authorization holds nothing of ours").isNull();

        HttpResponse<String> token = patch(fresh(), "{\"intermediary\":{\"credentialRef\":\"proxy\"}}", Map.of("If-Match", etag(header)));
        assertThat(token.statusCode()).as(token.body()).isEqualTo(200);
        TestMcpServer.RecordedRequest third = pushAfterChange(notes);
        assertThat(third.header(CUSTOM)).isNotNull();
        assertThat(third.header("authorization")).isEqualTo(tokens.bearer(third));
        assertThat(tokens.requests()).allSatisfy(request -> assertThat(request).isEqualTo(BASIC));

        HttpResponse<String> removed = patch(fresh(), "{\"intermediary\":null}", Map.of("If-Match", etag(token)));
        assertThat(removed.statusCode()).as(removed.body()).isEqualTo(200);
        TestMcpServer.RecordedRequest fourth = pushAfterChange(notes);
        assertThat(fourth.header(CUSTOM)).isNotNull();
        assertThat(fourth.header("authorization")).as("no token of an intermediary after its removal").isNull();

        notes.jwtHeader("Authorization");
        HttpResponse<String> reset = patch(fresh(), "{\"jwtHeader\":\"Authorization\"}", Map.of("If-Match", etag(removed)));
        assertThat(reset.statusCode()).as(reset.body()).isEqualTo(200);
        TestMcpServer.RecordedRequest fifth = pushAfterChange(notes);
        assertThat(fifth.header("authorization")).startsWith("Bearer ");
        assertThat(fifth.header(CUSTOM)).isNull();
    }

    // --- helpers -----------------------------------------------------------------------------------------------

    private static String addBody(String url) {
        return "{\"internalUrl\":\"" + url + "\"}";
    }

    private HttpResponse<String> post(String url, String fields) throws Exception {
        return adminCall("POST", "/admin/v1/servers", "{\"internalUrl\":\"" + url + "\"," + fields + "}");
    }

    private HttpResponse<String> patch(String token, String body, Map<String, String> headers) throws Exception {
        return admin(env.bffTls, "PATCH", NOTES, token, body, headers);
    }

    private String fresh() {
        return env.idp.adminToken(ADMIN_SUB, "a.admin", List.of("mcp-platform-admin"), 10L, List.of("pwd", "otp"), null);
    }

    private String stale() {
        return env.idp.adminToken(ADMIN_SUB, "a.admin", List.of("mcp-platform-admin"), 400L, List.of("pwd", "otp"), null);
    }

    private static String reason(HttpResponse<String> response) {
        assertThat(response.statusCode()).as(response.body()).isEqualTo(422);
        JsonNode body = JSON.readTree(response.body());
        assertThat(body.path("error").asString()).isEqualTo("server_rejected");
        return body.path("reason").asString();
    }

    private static JsonNode onlyReason(List<JsonNode> events, String reason) {
        List<JsonNode> matching = events.stream().filter(e -> reason.equals(e.path("reason").asString())).toList();
        assertThat(matching).as(reason).hasSize(1);
        return matching.getFirst();
    }

    private static void assertDefaultView(JsonNode view) {
        assertThat(view.has("wellKnownLocation")).as("origin is not shown").isFalse();
        assertThat(view.has("jwtHeader")).as("Authorization is not shown").isFalse();
        assertThat(view.has("intermediary")).as("no intermediary is not shown").isFalse();
    }

    private TestMcpServer startNotes(String path) throws Exception {
        TestMcpServer server = env.startServer("mcp-notes", path, 0);
        int cut = path.lastIndexOf('/');
        if (cut > 0) {
            server.wellKnownUnder(path.substring(0, cut));
        }
        started.add(server);
        return server;
    }

    private Path secret(String ref) {
        Path file = env.boundSecrets.resolve(ref + ".json");
        secretFiles.add(file);
        return file;
    }

    private void writeSecret(String ref, String tokenUrl, String origin) throws IOException {
        Files.writeString(secret(ref), "{\"kind\":\"intermediary\",\"tokenUrl\":\"" + tokenUrl + "\",\"clientId\":\"platform-gateway\","
                + "\"clientSecret\":\"" + CLIENT_SECRET + "\",\"origins\":[\"" + origin + "\"],\"scope\":\"mcp\",\"audience\":\"mcp-servers\"}");
    }

    private void approveConnection(HttpResponse<String> created) throws Exception {
        JsonNode pending = JSON.readTree(created.body()).path("pendingConnection");
        HttpResponse<String> approved = adminCall("POST", NOTES + "/connection/approve", "{\"tlsMode\":\"" + pending.path("tlsMode").asString()
                + "\",\"fingerprint\":\"" + pending.path("fingerprint").asString() + "\"}");
        assertThat(approved.statusCode()).as(approved.body()).isEqualTo(200);
    }

    private void approveEverything(HttpResponse<String> created, TestMcpServer notes) throws Exception {
        approveConnection(created);
        ObjectNode manifest = notes.manifest();
        assertThat(adminCall("POST", "/admin/v1/registry/servers/mcp-notes/policies/approve",
                "{\"policiesHash\":\"" + manifest.path("policiesHash").asString() + "\"}").statusCode()).isEqualTo(200);
        for (String tool : List.of("get_issue", "search_issues")) {
            assertThat(adminCall("POST", "/admin/v1/registry/servers/mcp-notes/tools/" + tool + "/approve",
                    "{\"definitionHash\":\"" + Manifests.tool(manifest, tool).path("definitionHash").asString() + "\"}").statusCode())
                    .isEqualTo(204);
        }
    }

    /** Changes the scope mapping so the revision rises and returns the push of the server that carries it. */
    private TestMcpServer.RecordedRequest pushAfterChange(TestMcpServer server) throws Exception {
        mappingRound++;
        String key = mappingRound % 2 == 0 ? "ABC" : "DEF";
        HttpResponse<String> current = adminCall("GET", "/admin/v1/policy/scope-mapping", null);
        HttpResponse<String> put = adminCall("PUT", "/admin/v1/policy/scope-mapping", "{\"scopeMapping\":[{\"group\":\"mcp-jira-proj-" + key
                + "\",\"scopes\":[\"Jira::Project/" + key + "\"]}]}", Map.of("If-Match", etag(current)));
        assertThat(put.statusCode()).as(put.body()).isEqualTo(200);
        long revision = policies.snapshot().revision();
        AtomicReference<TestMcpServer.RecordedRequest> found = new AtomicReference<>();
        await().atMost(Duration.ofSeconds(20)).untilAsserted(() -> {
            found.set(server.policyPushes().stream().filter(push -> push.status() == 200)
                    .filter(push -> JSON.readTree(push.body()).path("revision").asLong() >= revision).reduce((a, b) -> b).orElse(null));
            assertThat(found.get()).as("a push of revision " + revision + " reached the server").isNotNull();
        });
        return found.get();
    }

    /** The token endpoint of an intermediary: https with a certificate of the internal CA, one new token per request. */
    private final class TokenEndpoint implements AutoCloseable {
        private final HttpsServer server;
        private final List<String> requests = new CopyOnWriteArrayList<>();
        private final List<String> tokens = new CopyOnWriteArrayList<>();
        private final AtomicInteger counter = new AtomicInteger();

        TokenEndpoint() throws Exception {
            Path keystore = env.pki.issue("token-endpoint-" + System.nanoTime() + ".p12", "intermediary", List.of("127.0.0.1", "localhost"), true, false);
            SSLContext tls = Tls.fromPkcs12(keystore, env.pki.truststore(), TestPki.PASSWORD);
            server = HttpsServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 10);
            server.setHttpsConfigurator(new HttpsConfigurator(tls));
            server.createContext("/token", this::answer);
            server.start();
        }

        private void answer(HttpExchange exchange) throws IOException {
            try (exchange) {
                exchange.getRequestBody().readAllBytes();
                requests.add(String.valueOf(exchange.getRequestHeaders().getFirst("Authorization")));
                String token = "intermediary-token-" + counter.incrementAndGet();
                tokens.add(token);
                byte[] body = ("{\"access_token\":\"" + token + "\",\"token_type\":\"Bearer\",\"expires_in\":3600}").getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        }

        String url() {
            return "https://127.0.0.1:" + server.getAddress().getPort() + "/token";
        }

        /** The Authorization header of each request to the endpoint, as it came. */
        List<String> requests() {
            return List.copyOf(requests);
        }

        int issued() {
            return tokens.size();
        }

        /** The Authorization value of the request when it carries a token that this endpoint issued; the value itself otherwise, so a mismatch shows. */
        String bearer(TestMcpServer.RecordedRequest request) {
            String value = request.header("authorization");
            return value != null && value.startsWith("Bearer ") && tokens.contains(value.substring("Bearer ".length())) ? value : "no token of this endpoint";
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}
