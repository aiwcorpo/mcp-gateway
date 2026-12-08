package pl.aiwcorpo.mcp.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;

import pl.aiwcorpo.mcp.gateway.jwt.UuidV7;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettingsService;
import pl.aiwcorpo.mcp.gateway.support.Contracts;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The security settings through the real gateway of the profile enterprise, the profile of an installation that sets nothing: the document, its bounds,
 * the preconditions, the order of the checks, the step-up, the audit, and the effect of requireMfaForAllApprovals on the approvals of the registry.
 * The window stays closed until the operator sets a cap; the administrator opens the user choice, the automatic acceptance and the floor with a fresh MFA.
 */
class SecuritySettingsApiTest extends GatewayTestBase {

    private static final String PATH = "/admin/v1/settings/security";
    private static final List<String> ADMIN = List.of("mcp-platform-admin");
    private static final String NO_HASH = "sha256:" + "0".repeat(64);

    @Autowired
    SecuritySettingsService settings;

    @AfterEach
    void backToTheInitialValues() {
        jdbc.sql("DELETE FROM security_settings").update();
    }

    private String fresh() {
        return env.idp.adminToken(ADMIN_SUB, "a.admin", ADMIN, 10L, List.of("pwd", "otp"), null);
    }

    private String stale() {
        return env.idp.adminToken(ADMIN_SUB, "a.admin", ADMIN, 4000L, List.of("pwd"), null);
    }

    private HttpResponse<String> call(String token, String method, String path, String body, Map<String, String> headers) throws Exception {
        return admin(env.bffTls, method, path, token, body, headers);
    }

    private static ObjectNode document(boolean requireMfaForAllApprovals) {
        ObjectNode node = JSON.createObjectNode();
        node.put("adminMfaMaxAge", 300);
        node.put("confirmationFloor", "writes");
        node.put("confirmationDefault", "writes");
        node.put("confirmationUserChoice", false);
        node.put("requireMfaForAllApprovals", requireMfaForAllApprovals);
        node.put("autoAcceptDescriptionChanges", false);
        return node;
    }

    private HttpResponse<String> put(String token, ObjectNode body, String etag) throws Exception {
        return call(token, "PUT", PATH, JSON.writeValueAsString(body), etag == null ? Map.of() : Map.of("If-Match", etag));
    }

    private static String error(HttpResponse<String> response) {
        return JSON.readTree(response.body()).path("error").asString();
    }

    @Test
    void theDocumentOfAnInstallationThatSetsNothingHoldsTheValuesOfTheEnterpriseProfile() throws Exception {
        HttpResponse<String> response = call(stale(), "GET", PATH, null, Map.of());

        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(response.headers().firstValue("Cache-Control")).hasValue("no-store");
        assertThat(JSON.readTree(response.body())).isEqualTo(JSON.readTree("""
                {"adminMfaMaxAge":300,"confirmationFloor":"writes","confirmationDefault":"writes","confirmationUserChoice":false,
                 "requireMfaForAllApprovals":false,"autoAcceptDescriptionChanges":false,
                 "bounds":{"adminMfaMaxAge":{"min":300,"max":300},"confirmationFloorMinimum":"none",
                           "confirmationUserChoiceAllowed":true,"autoAcceptDescriptionChangesAllowed":true}}"""));
        assertThat(etag(response)).matches("^\"[A-Za-z0-9_-]{22}\"$");
    }

    @Test
    void onlyAnAdministratorReadsAndWrites() throws Exception {
        String user = env.idp.token(ALICE_SUB, "alice", ALICE_GROUPS, "mcp-gateway-admin", "mcp-portal-bff");
        assertThat(call(user, "GET", PATH, null, Map.of()).statusCode()).isEqualTo(403);
        assertThat(put(user, document(true), "\"AAAAAAAAAAAAAAAAAAAAAA\"").statusCode()).isEqualTo(403);
        assertThat(call(null, "GET", PATH, null, Map.of()).statusCode()).isEqualTo(401);
    }

    @Test
    void thePreconditionAndTheShapeOfTheRequestAreCheckedInTheOrderOfTheContract() throws Exception {
        String etag = etag(call(fresh(), "GET", PATH, null, Map.of()));

        assertThat(put(fresh(), document(true), null).statusCode()).as("no If-Match").isEqualTo(428);
        assertThat(put(fresh(), document(true), "\"AAAAAAAAAAAAAAAAAAAAAA\"").statusCode()).as("stale If-Match").isEqualTo(412);
        assertThat(put(fresh(), document(true), "not-an-etag").statusCode()).as("malformed If-Match").isEqualTo(400);
        ObjectNode withBounds = document(true);
        withBounds.putObject("bounds");
        assertThat(put(fresh(), withBounds, etag).statusCode()).as("bounds are read only").isEqualTo(400);
        ObjectNode withOff = document(true);
        withOff.put("adminMfaOff", true);
        assertThat(put(fresh(), withOff, etag).statusCode()).as("adminMfaOff is read only").isEqualTo(400);
        ObjectNode missing = document(true);
        missing.remove("autoAcceptDescriptionChanges");
        assertThat(put(fresh(), missing, etag).statusCode()).as("every field is required").isEqualTo(400);
        ObjectNode unknownLevel = document(true);
        unknownLevel.put("confirmationFloor", "always");
        assertThat(put(fresh(), unknownLevel, etag).statusCode()).isEqualTo(400);
        ObjectNode textWindow = document(true);
        textWindow.put("adminMfaMaxAge", "300");
        assertThat(put(fresh(), textWindow, etag).statusCode()).isEqualTo(400);
        assertThat(call(fresh(), "PUT", PATH, "{", Map.of("If-Match", etag)).statusCode()).as("not JSON").isEqualTo(400);
        assertThat(put(fresh(), document(true), "not-an-etag").statusCode()).as("400 before 412 and 428").isEqualTo(400);
        assertThat(etag(call(fresh(), "GET", PATH, null, Map.of()))).as("nothing was stored").isEqualTo(etag);
    }

    @Test
    void aValueOutsideTheBoundsIsRefusedWithoutAskingForTheStepUp() throws Exception {
        String etag = etag(call(fresh(), "GET", PATH, null, Map.of()));
        String token = stale();

        ObjectNode window = document(false);
        window.put("adminMfaMaxAge", 600);
        HttpResponse<String> tooWide = put(token, window, etag);
        assertThat(tooWide.statusCode()).as(tooWide.body()).isEqualTo(422);
        assertThat(JSON.readTree(tooWide.body())).isEqualTo(JSON.readTree("{\"error\":\"admin_mfa_max_age_out_of_range\",\"min\":300,\"max\":300}"));

        ObjectNode byDefault = document(false);
        byDefault.put("confirmationFloor", "writes");
        byDefault.put("confirmationDefault", "destructive");
        assertThat(error(put(token, byDefault, etag))).isEqualTo("confirmation_default_below_floor");
    }

    @Test
    void theAdministratorOpensTheUserChoiceTheAutomaticAcceptanceAndTheFloorWithNoOperatorVariable() throws Exception {
        String etag = etag(call(fresh(), "GET", PATH, null, Map.of()));
        ObjectNode opened = document(false);
        opened.put("confirmationFloor", "none");
        opened.put("confirmationDefault", "none");
        opened.put("confirmationUserChoice", true);
        opened.put("autoAcceptDescriptionChanges", true);

        HttpResponse<String> withoutMfa = put(stale(), opened, etag);
        assertThat(withoutMfa.statusCode()).as(withoutMfa.body()).isEqualTo(401);
        assertThat(error(withoutMfa)).isEqualTo("step_up_required");

        HttpResponse<String> stored = put(fresh(), opened, etag);
        assertThat(stored.statusCode()).as(stored.body()).isEqualTo(200);
        JsonNode view = JSON.readTree(call(fresh(), "GET", PATH, null, Map.of()).body());
        assertThat(view.path("confirmationFloor").asString()).isEqualTo("none");
        assertThat(view.path("confirmationDefault").asString()).isEqualTo("none");
        assertThat(view.path("confirmationUserChoice").asBoolean()).isTrue();
        assertThat(view.path("autoAcceptDescriptionChanges").asBoolean()).isTrue();

        ObjectNode tightened = document(false);
        assertThat(put(stale(), tightened, etag(stored)).statusCode()).as("closing them again needs no fresh MFA").isEqualTo(200);
    }

    @Test
    void aTighteningNeedsNoFreshMfaAndIsAuditedWithTheFieldsThatChanged(CapturedOutput output) throws Exception {
        String etag = etag(call(fresh(), "GET", PATH, null, Map.of()));
        String requestId = UuidV7.next();

        HttpResponse<String> response = call(stale(), "PUT", PATH, JSON.writeValueAsString(document(true)),
                Map.of("If-Match", etag, "X-Request-Id", requestId));

        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        assertThat(JSON.readTree(response.body()).path("requireMfaForAllApprovals").asBoolean()).isTrue();
        assertThat(etag(response)).isNotEqualTo(etag);
        assertThat(etag(call(stale(), "GET", PATH, null, Map.of()))).isEqualTo(etag(response));
        List<JsonNode> events = auditEvents(output, requestId);
        assertThat(events).hasSize(1);
        JsonNode event = events.get(0);
        assertThat(event.path("event").asString()).isEqualTo("admin_change");
        assertThat(event.path("reason").asString()).isEqualTo("security_settings_changed");
        assertThat(event.path("sub").asString()).isEqualTo(ADMIN_SUB);
        assertThat(event.path("settingsBefore")).isEqualTo(JSON.readTree("{\"requireMfaForAllApprovals\":false}"));
        assertThat(event.path("settingsAfter")).isEqualTo(JSON.readTree("{\"requireMfaForAllApprovals\":true}"));
        assertThat(Contracts.schemaErrors("schemas/audit-event.schema.json", event)).isEmpty();
    }

    @Test
    void aDocumentEqualToWhatTheReaderSeesChangesNothingAndLeavesNoEvent(CapturedOutput output) throws Exception {
        HttpResponse<String> read = call(fresh(), "GET", PATH, null, Map.of());
        String requestId = UuidV7.next();

        HttpResponse<String> response = call(stale(), "PUT", PATH, JSON.writeValueAsString(document(false)),
                Map.of("If-Match", etag(read), "X-Request-Id", requestId));

        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(etag(response)).isEqualTo(etag(read));
        assertThat(auditEvents(output, requestId)).isEmpty();
        assertThat(jdbc.sql("SELECT count(*) FROM security_settings").query(Long.class).single()).as("no row is written for nothing").isZero();
    }

    @Test
    void aLooseningNeedsAFreshMfaAndARefusalIsAudited(CapturedOutput output) throws Exception {
        HttpResponse<String> tightened = put(fresh(), document(true), etag(call(fresh(), "GET", PATH, null, Map.of())));
        assertThat(tightened.statusCode()).isEqualTo(200);
        String requestId = UuidV7.next();

        HttpResponse<String> refused = call(stale(), "PUT", PATH, JSON.writeValueAsString(document(false)),
                Map.of("If-Match", etag(tightened), "X-Request-Id", requestId));

        assertThat(refused.statusCode()).isEqualTo(401);
        assertThat(error(refused)).isEqualTo("step_up_required");
        assertThat(auditEvents(output, requestId)).anySatisfy(event -> {
            assertThat(event.path("reason").asString()).isEqualTo("step_up_required");
            assertThat(event.path("outcome").asString()).isEqualTo("denied");
        });
        assertThat(JSON.readTree(call(fresh(), "GET", PATH, null, Map.of()).body()).path("requireMfaForAllApprovals").asBoolean()).isTrue();
        assertThat(put(env.idp.adminToken(ADMIN_SUB, "a.admin", ADMIN, 10L, List.of("pwd"), null), document(false), etag(tightened)).statusCode())
                .as("a fresh password login is not an MFA").isEqualTo(401);

        HttpResponse<String> loosened = put(fresh(), document(false), etag(tightened));
        assertThat(loosened.statusCode()).as(loosened.body()).isEqualTo(200);
        assertThat(JSON.readTree(loosened.body()).path("requireMfaForAllApprovals").asBoolean()).isFalse();
    }

    @Test
    void ofTwoWritesBasedOnTheSameEtagOneIsStoredAndTheOtherIsStale() throws Exception {
        String etag = etag(call(fresh(), "GET", PATH, null, Map.of()));
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Callable<Integer> write = () -> put(fresh(), document(true), etag).statusCode();
            Future<Integer> first = pool.submit(write);
            Future<Integer> second = pool.submit(write);
            List<Integer> statuses = List.of(first.get(), second.get());
            assertThat(statuses).containsExactlyInAnyOrder(200, 412);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void withRequireMfaForAllApprovalsEveryApprovalOfTheRegistryNeedsAFreshMfa(CapturedOutput output) throws Exception {
        String approveTool = "/admin/v1/registry/servers/mcp-jira/tools/get_issue/approve";
        String approveResource = "/admin/v1/registry/servers/mcp-jira/resources/page/approve";
        String approveTemplate = "/admin/v1/registry/servers/mcp-jira/resource-templates/project/approve";
        String approvePrompt = "/admin/v1/registry/servers/mcp-jira/prompts/triage/approve";
        String hash = "{\"definitionHash\":\"" + NO_HASH + "\"}";
        List<String> approvals = List.of(approveTool, approveResource, approveTemplate, approvePrompt);
        for (String approval : approvals) {
            assertThat(call(stale(), "POST", approval, hash, Map.of()).statusCode()).as("before the setting: " + approval).isNotEqualTo(401);
        }

        assertThat(put(fresh(), document(true), etag(call(fresh(), "GET", PATH, null, Map.of()))).statusCode()).isEqualTo(200);

        String requestId = UuidV7.next();
        for (String approval : approvals) {
            HttpResponse<String> refused = call(stale(), "POST", approval, hash, Map.of("X-Request-Id", requestId));
            assertThat(refused.statusCode()).as(approval + " " + refused.body()).isEqualTo(401);
            assertThat(error(refused)).isEqualTo("step_up_required");
            assertThat(call(fresh(), "POST", approval, hash, Map.of()).statusCode()).as("a fresh MFA gets to the hash: " + approval).isNotEqualTo(401);
        }
        assertThat(auditEvents(output, requestId).stream().filter(event -> "step_up_required".equals(event.path("reason").asString())).count())
                .isEqualTo(approvals.size());
    }

    @Test
    void theWindowInForceIsReadOnEveryRequestSoAChangeOfOneInstanceIsTheChangeOfAll() throws Exception {
        assertThat(settings.effective().settings().adminMfaMaxAge()).isEqualTo(300);
        jdbc.sql("INSERT INTO security_settings (id, document) VALUES (1, ?::jsonb)").param("""
                {"adminMfaMaxAge":300,"confirmationFloor":"writes","confirmationDefault":"writes","confirmationUserChoice":false,
                 "requireMfaForAllApprovals":true,"autoAcceptDescriptionChanges":false}""").update();

        assertThat(settings.effective().settings().requireMfaForAllApprovals()).as("written by another instance, read at once").isTrue();
        assertThat(call(stale(), "POST", "/admin/v1/registry/servers/mcp-jira/tools/get_issue/approve",
                "{\"definitionHash\":\"" + NO_HASH + "\"}", Map.of()).statusCode()).isEqualTo(401);
    }
}
