package pl.aiwcorpo.mcp.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.system.CapturedOutput;

import pl.aiwcorpo.mcp.gateway.confirm.AlwaysConfirmMarks;
import pl.aiwcorpo.mcp.gateway.jwt.UuidV7;
import pl.aiwcorpo.mcp.gateway.support.Contracts;
import tools.jackson.databind.JsonNode;

/** The mark "always with a code" of a tool through the real gateway: who may set and lift it, what it needs, what it shows and what it audits. */
class AlwaysConfirmApiTest extends GatewayTestBase {

    private static final List<String> ADMIN = List.of("mcp-platform-admin");
    private static final String MARKED = "/admin/v1/registry/servers/mcp-jira/tools/add_comment/always-confirm";
    private static final String READ = "/admin/v1/registry/servers/mcp-jira/tools/get_issue/always-confirm";

    @Autowired
    AlwaysConfirmMarks marks;

    @AfterEach
    void liftEverything() {
        jdbc.sql("DELETE FROM always_confirm_marks").update();
    }

    private String fresh() {
        return env.idp.adminToken(ADMIN_SUB, "a.admin", ADMIN, 10L, List.of("pwd", "otp"), null);
    }

    private String stale() {
        return env.idp.adminToken(ADMIN_SUB, "a.admin", ADMIN, 4000L, List.of("pwd"), null);
    }

    private HttpResponse<String> call(String token, String method, String path, String requestId) throws Exception {
        return admin(env.bffTls, method, path, token, null, requestId == null ? Map.of() : Map.of("X-Request-Id", requestId));
    }

    private static String error(HttpResponse<String> response) {
        return JSON.readTree(response.body()).path("error").asString();
    }

    private static List<String> reasons(CapturedOutput output, String requestId) {
        return auditEvents(output, requestId).stream().map(event -> event.path("reason").asString()).toList();
    }

    @Test
    void settingTheMarkTightensSoItNeedsNoFreshMfaAndIsAuditedOnlyWhenItChanges(CapturedOutput output) throws Exception {
        String first = UuidV7.next();
        HttpResponse<String> set = call(stale(), "PUT", MARKED, first);

        assertThat(set.statusCode()).as(set.body()).isEqualTo(204);
        assertThat(marks.isMarked("mcp-jira", "add_comment")).isTrue();
        assertThat(auditEvents(output, first)).singleElement().satisfies(event -> {
            assertThat(event.path("event").asString()).isEqualTo("admin_change");
            assertThat(event.path("reason").asString()).isEqualTo("always_confirm_set");
            assertThat(event.path("sub").asString()).isEqualTo(ADMIN_SUB);
            assertThat(event.path("server").asString()).isEqualTo("mcp-jira");
            assertThat(event.path("tool").asString()).isEqualTo("add_comment");
            assertThat(Contracts.schemaErrors("schemas/audit-event.schema.json", event)).isEmpty();
        });

        String again = UuidV7.next();
        assertThat(call(stale(), "PUT", MARKED, again).statusCode()).as("a mark that is set").isEqualTo(204);
        assertThat(reasons(output, again)).isEmpty();
    }

    @Test
    void aToolThatOnlyReadsHasNoMarkAndAnUnknownOneIsNotFound() throws Exception {
        HttpResponse<String> readOnly = call(stale(), "PUT", READ, null);
        assertThat(readOnly.statusCode()).isEqualTo(422);
        assertThat(error(readOnly)).isEqualTo("always_confirm_not_applicable");
        assertThat(marks.all()).isEmpty();

        assertThat(call(stale(), "PUT", "/admin/v1/registry/servers/mcp-jira/tools/no_such_tool/always-confirm", null).statusCode()).isEqualTo(404);
        assertThat(call(stale(), "PUT", "/admin/v1/registry/servers/mcp-nosuch/tools/add_comment/always-confirm", null).statusCode()).isEqualTo(404);
        assertThat(call(stale(), "PUT", "/admin/v1/registry/servers/mcp-jira/tools/Bad-Name/always-confirm", null).statusCode()).isEqualTo(400);
        String user = env.idp.token(ALICE_SUB, "alice", ALICE_GROUPS, "mcp-gateway-admin", "mcp-portal-bff");
        assertThat(call(user, "PUT", MARKED, null).statusCode()).isEqualTo(403);
        assertThat(marks.all()).isEmpty();
    }

    @Test
    void liftingTheMarkLoosensSoAFreshMfaIsAskedForBeforeAnythingElse(CapturedOutput output) throws Exception {
        assertThat(call(stale(), "PUT", MARKED, null).statusCode()).isEqualTo(204);

        String refused = UuidV7.next();
        HttpResponse<String> stepUp = call(stale(), "DELETE", MARKED, refused);
        assertThat(stepUp.statusCode()).isEqualTo(401);
        assertThat(error(stepUp)).isEqualTo("step_up_required");
        assertThat(reasons(output, refused)).containsExactly("step_up_required");
        assertThat(marks.isMarked("mcp-jira", "add_comment")).isTrue();
        assertThat(call(stale(), "DELETE", "/admin/v1/registry/servers/mcp-nosuch/tools/gone/always-confirm", null).statusCode())
                .as("also when there is no mark and no such tool").isEqualTo(401);

        String lifted = UuidV7.next();
        assertThat(call(fresh(), "DELETE", MARKED, lifted).statusCode()).isEqualTo(204);
        assertThat(marks.isMarked("mcp-jira", "add_comment")).isFalse();
        assertThat(reasons(output, lifted)).containsExactly("always_confirm_removed");

        String idempotent = UuidV7.next();
        assertThat(call(fresh(), "DELETE", MARKED, idempotent).statusCode()).as("a known tool without a mark").isEqualTo(204);
        assertThat(reasons(output, idempotent)).isEmpty();
        assertThat(call(fresh(), "DELETE", "/admin/v1/registry/servers/mcp-jira/tools/no_such_tool/always-confirm", null).statusCode())
                .as("neither a mark nor a tool").isEqualTo(404);
    }

    @Test
    void theMarkOutlivesItsToolSoItIsListedAndCanStillBeRemoved() throws Exception {
        marks.put("mcp-jira", "add_comment", ADMIN_SUB);
        marks.put("mcp-jira", "tool_that_left", ADMIN_SUB);

        HttpResponse<String> listed = call(stale(), "GET", "/admin/v1/always-confirm", null);

        assertThat(listed.statusCode()).isEqualTo(200);
        JsonNode body = JSON.readTree(listed.body());
        assertThat(Contracts.gatewayAdminErrors("AlwaysConfirmList", body)).isEmpty();
        assertThat(body).isEqualTo(JSON.readTree("""
                {"marks":[{"serverId":"mcp-jira","tool":"add_comment"},{"serverId":"mcp-jira","tool":"tool_that_left","registered":false}]}"""));
        assertThat(call(fresh(), "DELETE", "/admin/v1/registry/servers/mcp-jira/tools/tool_that_left/always-confirm", null).statusCode()).isEqualTo(204);
        assertThat(marks.all()).extracting(AlwaysConfirmMarks.Mark::tool).containsExactly("add_comment");
    }

    @Test
    void theRegistryListShowsTheMarkAndOnlyForTheMarkedTool() throws Exception {
        assertThat(call(stale(), "PUT", MARKED, null).statusCode()).isEqualTo(204);

        JsonNode list = JSON.readTree(call(stale(), "GET", "/admin/v1/registry/servers", null).body());

        JsonNode jira = null;
        for (JsonNode server : list) {
            if ("mcp-jira".equals(server.path("serverId").asString())) {
                jira = server;
            }
        }
        assertThat(jira).isNotNull();
        assertThat(Contracts.gatewayAdminErrors("RegistryServer", jira)).isEmpty();
        for (JsonNode tool : jira.path("tools")) {
            boolean marked = "add_comment".equals(tool.path("name").asString());
            assertThat(tool.has("alwaysConfirm")).as(tool.path("name").asString()).isEqualTo(marked);
            if (marked) {
                assertThat(tool.path("alwaysConfirm").asBoolean()).isTrue();
            }
        }
    }

    @Test
    void aMarkIsReadWithinTheTimeOfTheCopyAndAnUnreadableStoreCountsEveryToolAsMarked() {
        assertThat(marks.isMarked("mcp-jira", "add_comment")).isFalse();
        jdbc.sql("INSERT INTO always_confirm_marks (server_id, tool, set_by) VALUES ('mcp-jira', 'add_comment', 'other-instance')").update();
        assertThat(marks.put("mcp-jira", "add_comment", ADMIN_SUB)).as("already set").isFalse();
        assertThat(marks.isMarked("mcp-jira", "add_comment")).isTrue();
        assertThat(marks.delete("mcp-jira", "add_comment")).isTrue();
        assertThat(marks.isMarked("mcp-jira", "add_comment")).isFalse();

        AlwaysConfirmMarks broken = new AlwaysConfirmMarks(org.mockito.Mockito.mock(org.springframework.jdbc.core.simple.JdbcClient.class,
                invocation -> {
                    throw new org.springframework.dao.DataAccessResourceFailureException("down");
                }), java.time.Duration.ofSeconds(5), System::nanoTime);
        assertThat(broken.isMarked("mcp-jira", "get_issue")).isTrue();
    }
}
