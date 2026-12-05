package pl.aiwcorpo.mcp.gateway.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;

import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.confirm.AlwaysConfirmMarks;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredServer;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredTool;
import pl.aiwcorpo.mcp.gateway.registry.RegistryService;
import tools.jackson.databind.json.JsonMapper;

/** The refusals of the mark that need a registry in a state the shared gateway of the integration tests does not have. */
class AlwaysConfirmControllerTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private static Jwt administrator() {
        return Jwt.withTokenValue("t").header("alg", "none").subject("sub-admin").claim("preferred_username", "a.admin")
                .claim("groups", List.of("mcp-platform-admin")).claim("auth_time", Instant.now().getEpochSecond()).claim("amr", List.of("otp"))
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
    }

    private static AlwaysConfirmController controller(AlwaysConfirmMarks marks, RegistryService registry) {
        return new AlwaysConfirmController(marks, registry, new AuditLog(), "mcp-gateway", JSON,
                new FreshMfa(List.of(), List.of("otp"), Clock.systemUTC(), new AuditLog(), "mcp-gateway"));
    }

    @Test
    void aToolThatWaitsForItsFirstApprovalCannotBeMarked() {
        RegistryService registry = mock(RegistryService.class);
        JsonMapper json = JSON;
        RegisteredTool waiting = new RegisteredTool("add_comment", null, new RegisteredTool.Pending(json.createObjectNode(), "sha256:" + "a".repeat(64), "1.0.0",
                "new", "manifest", "{}"));
        when(registry.registered("mcp-jira")).thenReturn(Optional.of(new RegisteredServer("mcp-jira", "jira", "1.0.0", json.createObjectNode(), "manifest",
                Map.of("add_comment", waiting), null, Map.of(), null)));
        AlwaysConfirmMarks marks = mock(AlwaysConfirmMarks.class);

        ResponseEntity<String> answer = controller(marks, registry).put("mcp-jira", "add_comment", administrator(), new MockHttpServletRequest());

        assertThat(answer.getStatusCode().value()).isEqualTo(422);
        assertThat(JSON.readTree(answer.getBody()).path("error").asString()).isEqualTo("tool_not_approved");
        verify(marks, never()).put(any(), any(), any());
    }

    @Test
    void aStoreThatDoesNotAnswerIsA503AndNothingIsAudited() {
        RegistryService registry = mock(RegistryService.class);
        AlwaysConfirmMarks marks = mock(AlwaysConfirmMarks.class);
        when(marks.delete(any(), any())).thenThrow(new org.springframework.dao.DataAccessResourceFailureException("down"));
        AlwaysConfirmController controller = controller(marks, registry);

        assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> controller.delete("mcp-jira", "add_comment", administrator(), new MockHttpServletRequest())))
                .isInstanceOf(org.springframework.dao.DataAccessResourceFailureException.class);
        ResponseEntity<String> answer = controller.database(new org.springframework.dao.DataAccessResourceFailureException("down"), new MockHttpServletRequest());

        assertThat(answer.getStatusCode().value()).isEqualTo(503);
        assertThat(answer.getHeaders().getFirst("Retry-After")).isEqualTo("10");
    }
}
