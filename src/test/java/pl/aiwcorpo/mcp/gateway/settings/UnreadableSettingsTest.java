package pl.aiwcorpo.mcp.gateway.settings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.security.oauth2.jwt.Jwt;

import pl.aiwcorpo.mcp.gateway.admin.FreshMfa;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.settings.OperatorSettings.Profile;
import tools.jackson.databind.json.JsonMapper;

/** A settings row that cannot be read: calls fail closed, and the start refuses to go on. */
class UnreadableSettingsTest {

    private static final Instant NOW = Instant.parse("2026-12-05T10:00:00Z");

    private static Jwt token(long authAgeSeconds) {
        return Jwt.withTokenValue("t").header("alg", "none").subject("admin").claim("auth_time", NOW.getEpochSecond() - authAgeSeconds)
                .claim("amr", List.of("otp")).issuedAt(NOW).expiresAt(NOW.plusSeconds(60)).build();
    }

    private static SecuritySettingsService unreadable(RuntimeException failure) {
        SecuritySettingsStore store = mock(SecuritySettingsStore.class);
        when(store.read()).thenThrow(failure);
        return new SecuritySettingsService(store, OperatorSettings.of(Profile.CLOUD), JsonMapper.builder().build(), new AuditLog(), "mcp-gateway");
    }

    @Test
    void whenTheSettingsCannotBeReadTheWindowIs300SecondsAndEveryApprovalNeedsAFreshMfa() {
        for (RuntimeException failure : List.of(new DataAccessResourceFailureException("down"), new IllegalStateException("not a valid document"))) {
            SecuritySettingsService service = unreadable(failure);
            FreshMfa mfa = new FreshMfa(List.of(), List.of("otp"), Clock.fixed(NOW, ZoneOffset.UTC), new AuditLog(), "mcp-gateway", service::effective);

            assertThat(mfa.fresh(token(250))).as(failure.getClass().getSimpleName()).isTrue();
            assertThat(mfa.fresh(token(400))).isFalse();
            assertThat(mfa.approvalsNeedFreshMfa()).isTrue();
            assertThat(service.effective().autoAcceptsDescriptionChanges()).isFalse();
        }
    }

    @Test
    void aRowThatCannotBeReadAtStartStopsTheGateway() {
        assertThatThrownBy(() -> unreadable(new IllegalStateException("not a valid document")).clampStoredSettings())
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> unreadable(new DataAccessResourceFailureException("down")).clampStoredSettings())
                .isInstanceOf(DataAccessResourceFailureException.class);
    }
}
