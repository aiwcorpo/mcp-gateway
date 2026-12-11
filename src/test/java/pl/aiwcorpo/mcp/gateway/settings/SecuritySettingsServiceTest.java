package pl.aiwcorpo.mcp.gateway.settings;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.CountDownLatch;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.jwt.Jwt;

import pl.aiwcorpo.mcp.gateway.GatewayTestBase;
import pl.aiwcorpo.mcp.gateway.admin.FreshMfa;
import pl.aiwcorpo.mcp.gateway.audit.AuditEvent;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.settings.OperatorSettings.Profile;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings.Level;
import pl.aiwcorpo.mcp.gateway.support.Contracts;
import tools.jackson.databind.json.JsonMapper;

/**
 * The service of the security settings on PostgreSQL with the bounds of the profile cloud, which the shared gateway of the other tests does not have:
 * the window that an administrator widened is the window of the next check, the write is a compare-and-set, and the clamp at start is written by one
 * instance only.
 */
class SecuritySettingsServiceTest extends GatewayTestBase {

    private static final GatewayUser ADMIN = new GatewayUser("3b0d6f2e-91c4-4d7a-8a52-6c1e4f7a9d10", "a.admin", "mcp-portal-bff", List.of("mcp-platform-admin"), "unused");
    private static final JsonMapper MAPPER = JsonMapper.builder().build();

    @Autowired
    SecuritySettingsStore store;

    private final List<AuditEvent> events = new ArrayList<>();

    @AfterEach
    void backToTheInitialValues() {
        jdbc.sql("DELETE FROM security_settings").update();
    }

    private SecuritySettingsService service(OperatorSettings operator) {
        AuditLog audit = new AuditLog();
        audit.listen(events::add);
        return new SecuritySettingsService(store, operator, MAPPER, audit, "mcp-gateway");
    }

    private static SecuritySettings settings(int window, Level floor, Level byDefault, boolean choice, boolean requireAll, boolean autoAccept) {
        return new SecuritySettings(window, floor, byDefault, choice, requireAll, autoAccept);
    }

    private static Jwt token(Instant now, long authAgeSeconds, String amr) {
        return Jwt.withTokenValue("t").header("alg", "none").subject("admin").claim("auth_time", now.getEpochSecond() - authAgeSeconds)
                .claim("amr", List.of(amr)).issuedAt(now.minusSeconds(authAgeSeconds)).expiresAt(now.plusSeconds(900)).build();
    }

    @Test
    void theWindowAnAdministratorWidenedIsTheWindowOfTheNextFreshMfaCheck() {
        OperatorSettings cloud = OperatorSettings.of(Profile.CLOUD);
        SecuritySettingsService service = service(cloud);
        Instant now = Instant.parse("2026-12-05T10:00:00Z");
        FreshMfa mfa = new FreshMfa(List.of(), List.of("otp"), Clock.fixed(now, ZoneOffset.UTC), new AuditLog(), "mcp-gateway", service::effective);
        Jwt stale = token(now, 500, "otp");
        assertThat(mfa.fresh(stale)).as("300 s from the start").isFalse();
        assertThat(mfa.fresh(token(now, 250, "otp"))).isTrue();

        SecuritySettingsService.Document read = service.read();
        SecuritySettings wider = settings(600, Level.DESTRUCTIVE, Level.DESTRUCTIVE, true, false, false);
        SecuritySettingsService.PutResult result = service.put("req", read.etag(), wider, view -> mfa.fresh(token(now, 100, "otp"), java.time.Duration.ofSeconds(
                view.settings().adminMfaMaxAge()), view.adminMfaOff()), ADMIN);

        assertThat(result).isInstanceOf(SecuritySettingsService.PutResult.Done.class);
        assertThat(mfa.fresh(stale)).as("the next check uses the stored window, with no restart").isTrue();
        assertThat(mfa.fresh(token(now, 700, "otp"))).isFalse();
        assertThat(events).hasSize(1);
    }

    @Test
    void theCheckOfTheStepUpUsesTheWindowBeforeTheWriteNotTheNewOne() {
        SecuritySettingsService service = service(OperatorSettings.of(Profile.CLOUD));
        Instant now = Instant.parse("2026-12-05T10:00:00Z");
        FreshMfa mfa = new FreshMfa(List.of(), List.of("otp"), Clock.fixed(now, ZoneOffset.UTC), new AuditLog(), "mcp-gateway", service::effective);
        Jwt fiveHundredSecondsOld = token(now, 500, "otp");

        SecuritySettingsService.PutResult result = service.put("req", service.read().etag(), settings(900, Level.DESTRUCTIVE, Level.DESTRUCTIVE, true, false, false),
                view -> mfa.fresh(fiveHundredSecondsOld, java.time.Duration.ofSeconds(view.settings().adminMfaMaxAge()), view.adminMfaOff()), ADMIN);

        assertThat(result).isInstanceOf(SecuritySettingsService.PutResult.StepUpRequired.class);
        assertThat(events).isEmpty();
        assertThat(store.read()).isEmpty();
    }

    @Test
    void aFailedReadOfTheDocumentIsTheStrictestSettingsNotTheInitialOnes() {
        jdbc.sql("INSERT INTO security_settings (id, document) VALUES (1, '{\"adminMfaMaxAge\":\"soon\"}'::jsonb)").update();
        SecuritySettingsService service = service(OperatorSettings.of(Profile.CLOUD));

        SecuritySettingsService.Effective effective = service.effective();

        assertThat(effective.settings().adminMfaMaxAge()).isEqualTo(300);
        assertThat(effective.settings().requireMfaForAllApprovals()).isTrue();
        assertThat(effective.settings().confirmationFloor()).isEqualTo(Level.WRITES);
        assertThat(effective.adminMfaOff()).isFalse();
        assertThat(effective.autoAcceptsDescriptionChanges()).isFalse();
    }

    @Test
    void ofTwoWritesFromTheSameDocumentOnlyOneIsStored() throws Exception {
        SecuritySettingsService one = service(OperatorSettings.of(Profile.CLOUD));
        SecuritySettingsService two = service(OperatorSettings.of(Profile.CLOUD));
        String etag = one.read().etag();
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            CountDownLatch go = new CountDownLatch(1);
            List<Future<SecuritySettingsService.PutResult>> results = new ArrayList<>();
            for (int window : List.of(600, 700)) {
                SecuritySettingsService service = window == 600 ? one : two;
                Callable<SecuritySettingsService.PutResult> write = () -> {
                    go.await();
                    return service.put("req", etag, settings(window, Level.DESTRUCTIVE, Level.DESTRUCTIVE, true, false, false), view -> true, ADMIN);
                };
                results.add(pool.submit(write));
            }
            go.countDown();
            long stored = 0;
            long stale = 0;
            for (Future<SecuritySettingsService.PutResult> result : results) {
                SecuritySettingsService.PutResult value = result.get();
                stored += value instanceof SecuritySettingsService.PutResult.Done ? 1 : 0;
                stale += value instanceof SecuritySettingsService.PutResult.PreconditionFailed ? 1 : 0;
            }
            assertThat(stored).isEqualTo(1);
            assertThat(stale).isEqualTo(1);
            assertThat(events).as("only the write that was stored is audited").hasSize(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void atStartAValueOutsideTheBoundsIsWrittenBackInsideThemAndAuditedOnce() {
        store.insert(settings(900, Level.DESTRUCTIVE, Level.DESTRUCTIVE, true, true, true), null);
        OperatorSettings narrowed = OperatorSettings.read(Map.of("MCP_DEPLOYMENT_PROFILE", "cloud", "MCP_ADMIN_MFA_MAX_AGE_CAP", "600",
                "MCP_CONFIRMATION_FLOOR", "writes", "MCP_CONFIRMATION_DEFAULT", "writes", "MCP_DESCRIPTION_AUTO_ACCEPT_ALLOWED", "false")::get, false);
        SecuritySettingsService first = service(narrowed);
        SecuritySettingsService second = service(narrowed);

        assertThat(first.clampStoredSettings()).isTrue();
        assertThat(second.clampStoredSettings()).as("nothing is outside any more: no write, no event").isFalse();

        assertThat(store.read()).contains(settings(600, Level.WRITES, Level.WRITES, true, true, false));
        assertThat(events).hasSize(1);
        AuditEvent event = events.get(0);
        assertThat(event.view()).containsEntry("reason", "security_settings_clamped").containsEntry("event", "admin_change").doesNotContainKey("sub");
        assertThat(event.view().get("settingsBefore")).isEqualTo(Map.of("adminMfaMaxAge", 900, "confirmationFloor", "destructive",
                "confirmationDefault", "destructive", "autoAcceptDescriptionChanges", true));
        assertThat(event.view().get("settingsAfter")).isEqualTo(Map.of("adminMfaMaxAge", 600, "confirmationFloor", "writes",
                "confirmationDefault", "writes", "autoAcceptDescriptionChanges", false));
        assertThat(Contracts.schemaErrors("schemas/audit-event.schema.json", MAPPER.valueToTree(event.view()))).isEmpty();
    }

    @Test
    void ofSeveralInstancesThatStartTogetherOnlyOneWritesTheClampedDocument() throws Exception {
        store.insert(settings(900, Level.DESTRUCTIVE, Level.DESTRUCTIVE, true, false, false), null);
        OperatorSettings narrowed = OperatorSettings.read(Map.of("MCP_DEPLOYMENT_PROFILE", "cloud", "MCP_ADMIN_MFA_MAX_AGE_CAP", "600")::get, false);
        List<SecuritySettingsService> instances = List.of(service(narrowed), service(narrowed), service(narrowed), service(narrowed));
        ExecutorService pool = Executors.newFixedThreadPool(instances.size());
        try {
            CountDownLatch go = new CountDownLatch(1);
            List<Future<Boolean>> wrote = instances.stream().map(instance -> pool.submit(() -> {
                go.await();
                return instance.clampStoredSettings();
            })).toList();
            go.countDown();
            long writers = 0;
            for (Future<Boolean> result : wrote) {
                writers += result.get() ? 1 : 0;
            }
            assertThat(writers).isEqualTo(1);
            assertThat(events).hasSize(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void aStoredDocumentInsideTheBoundsIsLeftAloneAtStart() {
        store.insert(settings(300, Level.DESTRUCTIVE, Level.DESTRUCTIVE, true, false, false), null);

        assertThat(service(OperatorSettings.of(Profile.CLOUD)).clampStoredSettings()).isFalse();

        assertThat(events).isEmpty();
    }
}
