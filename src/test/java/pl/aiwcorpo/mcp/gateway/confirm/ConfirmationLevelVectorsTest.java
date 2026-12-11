package pl.aiwcorpo.mcp.gateway.confirm;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Clock;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.mockito.ArgumentCaptor;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.oauth2.jwt.Jwt;

import pl.aiwcorpo.mcp.gateway.admin.AlwaysConfirmController;
import pl.aiwcorpo.mcp.gateway.admin.FreshMfa;
import pl.aiwcorpo.mcp.gateway.audit.AuditEvent;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredServer;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredTool;
import pl.aiwcorpo.mcp.gateway.registry.RegistryService;
import pl.aiwcorpo.mcp.gateway.settings.OperatorSettings;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings.Level;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettingsRules;
import pl.aiwcorpo.mcp.gateway.support.Vectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The vectors {@code confirmation-level/}: the policy of an installation from its profile and the settings of the
 * operator through {@link OperatorSettings}, whether a call needs a code and the choice of a user through {@link ConfirmationPolicy}, and the
 * always-confirm mark of an administrator through {@link AlwaysConfirmController}.
 */
class ConfirmationLevelVectorsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final GatewayUser ALICE = new GatewayUser("6f1c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", "alice", "claude-code", List.of(), "t");

    @TestFactory
    List<DynamicTest> everyVector() {
        List<Vectors.Vector> vectors = Vectors.of("confirmation-level");
        assertThat(vectors).hasSize(42);
        return vectors.stream().map(v -> DynamicTest.dynamicTest(v.name(), () -> run(v.document()))).toList();
    }

    private static void run(JsonNode vector) {
        JsonNode input = vector.path("input");
        JsonNode expected = vector.path("expected");
        String why = vector.path("description").asString();
        switch (vector.path("kind").asString()) {
            case "policy" -> policy(input, expected, why);
            case "call" -> {
                ConfirmationPolicy.Requirement requirement = policy(input.path("policy")).requirement(level(input, "userLevel"),
                        input.path("risk").asString(), input.path("alwaysConfirm").asBoolean(false));
                assertThat(requirement.required()).as(why).isEqualTo(expected.path("required").asBoolean());
                assertThat(requirement.level().wire()).as(why).isEqualTo(expected.path("level").asString());
                assertThat(requirement.reason()).as(why).isEqualTo(text(expected, "reason"));
                assertThat(requirement.auditReason()).as(why).isEqualTo(text(expected, "auditReason"));
            }
            case "choice" -> {
                ConfirmationPolicy.Choice choice = policy(input.path("policy")).choose(level(input, "currentLevel"), text(input, "requested"),
                        input.path("freshStepUp").asBoolean(false));
                assertThat(choice.ok()).as(why).isEqualTo(expected.path("ok").asBoolean());
                if (choice.ok()) {
                    assertThat(choice.stored() == null ? null : choice.stored().wire()).as(why).isEqualTo(text(expected, "stored"));
                    assertThat(choice.effective().wire()).as(why).isEqualTo(expected.path("effective").asString());
                    Level before = level(input, "currentLevel");
                    assertThat(choice.stored() != before).as(why + " audited").isEqualTo(expected.has("audit"));
                    if (expected.has("audit")) {
                        assertThat(before == null ? null : before.wire()).as(why).isEqualTo(text(expected.path("audit"), "levelBefore"));
                        assertThat(choice.stored() == null ? null : choice.stored().wire()).as(why).isEqualTo(text(expected.path("audit"), "levelAfter"));
                    }
                } else {
                    assertThat(choice.status()).as(why).isEqualTo(expected.path("status").asInt());
                    assertThat(choice.error()).as(why).isEqualTo(expected.path("error").asString());
                }
            }
            case "mark" -> mark(input, expected, why);
            default -> throw new AssertionError("unknown kind in " + why);
        }
    }

    /** The policy of the operator's variables; a refused floor is also what a write of the security settings answers with 422. */
    private static void policy(JsonNode input, JsonNode expected, String why) {
        Map<String, String> env = new HashMap<>();
        env.put(OperatorSettings.PROFILE, input.path("profile").asString());
        if (input.has("floor")) {
            env.put(OperatorSettings.FLOOR, input.get("floor").asString());
        }
        if (input.has("default")) {
            env.put(OperatorSettings.DEFAULT, input.get("default").asString());
        }
        if (input.has("userChoice")) {
            env.put(OperatorSettings.USER_CHOICE, String.valueOf(input.get("userChoice").asBoolean()));
        }
        OperatorSettings operator;
        try {
            operator = OperatorSettings.read(env::get, false);
        } catch (OperatorSettings.Refused refused) {
            assertThat(expected.path("ok").asBoolean()).as(why + ": " + refused.getMessage()).isFalse();
            assertThat(refused.reason()).as(why).isEqualTo(expected.path("reason").asString());
            if (expected.has("minimum")) {
                OperatorSettings bounds = OperatorSettings.of(OperatorSettings.Profile.of(input.path("profile").asString()).orElseThrow());
                Level floor = Level.parse(input.path("floor").asString()).orElseThrow();
                SecuritySettings requested = new SecuritySettings(SecuritySettingsRules.MFA_MAX_AGE_MIN, floor, floor, false, false, false);
                SecuritySettingsRules.Write write = SecuritySettingsRules.write(bounds, null, requested, true);
                assertThat(write).as(why).isInstanceOfSatisfying(SecuritySettingsRules.Write.Refused.class, r -> {
                    assertThat(r.refusal().error()).isEqualTo(expected.path("reason").asString());
                    assertThat(r.refusal().minimum()).isEqualTo(expected.path("minimum").asString());
                });
                assertThat(expected.path("status").asInt()).as(why).isEqualTo(422);
            }
            return;
        }
        assertThat(expected.path("ok").asBoolean()).as(why).isTrue();
        assertThat(ConfirmationPolicy.of(operator.initial())).as(why).isEqualTo(policy(expected.path("policy")));
    }

    /** One operation of the mark against a registry and a store in the state of the vector. */
    private static void mark(JsonNode input, JsonNode expected, String why) {
        boolean known = input.path("known").asBoolean(true);
        boolean marked = input.path("marked").asBoolean(false);
        String risk = text(input, "risk");
        RegistryService registry = mock(RegistryService.class);
        if (known) {
            RegisteredTool tool = risk == null
                    ? new RegisteredTool("add_comment", null, new RegisteredTool.Pending(JSON.createObjectNode(), "sha256:" + "a".repeat(64), "1.0.0",
                            "new", "manifest", "{}"))
                    : new RegisteredTool("add_comment", new RegisteredTool.Approved(JSON.createObjectNode().put("risk", risk),
                            "sha256:" + "a".repeat(64), "1.0.0", "{}"), null);
            when(registry.registered("mcp-jira")).thenReturn(Optional.of(new RegisteredServer("mcp-jira", "jira", "1.0.0", JSON.createObjectNode(),
                    "manifest", Map.of("add_comment", tool), null, Map.of(), null)));
        } else {
            when(registry.registered("mcp-jira")).thenReturn(Optional.empty());
        }
        AlwaysConfirmMarks marks = mock(AlwaysConfirmMarks.class);
        when(marks.put(any(), any(), any())).thenReturn(!marked);
        when(marks.delete(any(), any())).thenReturn(marked);
        AuditLog audit = mock(AuditLog.class);
        AlwaysConfirmController controller = new AlwaysConfirmController(marks, registry, audit, "mcp-gateway", JSON,
                new FreshMfa(List.of(), List.of("otp"), Clock.systemUTC(), new AuditLog(), "mcp-gateway"));
        Jwt token = administrator(input.path("freshMfa").asBoolean(false));
        ResponseEntity<String> answer = "delete".equals(input.path("operation").asString())
                ? controller.delete("mcp-jira", "add_comment", token, new MockHttpServletRequest())
                : controller.put("mcp-jira", "add_comment", token, new MockHttpServletRequest());

        assertThat(answer.getStatusCode().value()).as(why).isEqualTo(expected.path("status").asInt());
        if (expected.has("error")) {
            assertThat(JSON.readTree(answer.getBody()).path("error").asString()).as(why).isEqualTo(expected.get("error").asString());
        }
        ArgumentCaptor<AuditEvent> events = ArgumentCaptor.forClass(AuditEvent.class);
        verify(audit, org.mockito.Mockito.atLeast(0)).emit(events.capture());
        List<Object> reasons = events.getAllValues().stream().map(e -> e.view().get("reason")).toList();
        assertThat(reasons).as(why).isEqualTo(expected.has("auditReason") ? List.of(expected.get("auditReason").asString()) : List.of());
    }

    private static Jwt administrator(boolean fresh) {
        Jwt.Builder token = Jwt.withTokenValue("t").header("alg", "none").subject("sub-admin").claim("preferred_username", "a.admin")
                .claim("groups", List.of("mcp-platform-admin")).claim("auth_time", Instant.now().getEpochSecond())
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60));
        if (fresh) {
            token.claim("amr", List.of("otp"));
        }
        return token.build();
    }

    @Test
    void aStoreThatCannotBeReadAsksForACodeForEveryWrite() {
        ConfirmationLevels levels = new ConfirmationLevels(ConfirmationLevelVectorsTest::cloud, () -> null, (serverId, tool) -> false) {
            @Override
            public Optional<Level> stored(String sub) {
                throw new org.springframework.dao.DataAccessResourceFailureException("down");
            }
        };
        assertThat(levels.requirement(ALICE, "mcp-jira", "add_comment", "UPDATE").required()).isTrue();
        assertThat(levels.requirement(ALICE, "mcp-jira", "delete_issue", "DESTRUCTIVE").required()).isTrue();
        assertThat(levels.requirement(ALICE, "mcp-jira", "get_issue", "READ_ONLY").required()).isFalse();
    }

    @Test
    void withoutTheSecuritySettingsEveryWriteNeedsACodeAsIn8x() {
        ConfirmationLevels levels = ConfirmationLevels.writesOnly();
        assertThat(levels.requirement(ALICE, "mcp-jira", "add_comment", "UPDATE").required()).isTrue();
        assertThat(levels.requirement(ALICE, "mcp-jira", "add_comment", "UPDATE").auditReason()).isNull();
        assertThat(levels.requirement(ALICE, "mcp-jira", "delete_issue", "DESTRUCTIVE").required()).isTrue();
    }

    @Test
    void anAgentNeedsACodeForEveryWriteAtAnyLevel() {
        AtomicInteger reads = new AtomicInteger();
        ConfirmationPolicy enterpriseNone = new ConfirmationPolicy(Level.NONE, Level.NONE, false);
        GatewayUser agent = new GatewayUser("7d2e9b40-1a6c-4f3e-8b21-5c9a0e4d6f12", "service-account-report-bot", "report-bot", List.of(), "t",
                new GatewayUser.Agent("report-bot", "6f1c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11"));
        for (ConfirmationPolicy policy : List.of(cloud(), enterpriseNone)) {
            ConfirmationLevels levels = new ConfirmationLevels(() -> policy, () -> null, (serverId, tool) -> false) {
                @Override
                public Optional<Level> stored(String sub) {
                    reads.incrementAndGet();
                    return Optional.of(Level.DESTRUCTIVE);
                }
            };
            assertThat(levels.requirement(agent, "mcp-jira", "add_comment", "UPDATE").required()).isTrue();
            assertThat(levels.requirement(agent, "mcp-jira", "add_comment", "UPDATE").auditReason()).isNull();
            assertThat(levels.requirement(agent, "mcp-jira", "delete_issue", "DESTRUCTIVE").required()).isTrue();
            assertThat(levels.requirement(agent, "mcp-jira", "get_issue", "READ_ONLY").required()).isFalse();
        }
        assertThat(reads).hasValue(0);
    }

    @Test
    void theSettingsAndTheStoredChoiceAreReadOnceForAWholeList() {
        AtomicInteger settingsReads = new AtomicInteger();
        AtomicInteger choiceReads = new AtomicInteger();
        ConfirmationLevels levels = new ConfirmationLevels(() -> {
            settingsReads.incrementAndGet();
            return cloud();
        }, () -> null, (serverId, tool) -> false) {
            @Override
            public Optional<Level> stored(String sub) {
                choiceReads.incrementAndGet();
                return Optional.of(Level.WRITES);
            }
        };
        ConfirmationLevels.Rule rule = levels.forUser(ALICE);
        assertThat(rule.of("mcp-jira", "get_issue", "READ_ONLY").required()).isFalse();
        assertThat(settingsReads).as("a read-only tool reads nothing").hasValue(0);
        assertThat(rule.of("mcp-jira", "add_comment", "UPDATE").required()).isTrue();
        assertThat(rule.of("mcp-jira", "delete_issue", "DESTRUCTIVE").required()).isTrue();
        assertThat(settingsReads).hasValue(1);
        assertThat(choiceReads).hasValue(1);
    }

    @Test
    void aChoiceAboveTheDefaultStillCountsWhenTheChoiceIsSwitchedOff() {
        ConfirmationPolicy choiceOff = new ConfirmationPolicy(Level.DESTRUCTIVE, Level.DESTRUCTIVE, false);
        ConfirmationLevels levels = new ConfirmationLevels(() -> choiceOff, () -> null, (serverId, tool) -> false) {
            @Override
            public Optional<Level> stored(String sub) {
                return Optional.of(Level.WRITES);
            }
        };
        assertThat(levels.requirement(ALICE, "mcp-jira", "add_comment", "UPDATE").required()).isTrue();
        assertThat(levels.requirement(ALICE, "mcp-jira", "add_comment", "UPDATE").level()).isEqualTo(Level.WRITES);
    }

    @Test
    void enterpriseAtWritesReadsNoStoredChoice() {
        AtomicInteger reads = new AtomicInteger();
        ConfirmationLevels levels = new ConfirmationLevels(() -> ConfirmationPolicy.WRITES_ONLY, () -> null, (serverId, tool) -> false) {
            @Override
            public Optional<Level> stored(String sub) {
                reads.incrementAndGet();
                return Optional.empty();
            }
        };
        assertThat(levels.requirement(ALICE, "mcp-jira", "add_comment", "UPDATE").required()).isTrue();
        assertThat(reads).as("nothing can be above writes").hasValue(0);
    }

    @Test
    void aMarkedToolNeedsACodeAtTheCloudLevelAndAnUnmarkedOneDoesNot() {
        ConfirmationLevels levels = new ConfirmationLevels(ConfirmationLevelVectorsTest::cloud, () -> null,
                (serverId, tool) -> "mcp-jira".equals(serverId) && "add_comment".equals(tool));
        ConfirmationPolicy.Requirement marked = levels.requirement(ALICE, "mcp-jira", "add_comment", "UPDATE");
        assertThat(marked.required()).isTrue();
        assertThat(marked.reason()).isEqualTo("always_confirm");
        ConfirmationPolicy.Requirement other = levels.requirement(ALICE, "mcp-jira", "transition_issue", "UPDATE");
        assertThat(other.required()).isFalse();
        assertThat(other.auditReason()).isEqualTo("confirmation_not_required");
        assertThat(levels.requirement(ALICE, "mcp-gitlab", "add_comment", "UPDATE").required()).as("the mark belongs to the server too").isFalse();
    }

    @Test
    void marksThatCannotBeReadMakeEveryWriteNeedACodeButNeverARead() {
        AlwaysConfirmMarks unreadable = new AlwaysConfirmMarks(null, java.time.Duration.ofSeconds(5), System::nanoTime);
        ConfirmationLevels levels = new ConfirmationLevels(ConfirmationLevelVectorsTest::cloud, () -> null, unreadable::isMarked);
        assertThat(levels.requirement(ALICE, "mcp-jira", "add_comment", "UPDATE").required()).isTrue();
        assertThat(levels.requirement(ALICE, "mcp-jira", "add_comment", "UPDATE").reason()).isEqualTo("always_confirm");
        assertThat(levels.requirement(ALICE, "mcp-jira", "get_issue", "READ_ONLY").required()).isFalse();
    }

    private static ConfirmationPolicy cloud() {
        return ConfirmationPolicy.of(OperatorSettings.of(OperatorSettings.Profile.CLOUD).initial());
    }

    private static ConfirmationPolicy policy(JsonNode node) {
        return new ConfirmationPolicy(Level.parse(node.path("floor").asString()).orElseThrow(),
                Level.parse(node.path("default").asString()).orElseThrow(), node.path("userChoice").asBoolean());
    }

    private static Level level(JsonNode node, String field) {
        return node.path(field).isString() ? Level.parse(node.get(field).asString()).orElseThrow() : null;
    }

    private static String text(JsonNode node, String field) {
        return node.path(field).isString() ? node.get(field).asString() : null;
    }
}
