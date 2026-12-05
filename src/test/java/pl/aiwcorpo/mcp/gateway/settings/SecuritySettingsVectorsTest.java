package pl.aiwcorpo.mcp.gateway.settings;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.oauth2.jwt.Jwt;

import pl.aiwcorpo.mcp.gateway.admin.FreshMfa;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.support.Vectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** The vectors of {@code security-settings/}: the bounds, the view, the write, the clamp and the freshness window against the rules the gateway runs. */
class SecuritySettingsVectorsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final List<String> MFA_AMR = List.of("mfa", "otp", "hwk", "totp");

    static Stream<Vectors.Vector> vectors() {
        return Vectors.of("security-settings").stream();
    }

    @Test
    void theDirectoryHoldsEveryKindOfVector() {
        List<String> kinds = Vectors.of("security-settings").stream().map(v -> v.document().path("kind").asString()).distinct().sorted().toList();
        assertThat(kinds).containsExactly("bounds", "clamp", "fresh", "view", "write");
        assertThat(Vectors.of("security-settings")).hasSizeGreaterThan(50);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("vectors")
    void theGatewayDecidesAsTheContractExpects(Vectors.Vector vector) {
        JsonNode input = vector.document().path("input");
        JsonNode expected = vector.document().path("expected");
        switch (vector.document().path("kind").asString()) {
            case "bounds" -> bounds(input, expected);
            case "view" -> view(input, expected);
            case "clamp" -> clamp(input, expected);
            case "write" -> write(input, expected);
            case "fresh" -> fresh(input, expected);
            default -> throw new AssertionError(vector.name());
        }
    }

    private static JsonNode tree(Object value) {
        return JSON.valueToTree(value);
    }

    private static Map<String, String> environment(JsonNode input) {
        Map<String, String> env = new HashMap<>();
        env.put(OperatorSettings.PROFILE, input.path("profile").asString());
        JsonNode operator = input.path("operator");
        put(env, OperatorSettings.FLOOR, operator.path("floor"));
        put(env, OperatorSettings.DEFAULT, operator.path("default"));
        put(env, OperatorSettings.USER_CHOICE, operator.path("userChoice"));
        put(env, OperatorSettings.MFA_MAX_AGE_CAP, operator.path("adminMfaMaxAgeCap"));
        put(env, OperatorSettings.MFA_OFF, operator.path("adminMfaOff"));
        put(env, OperatorSettings.AUTO_ACCEPT_ALLOWED, operator.path("autoAcceptAllowed"));
        return env;
    }

    private static void put(Map<String, String> env, String name, JsonNode value) {
        if (!value.isMissingNode()) {
            env.put(name, value.asString());
        }
    }

    private static OperatorSettings operator(JsonNode input) {
        return OperatorSettings.read(environment(input)::get, input.path("devMode").asBoolean(false));
    }

    private static SecuritySettings stored(JsonNode input) {
        return input.has("stored") ? SecuritySettings.parse(input.get("stored")).orElseThrow() : null;
    }

    private static void bounds(JsonNode input, JsonNode expected) {
        try {
            OperatorSettings.read(environment(input)::get, input.path("devMode").asBoolean(false));
            assertThat(expected.path("ok").asBoolean()).as("expected a refusal").isTrue();
        } catch (OperatorSettings.Refused refused) {
            assertThat(expected.path("ok").asBoolean()).as(refused.getMessage()).isFalse();
            assertThat(refused.reason()).isEqualTo(expected.path("reason").asString());
            if (expected.has("minimum")) {
                assertThat(refused.getMessage()).contains(expected.path("minimum").asString());
            }
        }
    }

    private static void view(JsonNode input, JsonNode expected) {
        SecuritySettingsRules.View view = SecuritySettingsRules.view(operator(input), stored(input));
        assertThat(viewJson(view)).isEqualTo(expected.path("view"));
    }

    private static ObjectNode viewJson(SecuritySettingsRules.View view) {
        ObjectNode node = view.settings().toJson(JSON);
        SecuritySettingsRules.Bounds bounds = view.bounds();
        ObjectNode out = node.putObject("bounds");
        out.putObject("adminMfaMaxAge").put("min", bounds.adminMfaMaxAgeMin()).put("max", bounds.adminMfaMaxAgeMax());
        out.put("confirmationFloorMinimum", bounds.confirmationFloorMinimum().wire());
        out.put("confirmationUserChoiceAllowed", bounds.confirmationUserChoiceAllowed());
        out.put("autoAcceptDescriptionChangesAllowed", bounds.autoAcceptDescriptionChangesAllowed());
        if (view.adminMfaOff()) {
            node.put("adminMfaOff", true);
        }
        return node;
    }

    private static void clamp(JsonNode input, JsonNode expected) {
        Optional<SecuritySettingsRules.Clamp> clamp = SecuritySettingsRules.clamp(operator(input), stored(input));
        assertThat(clamp.isPresent()).isEqualTo(expected.path("changed").asBoolean());
        clamp.ifPresent(result -> {
            assertThat(result.settings().toJson(JSON)).isEqualTo(expected.path("settings"));
            assertThat(tree(result.before())).isEqualTo(expected.path("audit").path("settingsBefore"));
            assertThat(tree(result.after())).isEqualTo(expected.path("audit").path("settingsAfter"));
        });
    }

    private static void write(JsonNode input, JsonNode expected) {
        OperatorSettings operator = operator(input);
        SecuritySettings stored = stored(input);
        SecuritySettings requested = SecuritySettings.parse(input.path("requested")).orElseThrow();
        boolean fresh = input.path("freshMfa").asBoolean(false);
        if (input.has("token")) {
            SecuritySettingsRules.View current = SecuritySettingsRules.view(operator, stored);
            fresh = freshnessOf(input.get("token"), current.settings().adminMfaMaxAge(), current.adminMfaOff());
        }
        SecuritySettingsRules.Write result = SecuritySettingsRules.write(operator, stored, requested, fresh);
        switch (result) {
            case SecuritySettingsRules.Write.Refused refused -> {
                assertThat(expected.path("status").asInt()).isEqualTo(422);
                assertThat(refused.refusal().error()).isEqualTo(expected.path("error").asString());
                assertThat(refused.refusal().min()).isEqualTo(expected.has("min") ? expected.get("min").asInt() : null);
                assertThat(refused.refusal().max()).isEqualTo(expected.has("max") ? expected.get("max").asInt() : null);
                assertThat(refused.refusal().minimum()).isEqualTo(expected.has("minimum") ? expected.get("minimum").asString() : null);
            }
            case SecuritySettingsRules.Write.StepUpRequired stepUp -> {
                assertThat(expected.path("status").asInt()).isEqualTo(401);
                assertThat(tree(stepUp.loosened())).isEqualTo(expected.path("loosened"));
            }
            case SecuritySettingsRules.Write.Unchanged unchanged -> {
                assertThat(expected.path("status").asInt()).isEqualTo(200);
                assertThat(expected.path("changed").asBoolean()).isFalse();
                assertThat(unchanged.settings().toJson(JSON)).isEqualTo(expected.path("settings"));
            }
            case SecuritySettingsRules.Write.Changed changed -> {
                assertThat(expected.path("status").asInt()).isEqualTo(200);
                assertThat(expected.path("changed").asBoolean()).isTrue();
                assertThat(changed.settings().toJson(JSON)).isEqualTo(expected.path("settings"));
                assertThat(tree(changed.loosened())).isEqualTo(expected.path("loosened"));
                assertThat(tree(changed.before())).isEqualTo(expected.path("audit").path("settingsBefore"));
                assertThat(tree(changed.after())).isEqualTo(expected.path("audit").path("settingsAfter"));
            }
        }
    }

    private static void fresh(JsonNode input, JsonNode expected) {
        boolean fresh = freshnessOf(input, input.path("maxAge").asInt(), input.path("off").asBoolean(false));
        assertThat(fresh).isEqualTo(expected.path("fresh").asBoolean());
    }

    private static boolean freshnessOf(JsonNode input, int maxAge, boolean off) {
        Instant now = Instant.ofEpochSecond(input.path("now").asLong());
        List<String> acrLevels = new ArrayList<>();
        input.path("acrMfaLevels").forEach(level -> acrLevels.add(level.asString()));
        FreshMfa mfa = new FreshMfa(acrLevels, MFA_AMR, Clock.fixed(now, ZoneOffset.UTC), new AuditLog(), "mcp-gateway");
        Jwt.Builder token = Jwt.withTokenValue("t").header("alg", "none").subject("admin").issuedAt(now.minusSeconds(1)).expiresAt(now.plusSeconds(60));
        if (input.has("authTime")) {
            token.claim("auth_time", input.get("authTime").asLong());
        }
        if (input.has("acr")) {
            token.claim("acr", input.get("acr").asString());
        }
        if (input.has("amr")) {
            List<String> amr = new ArrayList<>();
            input.get("amr").forEach(method -> amr.add(method.asString()));
            token.claim("amr", amr);
        }
        return mfa.fresh(token.build(), Duration.ofSeconds(maxAge), off);
    }
}
