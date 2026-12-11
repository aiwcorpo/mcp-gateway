package pl.aiwcorpo.mcp.gateway.settings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;

/**
 * MCP_ADMIN_MFA_OFF is accepted only in dev mode: the devstack profile as the only active profile and allow-test-keys. Either consent alone, or another
 * profile next to devstack, is production and the gateway does not start.
 */
class DevModeWiringTest {

    private static MockEnvironment environment(String... profiles) {
        MockEnvironment environment = new MockEnvironment().withProperty("MCP_ADMIN_MFA_OFF", "true");
        environment.setActiveProfiles(profiles);
        return environment;
    }

    @Test
    void bothConsentsAcceptTheSwitch() {
        assertThat(OperatorSettings.fromEnvironment(environment("devstack"), true).adminMfaOff()).isTrue();
    }

    @Test
    void devstackWithoutAllowTestKeysIsProduction() {
        assertThatThrownBy(() -> OperatorSettings.fromEnvironment(environment("devstack"), false))
                .isInstanceOfSatisfying(OperatorSettings.Refused.class, refused -> assertThat(refused.reason()).isEqualTo("admin_mfa_off_not_allowed"));
    }

    @Test
    void allowTestKeysWithoutTheDevstackProfileIsProduction() {
        assertThatThrownBy(() -> OperatorSettings.fromEnvironment(environment(), true)).isInstanceOf(OperatorSettings.Refused.class);
        assertThatThrownBy(() -> OperatorSettings.fromEnvironment(environment("prod"), true)).isInstanceOf(OperatorSettings.Refused.class);
    }

    @Test
    void anotherProfileNextToDevstackIsProduction() {
        assertThatThrownBy(() -> OperatorSettings.fromEnvironment(environment("devstack", "extra"), true))
                .isInstanceOfSatisfying(OperatorSettings.Refused.class, refused -> assertThat(refused.reason()).isEqualTo("admin_mfa_off_not_allowed"));
    }

    @Test
    void withoutTheSwitchNothingNeedsDevMode() {
        MockEnvironment environment = new MockEnvironment();
        assertThat(OperatorSettings.fromEnvironment(environment, false).adminMfaOff()).isFalse();
    }
}
