package pl.aiwcorpo.mcp.gateway.settings;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;

import org.junit.jupiter.api.Test;

import pl.aiwcorpo.mcp.gateway.settings.OperatorSettings.Profile;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings.Level;

/** What the operator's variables do at start: the profile and the starting values, and what stops the start. */
class OperatorSettingsTest {

    private static OperatorSettings read(boolean devMode, String... pairs) {
        Map<String, String> env = new java.util.HashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            env.put(pairs[i], pairs[i + 1]);
        }
        return OperatorSettings.read(env::get, devMode);
    }

    private static String refusal(String... pairs) {
        return ((OperatorSettings.Refused) catchThrowable(pairs)).reason();
    }

    private static Throwable catchThrowable(String... pairs) {
        return org.assertj.core.api.Assertions.catchThrowable(() -> read(false, pairs));
    }

    @Test
    void anInstallationThatSetsNothingIsEnterpriseWithTheValuesOfEightPointX() {
        OperatorSettings operator = read(false);

        assertThat(operator.profile()).isEqualTo(Profile.ENTERPRISE);
        assertThat(operator.initial()).isEqualTo(new SecuritySettings(300, Level.WRITES, Level.WRITES, false, false, false));
        assertThat(operator.adminMfaOff()).isFalse();
        assertThat(operator.autoAcceptAllowed()).isFalse();
    }

    @Test
    void theCloudProfileStartsAtDestructiveWithTheChoiceOpen() {
        OperatorSettings operator = read(false, "MCP_DEPLOYMENT_PROFILE", "cloud");

        assertThat(operator.initial()).isEqualTo(new SecuritySettings(300, Level.DESTRUCTIVE, Level.DESTRUCTIVE, true, false, false));
        assertThat(operator.autoAcceptAllowed()).isTrue();
    }

    @Test
    void aValueTheGatewayCannotAcceptStopsTheStartWithTheReasonOfTheContract() {
        assertThat(refusal("MCP_DEPLOYMENT_PROFILE", "hybrid")).isEqualTo("deployment_profile_invalid");
        assertThat(refusal("MCP_CONFIRMATION_FLOOR", "always")).isEqualTo("confirmation_level_invalid");
        assertThat(refusal("MCP_DEPLOYMENT_PROFILE", "cloud", "MCP_CONFIRMATION_FLOOR", "none")).isEqualTo("confirmation_floor_below_minimum");
        assertThat(refusal("MCP_CONFIRMATION_FLOOR", "writes", "MCP_CONFIRMATION_DEFAULT", "destructive")).isEqualTo("confirmation_default_below_floor");
        assertThat(refusal("MCP_ADMIN_MFA_MAX_AGE_CAP", "120")).isEqualTo("admin_mfa_max_age_cap_invalid");
        assertThat(refusal("MCP_ADMIN_MFA_MAX_AGE_CAP", "1800")).isEqualTo("admin_mfa_max_age_cap_invalid");
        assertThat(refusal("MCP_ADMIN_MFA_MAX_AGE_CAP", "ten minutes")).isEqualTo("admin_mfa_max_age_cap_invalid");
        assertThat(refusal("MCP_ADMIN_MFA_OFF", "true")).isEqualTo("admin_mfa_off_not_allowed");
        assertThat(refusal("MCP_CONFIRMATION_USER_CHOICE", "yes")).isEqualTo("operator_setting_invalid");
    }

    @Test
    void theFreshnessCheckCanBeSwitchedOffInDevModeOnly() {
        assertThat(read(true, "MCP_ADMIN_MFA_OFF", "true").adminMfaOff()).isTrue();
        assertThatThrownBy(() -> read(false, "MCP_ADMIN_MFA_OFF", "true")).isInstanceOf(OperatorSettings.Refused.class);
        assertThat(read(false, "MCP_ADMIN_MFA_OFF", "false").adminMfaOff()).isFalse();
    }

    @Test
    void aBlankVariableIsAVariableThatIsNotSet() {
        OperatorSettings operator = read(false, "MCP_DEPLOYMENT_PROFILE", " ", "MCP_ADMIN_MFA_MAX_AGE_CAP", "");

        assertThat(operator.profile()).isEqualTo(Profile.ENTERPRISE);
        assertThat(operator.adminMfaMaxAgeCap()).isNull();
    }
}
