package pl.aiwcorpo.mcp.gateway.settings;

import java.util.Optional;
import java.util.function.Function;

import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings.Level;

/**
 * What the operator fixed with variables, and with it the installation profile: the bounds of the security settings and the values they start with.
 * A value the gateway cannot accept is a start-up error with the reason the contract names.
 *
 * <p>The profile and the confirmation values are read here by the names the contract gives ({@code MCP_DEPLOYMENT_PROFILE},
 * {@code MCP_CONFIRMATION_FLOOR}, {@code MCP_CONFIRMATION_DEFAULT}, {@code MCP_CONFIRMATION_USER_CHOICE}) so that this part works on its own. The
 * profile and the confirmation policy of the installation belong to one reader; when the line that adds them to the gateway is merged, this
 * reader and that one must become a single class, with the profile as a parameter of {@link SecuritySettingsRules}.
 */
public record OperatorSettings(Profile profile, Level floor, Level defaultLevel, boolean userChoice, Integer adminMfaMaxAgeCap, boolean adminMfaOff,
                               boolean autoAcceptAllowed) {

    public enum Profile {
        ENTERPRISE("enterprise", Level.WRITES, Level.WRITES, false, Level.NONE, false),
        CLOUD("cloud", Level.DESTRUCTIVE, Level.DESTRUCTIVE, true, Level.DESTRUCTIVE, true);

        final String wire;
        final Level floor;
        final Level defaultLevel;
        final boolean userChoice;
        /** The lowest floor the profile accepts: in the cloud the owner of an account never goes below destructive. */
        final Level minimumFloor;
        final boolean autoAcceptAllowed;

        Profile(String wire, Level floor, Level defaultLevel, boolean userChoice, Level minimumFloor, boolean autoAcceptAllowed) {
            this.wire = wire;
            this.floor = floor;
            this.defaultLevel = defaultLevel;
            this.userChoice = userChoice;
            this.minimumFloor = minimumFloor;
            this.autoAcceptAllowed = autoAcceptAllowed;
        }
    }

    /** A refusal to start; {@code reason} is the code of the contract. */
    public static final class Refused extends IllegalStateException {
        private final String reason;

        public Refused(String reason, String detail) {
            super("refusing to start: " + reason + (detail == null ? "" : " (" + detail + ")"));
            this.reason = reason;
        }

        public String reason() {
            return reason;
        }
    }

    public static final String PROFILE = "MCP_DEPLOYMENT_PROFILE";
    public static final String FLOOR = "MCP_CONFIRMATION_FLOOR";
    public static final String DEFAULT = "MCP_CONFIRMATION_DEFAULT";
    public static final String USER_CHOICE = "MCP_CONFIRMATION_USER_CHOICE";
    public static final String MFA_MAX_AGE_CAP = "MCP_ADMIN_MFA_MAX_AGE_CAP";
    public static final String MFA_OFF = "MCP_ADMIN_MFA_OFF";
    public static final String AUTO_ACCEPT_ALLOWED = "MCP_DESCRIPTION_AUTO_ACCEPT_ALLOWED";

    public Level minimumFloor() {
        return profile.minimumFloor;
    }

    /** The values of the settings before the first write: the profile and the operator decide, the rest is off. */
    public SecuritySettings initial() {
        return new SecuritySettings(SecuritySettingsRules.MFA_MAX_AGE_MIN, floor, defaultLevel, userChoice, false, false);
    }

    /**
     * Dev mode has two consents, the {@code devstack} profile as the only active profile and {@code allow-test-keys}; either one alone is production.
     * The acknowledgements of the profile itself are checked at start by the devstack guard.
     */
    public static OperatorSettings fromEnvironment(org.springframework.core.env.Environment environment, boolean allowTestKeys) {
        boolean devMode = pl.aiwcorpo.mcp.gateway.config.DevstackGuard.devstackActive(environment) && allowTestKeys;
        return read(environment::getProperty, devMode);
    }

    /** The lowest bounds of an installation that sets nothing; the bounds tests and the fail-closed answer of the store use it. */
    public static OperatorSettings of(Profile profile) {
        return new OperatorSettings(profile, profile.floor, profile.defaultLevel, profile.userChoice, null, false, profile.autoAcceptAllowed);
    }

    /**
     * @param env     a variable of the process by name, or null
     * @param devMode both consents of dev mode (README, "Production mode and dev mode"): only then {@code MCP_ADMIN_MFA_OFF=true} is accepted
     */
    public static OperatorSettings read(Function<String, String> env, boolean devMode) {
        Profile profile = profile(value(env, PROFILE));
        Level floor = level(env, FLOOR).orElse(profile.floor);
        Level byDefault = level(env, DEFAULT).orElse(profile.defaultLevel);
        boolean userChoice = bool(env, USER_CHOICE).orElse(profile.userChoice);
        if (floor.compareTo(profile.minimumFloor) < 0) {
            throw new Refused("confirmation_floor_below_minimum", "minimum " + profile.minimumFloor.wire());
        }
        if (byDefault.compareTo(floor) < 0) {
            throw new Refused("confirmation_default_below_floor", null);
        }
        Integer cap = null;
        String capText = value(env, MFA_MAX_AGE_CAP);
        if (capText != null) {
            try {
                cap = Integer.parseInt(capText);
            } catch (NumberFormatException e) {
                throw new Refused("admin_mfa_max_age_cap_invalid", MFA_MAX_AGE_CAP + " is not an integer");
            }
            if (cap < SecuritySettingsRules.MFA_MAX_AGE_MIN || cap > SecuritySettingsRules.MFA_MAX_AGE_LIMIT) {
                throw new Refused("admin_mfa_max_age_cap_invalid", MFA_MAX_AGE_CAP + " is outside 300..900");
            }
        }
        boolean off = bool(env, MFA_OFF).orElse(false);
        if (off && !devMode) {
            throw new Refused("admin_mfa_off_not_allowed", MFA_OFF + " is a development aid");
        }
        boolean autoAccept = bool(env, AUTO_ACCEPT_ALLOWED).orElse(profile.autoAcceptAllowed);
        return new OperatorSettings(profile, floor, byDefault, userChoice, cap, off, autoAccept);
    }

    private static Profile profile(String text) {
        if (text == null) {
            return Profile.ENTERPRISE;
        }
        for (Profile profile : Profile.values()) {
            if (profile.wire.equals(text)) {
                return profile;
            }
        }
        throw new Refused("deployment_profile_invalid", PROFILE + " is neither enterprise nor cloud");
    }

    private static Optional<Level> level(Function<String, String> env, String name) {
        String text = value(env, name);
        if (text == null) {
            return Optional.empty();
        }
        return Optional.of(Level.parse(text).orElseThrow(() -> new Refused("confirmation_level_invalid", name + " is not none, destructive or writes")));
    }

    private static Optional<Boolean> bool(Function<String, String> env, String name) {
        String text = value(env, name);
        if (text == null) {
            return Optional.empty();
        }
        return switch (text) {
            case "true" -> Optional.of(true);
            case "false" -> Optional.of(false);
            default -> throw new Refused("operator_setting_invalid", name + " is neither true nor false");
        };
    }

    private static String value(Function<String, String> env, String name) {
        String text = env.apply(name);
        return text == null || text.isBlank() ? null : text.trim();
    }
}
