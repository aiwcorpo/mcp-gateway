package pl.aiwcorpo.mcp.gateway.settings;

import java.util.Optional;
import java.util.function.Function;

import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings.Level;

/**
 * What the operator fixed with variables, and with it the installation profile: the values the security settings start with and what the
 * operator forbids. A value the gateway cannot accept is a start-up error with the reason the contract names.
 *
 * <p>The administrator, not the operator, opens the loosenings. The variables of the confirmation policy are first the initial values ({@code floor},
 * {@code defaultLevel}, {@code userChoice}); they bound the administrator only when set explicitly: {@code MCP_CONFIRMATION_FLOOR} is then a hard
 * minimum ({@code explicitFloor}), {@code MCP_CONFIRMATION_USER_CHOICE=false} and {@code MCP_DESCRIPTION_AUTO_ACCEPT_ALLOWED=false} close the switch
 * ({@code userChoiceAllowed}, {@code autoAcceptAllowed}). A variable that is not set bounds nothing, and the automatic acceptance always starts off.
 *
 * <p>The profile and the confirmation values are read here by the names the contract gives ({@code MCP_DEPLOYMENT_PROFILE},
 * {@code MCP_CONFIRMATION_FLOOR}, {@code MCP_CONFIRMATION_DEFAULT}, {@code MCP_CONFIRMATION_USER_CHOICE}) so that this part works on its own. The
 * profile and the confirmation policy of the installation belong to one reader; when the line that adds them to the gateway is merged, this
 * reader and that one must become a single class, with the profile as a parameter of {@link SecuritySettingsRules}.
 */
public record OperatorSettings(Profile profile, Level floor, Level defaultLevel, boolean userChoice, Integer adminMfaMaxAgeCap, boolean adminMfaOff,
                               boolean autoAcceptAllowed, Level explicitFloor, boolean userChoiceAllowed) {

    public enum Profile {
        ENTERPRISE("enterprise", Level.WRITES, Level.WRITES, false, Level.NONE),
        CLOUD("cloud", Level.DESTRUCTIVE, Level.DESTRUCTIVE, true, Level.DESTRUCTIVE);

        final String wire;
        final Level floor;
        final Level defaultLevel;
        final boolean userChoice;
        /** The lowest floor the profile accepts: in the cloud the owner of an account never goes below destructive. */
        final Level minimumFloor;

        Profile(String wire, Level floor, Level defaultLevel, boolean userChoice, Level minimumFloor) {
            this.wire = wire;
            this.floor = floor;
            this.defaultLevel = defaultLevel;
            this.userChoice = userChoice;
            this.minimumFloor = minimumFloor;
        }

        /** The profile of a configured value; an unknown one is empty. */
        public static Optional<Profile> of(String text) {
            for (Profile profile : values()) {
                if (profile.wire.equals(text)) {
                    return Optional.of(profile);
                }
            }
            return Optional.empty();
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

    /** The lowest floor the administrator may write: the minimum of the profile, raised to an explicitly set {@code MCP_CONFIRMATION_FLOOR}. */
    public Level minimumFloor() {
        return explicitFloor == null ? profile.minimumFloor : Level.max(profile.minimumFloor, explicitFloor);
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

    /** The default limits of an installation that sets nothing, with every switch allowed; for tests only, never a fail-closed answer. */
    public static OperatorSettings of(Profile profile) {
        return new OperatorSettings(profile, profile.floor, profile.defaultLevel, profile.userChoice, null, false, true, null, true);
    }

    /**
     * @param env     a variable of the process by name, or null
     * @param devMode both consents of dev mode (README, "Production mode and dev mode"): only then {@code MCP_ADMIN_MFA_OFF=true} is accepted
     */
    public static OperatorSettings read(Function<String, String> env, boolean devMode) {
        Profile profile = profile(value(env, PROFILE));
        Level explicitFloor = level(env, FLOOR).orElse(null);
        Level floor = explicitFloor != null ? explicitFloor : profile.floor;
        Level byDefault = level(env, DEFAULT).orElse(profile.defaultLevel);
        Optional<Boolean> userChoiceSet = bool(env, USER_CHOICE);
        boolean userChoice = userChoiceSet.orElse(profile.userChoice);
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
        boolean autoAccept = bool(env, AUTO_ACCEPT_ALLOWED).orElse(true);
        return new OperatorSettings(profile, floor, byDefault, userChoice, cap, off, autoAccept, explicitFloor, userChoiceSet.orElse(true));
    }

    private static Profile profile(String text) {
        if (text == null) {
            return Profile.ENTERPRISE;
        }
        return Profile.of(text).orElseThrow(() -> new Refused("deployment_profile_invalid", PROFILE + " is neither enterprise nor cloud"));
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
