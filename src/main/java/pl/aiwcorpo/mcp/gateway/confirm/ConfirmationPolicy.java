package pl.aiwcorpo.mcp.gateway.confirm;

import java.util.Optional;

import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings.Level;

/**
 * The confirmation policy in force (C11): the {@code floor} no one goes below, the {@code default} of a user who chose nothing and whether
 * a user may choose. The three values are those of the security settings in force ({@link SecuritySettings}); the profile and the operator only
 * bound them. The rules follow {@code scripts/lib/confirmation-level.mjs} of mcp-contracts and its vectors {@code confirmation-level/}. Nothing
 * of this reaches Cedar: the code of C11 is checked by the gateway before the decision.
 */
public record ConfirmationPolicy(Level floor, Level defaultLevel, boolean userChoice) {

    /** The behaviour of 8.x: every UPDATE and DESTRUCTIVE call needs a code. */
    public static final ConfirmationPolicy WRITES_ONLY = new ConfirmationPolicy(Level.WRITES, Level.WRITES, false);

    public static ConfirmationPolicy of(SecuritySettings settings) {
        return new ConfirmationPolicy(settings.confirmationFloor(), settings.confirmationDefault(), settings.confirmationUserChoice());
    }

    /**
     * The level for a user: {@code max(floor, userChoice ? (choice ?? default) : max(default, choice))}. Switching the choice off only stops a
     * choice below the default from counting; a user who raised the level keeps it, so turning the choice off never loosens anything.
     */
    public Level effective(Level userLevel) {
        Level chosen = userLevel == null ? defaultLevel : userChoice ? userLevel : Level.max(defaultLevel, userLevel);
        return Level.max(floor, chosen);
    }

    /** Whether a stored choice can change the level of a call: without the choice nothing counts that does not raise the default. */
    public boolean choiceCanCount() {
        return userChoice || defaultLevel != Level.WRITES;
    }

    /**
     * Whether a call needs a code. {@code auditReason} is {@code confirmation_not_required} for an UPDATE or DESTRUCTIVE call that runs
     * without one; {@code reason} is {@code always_confirm} when the mark of the administrator on the tool asks for it.
     */
    public record Requirement(boolean required, Level level, String reason, String auditReason) {
    }

    /**
     * @param risk          READ_ONLY, UPDATE or DESTRUCTIVE
     * @param alwaysConfirm the mark "always with a code" of an administrator on the tool: a code at every level
     */
    public Requirement requirement(Level userLevel, String risk, boolean alwaysConfirm) {
        Level level = effective(userLevel);
        if ("READ_ONLY".equals(risk)) {
            return new Requirement(false, level, null, null);
        }
        if (alwaysConfirm) {
            return new Requirement(true, level, "always_confirm", null);
        }
        boolean required = "DESTRUCTIVE".equals(risk) ? level.compareTo(Level.DESTRUCTIVE) >= 0 : level == Level.WRITES;
        return new Requirement(required, level, null, required ? null : "confirmation_not_required");
    }

    /**
     * The answer to a choice of the user. {@code stored} is what to keep (null clears the choice), {@code effective} the level after it;
     * otherwise {@code status} and {@code error} of C5.
     */
    public record Choice(boolean ok, Level stored, Level effective, int status, String error) {

        static Choice refused(int status, String error) {
            return new Choice(false, null, null, status, error);
        }
    }

    /**
     * @param currentLevel the stored choice or null
     * @param requested    the level asked for as text, or null to clear the choice
     * @param freshStepUp  whether the token of the call is a fresh MFA (C5 Fresh MFA)
     */
    public Choice choose(Level currentLevel, String requested, boolean freshStepUp) {
        if (!userChoice) {
            return Choice.refused(409, "confirmation_level_fixed");
        }
        Optional<Level> asked = requested == null ? Optional.empty() : Level.parse(requested);
        if (requested != null && asked.isEmpty()) {
            return Choice.refused(400, "invalid_request");
        }
        Level target = asked.orElse(defaultLevel);
        if (target.compareTo(floor) < 0) {
            return Choice.refused(422, "confirmation_level_below_floor");
        }
        Level after = Level.max(floor, target);
        if (after.compareTo(effective(currentLevel)) < 0 && !freshStepUp) {
            return Choice.refused(401, "step_up_required");
        }
        return new Choice(true, asked.orElse(null), after, 200, null);
    }
}
