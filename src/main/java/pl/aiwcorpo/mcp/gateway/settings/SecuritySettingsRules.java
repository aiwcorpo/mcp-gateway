package pl.aiwcorpo.mcp.gateway.settings;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings.Level;

/**
 * The rules of the security settings as pure functions (no I/O): what the operator's bounds allow, what a reader sees of a stored document, what a
 * write does. The reference is {@code scripts/lib/security-settings.mjs} of mcp-contracts and the vectors {@code security-settings/} keep them equal.
 */
public final class SecuritySettingsRules {

    public static final int MFA_MAX_AGE_MIN = 300;
    public static final int MFA_MAX_AGE_LIMIT = 900;

    private SecuritySettingsRules() {
    }

    /** What a write may do now. */
    public record Bounds(int adminMfaMaxAgeMin, int adminMfaMaxAgeMax, Level confirmationFloorMinimum, boolean confirmationUserChoiceAllowed,
                         boolean autoAcceptDescriptionChangesAllowed) {
    }

    /** What a reader sees: the settings in force and the bounds. {@code adminMfaOff}: the operator switched the freshness check off (dev mode). */
    public record View(SecuritySettings settings, Bounds bounds, boolean adminMfaOff) {
    }

    public static Bounds bounds(OperatorSettings operator) {
        int cap = operator.adminMfaMaxAgeCap() != null ? operator.adminMfaMaxAgeCap()
                : operator.profile() == OperatorSettings.Profile.CLOUD ? MFA_MAX_AGE_LIMIT : MFA_MAX_AGE_MIN;
        return new Bounds(MFA_MAX_AGE_MIN, cap, Level.max(operator.minimumFloor(), operator.floor()), operator.userChoice(), operator.autoAcceptAllowed());
    }

    /**
     * The document a reader sees: the stored one, or the initial values before the first write, brought into the bounds that apply now. A stored value
     * outside them counts as the nearest value inside, as a stored user level below the floor counts as the floor.
     */
    public static View view(OperatorSettings operator, SecuritySettings stored) {
        Bounds bounds = bounds(operator);
        SecuritySettings source = stored != null ? stored : operator.initial();
        Level floor = Level.max(source.confirmationFloor(), bounds.confirmationFloorMinimum());
        SecuritySettings clamped = new SecuritySettings(
                Math.min(Math.max(source.adminMfaMaxAge(), bounds.adminMfaMaxAgeMin()), bounds.adminMfaMaxAgeMax()),
                floor,
                Level.max(source.confirmationDefault(), floor),
                source.confirmationUserChoice() && bounds.confirmationUserChoiceAllowed(),
                source.requireMfaForAllApprovals(),
                source.autoAcceptDescriptionChanges() && bounds.autoAcceptDescriptionChangesAllowed());
        return new View(clamped, bounds, operator.adminMfaOff());
    }

    /** The fields of {@code requested} that make the installation looser than {@code current}. */
    public static List<String> looseningFields(SecuritySettings current, SecuritySettings requested) {
        List<String> loosened = new ArrayList<>();
        if (requested.adminMfaMaxAge() > current.adminMfaMaxAge()) {
            loosened.add(SecuritySettings.ADMIN_MFA_MAX_AGE);
        }
        if (requested.confirmationFloor().compareTo(current.confirmationFloor()) < 0) {
            loosened.add(SecuritySettings.CONFIRMATION_FLOOR);
        }
        if (requested.confirmationDefault().compareTo(current.confirmationDefault()) < 0) {
            loosened.add(SecuritySettings.CONFIRMATION_DEFAULT);
        }
        if (requested.confirmationUserChoice() && !current.confirmationUserChoice()) {
            loosened.add(SecuritySettings.CONFIRMATION_USER_CHOICE);
        }
        if (!requested.requireMfaForAllApprovals() && current.requireMfaForAllApprovals()) {
            loosened.add(SecuritySettings.REQUIRE_MFA_FOR_ALL_APPROVALS);
        }
        if (requested.autoAcceptDescriptionChanges() && !current.autoAcceptDescriptionChanges()) {
            loosened.add(SecuritySettings.AUTO_ACCEPT_DESCRIPTION_CHANGES);
        }
        return loosened;
    }

    /** The fields whose value differs, in the order of the document. */
    public static List<String> changedFields(SecuritySettings before, SecuritySettings after) {
        return SecuritySettings.FIELDS.stream().filter(field -> !before.value(field).equals(after.value(field))).toList();
    }

    /** {@code error} is the code of the 422; {@code min} and {@code max} come with the window, {@code minimum} with the floor. */
    public record Refusal(String error, Integer min, Integer max, String minimum) {
    }

    public sealed interface Write {
        /** A value outside the bounds: nothing changes and no step-up is asked for. */
        record Refused(Refusal refusal) implements Write {
        }

        /** The document loosens something and the token of the caller is not a fresh MFA. */
        record StepUpRequired(List<String> loosened) implements Write {
        }

        /** Equal to what a reader sees: no write, no event. */
        record Unchanged(SecuritySettings settings) implements Write {
        }

        /** {@code before} and {@code after} hold only the fields that changed, in the order of the document. */
        record Changed(SecuritySettings settings, List<String> loosened, Map<String, Object> before, Map<String, Object> after) implements Write {
        }
    }

    /**
     * A write of the whole document. Range and order checks first (422), then the step-up for a document that loosens anything (401), then the
     * write. {@code freshMfa} is whether the token passes the freshness check with the window in force before the write.
     */
    public static Write write(OperatorSettings operator, SecuritySettings stored, SecuritySettings requested, boolean freshMfa) {
        View read = view(operator, stored);
        Bounds bounds = read.bounds();
        SecuritySettings current = read.settings();
        if (requested.adminMfaMaxAge() < bounds.adminMfaMaxAgeMin() || requested.adminMfaMaxAge() > bounds.adminMfaMaxAgeMax()) {
            return new Write.Refused(new Refusal("admin_mfa_max_age_out_of_range", bounds.adminMfaMaxAgeMin(), bounds.adminMfaMaxAgeMax(), null));
        }
        if (requested.confirmationFloor().compareTo(bounds.confirmationFloorMinimum()) < 0) {
            return new Write.Refused(new Refusal("confirmation_floor_below_minimum", null, null, bounds.confirmationFloorMinimum().wire()));
        }
        if (requested.confirmationDefault().compareTo(requested.confirmationFloor()) < 0) {
            return new Write.Refused(new Refusal("confirmation_default_below_floor", null, null, null));
        }
        if (requested.confirmationUserChoice() && !bounds.confirmationUserChoiceAllowed()) {
            return new Write.Refused(new Refusal("confirmation_user_choice_not_allowed", null, null, null));
        }
        if (requested.autoAcceptDescriptionChanges() && !bounds.autoAcceptDescriptionChangesAllowed()) {
            return new Write.Refused(new Refusal("auto_accept_not_allowed", null, null, null));
        }
        List<String> loosened = looseningFields(current, requested);
        if (!loosened.isEmpty() && !freshMfa) {
            return new Write.StepUpRequired(loosened);
        }
        List<String> changed = changedFields(current, requested);
        if (changed.isEmpty()) {
            return new Write.Unchanged(requested);
        }
        return new Write.Changed(requested, loosened, pick(current, changed), pick(requested, changed));
    }

    /**
     * What start-up writes back: the stored document brought inside the bounds of the moment, so that a value cut by a narrow bound does not
     * return when the operator widens the bounds later. Empty when nothing is outside.
     */
    public record Clamp(SecuritySettings settings, Map<String, Object> before, Map<String, Object> after) {
    }

    public static java.util.Optional<Clamp> clamp(OperatorSettings operator, SecuritySettings stored) {
        SecuritySettings clamped = view(operator, stored).settings();
        List<String> changed = changedFields(stored, clamped);
        return changed.isEmpty() ? java.util.Optional.empty() : java.util.Optional.of(new Clamp(clamped, pick(stored, changed), pick(clamped, changed)));
    }

    private static Map<String, Object> pick(SecuritySettings settings, List<String> fields) {
        Map<String, Object> picked = new LinkedHashMap<>();
        fields.forEach(field -> picked.put(field, settings.value(field)));
        return picked;
    }
}
