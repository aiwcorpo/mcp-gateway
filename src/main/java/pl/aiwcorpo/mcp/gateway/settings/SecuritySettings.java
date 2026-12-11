package pl.aiwcorpo.mcp.gateway.settings;

import java.util.Optional;
import java.util.Set;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The six security settings of an installation (C5 {@code SecuritySettings}): the document the administrator reads and writes. The levels are the
 * confirmation levels of C11 in the order a rule compares them.
 */
public record SecuritySettings(int adminMfaMaxAge, Level confirmationFloor, Level confirmationDefault, boolean confirmationUserChoice,
                               boolean requireMfaForAllApprovals, boolean autoAcceptDescriptionChanges) {

    public enum Level {
        NONE("none"), DESTRUCTIVE("destructive"), WRITES("writes");

        private final String wire;

        Level(String wire) {
            this.wire = wire;
        }

        public String wire() {
            return wire;
        }

        public static Optional<Level> parse(String text) {
            for (Level level : values()) {
                if (level.wire.equals(text)) {
                    return Optional.of(level);
                }
            }
            return Optional.empty();
        }

        public static Level max(Level a, Level b) {
            return a.compareTo(b) >= 0 ? a : b;
        }
    }

    public static final String ADMIN_MFA_MAX_AGE = "adminMfaMaxAge";
    public static final String CONFIRMATION_FLOOR = "confirmationFloor";
    public static final String CONFIRMATION_DEFAULT = "confirmationDefault";
    public static final String CONFIRMATION_USER_CHOICE = "confirmationUserChoice";
    public static final String REQUIRE_MFA_FOR_ALL_APPROVALS = "requireMfaForAllApprovals";
    public static final String AUTO_ACCEPT_DESCRIPTION_CHANGES = "autoAcceptDescriptionChanges";

    /** The order of the fields in every answer and in the audit events. */
    public static final java.util.List<String> FIELDS = java.util.List.of(ADMIN_MFA_MAX_AGE, CONFIRMATION_FLOOR, CONFIRMATION_DEFAULT,
            CONFIRMATION_USER_CHOICE, REQUIRE_MFA_FOR_ALL_APPROVALS, AUTO_ACCEPT_DESCRIPTION_CHANGES);

    private static final Set<String> FIELD_SET = Set.copyOf(FIELDS);

    /** Whether the same text of the field is the value here and there, for the audit of what changed. */
    public Object value(String field) {
        return switch (field) {
            case ADMIN_MFA_MAX_AGE -> adminMfaMaxAge;
            case CONFIRMATION_FLOOR -> confirmationFloor.wire();
            case CONFIRMATION_DEFAULT -> confirmationDefault.wire();
            case CONFIRMATION_USER_CHOICE -> confirmationUserChoice;
            case REQUIRE_MFA_FOR_ALL_APPROVALS -> requireMfaForAllApprovals;
            case AUTO_ACCEPT_DESCRIPTION_CHANGES -> autoAcceptDescriptionChanges;
            default -> throw new IllegalArgumentException(field);
        };
    }

    public ObjectNode toJson(JsonMapper json) {
        ObjectNode node = json.createObjectNode();
        node.put(ADMIN_MFA_MAX_AGE, adminMfaMaxAge);
        node.put(CONFIRMATION_FLOOR, confirmationFloor.wire());
        node.put(CONFIRMATION_DEFAULT, confirmationDefault.wire());
        node.put(CONFIRMATION_USER_CHOICE, confirmationUserChoice);
        node.put(REQUIRE_MFA_FOR_ALL_APPROVALS, requireMfaForAllApprovals);
        node.put(AUTO_ACCEPT_DESCRIPTION_CHANGES, autoAcceptDescriptionChanges);
        return node;
    }

    /** Exactly the six fields with the types of the contract and nothing else; anything else is empty (a 400 for a request, an unreadable row for the store). */
    public static Optional<SecuritySettings> parse(JsonNode node) {
        if (node == null || !node.isObject() || node.size() != FIELD_SET.size() || !FIELD_SET.containsAll(node.propertyNames())) {
            return Optional.empty();
        }
        JsonNode age = node.get(ADMIN_MFA_MAX_AGE);
        if (!age.isInt() && !age.isLong()) {
            return Optional.empty();
        }
        Optional<Level> floor = level(node.get(CONFIRMATION_FLOOR));
        Optional<Level> byDefault = level(node.get(CONFIRMATION_DEFAULT));
        if (floor.isEmpty() || byDefault.isEmpty() || !node.get(CONFIRMATION_USER_CHOICE).isBoolean()
                || !node.get(REQUIRE_MFA_FOR_ALL_APPROVALS).isBoolean() || !node.get(AUTO_ACCEPT_DESCRIPTION_CHANGES).isBoolean()) {
            return Optional.empty();
        }
        long value = age.asLong();
        if (value < Integer.MIN_VALUE || value > Integer.MAX_VALUE) {
            return Optional.empty();
        }
        return Optional.of(new SecuritySettings((int) value, floor.get(), byDefault.get(), node.get(CONFIRMATION_USER_CHOICE).asBoolean(),
                node.get(REQUIRE_MFA_FOR_ALL_APPROVALS).asBoolean(), node.get(AUTO_ACCEPT_DESCRIPTION_CHANGES).asBoolean()));
    }

    private static Optional<Level> level(JsonNode node) {
        return node.isString() ? Level.parse(node.asString()) : Optional.empty();
    }
}
