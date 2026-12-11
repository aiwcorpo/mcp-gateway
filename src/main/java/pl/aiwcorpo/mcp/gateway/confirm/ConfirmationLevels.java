package pl.aiwcorpo.mcp.gateway.confirm;

import java.util.Optional;
import java.util.function.BiPredicate;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;

import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings.Level;

/**
 * The rule that decides whether one call needs a code of C11: the confirmation policy of the security settings in force, the stored choice of
 * the user (table {@code confirmation_levels}) and the always-confirm mark of the tool. A choice that cannot be read is taken as
 * {@code writes} and marks that cannot be read mark every tool: an unreadable store asks for more codes, never fewer (fail closed).
 */
public class ConfirmationLevels {

    private static final Logger log = LoggerFactory.getLogger(ConfirmationLevels.class);

    /** What a {@code READ_ONLY} tool gets: never a code, so neither the settings, the choice nor the mark is read for it. */
    private static final ConfirmationPolicy.Requirement READ_ONLY = new ConfirmationPolicy.Requirement(false, null, null, null);

    /** Whether one tool of one server needs a code for the user the rule was made for. */
    @FunctionalInterface
    public interface Rule {
        ConfirmationPolicy.Requirement of(String serverId, String tool, String risk);
    }

    private final Supplier<ConfirmationPolicy> policy;
    private final Supplier<JdbcClient> jdbc;
    private final BiPredicate<String, String> marked;

    /**
     * @param policy the policy in force, asked again for every rule: a change of the settings is in force on the next request
     * @param jdbc   asked at the first read, so that the rule exists before the database does (the start-up checks come first)
     * @param marked {@link AlwaysConfirmMarks#isMarked}, true when the marks cannot be read
     */
    public ConfirmationLevels(Supplier<ConfirmationPolicy> policy, Supplier<JdbcClient> jdbc, BiPredicate<String, String> marked) {
        this.policy = policy;
        this.jdbc = jdbc;
        this.marked = marked;
    }

    /** The policy of 8.x without a store or marks: what a gateway that was built without the security settings does. */
    public static ConfirmationLevels writesOnly() {
        return new ConfirmationLevels(() -> ConfirmationPolicy.WRITES_ONLY, () -> null, (serverId, tool) -> false);
    }

    public ConfirmationPolicy policy() {
        return policy.get();
    }

    /**
     * The stored choice of the user, or empty. It is read whatever {@code userChoice} says: with the choice switched off a choice above the
     * default still counts. Throws when the store does not answer.
     */
    public Optional<Level> stored(String sub) {
        if (jdbc.get() == null) {
            return Optional.empty();
        }
        return jdbc.get().sql("SELECT level FROM confirmation_levels WHERE sub = ?").param(sub).query(String.class).optional()
                .flatMap(Level::parse);
    }

    /** Whether a call of the user to this tool needs a code. */
    public ConfirmationPolicy.Requirement requirement(GatewayUser user, String serverId, String tool, String risk) {
        return forUser(user).of(serverId, tool, risk);
    }

    /**
     * The rule for one user, the settings and the stored choice read at most once (a list of tools asks it for every tool, from several threads at once). A choice that
     * cannot be read makes every UPDATE and DESTRUCTIVE call need a code. An agent keeps the rule of 8.x whatever the settings say: it has
     * no authenticator, so an UPDATE its {@code maxRisk} allows still ends in {@code principal_not_eligible}, and a level below writes would
     * otherwise let it write without anyone confirming (the level never opens anything for agents).
     */
    public Rule forUser(GatewayUser user) {
        if (user.isAgent()) {
            return (serverId, tool, risk) -> "READ_ONLY".equals(risk) ? READ_ONLY
                    : ConfirmationPolicy.WRITES_ONLY.requirement(null, risk, marked.test(serverId, tool));
        }
        ConfirmationPolicy[] now = {null};
        Level[] chosen = {null};
        boolean[] failed = {false};
        return (serverId, tool, risk) -> {
            if ("READ_ONLY".equals(risk)) {
                return READ_ONLY;
            }
            // tools/list reads the servers on several threads with one rule.
            synchronized (now) {
                if (now[0] == null) {
                    now[0] = policy.get();
                    if (now[0].choiceCanCount()) {
                        try {
                            chosen[0] = stored(user.sub()).orElse(null);
                        } catch (DataAccessException e) {
                            failed[0] = true;
                            log.warn("the confirmation level of a user could not be read, a code is asked for: {}", e.getClass().getName());
                        }
                    }
                }
            }
            boolean mark = marked.test(serverId, tool);
            return failed[0] ? ConfirmationPolicy.WRITES_ONLY.requirement(null, risk, mark) : now[0].requirement(chosen[0], risk, mark);
        };
    }

    /** Stores the choice, or removes it for null. */
    public void store(String sub, Level level) {
        if (level == null) {
            forget(sub);
            return;
        }
        jdbc.get().sql("INSERT INTO confirmation_levels (sub, level, updated_at) VALUES (?, ?, now()) "
                + "ON CONFLICT (sub) DO UPDATE SET level = EXCLUDED.level, updated_at = EXCLUDED.updated_at")
                .params(sub, level.wire()).update();
    }

    /** Removes the stored choice; nothing to remove is no failure. */
    public void forget(String sub) {
        if (jdbc.get() != null) {
            jdbc.get().sql("DELETE FROM confirmation_levels WHERE sub = ?").param(sub).update();
        }
    }
}
