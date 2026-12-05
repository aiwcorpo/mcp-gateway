package pl.aiwcorpo.mcp.gateway.settings;

import java.util.Optional;
import java.util.function.Predicate;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;

import pl.aiwcorpo.mcp.gateway.audit.AuditEvent;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.jwt.UuidV7;
import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import tools.jackson.databind.json.JsonMapper;

/**
 * The security settings of the installation (C5): the stored document inside the bounds of the operator. Every read goes to the database, so a
 * change made through one gateway instance is in force on the next request of every other one.
 */
public class SecuritySettingsService {

    private static final Logger log = LoggerFactory.getLogger(SecuritySettingsService.class);

    /**
     * What the rest of the gateway asks for. When the document cannot be read the answer is the strictest one: the shortest window, the highest
     * levels, every approval needing a fresh MFA and no automatic acceptance; the freshness check is never switched off by a failed read.
     */
    public record Effective(SecuritySettings settings, boolean adminMfaOff) {

        /** The values of an installation that sets nothing: a window of 300 s, nothing else asked for. */
        public static Effective defaults() {
            return new Effective(new SecuritySettings(SecuritySettingsRules.MFA_MAX_AGE_MIN, SecuritySettings.Level.WRITES,
                    SecuritySettings.Level.WRITES, false, false, false), false);
        }

        static Effective failClosed() {
            return new Effective(new SecuritySettings(SecuritySettingsRules.MFA_MAX_AGE_MIN, SecuritySettings.Level.WRITES,
                    SecuritySettings.Level.WRITES, false, true, false), false);
        }

        /** Automatic acceptance of a description change is on, and not suspended by {@code requireMfaForAllApprovals}. */
        public boolean autoAcceptsDescriptionChanges() {
            return settings.autoAcceptDescriptionChanges() && !settings.requireMfaForAllApprovals();
        }
    }

    /** The document a reader sees and the ETag of what is stored (or of the initial values before the first write). */
    public record Document(SecuritySettingsRules.View view, String etag) {
    }

    public sealed interface PutResult {
        record Done(Document document) implements PutResult {
        }

        record PreconditionRequired() implements PutResult {
        }

        record PreconditionFailed() implements PutResult {
        }

        record Refused(SecuritySettingsRules.Refusal refusal) implements PutResult {
        }

        record StepUpRequired() implements PutResult {
        }
    }

    private final SecuritySettingsStore store;
    private final OperatorSettings operator;
    private final JsonMapper json;
    private final AuditLog audit;
    private final String componentId;

    public SecuritySettingsService(SecuritySettingsStore store, OperatorSettings operator, JsonMapper json, AuditLog audit, String componentId) {
        this.store = store;
        this.operator = operator;
        this.json = json;
        this.audit = audit;
        this.componentId = componentId;
    }

    public OperatorSettings operator() {
        return operator;
    }

    /** Reads the document; a failure of the database is a {@link DataAccessException}. */
    public Document read() {
        SecuritySettings stored = store.read().orElse(null);
        return document(stored);
    }

    private Document document(SecuritySettings stored) {
        SecuritySettings raw = stored != null ? stored : operator.initial();
        return new Document(SecuritySettingsRules.view(operator, stored), etag(raw));
    }

    /** The settings in force; never throws. */
    public Effective effective() {
        try {
            SecuritySettingsRules.View view = SecuritySettingsRules.view(operator, store.read().orElse(null));
            return new Effective(view.settings(), view.adminMfaOff());
        } catch (DataAccessException | IllegalStateException e) {
            log.error("the security settings cannot be read, the strictest values apply: {}", e.getClass().getName());
            return Effective.failClosed();
        }
    }

    /**
     * Replaces the document. The order is that of the contract: the precondition, the bounds, the step-up, the write.
     *
     * @param ifMatch the header, null when missing; its form was checked by the caller
     * @param fresh   judges the token of the caller as a fresh MFA with the window in force before the write
     */
    public PutResult put(String requestId, String ifMatch, SecuritySettings requested, Predicate<SecuritySettingsRules.View> fresh, GatewayUser actor) {
        if (ifMatch == null) {
            return new PutResult.PreconditionRequired();
        }
        SecuritySettings stored = store.read().orElse(null);
        Document current = document(stored);
        if (!current.etag().equals(ifMatch)) {
            return new PutResult.PreconditionFailed();
        }
        SecuritySettingsRules.Write decision = SecuritySettingsRules.write(operator, stored, requested, false);
        if (decision instanceof SecuritySettingsRules.Write.StepUpRequired) {
            decision = SecuritySettingsRules.write(operator, stored, requested, fresh.test(current.view()));
        }
        switch (decision) {
            case SecuritySettingsRules.Write.Refused refused -> {
                return new PutResult.Refused(refused.refusal());
            }
            case SecuritySettingsRules.Write.StepUpRequired stepUp -> {
                return new PutResult.StepUpRequired();
            }
            case SecuritySettingsRules.Write.Unchanged unchanged -> {
                return new PutResult.Done(current);
            }
            case SecuritySettingsRules.Write.Changed changed -> {
                boolean written = stored == null ? store.insert(changed.settings(), actor.sub()) : store.replace(stored, changed.settings(), actor.sub());
                if (!written) {
                    return new PutResult.PreconditionFailed();
                }
                audit.emit(AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(actor).reason("security_settings_changed")
                        .settings(changed.before(), changed.after()).outcome("ok"));
                return new PutResult.Done(document(changed.settings()));
            }
        }
    }

    /**
     * At start: a stored value outside the bounds of the moment is written back as the nearest value inside, so that it does not return when the
     * operator widens the bounds. The write is conditional on the document that was read, so of several instances that start together only one
     * writes and audits it ({@code security_settings_clamped}, no actor). Nothing outside the bounds means no write and no event.
     *
     * @return whether this call wrote
     */
    public boolean clampStoredSettings() {
        SecuritySettings stored = store.read().orElse(null);
        if (stored == null) {
            return false;
        }
        Optional<SecuritySettingsRules.Clamp> clamp = SecuritySettingsRules.clamp(operator, stored);
        if (clamp.isEmpty() || !store.replace(stored, clamp.get().settings(), null)) {
            return false;
        }
        audit.emit(AuditEvent.of("admin_change", UuidV7.next(), componentId).reason("security_settings_clamped")
                .settings(clamp.get().before(), clamp.get().after()).outcome("ok"));
        return true;
    }

    private String etag(SecuritySettings settings) {
        return PolicyService.etagOf(json.writeValueAsString(settings.toJson(json)));
    }
}
