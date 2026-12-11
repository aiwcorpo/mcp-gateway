package pl.aiwcorpo.mcp.gateway.registry;

import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import pl.aiwcorpo.mcp.gateway.audit.AuditEvent;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.link.BoundSecrets;
import pl.aiwcorpo.mcp.gateway.link.ConnectorEndpoint;
import pl.aiwcorpo.mcp.gateway.link.HeaderNames;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.server.CredentialPolicy;
import pl.aiwcorpo.mcp.gateway.server.McpServer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The registry of foreign servers (C5 {@code /admin/v1/foreign-servers}): a foreign server is registered here and nowhere else. The add follows
 * {@link ForeignRegistration}; a change makes a new revision of the configuration, pushes it to the connector and pulls the manifest again, so
 * what the change does to the entries is decided by the rules of the registry for a pulled manifest. The settings of the connector are never
 * stored as a value the API shows: the value of a discovery header stays in the file of the operator.
 */
public final class ForeignServerAdmin implements ServerAdmin.ForeignHooks {

    private static final Logger log = LoggerFactory.getLogger(ForeignServerAdmin.class);

    /** The broker does not answer; nothing was changed and the caller repeats later. */
    public static final class BrokerUnavailable extends RuntimeException {
        public BrokerUnavailable(Throwable cause) {
            super("the broker does not answer", cause);
        }
    }

    /** The credential types the broker has for a system (the service variant of {@code GET /v1/systems}), or null when it does not know it. */
    public interface Broker {
        Set<String> supportedTypes(String system, String requestId);
    }

    private final RegistryStore store;
    private final RegistryService registry;
    private final ServerChecks checks;
    private final ServerAdmin servers;
    private final ForeignConnector connector;
    private final ConnectorEndpoint endpoint;
    private final AddressPolicy addresses;
    private final Supplier<List<String>> ownAddresses;
    private final String trustDigest;
    private final Broker broker;
    private final BoundSecrets secrets;
    private final ManifestValidator validator;
    private final PolicyService policies;
    private final AuditLog audit;
    private final String componentId;
    private final JsonMapper json;
    private final Clock clock;
    private final Consumer<String> dropSessions;

    /**
     * @param dropSessions told the serverId of a server whose address changed under an adoption: the sessions towards the old address are dropped
     */
    public ForeignServerAdmin(RegistryStore store, RegistryService registry, ServerChecks checks, ServerAdmin servers, ForeignConnector connector,
                              ConnectorEndpoint endpoint, AddressPolicy addresses, Supplier<List<String>> ownAddresses, String trustDigest,
                              Broker broker, BoundSecrets secrets, ManifestValidator validator, PolicyService policies, AuditLog audit,
                              String componentId, JsonMapper json, Clock clock, Consumer<String> dropSessions) {
        this.dropSessions = dropSessions;
        this.store = store;
        this.registry = registry;
        this.checks = checks;
        this.servers = servers;
        this.connector = connector;
        this.endpoint = endpoint;
        this.addresses = addresses;
        this.ownAddresses = ownAddresses;
        this.trustDigest = trustDigest;
        this.broker = broker;
        this.secrets = secrets;
        this.validator = validator;
        this.policies = policies;
        this.audit = audit;
        this.componentId = componentId;
        this.json = json;
        this.clock = clock;
    }

    public Optional<ServerAdmin.Item> get(String serverId) {
        return store.config(serverId).filter(ServerConfig::isForeign).map(config -> new ServerAdmin.Item(config, servers.etag(config)));
    }

    public ServerAdmin.Item item(ServerConfig config) {
        return new ServerAdmin.Item(config, servers.etag(config));
    }

    /** The document {@code ForeignServerView}: the settings without the value of the discovery header, the registration and what the connector last said. */
    public ObjectNode view(ServerConfig config) {
        ForeignServer foreign = config.foreign();
        ObjectNode node = json.createObjectNode();
        node.put("serverId", config.serverId());
        node.put("system", config.system());
        node.put("foreignUrl", foreign.foreignUrl());
        node.put("allowPlainHttp", foreign.allowPlainHttp());
        node.put("enabled", config.enabled());
        node.set("auth", foreign.auth().deepCopy());
        if (foreign.discovery().isObject()) {
            node.putObject("discovery").put("headerName", foreign.discovery().path("headerName").asString())
                    .put("credentialRef", foreign.discovery().path("credentialRef").asString());
        }
        for (String group : ForeignBodies.SELECTION_FIELDS) {
            node.set(group, foreign.settings().path(group).isObject() ? foreign.settings().get(group).deepCopy() : json.createObjectNode());
        }
        node.put("configId", foreign.configId());
        node.put("configRevision", foreign.configRevision());
        if (foreign.lastPushAt() == null) {
            node.putNull("lastPushAt");
        } else {
            node.put("lastPushAt", foreign.lastPushAt().truncatedTo(ChronoUnit.SECONDS).toString());
        }
        JsonNode seen = foreign.observation();
        node.set("foreign", seen == null || !seen.path("foreign").isObject() ? json.nullNode() : seen.get("foreign").deepCopy());
        node.set("catalog", seen == null || !seen.path("catalog").isObject() ? json.nullNode() : seen.get("catalog").deepCopy());
        return node;
    }

    /**
     * Adds a foreign server. A body that is not of the shape is {@code 400}; the refusals after that are {@code 422 server_rejected} (or {@code 409}) in
     * the order of the contract, and nothing stays after one: the row is removed and the configuration deleted at the connector.
     */
    public Outcome<ServerAdmin.Item> create(String requestId, JsonNode body, GatewayUser administrator) {
        Optional<ObjectNode> settings = ForeignBodies.addSettings(body, json);
        if (settings.isEmpty()) {
            return Outcome.rejected("invalid_request", null);
        }
        String system = body.get("system").asString();
        String serverId = "mcp-" + system;
        if (body.path("adoptServer").asBoolean(false)) {
            return adopt(requestId, system, settings.get(), administrator);
        }
        ForeignRegistration.Result result = registration(requestId).add(system, settings.get());
        if (result.status() == 201) {
            return stored(requestId, result, administrator, null);
        }
        return answer(requestId, serverId, result, administrator);
    }

    private ForeignRegistration registration(String requestId) {
        ForeignRegistration.Rows rows = new ForeignRegistration.Rows() {
            @Override
            public boolean exists(String serverId) {
                return store.config(serverId).isPresent();
            }

            @Override
            public boolean insert(ServerConfig row) {
                Outcome<Boolean> written = store.locked(row.serverId(), tx -> {
                    if (tx.config().isPresent()) {
                        return Outcome.of(Outcome.Status.EXISTS);
                    }
                    tx.purgeLeftovers();
                    tx.saveConfig(row, true);
                    return Outcome.ok(Boolean.TRUE);
                });
                return written.succeeded();
            }

            @Override
            public void saveObservation(ServerConfig row) {
                store.locked(row.serverId(), tx -> {
                    tx.saveState(row);
                    return null;
                });
            }

            @Override
            public void remove(String serverId) {
                store.locked(serverId, tx -> {
                    if (tx.config().isPresent()) {
                        tx.deleteAll();
                        tx.raiseRevision();
                    }
                    return null;
                });
            }

            @Override
            public boolean adopt(ServerConfig adopted) {
                Boolean taken = store.locked(adopted.serverId(), tx -> {
                    Optional<ServerConfig> current = tx.config();
                    if (current.isEmpty() || !current.get().adapter() || current.get().isForeign()) {
                        return Boolean.FALSE;
                    }
                    tx.adopt(adopted);
                    return Boolean.TRUE;
                });
                return taken;
            }

            @Override
            public void restore(ServerConfig original) {
                store.locked(original.serverId(), tx -> {
                    tx.restore(original);
                    return null;
                });
            }
        };
        ForeignRegistration.BrokerTypes types = system -> broker.supportedTypes(system, requestId);
        ForeignRegistration.ManifestCheck manifests = (manifest, row) -> {
            McpServer asManifest = new McpServer(row.serverId(), row.system(), row.internalUrl(), manifest.path("version").asString(""), true,
                    policyOf(row.credential()), Map.of(), true, null);
            List<ManifestValidator.Rejection> rejections = registry.checkPulled(manifest, asManifest, true);
            if (rejections.isEmpty()) {
                return Optional.empty();
            }
            String cause = rejections.stream().map(ManifestValidator.Rejection::reason).filter(java.util.Objects::nonNull).findFirst().orElse(null);
            return Optional.of(new ForeignRegistration.Refusal(String.join("; ", rejections.stream().map(ManifestValidator.Rejection::message).toList()),
                    cause));
        };
        return new ForeignRegistration(endpoint, addresses, ownAddresses, trustDigest, rows, types, secrets, connector, manifests, pause(), clock);
    }

    private static ForeignRegistration.Pause pause() {
        return () -> {
            try {
                Thread.sleep(1000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("interrupted while waiting for the catalog of the connector", e);
            }
        };
    }

    private static CredentialPolicy policyOf(ServerConfig.Credential credential) {
        return new CredentialPolicy(credential.required(), Set.copyOf(credential.acceptedTypes()), List.of(),
                "token-exchange".equals(credential.type()), credential.required() ? credential.type() : null);
    }

    /** The manifest is accepted: it goes into the registry with everything pending, and the row that was stored for the push stays. */
    private Outcome<ServerAdmin.Item> stored(String requestId, ForeignRegistration.Result result, GatewayUser administrator, ServerConfig original) {
        boolean adopted = original != null;
        ServerConfig config = result.config();
        String serverId = config.serverId();
        RegistryService.Stored[] written = {null};
        try {
            store.locked(serverId, tx -> {
                if (tx.config().isEmpty()) {
                    return null;
                }
                written[0] = registry.writeManifest(tx, serverId, true, true, adopted, result.manifest(), validator.credentialJson(result.manifest()));
                return null;
            });
        } catch (RuntimeException e) {
            undo(config, original);
            throw e;
        }
        if (written[0] == null) {
            return Outcome.of(Outcome.Status.NOT_FOUND);
        }
        if (adopted) {
            audit.emit(base(requestId, administrator, serverId).reason("foreign_server_adopted").outcome("ok"));
            dropSessions.accept(serverId);
        } else {
            audit.emit(base(requestId, administrator, serverId).reason("foreign_server_created").allowPlainHttp(config.foreign().allowPlainHttp())
                    .outcome("ok"));
            if (config.foreign().noneAgentsAllowed()) {
                audit.emit(base(requestId, administrator, serverId).reason("foreign_none_agents_allowed_enabled").outcome("ok"));
            }
        }
        registry.recordPulled(requestId, serverId, written[0]);
        applyHere();
        return Outcome.created(item(store.config(serverId).orElse(config)));
    }

    /** Removes the row of a server that was not stored completely; an adopted server is restored as it was instead. */
    private void undo(ServerConfig config, ServerConfig original) {
        try {
            connector.delete(config);
            store.locked(config.serverId(), tx -> {
                if (original != null) {
                    tx.restore(original);
                } else if (tx.config().isPresent()) {
                    tx.deleteAll();
                    tx.raiseRevision();
                }
                return null;
            });
        } catch (RuntimeException e) {
            log.warn("{}: the row of a refused foreign server could not be removed: {}", config.serverId(), e.getClass().getName());
        } finally {
            if (original != null) {
                // The address pointed at the connector for a moment; sessions opened then must not outlive the restored row.
                dropSessions.accept(config.serverId());
            }
        }
    }

    /** The refusal as an outcome, audited: the refusal of the connector as {@code config_rejected} with its reason, every other one with its own. */
    private Outcome<ServerAdmin.Item> answer(String requestId, String serverId, ForeignRegistration.Result result, GatewayUser administrator) {
        if (result.status() == 409) {
            return Outcome.of(Outcome.Status.EXISTS);
        }
        AuditEvent event = base(requestId, administrator, SYSTEM_ID_SHAPE.matcher(serverId).matches() ? serverId : null).reason(result.reason()).outcome("denied");
        if (result.connectorReason() != null) {
            event.connectorReason(result.connectorReason());
        }
        audit.emit(event);
        if ("config_rejected".equals(result.reason())) {
            return Outcome.configRejected(result.connectorReason());
        }
        if (result.manifestReason() != null || "manifest_invalid".equals(result.reason())) {
            return Outcome.manifestRejected(result.message() == null ? "the manifest of the foreign server is not accepted" : result.message(),
                    result.manifestReason());
        }
        return Outcome.rejected(result.reason(), null);
    }

    private static final java.util.regex.Pattern SYSTEM_ID_SHAPE = java.util.regex.Pattern.compile("^mcp-[a-z][a-z0-9]{1,30}$");

    /** Changes a foreign server: a new revision of the configuration, pushed and followed by a pull of the manifest. */
    public Outcome<ServerAdmin.Item> update(String requestId, String serverId, String ifMatch, JsonNode body, GatewayUser administrator) {
        Optional<ServerConfig> found = store.config(serverId).filter(ServerConfig::isForeign);
        if (found.isEmpty()) {
            return body == null || !body.isObject() || body.isEmpty() ? Outcome.rejected("invalid_request", null) : Outcome.of(Outcome.Status.NOT_FOUND);
        }
        ServerConfig before = found.get();
        Optional<ObjectNode> changedSettings = ForeignBodies.patchSettings(body, before.foreign().settings(), json);
        if (changedSettings.isEmpty()) {
            return Outcome.rejected("invalid_request", null);
        }
        if (ifMatch == null) {
            return Outcome.of(Outcome.Status.PRECONDITION_REQUIRED);
        }
        if (!servers.etag(before).equals(ifMatch)) {
            return Outcome.of(Outcome.Status.PRECONDITION_FAILED);
        }
        ObjectNode settings = changedSettings.get();
        Optional<String> refusal = patchRefusal(requestId, before, body, settings);
        if (refusal.isPresent()) {
            audit.emit(base(requestId, administrator, serverId).reason(refusal.get()).outcome("denied"));
            return Outcome.rejected(refusal.get(), null);
        }
        List<String> changed = new ArrayList<>();
        for (String field : ForeignServer.CHANGEABLE) {
            if (body.has(field) && !java.util.Objects.equals(before.foreign().settings().get(field), settings.get(field))) {
                changed.add(field);
            }
        }
        boolean enabled = body.has("enabled") ? body.get("enabled").asBoolean() : before.enabled();
        if (enabled != before.enabled()) {
            changed.add("enabled");
        }
        if (changed.isEmpty()) {
            return Outcome.ok(item(before));
        }
        boolean settingsChanged = changed.stream().anyMatch(field -> !"enabled".equals(field));
        ServerConfig.Credential credential = changed.contains("auth") ? ForeignRules.deriveCredential(settings.path("auth").path("mode").asString())
                : before.credential();
        long revision = settingsChanged ? ForeignServer.nextRevision(before.foreign().configRevision(), clock.millis()) : before.foreign().configRevision();
        ServerConfig after = new ServerConfig(before.serverId(), before.system(), before.internalUrl(), credential, enabled, before.adapter(),
                before.allowPlainHttp(), before.status(), before.lastCheckedAt(), before.lastError(), before.connection(), before.pendingConnection(),
                before.options(), before.foreign().withSettings(settings).withConfigRevision(revision));
        if (settingsChanged) {
            ForeignRegistration.Pushed pushed = connector.push(after);
            if (pushed.kind() == ForeignRegistration.Pushed.Kind.REJECTED) {
                audit.emit(base(requestId, administrator, serverId).reason("config_rejected").connectorReason(pushed.reason()).outcome("denied"));
                return Outcome.configRejected(pushed.reason());
            }
            if (pushed.kind() == ForeignRegistration.Pushed.Kind.UNREACHABLE) {
                audit.emit(base(requestId, administrator, serverId).reason("connector_unreachable").outcome("denied"));
                return Outcome.rejected("connector_unreachable", null);
            }
        }
        Outcome<ServerConfig> written = store.locked(serverId, tx -> {
            Optional<ServerConfig> current = tx.config();
            if (current.isEmpty()) {
                return Outcome.of(Outcome.Status.NOT_FOUND);
            }
            if (!servers.etag(current.get()).equals(ifMatch)) {
                return Outcome.of(Outcome.Status.PRECONDITION_FAILED);
            }
            tx.saveConfig(after, false);
            return Outcome.ok(after);
        });
        if (!written.succeeded()) {
            if (settingsChanged) {
                reconcileAfterLostWrite(after, written.status());
            }
            return new Outcome<>(written.status(), null, written.reason(), written.message());
        }
        audit.emit(base(requestId, administrator, serverId).reason("foreign_server_updated").changedFields(changed).outcome("ok"));
        if (ForeignRules.noneAgentsAllowedTurnedOn(before.foreign().noneAgentsAllowed(), after.foreign().noneAgentsAllowed())) {
            audit.emit(base(requestId, administrator, serverId).reason("foreign_none_agents_allowed_enabled").outcome("ok"));
        }
        applyHere();
        checks.check(requestId, serverId);
        return store.config(serverId).<Outcome<ServerAdmin.Item>>map(config -> Outcome.ok(item(config)))
                .orElseGet(() -> Outcome.of(Outcome.Status.NOT_FOUND));
    }

    /**
     * The connector took the configuration of a change that then lost the write (another change or a delete came first). It keeps the lost one
     * until it is replaced, so the stored row is pushed again with a newer revision, or the configuration is removed when the row is gone.
     */
    private void reconcileAfterLostWrite(ServerConfig pushed, Outcome.Status status) {
        try {
            if (status == Outcome.Status.NOT_FOUND) {
                connector.delete(pushed);
            } else {
                pushNewRevision(pushed.serverId());
            }
        } catch (RuntimeException e) {
            log.warn("{}: the configuration of a change that was not stored could not be replaced at the connector: {}", pushed.serverId(),
                    e.getClass().getName());
        }
    }

    /**
     * The refusals of a change in the order of the contract: a pattern of a template variable or a variable in an authority, the mode of
     * authentication (its rules, then the broker), and the discovery file. Empty when the change may be made.
     */
    private Optional<String> patchRefusal(String requestId, ServerConfig before, JsonNode body, ObjectNode settings) {
        if (body.path("resourceTemplates").has("variables")) {
            Optional<String> pattern = ForeignRules.variableOverrideViolation(templatesOf(before.serverId()), body.get("resourceTemplates").get("variables"));
            if (pattern.isPresent()) {
                return pattern;
            }
        }
        if (body.has("auth")) {
            JsonNode auth = settings.path("auth");
            Optional<String> violation = ForeignRules.authViolation(auth);
            if (violation.isPresent()) {
                return violation;
            }
            String mode = auth.path("mode").asString();
            if (!mode.equals(before.foreign().authMode()) && !"none".equals(mode)) {
                Set<String> supported = broker.supportedTypes(before.system(), requestId);
                if (supported == null || !supported.contains(mode)) {
                    return Optional.of("credential_mode_not_configured");
                }
            }
        }
        JsonNode discovery = settings.path("discovery");
        if (body.has("discovery") && discovery.isObject()) {
            String name = discovery.path("headerName").asString();
            if (!HeaderNames.allowed(name, HeaderNames.Use.DISCOVERY)) {
                return Optional.of("header_name_not_allowed");
            }
            return secrets.discoveryRefusal(discovery.path("credentialRef").asString(), before.foreign().foreignUrl(), name);
        }
        return Optional.empty();
    }

    /** The templates the foreign server lists, as the last manifest of the connector has them: {@code name} and {@code uriTemplate}. */
    private JsonNode templatesOf(String serverId) {
        ObjectNode holder = json.createObjectNode();
        var templates = holder.putArray("templates");
        store.findServer(serverId).ifPresent(stored -> stored.manifest().path("resourceTemplates").forEach(entry -> {
            JsonNode definition = entry.path("definition").isObject() ? entry.get("definition") : entry;
            templates.addObject().put("name", entry.path("name").asString(definition.path("name").asString(""))).put("uriTemplate",
                    definition.path("uriTemplate").asString(""));
        }));
        return holder.get("templates");
    }

    /**
     * Takes over an adapter server that was registered by its address: the row changes in place and its entries stay, the next manifest is the one the
     * connector builds. Entries whose definition hash is unchanged keep their approval by the rules of the registry for a pulled manifest; the
     * sessions to the old address are dropped.
     */
    private Outcome<ServerAdmin.Item> adopt(String requestId, String system, ObjectNode settings, GatewayUser administrator) {
        String serverId = "mcp-" + system;
        ServerConfig original = store.config(serverId).orElse(null);
        ForeignRegistration.Result result = registration(requestId).adopt(system, settings, original);
        if (result.status() == 201) {
            return stored(requestId, result, administrator, original);
        }
        return answer(requestId, serverId, result, administrator);
    }

    @Override
    public void beforeRefresh(String serverId) {
        pushNewRevision(serverId);
    }

    @Override
    public void afterApproval(String serverId) {
        pushNewRevision(serverId);
    }

    @Override
    public void afterDelete(ServerConfig removed) {
        try {
            connector.delete(removed);
        } catch (RuntimeException e) {
            log.warn("{}: the configuration was not removed at the connector, it expires there: {}", removed.serverId(), e.getClass().getName());
        }
    }

    /** The configuration of a foreign server as it is now, with a new revision, at the connector; what happens to the answer is up to the next look. */
    private void pushNewRevision(String serverId) {
        ServerConfig[] bumped = {null};
        store.locked(serverId, tx -> {
            Optional<ServerConfig> current = tx.config().filter(ServerConfig::isForeign);
            if (current.isPresent()) {
                ForeignServer foreign = current.get().foreign();
                bumped[0] = current.get().withForeign(foreign.withConfigRevision(ForeignServer.nextRevision(foreign.configRevision(), clock.millis())));
                tx.saveConfig(bumped[0], false);
            }
            return null;
        });
        if (bumped[0] != null) {
            connector.push(bumped[0]);
        }
    }

    private AuditEvent base(String requestId, GatewayUser administrator, String serverId) {
        return AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(administrator).server(serverId);
    }

    private void applyHere() {
        try {
            registry.reloadChanged();
            policies.reload();
        } catch (RuntimeException e) {
            log.warn("the change was stored but could not be read back: {}", e.getClass().getName());
        }
    }
}
