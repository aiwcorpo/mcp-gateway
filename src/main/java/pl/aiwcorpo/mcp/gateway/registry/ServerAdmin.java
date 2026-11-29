package pl.aiwcorpo.mcp.gateway.registry;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import pl.aiwcorpo.mcp.gateway.audit.AuditEvent;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.confirm.PendingCall;
import pl.aiwcorpo.mcp.gateway.link.BoundSecrets;
import pl.aiwcorpo.mcp.gateway.link.ConnectionOptions;
import pl.aiwcorpo.mcp.gateway.link.HeaderNames;
import pl.aiwcorpo.mcp.gateway.link.IntermediaryTokens;
import pl.aiwcorpo.mcp.gateway.link.ServerLinks;
import pl.aiwcorpo.mcp.gateway.link.WellKnown;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.net.ServerUrl;
import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.server.McpServer;
import pl.aiwcorpo.mcp.gateway.server.CredentialPolicy;
import pl.aiwcorpo.mcp.manifest.CanonicalJson;
import pl.aiwcorpo.mcp.manifest.ReservedSystemIds;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The registry of servers (C5 {@code /admin/v1/servers}): the only list of servers. A server is added by its address (CC-249): the gateway
 * checks the address, reads the certificate, pulls the manifest and derives the {@code serverId} from it; the server is created with
 * everything pending (its connection, its policies, every tool). A change is written with the counter of changes in one transaction, so
 * that every instance reads it again within a poll interval, and is applied on this instance at once. Removing a server takes everything
 * the gateway holds about it: its manifests, approvals, connection, emergency switches, policy fragment and namespace, the entries of the
 * scope mapping for the types of that namespace and the overrides aimed at it. Every change is an {@code admin_change} event.
 */
public final class ServerAdmin {

    private static final Logger log = LoggerFactory.getLogger(ServerAdmin.class);
    private static final Set<String> CREDENTIAL_TYPES = Set.of("user-oauth", "user-secret", "token-exchange", "service-account");
    private static final Pattern SYSTEM_ID = Pattern.compile("^(?!(?:gateway|offboarding|portal|broker|prometheus|platform|admin|registry|adapter|internal|ci)$)[a-z][a-z0-9]{1,30}$");
    private static final Set<String> ADD_FIELDS = Set.of("internalUrl", "allowPlainHttp", "credential", "expectedSystem", "wellKnownLocation",
            "jwtHeader", "intermediary");
    private static final Set<String> PATCH_FIELDS = Set.of("credential", "enabled", "jwtHeader", "intermediary");
    private static final Set<String> APPROVE_FIELDS = Set.of("tlsMode", "fingerprint");

    /** A server as the API shows it, with the ETag of its settings. */
    public record Item(ServerConfig config, String etag) {
    }

    private final RegistryStore store;
    private final RegistryService registry;
    private final ServerChecks checks;
    private final ManifestValidator validator;
    private final AddressPolicy addresses;
    private final PolicyService policies;
    private final AuditLog audit;
    private final String componentId;
    private final JsonMapper json;
    private final Clock clock;
    private final Duration refreshInterval;
    private final Consumer<String> onDeleted;
    private final IntermediaryTokens intermediary;
    private final Map<String, Instant> refreshed = new ConcurrentHashMap<>();
    private volatile ForeignHooks foreignHooks;

    /** What a foreign server needs besides the registry when it is refreshed, approved or removed: its configuration at the connector. */
    public interface ForeignHooks {
        /** The configuration is pushed with a new revision, so the connector builds its catalog again before the manifest is pulled. */
        void beforeRefresh(String serverId);

        /** The approved trust of the leg to the foreign server is part of the configuration; it is pushed at once. */
        void afterApproval(String serverId);

        void afterDelete(ServerConfig removed);
    }

    public void useForeign(ForeignHooks hooks) {
        this.foreignHooks = hooks;
    }

    /**
     * @param refreshInterval the shortest time between two refreshes of one server (5 s, C5); a faster one is refused with the seconds to wait
     * @param onDeleted       told the serverId after a server was removed: sessions and connections towards it are dropped
     * @param intermediary    the secret files of the operator and the tokens fetched with them: read when an intermediary is set, for its view
     */
    public ServerAdmin(RegistryStore store, RegistryService registry, ServerChecks checks, ManifestValidator validator, AddressPolicy addresses,
                       PolicyService policies, AuditLog audit, String componentId, JsonMapper json, Clock clock, Duration refreshInterval,
                       Consumer<String> onDeleted, IntermediaryTokens intermediary) {
        this.store = store;
        this.registry = registry;
        this.checks = checks;
        this.validator = validator;
        this.addresses = addresses;
        this.policies = policies;
        this.audit = audit;
        this.componentId = componentId;
        this.json = json;
        this.clock = clock;
        this.refreshInterval = refreshInterval;
        this.onDeleted = onDeleted;
        this.intermediary = intermediary;
    }

    public List<Item> list() {
        return store.configs().stream().map(this::item).toList();
    }

    public Optional<Item> get(String serverId) {
        return store.config(serverId).map(this::item);
    }

    private Item item(ServerConfig config) {
        return new Item(config, etag(config));
    }

    /** The ETag covers what an administrator edits (settings), not what the gateway sees: it does not change at every check. */
    public String etag(ServerConfig config) {
        ObjectNode settings = json.createObjectNode();
        settings.put("serverId", config.serverId());
        settings.put("system", config.system());
        settings.put("internalUrl", config.internalUrl().toString());
        settings.put("allowPlainHttp", config.allowPlainHttp());
        settings.set("credential", credentialView(config.credential()));
        settings.put("enabled", config.enabled());
        settings.put("adapter", config.adapter());
        if (config.isForeign()) {
            settings.put("kind", ServerConfig.KIND_FOREIGN);
            settings.set("foreign", config.foreign().settings());
        }
        ConnectionOptions options = config.options();
        if (options.wellKnownUnderPath()) {
            settings.put("wellKnownLocation", options.wellKnownLocation());
        }
        if (!options.jwtInAuthorization()) {
            settings.put("jwtHeader", options.jwtHeader());
        }
        if (options.hasIntermediary()) {
            settings.put("intermediaryRef", options.intermediaryRef());
        }
        return PolicyService.etagOf(CanonicalJson.canonicalize(json.writeValueAsString(settings)));
    }

    public ObjectNode view(ServerConfig config) {
        ObjectNode node = json.createObjectNode();
        node.put("serverId", config.serverId());
        node.put("system", config.system());
        node.put("internalUrl", config.internalUrl().toString());
        node.put("allowPlainHttp", config.allowPlainHttp());
        node.set("credential", credentialView(config.credential()));
        node.put("enabled", config.enabled());
        node.put("adapter", config.adapter());
        ConnectionOptions options = config.options();
        if (options.wellKnownUnderPath()) {
            node.put("wellKnownLocation", options.wellKnownLocation());
        }
        if (!options.jwtInAuthorization()) {
            node.put("jwtHeader", options.jwtHeader());
        }
        if (options.hasIntermediary()) {
            intermediaryView(node.putObject("intermediary"), config.serverId(), options.intermediaryRef());
        }
        if (config.isForeign()) {
            node.put("kind", ServerConfig.KIND_FOREIGN);
            ObjectNode foreign = node.putObject("foreign");
            foreign.put("foreignUrl", config.foreign().foreignUrl());
            foreign.put("allowPlainHttp", config.foreign().allowPlainHttp());
            foreign.put("authMode", config.foreign().authMode());
        }
        node.put("status", config.status());
        node.put("lastCheckedAt", seconds(config.lastCheckedAt()));
        node.put("lastError", config.lastError());
        ServerConfig.Connection connection = config.connection();
        if (connection == null) {
            node.putNull("connection");
        } else {
            ObjectNode shown = node.putObject("connection");
            shown.put("tlsMode", connection.tlsMode());
            certificate(shown, connection.fingerprint(), connection.subject(), connection.issuer(), connection.sans(), connection.notAfter());
            shown.put("approvedBy", connection.approvedBy());
            shown.put("approvedAt", seconds(connection.approvedAt()));
        }
        ServerConfig.PendingConnection pending = config.pendingConnection();
        if (pending == null) {
            node.putNull("pendingConnection");
        } else {
            ObjectNode shown = node.putObject("pendingConnection");
            shown.put("tlsMode", pending.tlsMode());
            certificate(shown, pending.fingerprint(), pending.subject(), pending.issuer(), pending.sans(), pending.notAfter());
            shown.put("validatesAsCa", pending.validatesAsCa());
            shown.put("reason", pending.reason());
            shown.put("detectedAt", seconds(pending.detectedAt()));
        }
        return node;
    }

    /** The option and what is read from the file of the operator for it, never the client secret; {@code lastTokenError} is this instance's last fetch. */
    private void intermediaryView(ObjectNode node, String serverId, String credentialRef) {
        node.put("credentialRef", credentialRef);
        BoundSecrets.Read read = intermediary.secrets().intermediary(credentialRef);
        if (read.found()) {
            BoundSecrets.IntermediarySecret secret = read.secret();
            node.put("tokenUrl", secret.tokenUrl());
            node.put("clientId", secret.clientId());
            if (secret.scope() != null) {
                node.put("scope", secret.scope());
            }
            if (secret.audience() != null) {
                node.put("audience", secret.audience());
            }
            if (secret.resource() != null) {
                node.put("resource", secret.resource());
            }
        }
        String lastError = intermediary.lastError(serverId);
        if (lastError != null) {
            node.put("lastTokenError", lastError);
        } else {
            node.putNull("lastTokenError");
        }
    }

    private ObjectNode credentialView(ServerConfig.Credential credential) {
        ObjectNode node = json.createObjectNode();
        node.put("required", credential.required());
        ArrayNode types = node.putArray("acceptedTypes");
        credential.acceptedTypes().forEach(types::add);
        if (credential.type() != null) {
            node.put("type", credential.type());
        }
        return node;
    }

    private static void certificate(ObjectNode node, String fingerprint, String subject, String issuer, List<String> sans, Instant notAfter) {
        node.put("fingerprint", fingerprint);
        node.put("subject", subject);
        node.put("issuer", issuer);
        ArrayNode names = node.putArray("sans");
        sans.forEach(names::add);
        node.put("notAfter", seconds(notAfter));
    }

    private static String seconds(Instant at) {
        return at == null ? null : at.truncatedTo(ChronoUnit.SECONDS).toString();
    }

    /**
     * Adds a server by its address, in the order of the contract: {@code 400} for a body or an address that is not of the shape, then
     * {@code 422 server_rejected} with the reason of the first step that fails (address, http without the flag, handshake, manifest, the
     * identity derived from it), {@code 409} for a server that exists. Nothing is stored for a refusal.
     */
    public Outcome<Item> create(String requestId, JsonNode body, GatewayUser administrator) {
        if (body == null || !body.isObject() || !allKnown(body, ADD_FIELDS) || !body.path("internalUrl").isString()
                || (body.has("allowPlainHttp") && !body.get("allowPlainHttp").isBoolean())
                || (body.has("expectedSystem") && !(body.get("expectedSystem").isString()
                        && SYSTEM_ID.matcher(body.get("expectedSystem").asString()).matches()))) {
            return Outcome.rejected("invalid_request", null);
        }
        String expectedSystem = body.has("expectedSystem") ? body.get("expectedSystem").asString() : null;
        Optional<ServerUrl> parsed = ServerUrl.parse(body.get("internalUrl").asString());
        Optional<ServerConfig.Credential> given = body.has("credential") ? credential(body.get("credential")) : Optional.empty();
        if (parsed.isEmpty() || (body.has("credential") && given.isEmpty())) {
            return Outcome.rejected("invalid_request", null);
        }
        ServerUrl url = parsed.get();
        boolean allowPlainHttp = body.path("allowPlainHttp").asBoolean(false);
        Optional<ConnectionOptions> requested = connectionOptions(body, ConnectionOptions.DEFAULT, true);
        if (requested.isEmpty()) {
            return Outcome.rejected("invalid_request", null);
        }
        ConnectionOptions options = requested.get();
        if (options.wellKnownUnderPath() && !WellKnown.pathUsable(body.get("internalUrl").asString())) {
            return refused(requestId, administrator, "internal_url_path_invalid", "wellKnownLocation path needs a path of two segments or more "
                    + "in internalUrl, without dot segments, a trailing slash, percent encoding, a query or a fragment");
        }
        Optional<String> optionsRefusal = optionsRefusal(options, url.uri(), allowPlainHttp);
        if (optionsRefusal.isPresent()) {
            return refused(requestId, administrator, optionsRefusal.get(), "the connection options of the server are not accepted");
        }
        Optional<AddressPolicy.Refusal> refusal = addresses.check(url.host());
        if (refusal.isPresent()) {
            return refused(requestId, administrator, refusal.get().address() == null ? "tls_handshake_failed" : "address_refused",
                    refusal.get().message());
        }
        if (!url.https() && !allowPlainHttp) {
            return refused(requestId, administrator, "plain_http_not_allowed", "http needs allowPlainHttp");
        }
        Instant now = clock.instant();
        ServerLinks.Target contactTarget = new ServerLinks.Target(null, url.uri(), options);
        ServerChecks.Contact contact = checks.contact(contactTarget, now);
        intermediary.forget(contactTarget.tokenKey());
        if (contact instanceof ServerChecks.Contact.Failed failed) {
            return refused(requestId, administrator, failed.reason(), failed.message());
        }
        ServerChecks.Contact.Reached reached = (ServerChecks.Contact.Reached) contact;
        JsonNode manifest = reached.manifest();
        String system = manifest.path("system").asString("");
        if (systemMismatch(expectedSystem, system)) {
            // The serverId comes from a manifest that anyone at the address can write: when the administrator named the system they
            // expect, a server that claims another one (perhaps one whose users already hold credentials) is not added.
            return refused(requestId, administrator, "system_mismatch", "the manifest claims " + shortened(system) + ", not " + expectedSystem);
        }
        if (ReservedSystemIds.isReserved(system)) {
            // Before the checks of the manifest, which refuse this system too: the administrator learns the reason that names the id.
            return refused(requestId, administrator, "system_reserved", system + " is a reserved system id: mcp-" + system
                    + " is the name of a platform component");
        }
        boolean adapter = "adapter".equals(manifest.path("source").asString(null));
        if (adapter) {
            // The audit event names the server only when the system has the shape of one: it is read from a manifest that anyone at the address writes.
            audit.emit(base(requestId, administrator, SYSTEM_ID.matcher(system).matches() ? "mcp-" + system : null).reason("manifest_invalid")
                    .outcome("denied"));
            return Outcome.manifestRejected("a manifest of an adapter is registered with createForeignServer", adapterRefusal(manifest));
        }
        ServerConfig.Credential credential = given.orElseGet(() -> derived(manifest));
        Outcome<Item> consistent = credentialConsistent(credential);
        if (!consistent.succeeded() && consistent.status() == Outcome.Status.REJECTED) {
            return refused(requestId, administrator, consistent.reason(), consistent.message());
        }
        McpServer asManifest = new McpServer("mcp-" + system, system, url.uri(), manifest.path("version").asString(""), true,
                policyOf(credential), Map.of(), adapter, null);
        List<ManifestValidator.Rejection> rejections = registry.checkPulled(manifest, asManifest, adapter);
        if (!rejections.isEmpty()) {
            String cause = rejections.stream().map(ManifestValidator.Rejection::reason).filter(java.util.Objects::nonNull).findFirst().orElse(null);
            // The system is not validated yet: it goes into the audit event only when it has the shape of one.
            audit.emit(base(requestId, administrator, SYSTEM_ID.matcher(system).matches() ? "mcp-" + system : null).reason("manifest_invalid")
                    .outcome("denied"));
            return Outcome.manifestRejected(String.join("; ", rejections.stream().map(ManifestValidator.Rejection::message).toList()), cause);
        }
        String serverId = "mcp-" + system;
        String credentialJson = validator.credentialJson(manifest);
        String namespace = manifest.path("policies").path("namespace").asString("");
        ServerConfig config = ServerConfig.added(serverId, system, url.uri(), credential, adapter, allowPlainHttp, reached.pending(), now, options);
        RegistryService.Stored[] stored = {null};
        Outcome<Item> written = store.locked(serverId, tx -> {
            if (tx.config().isPresent()) {
                return Outcome.of(Outcome.Status.EXISTS);
            }
            if (!adapter && tx.namespaceOwner(namespace).filter(owner -> !owner.equals(serverId)).isPresent()) {
                return Outcome.rejected(ManifestValidator.NAMESPACE_CONFLICT, "the namespace " + namespace + " belongs to another server");
            }
            tx.purgeLeftovers();
            tx.saveConfig(config, true);
            stored[0] = registry.writeManifest(tx, serverId, adapter, manifest, credentialJson);
            return Outcome.created(item(config));
        });
        if (written.succeeded()) {
            audit.emit(base(requestId, administrator, serverId).reason("server_created").outcome("ok"));
            registry.recordPulled(requestId, serverId, stored[0]);
            applyHere();
        } else if (written.status() == Outcome.Status.REJECTED) {
            audit.emit(base(requestId, administrator, serverId).reason(written.reason()).outcome("denied"));
        }
        return written;
    }

    /** The manifest reason of a createServer whose manifest has {@code source: adapter}: a foreign server is registered as one, not by its address. */
    static String adapterRefusal(JsonNode manifest) {
        return "adapter".equals(manifest.path("source").asString(null)) ? ManifestValidator.ADAPTER_REQUIRES_FOREIGN_REGISTRATION : null;
    }

    /** A foreign server that is refreshed has its configuration pushed first; any other server is only pulled. */
    static void notifyRefresh(ServerConfig config, ForeignHooks hooks) {
        if (config != null && config.isForeign() && hooks != null) {
            hooks.beforeRefresh(config.serverId());
        }
    }

    /** A foreign server that is removed also loses its configuration at the connector; the answer does not depend on that. */
    static void notifyDeleted(ServerConfig removed, ForeignHooks hooks) {
        if (removed.isForeign() && hooks != null) {
            hooks.afterDelete(removed);
        }
    }

    /** The administrator named a system and the manifest claims another one (vectors server-connection/add-expected-system-*). */
    static boolean systemMismatch(String expectedSystem, String manifestSystem) {
        return expectedSystem != null && !expectedSystem.equals(manifestSystem);
    }

    private static String shortened(String text) {
        return text.length() <= 40 ? text : text.substring(0, 40) + "...";
    }

    private Outcome<Item> refused(String requestId, GatewayUser administrator, String reason, String message) {
        audit.emit(AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(administrator).reason(reason).outcome("denied"));
        return Outcome.rejected(reason, message);
    }

    /** The credential settings of a server that was added without them: what its manifest says it accepts. */
    static ServerConfig.Credential derived(JsonNode manifest) {
        JsonNode credential = manifest.path("credential");
        Set<String> accepted = new LinkedHashSet<>();
        credential.path("acceptedTypes").forEach(type -> accepted.add(type.asString()));
        if (accepted.isEmpty()) {
            // A system that needs no credential accepts none and has no default type.
            return new ServerConfig.Credential(false, List.of(), null);
        }
        return new ServerConfig.Credential(credential.path("required").asBoolean(true), List.copyOf(accepted), accepted.iterator().next());
    }

    private static CredentialPolicy policyOf(ServerConfig.Credential credential) {
        return new CredentialPolicy(credential.required(), Set.copyOf(credential.acceptedTypes()), List.of(),
                "token-exchange".equals(credential.type()), credential.required() ? credential.type() : null);
    }

    /** {@code service-account} stays alone (CC-168), and the default type is one of the accepted ones. */
    private static Outcome<Item> credentialConsistent(ServerConfig.Credential credential) {
        if (credential.acceptedTypes().contains("service-account") && credential.acceptedTypes().size() > 1) {
            // context.credentialType is one default type: a mixed set would hide a service account from the rules about it (CC-168).
            return Outcome.rejected("credential_types_mixed", "acceptedTypes mixes service-account with user types");
        }
        if (credential.acceptedTypes().isEmpty()) {
            return credential.type() == null && !credential.required() ? Outcome.ok(null)
                    : Outcome.rejected("credential_type_not_accepted", "a credential without types is not required and has no type");
        }
        if (!credential.acceptedTypes().contains(credential.type())) {
            return Outcome.rejected("credential_type_not_accepted", "type must be one of acceptedTypes");
        }
        return Outcome.ok(null);
    }

    /** Only the fields in the body change; the address, the plain-http flag, {@code serverId}, {@code system} and the adapter mode never do. */
    public Outcome<Item> update(String requestId, String serverId, String ifMatch, JsonNode body, GatewayUser administrator) {
        if (body == null || !body.isObject() || body.isEmpty() || !allKnown(body, PATCH_FIELDS)) {
            return Outcome.rejected("invalid_request", null);
        }
        if (ifMatch == null) {
            return Outcome.of(Outcome.Status.PRECONDITION_REQUIRED);
        }
        List<String> changed = new ArrayList<>();
        ConnectionOptions[] optionsAfter = {null};
        Outcome<Item> written = store.locked(serverId, tx -> {
            Optional<ServerConfig> current = tx.config();
            if (current.isEmpty()) {
                return Outcome.of(Outcome.Status.NOT_FOUND);
            }
            if (!etag(current.get()).equals(ifMatch)) {
                return Outcome.of(Outcome.Status.PRECONDITION_FAILED);
            }
            ServerConfig before = current.get();
            if (ForeignRules.updateServerRefusal(before.isForeign(), body).isPresent()) {
                return Outcome.rejected("foreign_server_managed", "a foreign server changes through /admin/v1/foreign-servers; only enabled changes here");
            }
            ServerConfig.Credential credential = before.credential();
            if (body.has("credential")) {
                Optional<ServerConfig.Credential> parsed = credential(body.get("credential"));
                if (parsed.isEmpty()) {
                    return Outcome.rejected("invalid_request", null);
                }
                credential = parsed.get();
                Outcome<Item> consistent = credentialConsistent(credential);
                if (consistent.status() == Outcome.Status.REJECTED) {
                    return Outcome.rejected(consistent.reason(), consistent.message());
                }
            }
            if (body.has("enabled") && !body.get("enabled").isBoolean()) {
                return Outcome.rejected("invalid_request", null);
            }
            boolean enabled = body.has("enabled") ? body.get("enabled").asBoolean() : before.enabled();
            ConnectionOptions options = before.options();
            if (body.has("jwtHeader") || body.has("intermediary")) {
                Optional<ConnectionOptions> requested = connectionOptions(body, before.options(), false);
                if (requested.isEmpty()) {
                    return Outcome.rejected("invalid_request", null);
                }
                options = requested.get();
                Optional<String> optionsRefusal = optionsRefusal(options, before.internalUrl(), before.allowPlainHttp());
                if (optionsRefusal.isPresent()) {
                    return Outcome.rejected(optionsRefusal.get(), "the connection options of the server are not accepted");
                }
            }
            ServerConfig after = before.withSettings(credential, enabled, options);
            if (!before.options().equals(options)) {
                optionsAfter[0] = options;
            }
            if (!before.credential().equals(after.credential())) {
                changed.add("credential");
            }
            if (before.enabled() != after.enabled()) {
                changed.add("enabled");
            }
            tx.saveConfig(after, false);
            return Outcome.ok(item(after));
        });
        if (written.succeeded()) {
            if (!changed.isEmpty() || optionsAfter[0] == null) {
                audit.emit(base(requestId, administrator, serverId).reason("server_updated").changedFields(changed).outcome("ok"));
            }
            if (optionsAfter[0] != null) {
                // changedFields is a closed list of credential and enabled: a change of the options has an event of its own, with no values.
                audit.emit(base(requestId, administrator, serverId).reason("server_connection_options_updated")
                        .connectionOptions(!optionsAfter[0].jwtInAuthorization(), optionsAfter[0].intermediaryRef()).outcome("ok"));
                intermediary.forget(serverId);
            }
            applyHere();
        } else if (written.status() == Outcome.Status.REJECTED && !"invalid_request".equals(written.reason())) {
            audit.emit(base(requestId, administrator, serverId).reason(written.reason()).outcome("denied"));
        }
        return written;
    }

    /**
     * Approves the pending connection (C5 approveServerConnection): the body repeats the mode and the fingerprint the administrator saw.
     * Approves no policy and no tool. The gateway then connects under the approved trust, which sets the status.
     */
    public Outcome<Item> approveConnection(String requestId, String serverId, JsonNode body, GatewayUser administrator) {
        if (body == null || !body.isObject() || !allKnown(body, APPROVE_FIELDS) || !body.path("tlsMode").isString()
                || !(body.path("fingerprint").isString() || body.path("fingerprint").isNull())
                || !body.has("fingerprint") || !Set.of("ca", "pinned", "plain").contains(body.get("tlsMode").asString())) {
            return Outcome.rejected("invalid_request", null);
        }
        String tlsMode = body.get("tlsMode").asString();
        String fingerprint = body.get("fingerprint").isNull() ? null : body.get("fingerprint").asString();
        if (fingerprint != null && !Pattern.matches("^sha256:[0-9a-f]{64}$", fingerprint)) {
            return Outcome.rejected("invalid_request", null);
        }
        Instant now = clock.instant();
        ServerConfig.Connection[] replaced = {null};
        Outcome<ServerConfig> decided = store.locked(serverId, tx -> {
            Optional<ServerConfig> current = tx.config();
            if (current.isEmpty()) {
                return Outcome.of(Outcome.Status.NOT_FOUND);
            }
            ServerConfig before = current.get();
            // For a foreign server the connection is the leg from the connector to the foreign server, so its address and flag decide.
            boolean https = before.isForeign() ? before.foreign().foreignUrl().regionMatches(true, 0, "https://", 0, 8) : "https".equals(before.internalUrl().getScheme());
            boolean allowPlain = before.isForeign() ? before.foreign().allowPlainHttp() : before.allowPlainHttp();
            ConnectionRules.Approval verdict = ConnectionRules.approve(before.pendingConnection(), tlsMode, fingerprint, https, allowPlain);
            if (verdict instanceof ConnectionRules.Approval.Refused refused) {
                return refused.status() == 409 ? Outcome.conflict(refused.error()) : Outcome.rejected(refused.reason(), "the connection cannot be approved as " + tlsMode);
            }
            ServerConfig.PendingConnection pending = before.pendingConnection();
            ServerConfig.Connection connection = new ServerConfig.Connection(tlsMode, fingerprint, pending.subject(), pending.issuer(),
                    pending.sans(), pending.notAfter(), administrator.sub(), now.truncatedTo(ChronoUnit.MILLIS));
            ServerConfig after = before.withState(before.status(), before.lastCheckedAt(), before.lastError(), connection, null);
            tx.saveState(after);
            replaced[0] = before.connection();
            return Outcome.ok(after);
        });
        if (!decided.succeeded()) {
            if (decided.status() == Outcome.Status.REJECTED || decided.status() == Outcome.Status.CONFLICT) {
                audit.emit(base(requestId, administrator, serverId).reason(decided.reason()).outcome("denied"));
            }
            return new Outcome<>(decided.status(), null, decided.reason(), decided.message());
        }
        audit.emit(base(requestId, administrator, serverId).reason("server_connection_approved").tlsMode(tlsMode).fingerprint(fingerprint)
                .outcome("ok"));
        if (replaced[0] != null && !java.util.Objects.equals(replaced[0].fingerprint(), fingerprint)) {
            checks.forgetClient(replaced[0]);
        }
        applyHere();
        if (foreignHooks != null && store.config(serverId).map(ServerConfig::isForeign).orElse(false)) {
            foreignHooks.afterApproval(serverId);
        }
        Optional<ServerConfig> after = checks.check(requestId, serverId);
        return after.<Outcome<Item>>map(config -> Outcome.ok(item(config))).orElseGet(() -> Outcome.of(Outcome.Status.NOT_FOUND));
    }

    /**
     * Probes the server and pulls its manifest now (C5 refreshServer): what the gateway does at add time and in its loop. A failure of the
     * connection is no error here, it is the status and the error of the server in the answer. At most one per server per
     * {@code refreshInterval}.
     */
    public Outcome<Item> refresh(String requestId, String serverId) {
        if (store.config(serverId).isEmpty()) {
            return Outcome.of(Outcome.Status.NOT_FOUND);
        }
        Instant now = clock.instant();
        Instant[] previous = {null};
        refreshed.compute(serverId, (id, last) -> {
            previous[0] = last;
            return last != null && Duration.between(last, now).compareTo(refreshInterval) < 0 ? last : now;
        });
        if (previous[0] != null && Duration.between(previous[0], now).compareTo(refreshInterval) < 0) {
            long wait = Math.max(1, refreshInterval.minus(Duration.between(previous[0], now)).plusMillis(999).toSeconds());
            return new Outcome<>(Outcome.Status.TOO_MANY_REQUESTS, null, "refresh_too_frequent", Long.toString(wait));
        }
        notifyRefresh(store.config(serverId).orElse(null), foreignHooks);
        Optional<ServerConfig> after = checks.check(requestId, serverId);
        return after.<Outcome<Item>>map(config -> Outcome.ok(item(config))).orElseGet(() -> Outcome.of(Outcome.Status.NOT_FOUND));
    }

    /**
     * The connection options a request asks for, on top of {@code base}: empty when a field is not of the shape (400). {@code wellKnownLocation}
     * is only in an add request, the PATCH object is closed to it. {@code intermediary: null} removes the option, in a PATCH only.
     */
    private static Optional<ConnectionOptions> connectionOptions(JsonNode body, ConnectionOptions base, boolean add) {
        String location = base.wellKnownLocation();
        String header = base.jwtHeader();
        String reference = base.intermediaryRef();
        if (body.has("wellKnownLocation")) {
            JsonNode value = body.get("wellKnownLocation");
            if (!add || !value.isString() || !Set.of(ConnectionOptions.ORIGIN, ConnectionOptions.PATH).contains(value.asString())) {
                return Optional.empty();
            }
            location = value.asString();
        }
        if (body.has("jwtHeader")) {
            if (!body.get("jwtHeader").isString()) {
                return Optional.empty();
            }
            header = body.get("jwtHeader").asString();
            if (ConnectionOptions.AUTHORIZATION.equalsIgnoreCase(header)) {
                header = ConnectionOptions.AUTHORIZATION;
            }
        }
        if (body.has("intermediary")) {
            JsonNode value = body.get("intermediary");
            if (value.isNull() && !add) {
                reference = null;
            } else if (value.isObject() && value.size() == 1 && value.path("credentialRef").isString()
                    && BoundSecrets.REFERENCE.matcher(value.get("credentialRef").asString()).matches()) {
                reference = value.get("credentialRef").asString();
            } else {
                return Optional.empty();
            }
        }
        return Optional.of(new ConnectionOptions(location, header, reference));
    }

    /**
     * The reason of {@code 422 server_rejected} for options that cannot be used: the name of the header (the shared list of reserved names), then
     * the file of the intermediary (missing, invalid, plain http, origin not listed, JWT in Authorization). Empty when they can.
     */
    private Optional<String> optionsRefusal(ConnectionOptions options, java.net.URI internalUrl, boolean allowPlainHttp) {
        if (!HeaderNames.allowed(options.jwtHeader(), HeaderNames.Use.JWT_HEADER)) {
            return Optional.of(HeaderNames.reason(HeaderNames.Use.JWT_HEADER));
        }
        if (options.hasIntermediary()) {
            return intermediary.secrets().refusal(options.intermediaryRef(), internalUrl, allowPlainHttp, options.jwtHeader());
        }
        return Optional.empty();
    }

    private static boolean allKnown(JsonNode body, Set<String> fields) {
        return body.propertyNames().stream().allMatch(fields::contains);
    }

    private static Optional<ServerConfig.Credential> credential(JsonNode node) {
        if (!node.isObject() || node.size() != 3 || !node.path("required").isBoolean() || !node.path("acceptedTypes").isArray()
                || !node.path("type").isString() || node.get("acceptedTypes").isEmpty()) {
            return Optional.empty();
        }
        Set<String> accepted = new LinkedHashSet<>();
        for (JsonNode type : node.get("acceptedTypes")) {
            if (!type.isString() || !CREDENTIAL_TYPES.contains(type.asString()) || !accepted.add(type.asString())) {
                return Optional.empty();
            }
        }
        if (!CREDENTIAL_TYPES.contains(node.get("type").asString())) {
            return Optional.empty();
        }
        return Optional.of(new ServerConfig.Credential(node.get("required").asBoolean(), List.copyOf(accepted), node.get("type").asString()));
    }

    /**
     * Removes the server and everything of it: its tools leave {@code tools/list} (listChanged to the clients), the gateway no longer pulls
     * from it or pushes policy data to it, its namespace is free, the entries of the scope mapping for the types of that namespace and the
     * overrides aimed at it are removed and audited one by one.
     */
    public Outcome<Void> delete(String requestId, String serverId, GatewayUser administrator) {
        List<MappingCleanup.Removed> removedScopes = new ArrayList<>();
        List<pl.aiwcorpo.mcp.gateway.policy.PolicyOverride> removedOverrides = new ArrayList<>();
        List<RegisteredTool> removedTools = new ArrayList<>();
        List<String> removedSwitches = new ArrayList<>();
        List<RegisteredEntry> removedEntries = new ArrayList<>();
        List<String[]> removedNamedSwitches = new ArrayList<>();
        List<String> removedNamespaces = new ArrayList<>();
        boolean[] hadPolicies = {false};
        ServerConfig.Connection[] gone = {null};
        ServerConfig[] removedConfig = {null};
        Outcome<Void> result = store.locked(serverId, tx -> {
            if (tx.config().isEmpty()) {
                return Outcome.of(Outcome.Status.NOT_FOUND);
            }
            removedConfig[0] = tx.config().get();
            gone[0] = tx.config().get().connection();
            var state = tx.lockPolicyState();
            removedNamespaces.addAll(tx.namespaces());
            MappingCleanup.Result cleaned = MappingCleanup.strip(json, state.scopeMapping(), new TreeSet<>(removedNamespaces));
            removedScopes.addAll(cleaned.removed());
            if (!removedScopes.isEmpty()) {
                tx.saveScopeMapping(cleaned.mapping());
            }
            removedTools.addAll(tx.tools().values());
            removedSwitches.addAll(tx.killSwitchTools());
            removedEntries.addAll(tx.entries().values().stream().flatMap(entries -> entries.values().stream()).toList());
            removedNamedSwitches.addAll(tx.primitiveSwitches());
            hadPolicies[0] = tx.policies().approved() || tx.policies().pending();
            removedOverrides.addAll(tx.overridesOf());
            tx.deleteOverridesOf();
            tx.deleteAll();
            tx.raiseRevision();
            return Outcome.noContent();
        });
        if (result.succeeded()) {
            if (gone[0] != null) {
                checks.forgetClient(gone[0]);
            }
            audit.emit(base(requestId, administrator, serverId).reason("server_deleted").outcome("ok"));
            intermediary.forget(serverId);
            notifyDeleted(removedConfig[0], foreignHooks);
            removedScopes.forEach(removed -> audit.emit(base(requestId, administrator, serverId).reason("scope_mapping_entry_removed")
                    .outcome("ok").group(removed.group()).resource(new PendingCall.Resource(removed.type(), removed.local(), null))));
            removedOverrides.forEach(override -> audit.emit(base(requestId, administrator, serverId).reason("override_removed")
                    .override(override.id(), override.target(), override.text(), null).outcome("ok")));
            removedTools.forEach(tool -> audit.emit(base(requestId, administrator, serverId).reason("tool_removed").tool(tool.name())
                    .definitionHash(tool.approved() != null ? tool.approved().hash() : tool.pending().hash()).outcome("ok")));
            removedEntries.forEach(entry -> audit.emit(entryEvent(base(requestId, administrator, serverId), entry.kind(), entry.name())
                    .reason(entry.kind() == PrimitiveKind.PROMPT ? "prompt_removed" : "resource_removed")
                    .definitionHash(entry.approved() != null ? entry.approved().hash() : entry.pending().hash()).outcome("ok")));
            removedSwitches.forEach(tool -> audit.emit(base(requestId, administrator, serverId).reason("kill_switch_cleared")
                    .tool(tool.isEmpty() ? null : tool).outcome("ok")));
            removedNamedSwitches.forEach(named -> audit.emit(entryEvent(base(requestId, administrator, serverId),
                    "prompt".equals(named[0]) ? PrimitiveKind.PROMPT : PrimitiveKind.RESOURCE, named[1]).reason("kill_switch_cleared").outcome("ok")));
            if (hadPolicies[0]) {
                audit.emit(base(requestId, administrator, serverId).reason("policies_removed").outcome("ok"));
            }
            removedNamespaces.forEach(namespace -> audit.emit(base(requestId, administrator, serverId).reason("namespace_released")
                    .outcome("ok")));
            log.info("{} removed: {} scope mapping entries and {} overrides went with it", serverId, removedScopes.size(),
                    removedOverrides.size());
            refreshed.remove(serverId);
            onDeleted.accept(serverId);
            applyHere();
        }
        return result;
    }

    private static AuditEvent entryEvent(AuditEvent event, PrimitiveKind kind, String name) {
        return kind == PrimitiveKind.PROMPT ? event.prompt(name) : event.resourceTemplate(name);
    }

    private AuditEvent base(String requestId, GatewayUser administrator, String serverId) {
        return AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(administrator).server(serverId);
    }

    /** The change is in force on this instance at once; the others read it when the counter moves. */
    private void applyHere() {
        try {
            registry.reloadChanged();
            policies.reload();
        } catch (RuntimeException e) {
            log.warn("the change was stored but could not be read back: {}", e.getClass().getName());
        }
    }
}
