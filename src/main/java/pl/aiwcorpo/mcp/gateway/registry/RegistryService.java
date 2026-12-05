package pl.aiwcorpo.mcp.gateway.registry;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;

import pl.aiwcorpo.mcp.gateway.audit.AuditEvent;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.cedar.entities.ScopeMapping;
import pl.aiwcorpo.mcp.gateway.jwt.UuidV7;
import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.registry.DefinitionGuard.Verdict;
import pl.aiwcorpo.mcp.gateway.registry.ManifestValidator.Rejection;
import pl.aiwcorpo.mcp.gateway.registry.RegistryStore.StoredPolicies;
import pl.aiwcorpo.mcp.gateway.server.McpServer;
import pl.aiwcorpo.mcp.gateway.server.Risk;
import pl.aiwcorpo.mcp.gateway.server.ServerRegistry;
import pl.aiwcorpo.mcp.gateway.server.ToolDefinition;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettingsService;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The definitions of the servers' tools and the policies of the servers (C5/C6, CC-097, CC-133, CC-162, CC-249). The gateway pulls the
 * manifest of a server itself ({@link #applyPulled}): nothing it brings is approved, whatever the risk. A tool whose hash is the approved
 * one stays, a new or changed tool, a {@code READ_ONLY} one included, waits for an administrator ({@link #approve}), removed tools are
 * removed. The policy fragment and the resource type declarations of the manifest (their {@code policiesHash}) are approved at the level of
 * the server ({@link #approvePolicies}); until they are, and until the connection is, the tools of the server are blocked. A definition
 * that a running server presents and that is not the approved one blocks the tool and, unless a pending entry of a pull is already there,
 * leaves a pending entry with source {@code server} for the administrator to look at ({@link #observe}); the same holds for the policies
 * ({@link #observePolicies}).
 */
public final class RegistryService {

    private static final Logger log = LoggerFactory.getLogger(RegistryService.class);
    private static final Pattern SEMVER = Pattern.compile(
            "^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?$");

    public sealed interface Result {
        record Accepted(RegisteredServer server) implements Result {
        }

        record Rejected(List<Rejection> rejections) implements Result {
            /** The reason of the response: the first refusal that has one, else none. */
            public String reason() {
                return rejections.stream().map(Rejection::reason).filter(java.util.Objects::nonNull).findFirst().orElse(null);
            }

            public String message() {
                return String.join("; ", rejections.stream().map(Rejection::message).toList());
            }
        }

        record UnknownServer() implements Result {
        }
    }

    public sealed interface Approval {
        /** {@code loweredTo}: the new risk (ordinal) when an administrator accepted a lowering, else -1. */
        record Approved(int loweredTo) implements Approval {
        }

        record NotFound() implements Approval {
        }

        record HashMismatch() implements Approval {
        }

        record RiskLowered(String message) implements Approval {
        }

        /**
         * The classification of an entry of an adapter is missing, given for another entry, or does not fit (CC-193, CC-207); or the definition
         * holds a character CC-121 forbids (no reason).
         */
        record Rejected(String reason, String message) implements Approval {
        }
    }

    /** The risk and the action an administrator gives to a tool of an adapter when approving it (CC-193). */
    public record Classification(String risk, String action) {
        private static final Map<String, List<String>> FITS = Map.of("READ_ONLY", List.of("read"), "UPDATE", List.of("update", "admin"),
                "DESTRUCTIVE", List.of("delete", "admin"));

        /** read is for READ_ONLY only, update for UPDATE, delete for DESTRUCTIVE, admin for UPDATE or DESTRUCTIVE (CC-207). */
        public boolean consistent() {
            return risk != null && action != null && FITS.getOrDefault(risk, List.of()).contains(action);
        }
    }

    /** What approving the policies of a server did: the entries of the scope mapping that evaluation now ignores because of it. */
    public sealed interface PoliciesApproval {
        record Approved(List<ScopeMapping.Ignored> ignoredMappingEntries, List<String> invalidOverrides) implements PoliciesApproval {
        }

        record NotFound() implements PoliciesApproval {
        }

        record HashMismatch() implements PoliciesApproval {
        }

        record Rejected(String reason, String message) implements PoliciesApproval {
        }
    }

    /** The policies a running server presents, against the approved ones. {@code UNKNOWN}: no proof either way (not reachable, nothing approved). */
    public enum PoliciesVerdict {
        INTACT, CHANGED, UNKNOWN,
        /** The manifest could not be read or verified for too many checks or too long: the tools are blocked until a check finds it intact. */
        UNVERIFIED
    }

    /**
     * A definition the gateway approved by itself because only its title and description changed; {@code kind} is null for a tool. The hashes are
     * the approved one and the new one, for the audit event.
     */
    record AutoApproval(PrimitiveKind kind, String name, String hashBefore, String hashAfter) {
    }

    /** The approved and the pending entry of a tool for the diff of the portal. */
    public record PendingView(RegisteredTool.Approved approved, RegisteredTool.Pending pending) {
    }

    /** What storing a pulled manifest did, for the events that follow it. */
    record Stored(RegistryPlanner.Plan plan, RegistryPlanner.EntryPlan entries, PolicyPlan policies, boolean hadApprovedPolicies,
                  String namespaceConflict, List<AutoApproval> autoApproved) {
        Stored(RegistryPlanner.Plan plan, RegistryPlanner.EntryPlan entries, PolicyPlan policies, boolean hadApprovedPolicies, String namespaceConflict) {
            this(plan, entries, policies, hadApprovedPolicies, namespaceConflict, List.of());
        }

        boolean conflict() {
            return namespaceConflict != null;
        }
    }

    private final ServerRegistry servers;
    private final RegistryStore store;
    private final ManifestValidator validator;
    private final ManifestFetcher fetcher;
    private final DefinitionGuard guard;
    private final DefinitionCheck definitionCheck;
    private final AuditLog audit;
    private final String componentId;
    private final JsonMapper json;
    private final PolicyService policies;
    private final Map<String, RegisteredServer> held = new ConcurrentHashMap<>();
    private volatile List<ServerConfig> lastConfigs = List.of();
    private volatile Runnable onChange = () -> { };
    private final int unverifiedAfterChecks;
    private final java.time.Duration unverifiedAfter;
    private final java.time.Clock clock;
    private final Map<String, PolicyCheck> checks = new ConcurrentHashMap<>();
    private volatile java.util.function.Supplier<SecuritySettingsService.Effective> settings = () -> null;

    /** What the checks of the live policies of a server have found: when one last verified them, and how many failed since. */
    private static final class PolicyCheck {
        java.time.Instant verifiedAt;
        int failures;
        boolean blocked;
    }

    public RegistryService(ServerRegistry servers, RegistryStore store, ManifestValidator validator, ManifestFetcher fetcher,
                           DefinitionGuard guard, DefinitionCheck definitionCheck, AuditLog audit, String componentId,
                           JsonMapper json, PolicyService policies) {
        this(servers, store, validator, fetcher, guard, definitionCheck, audit, componentId, json, policies, 3, java.time.Duration.ofMinutes(5),
                java.time.Clock.systemUTC());
    }

    /**
     * @param unverifiedAfterChecks consecutive checks in which the manifest of a running server could not be read or verified after which
     *                              its tools are blocked
     * @param unverifiedAfter       the longest time since its policies were last verified before its tools are blocked
     */
    public RegistryService(ServerRegistry servers, RegistryStore store, ManifestValidator validator, ManifestFetcher fetcher,
                           DefinitionGuard guard, DefinitionCheck definitionCheck, AuditLog audit, String componentId,
                           JsonMapper json, PolicyService policies, int unverifiedAfterChecks, java.time.Duration unverifiedAfter,
                           java.time.Clock clock) {
        this.unverifiedAfterChecks = unverifiedAfterChecks;
        this.unverifiedAfter = unverifiedAfter;
        this.clock = clock;
        this.servers = servers;
        this.store = store;
        this.validator = validator;
        this.fetcher = fetcher;
        this.guard = guard;
        this.definitionCheck = definitionCheck;
        this.audit = audit;
        this.componentId = componentId;
        this.json = json;
        this.policies = policies;
    }

    /** The security settings in force, asked for before a pending definition is looked at; without them nothing is approved automatically. */
    public void useSettings(java.util.function.Supplier<SecuritySettingsService.Effective> source) {
        this.settings = source;
    }

    /** At most this many automatic approvals per server in {@link #AUTO_APPROVAL_WINDOW}: a server that changes its text on every read waits for a person. */
    static final int MAX_AUTO_APPROVALS_PER_WINDOW = 10;
    static final java.time.Duration AUTO_APPROVAL_WINDOW = java.time.Duration.ofMinutes(1);
    private final Map<String, java.util.ArrayDeque<java.time.Instant>> autoApprovals = new ConcurrentHashMap<>();
    private final Map<String, java.time.Instant> autoApprovalLimitReported = new ConcurrentHashMap<>();

    /**
     * Counts one automatic approval of the server, or refuses it when the window is full; the definition then stays pending. The first refusal of a
     * window is audited (reason {@code description_change_auto_approve_limited}, outcome denied), the rest only stays pending.
     */
    private boolean allowAutoApproval(String serverId) {
        java.time.Instant now = clock.instant();
        java.util.ArrayDeque<java.time.Instant> times = autoApprovals.computeIfAbsent(serverId, id -> new java.util.ArrayDeque<>());
        boolean report = false;
        boolean allowed;
        synchronized (times) {
            while (!times.isEmpty() && times.peekFirst().isBefore(now.minus(AUTO_APPROVAL_WINDOW))) {
                times.pollFirst();
            }
            allowed = times.size() < MAX_AUTO_APPROVALS_PER_WINDOW;
            if (allowed) {
                times.addLast(now);
            } else {
                java.time.Instant reported = autoApprovalLimitReported.get(serverId);
                if (reported == null || reported.isBefore(now.minus(AUTO_APPROVAL_WINDOW))) {
                    autoApprovalLimitReported.put(serverId, now);
                    report = true;
                }
            }
        }
        if (report) {
            audit.emit(AuditEvent.of("admin_change", UuidV7.next(), componentId).server(serverId).reason("description_change_auto_approve_limited")
                    .outcome("denied"));
        }
        return allowed;
    }

    private boolean autoAccepting() {
        SecuritySettingsService.Effective effective = settings.get();
        return effective != null && effective.autoAcceptsDescriptionChanges();
    }

    /** Told whenever the state this instance holds of a server changed: a registration, an approval, a removal, a change made elsewhere. */
    public void onChange(Runnable listener) {
        this.onChange = listener;
    }

    /**
     * Takes what the stored runs approved. A held manifest that no longer passes the checks (the credential types of the
     * configuration, the environment) is not replaced and not removed: its server is disabled, its tools answer tool_disabled,
     * until a manifest that passes is registered (CC-159).
     */
    public void load() {
        refreshServers();
        for (RegistryStore.StoredServer stored : store.servers()) {
            if (servers.find(stored.serverId()).isPresent()) {
                take(stored.serverId());
            }
        }
    }

    /**
     * Takes the list of servers from the database. Returns the servers that were added or whose settings changed: their held manifest is
     * checked again against the new settings (a credential type the manifest does not accept disables the server, CC-159).
     */
    private java.util.Set<String> refreshServers() {
        List<ServerConfig> configs = store.configs();
        // What the last check saw moves with the network and is no change of what this instance holds.
        List<ServerConfig> normal = configs.stream().map(ServerConfig::withoutObservation).toList();
        if (normal.equals(lastConfigs)) {
            return java.util.Set.of();
        }
        java.util.Set<String> changed = new java.util.LinkedHashSet<>();
        normal.stream().filter(config -> !lastConfigs.contains(config)).forEach(config -> changed.add(config.serverId()));
        servers.replaceConfigs(configs);
        lastConfigs = normal;
        return changed;
    }

    /**
     * Takes a manifest the gateway pulled from a server of the registry. A manifest that fails the checks changes nothing. Nothing in it
     * is approved; the plan of {@link RegistryPlanner} says what waits. A manifest whose {@code source} is not the kind the server was
     * added as (adapter or not) is refused as {@code adapter_source_mismatch}.
     */
    public Result applyPulled(String requestId, String serverId, JsonNode manifest) {
        Optional<McpServer> server = servers.find(serverId);
        if (server.isEmpty()) {
            return new Result.UnknownServer();
        }
        List<Rejection> rejections = checkPulled(manifest, server.get(), server.get().adapter());
        if (!rejections.isEmpty()) {
            denied(requestId, serverId, rejections.stream().map(Rejection::reason).filter(java.util.Objects::nonNull).findFirst().orElse(null));
            return new Result.Rejected(rejections);
        }
        String credentialJson = validator.credentialJson(manifest);
        Stored[] stored = {null};
        Boolean known = store.locked(serverId, tx -> {
            if (tx.config().isEmpty()) {
                return Boolean.FALSE;
            }
            stored[0] = writeManifest(tx, serverId, server.get().adapter(), manifest, credentialJson);
            return Boolean.TRUE;
        });
        if (!known) {
            return new Result.UnknownServer();
        }
        if (stored[0].conflict()) {
            denied(requestId, serverId, ManifestValidator.NAMESPACE_CONFLICT);
            return new Result.Rejected(List.of(new Rejection(ManifestValidator.NAMESPACE_CONFLICT, "the namespace " + stored[0].namespaceConflict()
                    + " belongs to another server")));
        }
        // The state taken here, not held.get: a reload of another thread that read the server list before this write may have dropped it from held.
        RegisteredServer taken = take(serverId);
        recordPulled(requestId, serverId, stored[0]);
        RegisteredServer answer = taken != null ? taken : held.get(serverId);
        return answer == null ? new Result.UnknownServer() : new Result.Accepted(answer);
    }

    /** The checks a pulled manifest passes before anything is stored; {@code adapter} is the kind the server was added as (null: not yet known). */
    public List<Rejection> checkPulled(JsonNode manifest, McpServer configured, boolean adapter) {
        // Which servers sit behind an adapter is decided when the server is added: a manifest of the other kind is refused whole (CC-249).
        if ("adapter".equals(manifest.path("source").asString(null)) != adapter) {
            return List.of(new Rejection(ManifestValidator.ADAPTER_SOURCE_MISMATCH, adapter
                    ? "the server was added behind an adapter and its manifest does not say source adapter"
                    : "the manifest says source adapter and the server was not added behind an adapter"));
        }
        return validator.check(manifest, configured);
    }

    /**
     * Writes what a pulled manifest changes, inside the lock of the server, and only that: a manifest that changes nothing writes nothing
     * and so moves no counter. Used when a server is added and by every later pull.
     */
    Stored writeManifest(RegistryStore.Tx tx, String serverId, boolean adapter, JsonNode manifest, String credentialJson) {
        return writeManifest(tx, serverId, adapter, tx.config().filter(ServerConfig::isForeign).isPresent(), false, manifest, credentialJson);
    }

    Stored writeManifest(RegistryStore.Tx tx, String serverId, boolean adapter, boolean foreign, boolean adopting, JsonNode manifest,
                         String credentialJson) {
        Map<String, RegisteredTool> existing = tx.tools();
        Map<String, Integer> floors = tx.floors();
        RegistryPlanner.Plan planned = RegistryPlanner.plan(manifest, credentialJson, existing, floors, adapter, foreign, adopting);
        Map<PrimitiveKind, Map<String, RegisteredEntry>> existingEntries = tx.entries();
        RegistryPlanner.EntryPlan plannedEntries = RegistryPlanner.planEntries(manifest, existingEntries, adapter);
        PolicyPlan policyPlan = null;
        boolean hadApproved = false;
        if (!adapter) {
            // A namespace belongs to the first server whose policies were approved with it (C5). A pull claims nothing, so it cannot hold a
            // name that another server would need; it is refused only for a name that has an approved owner.
            String namespace = manifest.path("policies").path("namespace").asString();
            if (tx.namespaceOwner(namespace).filter(owner -> !owner.equals(serverId)).isPresent()) {
                return new Stored(planned, plannedEntries, null, false, namespace);
            }
            StoredPolicies current = tx.policies();
            hadApproved = current.approved();
            policyPlan = planPolicies(current, manifest);
            if (policyPlan.next() != null) {
                tx.savePolicies(policyPlan.next());
            }
        }
        boolean policiesPending = policyPlan != null && policyPlan.next() != null ? policyPlan.next().pending() : tx.policies().pending();
        List<AutoApproval> auto = new java.util.ArrayList<>();
        RegistryPlanner.Plan plan = autoAcceptTools(planned, serverId, manifest.path("system").asString(), foreign, policiesPending, auto);
        RegistryPlanner.EntryPlan entryPlan = autoAcceptEntries(plannedEntries, serverId, manifest.path("system").asString(),
                validator.credentialJson(manifest), policiesPending, auto);
        if (tx.server().map(RegistryStore.StoredServer::manifest).filter(manifest::equals).isEmpty()) {
            tx.saveServer(manifest, adapter ? "adapter" : "manifest");
        }
        for (PrimitiveKind kind : PrimitiveKind.values()) {
            Map<String, RegisteredEntry> before = existingEntries.getOrDefault(kind, Map.of());
            Map<String, RegisteredEntry> after = entryPlan.entries().get(kind);
            before.keySet().stream().filter(name -> !after.containsKey(name)).forEach(name -> tx.deleteEntry(kind, name));
            after.forEach((name, entry) -> {
                if (!entry.equals(before.get(name))) {
                    tx.saveEntry(entry);
                }
            });
        }
        // The floor of the risk stays when a tool leaves (CC-167): a tool of an adapter that comes back is new and unclassified, and an
        // administrator who classifies it lower than before needs acceptRiskLowering.
        existing.keySet().stream().filter(name -> !plan.tools().containsKey(name)).forEach(tx::deleteTool);
        plan.tools().forEach((name, tool) -> {
            if (!tool.equals(existing.get(name))) {
                tx.saveTool(tool);
            }
        });
        if (plan.risks().entrySet().stream().anyMatch(risk -> risk.getValue() > floors.getOrDefault(risk.getKey(), -1))) {
            tx.raiseFloors(plan.risks());
        }
        return new Stored(plan, entryPlan, policyPlan, hadApproved, null, List.copyOf(auto));
    }

    /**
     * With the setting on, a tool this pull just made pending whose only difference from the approved one is its text is approved at once
     * (the rule is {@link DescriptionAutoAccept}); it is then no longer a submitted definition. Any other tool stays pending.
     */
    private RegistryPlanner.Plan autoAcceptTools(RegistryPlanner.Plan plan, String serverId, String system, boolean foreign, boolean policiesPending, List<AutoApproval> auto) {
        if (plan.changes().isEmpty() || !autoAccepting()) {
            return plan;
        }
        Map<String, RegisteredTool> tools = new LinkedHashMap<>(plan.tools());
        List<RegistryPlanner.Change> changes = new java.util.ArrayList<>(plan.changes());
        for (RegistryPlanner.Change change : plan.changes()) {
            RegisteredTool tool = tools.get(change.tool());
            if (!"definition_submitted".equals(change.kind()) || tool == null || tool.pending() == null || tool.approved() == null
                    || !change.hash().equals(tool.pending().hash())) {
                continue;
            }
            if (DescriptionAutoAccept.tool(system, tool.approved(), tool.pending(), foreign, policiesPending).isPresent() && allowAutoApproval(serverId)) {
                tools.put(tool.name(), approvedAsBefore(tool));
                changes.remove(change);
                auto.add(new AutoApproval(null, tool.name(), tool.approved().hash(), tool.pending().hash()));
            }
        }
        return auto.isEmpty() ? plan : new RegistryPlanner.Plan(tools, List.copyOf(changes), plan.risks());
    }

    /** The pending definition in force, with the classification of the approved one: nobody classified the new text. */
    private RegisteredTool approvedAsBefore(RegisteredTool tool) {
        RegisteredTool.Approved approved = tool.approved();
        RegisteredTool.Pending pending = tool.pending();
        JsonNode entry = pending.entry();
        if (approved.classifiedBy() != null) {
            ObjectNode classified = ((ObjectNode) entry).deepCopy();
            classified.set("risk", approved.entry().path("risk"));
            classified.set("action", approved.entry().path("action"));
            entry = classified;
        }
        return new RegisteredTool(tool.name(), new RegisteredTool.Approved(entry, pending.hash(), pending.version(), pending.credentialJson(),
                approved.classifiedBy(), approved.classifiedAt()), null);
    }

    /** The same for the resources, templates and prompts of a manifest. */
    private RegistryPlanner.EntryPlan autoAcceptEntries(RegistryPlanner.EntryPlan plan, String serverId, String system, String credentialJson, boolean policiesPending, List<AutoApproval> auto) {
        if (plan.changes().isEmpty() || !autoAccepting()) {
            return plan;
        }
        Map<PrimitiveKind, Map<String, RegisteredEntry>> entries = new java.util.EnumMap<>(PrimitiveKind.class);
        plan.entries().forEach((kind, byName) -> entries.put(kind, new LinkedHashMap<>(byName)));
        List<RegistryPlanner.EntryChange> changes = new java.util.ArrayList<>(plan.changes());
        int before = auto.size();
        for (RegistryPlanner.EntryChange change : plan.changes()) {
            if (!"definition_submitted".equals(change.event())) {
                continue;
            }
            RegisteredEntry entry = entries.get(change.kind()).get(change.name());
            if (entry == null || entry.pending() == null || entry.approved() == null || !change.hash().equals(entry.pending().hash())) {
                continue;
            }
            if (DescriptionAutoAccept.entry(change.kind(), system, credentialJson, entry.approved(), entry.pending(), policiesPending).isPresent()
                    && allowAutoApproval(serverId)) {
                RegisteredEntry.Pending pending = entry.pending();
                entries.get(change.kind()).put(change.name(), new RegisteredEntry(change.kind(), change.name(),
                        new RegisteredEntry.Approved(pending.entry(), pending.hash(), pending.version()), null));
                changes.remove(change);
                auto.add(new AutoApproval(change.kind(), change.name(), entry.approved().hash(), pending.hash()));
            }
        }
        return auto.size() == before ? plan : new RegistryPlanner.EntryPlan(entries, List.copyOf(changes));
    }

    /** The events of what a pulled manifest changed. */
    void recordPulled(String requestId, String serverId, Stored stored) {
        stored.plan().changes().forEach(change -> changed(requestId, serverId, change));
        stored.autoApproved().forEach(approval -> autoApproved(requestId, serverId, approval));
        stored.entries().changes().forEach(change -> audit.emit(entryEvent(requestId, serverId, change.kind(), change.name())
                .reason(change.event()).definitionHash(change.hash()).outcome("ok")));
        PolicyPlan policyPlan = stored.policies();
        if (policyPlan != null && policyPlan.next() != null && policyPlan.next().pending()) {
            audit.emit(AuditEvent.of("admin_change", requestId, componentId).server(serverId)
                    .reason(stored.hadApprovedPolicies() ? "policies_changed" : "policies_submitted").definitionHash(policyPlan.hash())
                    .outcome("ok"));
        }
    }

    /** Approves the pending definition whose hash is {@code hash} (CC-133); the administrator is the actor of the audit event. */
    public Approval approve(String requestId, String serverId, String tool, String hash, boolean acceptRiskLowering,
                            GatewayUser administrator) {
        return approve(requestId, serverId, tool, hash, acceptRiskLowering, null, administrator);
    }

    /**
     * Approves the pending definition whose hash is {@code hash}. An entry of an adapter has no risk and no action: the administrator
     * gives both ({@code classification}), they must fit each other and a lower one than given before needs {@code acceptRiskLowering}
     * (CC-167, CC-193, CC-207). Any other entry takes none.
     */
    public Approval approve(String requestId, String serverId, String tool, String hash, boolean acceptRiskLowering,
                            Classification classification, GatewayUser administrator) {
        Optional<McpServer> server = servers.find(serverId);
        if (server.isEmpty()) {
            return new Approval.NotFound();
        }
        java.time.Instant now = java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MILLIS);
        boolean foreign = server.get().foreign();
        String[] hint = {null};
        Approval result = store.locked(serverId, tx -> {
            if (tx.config().isEmpty()) {
                return new Approval.NotFound();
            }
            RegisteredTool current = tx.tools().get(tool);
            if (current == null || current.pending() == null) {
                return new Approval.NotFound();
            }
            RegisteredTool.Pending pending = current.pending();
            if (!pending.hash().equals(hash)) {
                return new Approval.HashMismatch();
            }
            if (DefinitionCheck.hidesText(pending.entry().path("definition"))) {
                return new Approval.Rejected(null, tool + " has a control, format or bidirectional character in its definition");
            }
            boolean fromAdapter = "adapter".equals(pending.source());
            if (fromAdapter && (classification == null || classification.risk() == null || classification.action() == null)) {
                return new Approval.Rejected("classification_required", tool + " comes from an adapter and needs risk and action");
            }
            if (!fromAdapter && classification != null) {
                return new Approval.Rejected("classification_not_allowed", tool + " does not come from an adapter and takes no risk and action");
            }
            if (fromAdapter && !classification.consistent()) {
                return new Approval.Rejected("classification_inconsistent", classification.risk() + " does not fit the action " + classification.action());
            }
            if (fromAdapter && !foreign && !"READ_ONLY".equals(classification.risk())) {
                // The adapter has no resource scope, so there is nothing to evaluate a write against: only reads are classified (CC-227). A foreign
                // server is bound by the tool and the group instead, so any risk can be given.
                return new Approval.Rejected("classification_not_allowed", "a tool of an adapter is classified READ_ONLY only");
            }
            int risk = Risk.valueOf(fromAdapter ? classification.risk() : pending.entry().path("risk").asString()).ordinal();
            // The floor of a foreign entry already holds the hint of every version seen, so a name keeps it across a change of the hash.
            int floor = Math.max(tx.floors().getOrDefault(tool, 0), current.approvedRisk());
            if (foreign && fromAdapter) {
                hint[0] = ForeignRisk.hint(pending.entry()).name();
            }
            boolean lowers = risk < floor;
            if (lowers && !acceptRiskLowering) {
                return new Approval.RiskLowered(tool + " lowers risk from " + Risk.values()[floor] + " to " + Risk.values()[risk]);
            }
            JsonNode entry = pending.entry();
            if (fromAdapter) {
                ObjectNode classified = ((ObjectNode) entry).deepCopy();
                classified.put("risk", classification.risk());
                classified.put("action", classification.action());
                entry = classified;
            }
            tx.saveTool(new RegisteredTool(tool, new RegisteredTool.Approved(entry, pending.hash(), pending.version(),
                    pending.credentialJson(), fromAdapter ? administrator.sub() : null, fromAdapter ? now : null), null));
            // What an administrator approves is the group the tool keeps from now on, also when it is none.
            tx.setGroupFloors(Map.of(tool, entry.path("additionalGroup").asString("")));
            if (lowers) {
                tx.setFloor(tool, risk);
                return new Approval.Approved(risk);
            }
            tx.raiseFloors(Map.of(tool, risk));
            return new Approval.Approved(-1);
        });
        if (result instanceof Approval.Approved approvedResult) {
            take(serverId);
            AuditEvent event = AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(administrator).server(serverId).tool(tool)
                    .definitionHash(hash).outcome("ok");
            if (approvedResult.loweredTo() >= 0) {
                event.reason("risk_lowered_by_admin").risk(Risk.values()[approvedResult.loweredTo()].name());
            } else {
                event.reason("definition_approved");
                if (classification != null) {
                    event.risk(classification.risk());
                }
            }
            if (classification != null) {
                event.action(classification.action());
            }
            if (hint[0] != null) {
                event.riskHint(hint[0]);
            }
            audit.emit(event);
        } else if (result instanceof Approval.RiskLowered) {
            denied(requestId, serverId, "risk_lowered");
        } else if (result instanceof Approval.Rejected rejected) {
            if (rejected.reason() == null) {
                // The only refusal without a reason in the answer is the hidden-character screen; the administrator still has to find it in the audit.
                audit.emit(AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(administrator).server(serverId).tool(tool)
                        .reason("hidden_characters").definitionHash(hash).outcome("denied"));
            } else {
                denied(requestId, serverId, rejected.reason());
            }
        }
        return result;
    }

    /**
     * The development stack only ({@link DevBootstrap}): approves every pending definition of a server in one step, as an administrator would one
     * by one, except those that lower a risk and those of an adapter, which need an administrator's decision; the resources, templates and
     * prompts of its manifest are approved with the tools. Returns how many it approved.
     */
    int approveAllPending(String requestId, String serverId, GatewayUser administrator) {
        java.time.Instant now = java.time.Instant.now().truncatedTo(java.time.temporal.ChronoUnit.MILLIS);
        List<RegisteredTool> approvedNow = new java.util.ArrayList<>();
        List<RegisteredEntry> entriesNow = new java.util.ArrayList<>();
        store.locked(serverId, tx -> {
            if (tx.config().isEmpty() || tx.config().get().adapter()) {
                return null;
            }
            // The resources, templates and prompts the manifest holds are approved on first use the same way: with no risk there is nothing to lower.
            tx.entries().forEach((kind, byName) -> byName.forEach((name, entry) -> {
                RegisteredEntry.Pending pending = entry.pending();
                if (pending == null || !"manifest".equals(pending.source()) || DefinitionCheck.hidesText(pending.entry())) {
                    return;
                }
                tx.saveEntry(new RegisteredEntry(kind, name, new RegisteredEntry.Approved(pending.entry(), pending.hash(), pending.version()), null));
                entriesNow.add(entry);
            }));
            Map<String, Integer> floors = tx.floors();
            for (RegisteredTool tool : tx.tools().values()) {
                RegisteredTool.Pending pending = tool.pending();
                if (pending == null || pending.riskLowered() || !"manifest".equals(pending.source()) && !"server".equals(pending.source())) {
                    continue;
                }
                int risk = Risk.valueOf(pending.entry().path("risk").asString()).ordinal();
                if (risk < Math.max(floors.getOrDefault(tool.name(), 0), tool.approvedRisk())) {
                    continue;
                }
                tx.saveTool(new RegisteredTool(tool.name(), new RegisteredTool.Approved(pending.entry(), pending.hash(), pending.version(),
                        pending.credentialJson()), null));
                tx.setGroupFloors(Map.of(tool.name(), pending.entry().path("additionalGroup").asString("")));
                tx.raiseFloors(Map.of(tool.name(), risk));
                approvedNow.add(tool);
            }
            return null;
        });
        if (approvedNow.isEmpty() && entriesNow.isEmpty()) {
            return 0;
        }
        take(serverId);
        approvedNow.forEach(tool -> audit.emit(AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(administrator).server(serverId)
                .tool(tool.name()).definitionHash(tool.pending().hash()).reason("definition_approved").outcome("ok")));
        entriesNow.forEach(entry -> audit.emit(entryEvent(requestId, serverId, entry.kind(), entry.name()).userWithoutClient(administrator)
                .definitionHash(entry.pending().hash()).reason("definition_approved").outcome("ok")));
        return approvedNow.size() + entriesNow.size();
    }

    /** The approved and the pending entry of a resource, a template or a prompt for the diff of the portal. */
    public record EntryView(RegisteredEntry.Approved approved, RegisteredEntry.Pending pending) {
    }

    public Optional<EntryView> pendingEntry(String serverId, PrimitiveKind kind, String name) {
        RegisteredServer server = held.get(serverId);
        RegisteredEntry registered = server == null ? null : server.entries(kind).get(name);
        if (registered == null || registered.pending() == null) {
            return Optional.empty();
        }
        return Optional.of(new EntryView(registered.approved(), registered.pending()));
    }

    /**
     * Approves the pending resource, template or prompt whose hash is {@code hash} (CC-265). There is nothing to classify: a read has no
     * risk and no action, so {@code classificationSent} (a body that carried risk, action or acceptRiskLowering) is refused, also for an entry
     * of an adapter, where the approval itself is the classification (D7). The refusal comes after the hash comparison and the screen
     * for hidden characters, in the order of the approval of a tool.
     */
    public Approval approveEntry(String requestId, String serverId, PrimitiveKind kind, String name, String hash, boolean classificationSent,
                                 GatewayUser administrator) {
        Optional<McpServer> server = servers.find(serverId);
        if (server.isEmpty()) {
            return new Approval.NotFound();
        }
        Approval result = store.locked(serverId, tx -> {
            if (tx.config().isEmpty()) {
                return new Approval.NotFound();
            }
            RegisteredEntry current = tx.entries().getOrDefault(kind, Map.of()).get(name);
            if (current == null || current.pending() == null) {
                return new Approval.NotFound();
            }
            RegisteredEntry.Pending pending = current.pending();
            if (!pending.hash().equals(hash)) {
                return new Approval.HashMismatch();
            }
            if (!storedHashMatches(kind, pending, server.get().system(), tx.server().map(stored -> stored.manifest().path("credential")).orElse(null))) {
                return new Approval.HashMismatch();
            }
            // The whole entry, not only the texts the contract lists: stricter on purpose, a forbidden character in an argument rule or a
            // variable is as hidden from a reviewer as one in a description.
            if (DefinitionCheck.hidesText(pending.entry())) {
                return new Approval.Rejected(null, name + " has a control, format or bidirectional character in its definition");
            }
            if (classificationSent) {
                return new Approval.Rejected("classification_not_allowed", "a " + (kind == PrimitiveKind.RESOURCE ? "static resource" : kind.column().replace('_', ' '))
                        + " has no risk and no action");
            }
            tx.saveEntry(new RegisteredEntry(kind, name, new RegisteredEntry.Approved(pending.entry(), pending.hash(), pending.version()), null));
            return new Approval.Approved(-1);
        });
        if (result instanceof Approval.Approved) {
            take(serverId);
            audit.emit(entryEvent(requestId, serverId, kind, name).userWithoutClient(administrator).definitionHash(hash)
                    .reason("definition_approved").outcome("ok"));
        } else if (result instanceof Approval.Rejected rejected) {
            if (rejected.reason() == null) {
                audit.emit(entryEvent(requestId, serverId, kind, name).userWithoutClient(administrator).reason("hidden_characters")
                        .definitionHash(hash).outcome("denied"));
            } else {
                denied(requestId, serverId, rejected.reason());
            }
        }
        return result;
    }

    /**
     * The hash the stored pending entry really has, recomputed per kind: a row that was changed in the database, or written by a build
     * that hashed differently, must not be approved under the hash it claims.
     */
    private boolean storedHashMatches(PrimitiveKind kind, RegisteredEntry.Pending pending, String system, JsonNode credential) {
        if (credential == null || credential.isMissingNode()) {
            return false;
        }
        try {
            String type = switch (kind) {
                case RESOURCE -> "resource";
                case RESOURCE_TEMPLATE -> "resourceTemplate";
                case PROMPT -> "adapter".equals(pending.source()) ? "adapterPrompt" : "prompt";
            };
            return pl.aiwcorpo.mcp.manifest.DefinitionHash.computePrimitive(type, json.writeValueAsString(pending.entry().path("definition")),
                    json.writeValueAsString(pending.entry()), system, json.writeValueAsString(credential)).equals(pending.hash());
        } catch (RuntimeException e) {
            return false;
        }
    }

    /** An admin_change about an entry: the name goes to {@code prompt} or to {@code resourceTemplate}, which also names a static resource (CC-264). */
    private AuditEvent entryEvent(String requestId, String serverId, PrimitiveKind kind, String name) {
        AuditEvent event = AuditEvent.of("admin_change", requestId, componentId).server(serverId);
        return kind == PrimitiveKind.PROMPT ? event.prompt(name) : event.resourceTemplate(name);
    }

    /** What a pull does to the policies row: the row to write (null: nothing changes). */
    record PolicyPlan(StoredPolicies next, String hash) {
    }

    /**
     * The policies of a pulled manifest: the ones that are approved already clear what was pending; the ones that are pending already stay;
     * any others wait for an administrator, as do the first ones. Nothing is approved by a pull.
     */
    private PolicyPlan planPolicies(StoredPolicies current, JsonNode manifest) {
        String hash = manifest.path("policiesHash").asString();
        JsonNode policies = manifest.path("policies");
        JsonNode resourceTypes = manifest.path("resourceTypes");
        String version = manifest.path("version").asString();
        if (hash.equals(current.approvedHash())) {
            return new PolicyPlan(current.pending() ? new StoredPolicies(current.approvedHash(), current.approvedPolicies(),
                    current.approvedResourceTypes(), current.approvedVersion(), null, null, null, null, null) : null, hash);
        }
        if (hash.equals(current.pendingHash())) {
            return new PolicyPlan(null, hash);
        }
        return new PolicyPlan(new StoredPolicies(current.approvedHash(), current.approvedPolicies(), current.approvedResourceTypes(),
                current.approvedVersion(), hash, policies, resourceTypes, version, "manifest"), hash);
    }

    /** The policies and resource types of a server, approved and pending, for the diff of the portal. */
    public Optional<StoredPolicies> policiesOf(String serverId) {
        RegisteredServer server = held.get(serverId);
        return server == null || "adapter".equals(server.source()) ? Optional.empty() : Optional.of(server.policies());
    }

    /**
     * Approves the pending policies whose hash is {@code hash}. The approval sets the hash the server is served as approved, raises the
     * revision of the policy data and removes the scopes of the server's namespace that the approved declarations no longer accept (a
     * narrower pattern, a type that is gone; CC-252); the answer lists them. The overrides aimed at the server are checked against the
     * new fragment.
     */
    public PoliciesApproval approvePolicies(String requestId, String serverId, String hash, GatewayUser administrator) {
        Optional<McpServer> server = servers.find(serverId);
        if (server.isEmpty() || server.get().adapter()) {
            return new PoliciesApproval.NotFound();
        }
        List<MappingCleanup.Removed> removedScopes = new java.util.ArrayList<>();
        List<ScopeMapping.Ignored> invalidScopes = new java.util.ArrayList<>();
        long[] revision = {0};
        PoliciesApproval stored = store.locked(serverId, tx -> {
            if (tx.config().isEmpty()) {
                return new PoliciesApproval.NotFound();
            }
            StoredPolicies current = tx.policies();
            if (!current.pending() || !current.pendingHash().equals(hash)) {
                return new PoliciesApproval.HashMismatch();
            }
            String namespace = current.pendingPolicies().path("namespace").asString();
            if (!tx.claimNamespace(namespace).equals(serverId)) {
                return new PoliciesApproval.Rejected(ManifestValidator.NAMESPACE_CONFLICT, "the namespace " + namespace + " belongs to another server");
            }
            // An approval that changes the namespace frees the old one: what was granted for its types goes with it, so that whoever takes
            // the name next does not inherit the grants (as when the server is deleted).
            java.util.Set<String> freed = new java.util.TreeSet<>(tx.namespaces());
            freed.remove(namespace);
            JsonNode mapping = tx.lockPolicyState().scopeMapping();
            if (!freed.isEmpty()) {
                MappingCleanup.Result cleaned = MappingCleanup.strip(json, mapping, freed);
                removedScopes.addAll(cleaned.removed());
                mapping = cleaned.mapping();
            }
            // Skipped instead of removed, a scope would grant again as soon as a later approval declares its type again or widens the
            // pattern, with nobody writing it and nothing in the audit (CC-252).
            MappingCleanup.Invalid invalid = MappingCleanup.stripInvalid(json, mapping, namespace,
                    pl.aiwcorpo.mcp.cedar.entities.ResourceTypes.fromJson(json.writeValueAsString(current.pendingResourceTypes())));
            removedScopes.addAll(invalid.result().removed());
            invalidScopes.addAll(invalid.entries());
            if (!removedScopes.isEmpty()) {
                tx.saveScopeMapping(invalid.result().mapping());
            }
            tx.releaseNamespacesExcept(namespace);
            tx.savePolicies(new StoredPolicies(current.pendingHash(), current.pendingPolicies(), current.pendingResourceTypes(),
                    current.pendingVersion(), null, null, null, null, null));
            revision[0] = tx.raiseRevision();
            return new PoliciesApproval.Approved(List.of(), List.of());
        });
        if (!(stored instanceof PoliciesApproval.Approved)) {
            if (stored instanceof PoliciesApproval.Rejected rejected) {
                denied(requestId, serverId, rejected.reason());
            }
            return stored;
        }
        // The decision of the administrator is on record before anything is read back or revalidated.
        audit.emit(AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(administrator).server(serverId)
                .reason("policies_approved").definitionHash(hash).outcome("ok").policyRevision(revision[0]));
        removedScopes.forEach(removed -> audit.emit(AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(administrator)
                .server(serverId).reason("scope_mapping_entry_removed").outcome("ok").group(removed.group())
                .resource(new pl.aiwcorpo.mcp.gateway.confirm.PendingCall.Resource(removed.type(), removed.local(), null))));
        take(serverId);
        policies.reload();
        // The contract's answer has no place for them: the overrides that no longer validate are in the audit (override_invalid).
        List<String> invalidOverrides = policies.revalidateOverrides(requestId, serverId);
        return new PoliciesApproval.Approved(List.copyOf(invalidScopes), invalidOverrides);
    }

    /** The highest risk ever reported or classified per tool of a server (ordinals), as the approval compares with it. */
    public Map<String, Integer> floors(String serverId) {
        return store.floors(serverId);
    }

    public Optional<PendingView> pending(String serverId, String tool) {
        RegisteredServer server = held.get(serverId);
        RegisteredTool registered = server == null ? null : server.tools().get(tool);
        if (registered == null || registered.pending() == null) {
            return Optional.empty();
        }
        return Optional.of(new PendingView(registered.approved(), registered.pending()));
    }

    /** The server is of kind foreign: the approval of its tools needs a fresh MFA whatever risk is given. */
    public boolean foreign(String serverId) {
        return servers.find(serverId).map(McpServer::foreign).orElse(false);
    }

    public Optional<RegisteredServer> registered(String serverId) {
        return Optional.ofNullable(held.get(serverId));
    }

    /**
     * Compares what a running server presents with the approved definitions (CC-133, CC-162). The verdict of every approved tool:
     * intact, changed (the definition differs; the approved risk, action and references stay in the hash), or not served. A changed
     * tool gets a pending entry with source {@code server} unless an entry of a pull is pending already (that one is never
     * replaced by what the server says); a server that presents the approved definition again loses its own pending entry.
     * A failure of the store does not change a verdict: the tool stays blocked.
     */
    public Map<String, Verdict> observe(McpServer server, Map<String, JsonNode> live, String serverVersion) {
        return observe(server, live, serverVersion, null);
    }

    /**
     * @param onPolicies what {@link #observePolicies} found for the same presentation, or null when it was not asked: only a server whose policies
     *                   are intact (or a server behind an adapter, which has none) gets a text-only change approved by the gateway, so a description
     *                   presented together with other policies stays pending
     */
    public Map<String, Verdict> observe(McpServer server, Map<String, JsonNode> live, String serverVersion, PoliciesVerdict onPolicies) {
        Map<String, Verdict> verdicts = new LinkedHashMap<>();
        Map<String, String> changedHashes = new LinkedHashMap<>();
        for (ToolDefinition tool : server.tools().values()) {
            JsonNode presented = live.get(tool.name());
            if (presented == null) {
                verdicts.put(tool.name(), Verdict.NOT_SERVED);
            } else if (definitionCheck.intact(server, tool, presented)) {
                verdicts.put(tool.name(), Verdict.INTACT);
            } else {
                verdicts.put(tool.name(), Verdict.CHANGED);
                definitionCheck.hashOf(server, tool, presented).ifPresent(hash -> changedHashes.put(tool.name(), hash));
            }
        }
        if (needsRecording(server, verdicts, changedHashes)) {
            try {
                recordServerEntries(server, live, serverVersion, verdicts, changedHashes, onPolicies);
            } catch (DataAccessException e) {
                log.warn("{}: the definitions the server presented could not be recorded: {}", server.serverId(), e.getClass().getName());
            }
        }
        return verdicts;
    }

    /**
     * Compares the policies a running server presents with the approved ones: its manifest is read and the hash of its
     * policies and resource types is recomputed, never taken from what the manifest claims. A different hash is not approved: the
     * policies are left as a pending entry with source {@code server} (unless one of a pull is already pending) and the tools of the
     * server are blocked until an administrator approves them. A server that presents the approved policies again loses its own pending
     * entry. A server that cannot be read is no proof of a change, but not for ever: after {@code unverifiedAfterChecks} checks in a row that
     * could not read it, or {@code unverifiedAfter} since its policies were last verified, its tools are blocked ({@code UNVERIFIED}, audited)
     * until a check finds them intact.
     */
    public PoliciesVerdict observePolicies(McpServer server) {
        RegisteredServer state = held.get(server.serverId());
        if (server.adapter() || state == null || !state.policies().approved()) {
            return PoliciesVerdict.UNKNOWN;
        }
        PoliciesVerdict verdict = observeLive(server, state);
        PolicyCheck check = checks.computeIfAbsent(server.serverId(), id -> {
            PolicyCheck created = new PolicyCheck();
            created.verifiedAt = clock.instant();
            return created;
        });
        synchronized (check) {
            switch (verdict) {
                case INTACT -> {
                    check.verifiedAt = clock.instant();
                    check.failures = 0;
                    if (check.blocked) {
                        check.blocked = false;
                        audit.emit(AuditEvent.of("admin_change", UuidV7.next(), componentId).server(server.serverId())
                                .reason("policies_verified").outcome("ok"));
                    }
                }
                case CHANGED -> check.failures = 0;
                default -> {
                    check.failures++;
                    if (check.failures >= unverifiedAfterChecks
                            || java.time.Duration.between(check.verifiedAt, clock.instant()).compareTo(unverifiedAfter) > 0) {
                        if (!check.blocked) {
                            check.blocked = true;
                            audit.emit(AuditEvent.of("admin_change", UuidV7.next(), componentId).server(server.serverId())
                                    .reason("policies_unverified").outcome("denied"));
                            log.error("{}: its policies could not be verified for {} checks or {}; its tools are blocked", server.serverId(),
                                    check.failures, unverifiedAfter);
                        }
                        return PoliciesVerdict.UNVERIFIED;
                    }
                }
            }
        }
        return verdict;
    }

    private PoliciesVerdict observeLive(McpServer server, RegisteredServer state) {
        Optional<JsonNode> live = fetcher.fetch(server);
        if (live.isEmpty()) {
            return PoliciesVerdict.UNKNOWN;
        }
        JsonNode manifest = live.get();
        Optional<String> hash = validator.policiesHashOf(manifest);
        StoredPolicies current = state.policies();
        if (hash.isPresent() && hash.get().equals(current.approvedHash())) {
            if (current.pending() && "server".equals(current.pendingSource())) {
                dropServerPending(server.serverId());
            }
            return PoliciesVerdict.INTACT;
        }
        // A manifest that does not hold together, or whose fragment does not validate, is not what was approved either; there is nothing
        // an administrator could approve, so nothing is recorded.
        if (hash.isEmpty() || !validator.policiesProblems(manifest).isEmpty()) {
            return PoliciesVerdict.CHANGED;
        }
        boolean recorded = current.pending() && (hash.get().equals(current.pendingHash()) || "manifest".equals(current.pendingSource()));
        if (!recorded) {
            try {
                recordServerPolicies(server, manifest, hash.get());
            } catch (DataAccessException e) {
                log.warn("{}: the policies the server presented could not be recorded: {}", server.serverId(), e.getClass().getName());
            }
        }
        return PoliciesVerdict.CHANGED;
    }

    private void recordServerPolicies(McpServer server, JsonNode manifest, String hash) {
        String reported = manifest.path("version").asString(null);
        boolean valid = reported != null && SEMVER.matcher(reported).matches();
        boolean[] touched = {false};
        store.locked(server.serverId(), tx -> {
            if (tx.config().isEmpty()) {
                return null;
            }
            StoredPolicies current = tx.policies();
            if (!current.approved() || hash.equals(current.approvedHash())
                    || (current.pending() && (hash.equals(current.pendingHash()) || "manifest".equals(current.pendingSource())))) {
                return null;
            }
            String namespace = manifest.path("policies").path("namespace").asString();
            if (tx.namespaceOwner(namespace).filter(owner -> !owner.equals(server.serverId())).isPresent()) {
                return null;
            }
            tx.savePolicies(new StoredPolicies(current.approvedHash(), current.approvedPolicies(), current.approvedResourceTypes(),
                    current.approvedVersion(), hash, manifest.get("policies"), manifest.get("resourceTypes"),
                    valid ? reported : "0.0.0-invalid", "server"));
            touched[0] = true;
            return null;
        });
        if (touched[0]) {
            take(server.serverId());
            audit.emit(AuditEvent.of("admin_change", UuidV7.next(), componentId).server(server.serverId()).reason("policies_changed")
                    .definitionHash(hash).outcome("ok"));
        }
    }

    private void dropServerPending(String serverId) {
        boolean[] touched = {false};
        store.locked(serverId, tx -> {
            if (tx.config().isEmpty()) {
                return null;
            }
            StoredPolicies current = tx.policies();
            if (current.approved() && current.pending() && "server".equals(current.pendingSource())) {
                tx.savePolicies(new StoredPolicies(current.approvedHash(), current.approvedPolicies(), current.approvedResourceTypes(),
                        current.approvedVersion(), null, null, null, null, null));
                touched[0] = true;
            }
            return null;
        });
        if (touched[0]) {
            take(serverId);
        }
    }

    /** What a running server may leave behind: for a server behind an adapter its own definitions come from the adapter (CC-206). */
    private static String presentedSource(McpServer server) {
        return server.adapter() ? "adapter" : "server";
    }

    private boolean needsRecording(McpServer server, Map<String, Verdict> verdicts, Map<String, String> changedHashes) {
        String presented = presentedSource(server);
        RegisteredServer state = held.get(server.serverId());
        if (state == null) {
            return false;
        }
        for (Map.Entry<String, Verdict> verdict : verdicts.entrySet()) {
            RegisteredTool tool = state.tools().get(verdict.getKey());
            RegisteredTool.Pending pending = tool == null ? null : tool.pending();
            if (verdict.getValue() == Verdict.CHANGED && changedHashes.containsKey(verdict.getKey())
                    && (pending == null || (presented.equals(pending.source()) && !pending.hash().equals(changedHashes.get(verdict.getKey()))))) {
                return true;
            }
            if (verdict.getValue() == Verdict.INTACT && pending != null && presented.equals(pending.source())) {
                return true;
            }
        }
        return false;
    }

    private void recordServerEntries(McpServer server, Map<String, JsonNode> live, String serverVersion, Map<String, Verdict> verdicts,
                                     Map<String, String> changedHashes, PoliciesVerdict onPolicies) {
        boolean[] touched = {false};
        String presented = presentedSource(server);
        List<AutoApproval> auto = new java.util.ArrayList<>();
        store.locked(server.serverId(), tx -> {
            if (tx.config().isEmpty()) {
                return null;
            }
            boolean policiesPending = tx.policies().pending();
            boolean policiesIntact = onPolicies == PoliciesVerdict.INTACT || server.adapter() && onPolicies == PoliciesVerdict.UNKNOWN;
            boolean accepting = policiesIntact && autoAccepting();
            Map<String, RegisteredTool> tools = tx.tools();
            verdicts.forEach((name, verdict) -> {
                RegisteredTool tool = tools.get(name);
                if (tool == null || tool.approved() == null) {
                    return;
                }
                RegisteredTool.Pending pending = tool.pending();
                ToolDefinition approved = server.tools().get(name);
                if (verdict == Verdict.INTACT && pending != null && presented.equals(pending.source())) {
                    tx.saveTool(tool.withPending(null));
                    touched[0] = true;
                } else if (verdict == Verdict.CHANGED && approved != null && changedHashes.containsKey(name)
                        && (pending == null || (presented.equals(pending.source()) && !pending.hash().equals(changedHashes.get(name))))) {
                    ObjectNode entry = definitionCheck.entryOf(server, approved);
                    ObjectNode full = json.createObjectNode();
                    full.put("name", name);
                    if (entry.has("risk")) {
                        full.set("risk", entry.get("risk"));
                        full.set("action", entry.get("action"));
                    }
                    // The group is in the hash; an approval of the entry keeps it, as it keeps the risk.
                    if (entry.has("additionalGroup")) {
                        full.set("additionalGroup", entry.get("additionalGroup"));
                    }
                    full.set("resourceRefs", entry.get("resourceRefs"));
                    full.set("definition", live.get(name));
                    full.put("definitionHash", changedHashes.get(name));
                    boolean valid = serverVersion != null && SEMVER.matcher(serverVersion).matches();
                    if (serverVersion != null && !valid) {
                        log.warn("{}: the server reported a version that is no SemVer; the pending entry of {} says so", server.serverId(), name);
                    }
                    // The schema wants a SemVer; a value that is none must not look like the approved version in the diff.
                    String version = valid ? serverVersion : serverVersion == null ? tool.approved().version() : "0.0.0-invalid";
                    RegisteredTool waiting = tool.withPending(new RegisteredTool.Pending(full, changedHashes.get(name), version, "changed", presented,
                            tool.approved().credentialJson()));
                    if (accepting && DescriptionAutoAccept.tool(server.system(), waiting.approved(), waiting.pending(), server.foreign(), policiesPending)
                            .isPresent() && allowAutoApproval(server.serverId())) {
                        tx.saveTool(approvedAsBefore(waiting));
                        auto.add(new AutoApproval(null, name, waiting.approved().hash(), waiting.pending().hash()));
                    } else {
                        tx.saveTool(waiting);
                    }
                    touched[0] = true;
                }
            });
            return null;
        });
        if (touched[0]) {
            take(server.serverId());
            auto.forEach(approval -> autoApproved(UuidV7.next(), server.serverId(), approval));
        }
    }

    /**
     * A server whose policies are pending while others are approved is looked at again without waiting for a user: its tools are blocked, so
     * no list of a user reads its definitions, and one that went back to the approved policies would stay blocked until the next pull of
     * the loop.
     */
    public void recheckPendingPolicies() {
        for (RegisteredServer state : List.copyOf(held.values())) {
            if (state.policies().approved() && state.policies().pending()) {
                servers.find(state.serverId()).ifPresent(this::observePolicies);
            }
        }
    }

    /**
     * Takes the stored state that another instance wrote or changed since this one looked (HA: instances share the tables, not
     * memory). A state that is unchanged is left alone.
     */
    public void reloadChanged() {
        java.util.Set<String> reconfigured = refreshServers();
        List<RegistryStore.StoredServer> all = store.servers();
        for (RegistryStore.StoredServer stored : all) {
            RegisteredServer now = read(stored);
            RegisteredServer before = held.get(stored.serverId());
            if (now != null && (!now.equals(before) || reconfigured.contains(stored.serverId()))) {
                take(stored.serverId());
            }
        }
        // A state that is gone from the store (a server was removed, or an operator emptied the tables) is gone from here too: nothing
        // stays approved on memory alone.
        for (String serverId : List.copyOf(held.keySet())) {
            // The list was read before this loop: a server created and registered in between is in held but not in the list, so the store is asked again.
            if ((all.stream().noneMatch(stored -> stored.serverId().equals(serverId)) && store.findServer(serverId).isEmpty())
                    || servers.find(serverId).isEmpty()) {
                RegisteredServer gone = held.remove(serverId);
                servers.forgetState(serverId);
                guard.forget(serverId);
                onChange.run();
                log.warn("{}: the stored state is gone, {} tools are no longer served", serverId, gone == null ? 0 : gone.tools().size());
            }
        }
        if (!reconfigured.isEmpty()) {
            onChange.run();
        }
    }

    private RegisteredServer read(RegistryStore.StoredServer stored) {
        if (servers.find(stored.serverId()).isEmpty()) {
            return null;
        }
        return new RegisteredServer(stored.serverId(), stored.manifest().path("system").asString(),
                stored.manifest().path("version").asString(), stored.manifest(), stored.source(), store.tools(stored.serverId()),
                store.policiesOf(stored.serverId()), store.entries(stored.serverId()), stored.contractsVersion());
    }

    /** Reads the stored state of a server into memory and hands the approved tools to the server registry. */
    private RegisteredServer take(String serverId) {
        Optional<RegistryStore.StoredServer> stored = store.findServer(serverId);
        Optional<McpServer> server = servers.find(serverId);
        if (stored.isEmpty() || server.isEmpty()) {
            return null;
        }
        RegisteredServer state = read(stored.get());
        List<Rejection> rejections = new java.util.ArrayList<>(validator.check(state.manifest(), server.get()));
        // The kind of manifest must be the kind of server: the registry says whether it is behind an adapter, and the manifest cannot say otherwise.
        if ("adapter".equals(state.manifest().path("source").asString(null)) != server.get().adapter()) {
            rejections.add(new Rejection("adapter_mode_mismatch", "the held manifest is not of the kind the server is registered as"));
        }
        if (!rejections.isEmpty()) {
            log.error("held manifest of {} is no longer acceptable, the server is disabled: {}", serverId,
                    String.join("; ", rejections.stream().map(r -> r.reason() == null ? r.message() : r.reason()).toList()));
        }
        RegisteredServer before = held.put(serverId, state);
        boolean policiesApproved = server.get().adapter() || (state.policies().approved() && !state.policies().pending());
        servers.apply(serverId, new ServerRegistry.Applied(state.version(), state.tools(), store.floors(serverId), rejections.isEmpty(),
                policiesApproved, state.entries(), state.contractsVersion(), json.writeValueAsString(state.manifest().path("credential"))));
        if (!state.equals(before)) {
            // A change of entries or contractsVersion alone (the manifest holds them too) leaves the tools as they were: the last good reading of their definitions stays.
            if (before == null || !sameToolsAndPolicies(before, state)) {
                guard.forget(serverId);
            }
            onChange.run();
        }
        return state;
    }

    private static boolean sameToolsAndPolicies(RegisteredServer a, RegisteredServer b) {
        return new RegisteredServer(a.serverId(), a.system(), a.version(), null, a.source(), a.tools(), a.policies(), Map.of(), null)
                .equals(new RegisteredServer(b.serverId(), b.system(), b.version(), null, b.source(), b.tools(), b.policies(), Map.of(), null));
    }

    /** The gateway approved the new text by itself: no administrator, the hash that was in force and the one that is. */
    private void autoApproved(String requestId, String serverId, AutoApproval approval) {
        AuditEvent event = approval.kind() == null ? AuditEvent.of("admin_change", requestId, componentId).server(serverId).tool(approval.name())
                : entryEvent(requestId, serverId, approval.kind(), approval.name());
        audit.emit(event.reason("description_change_auto_approved").definitionHashBefore(approval.hashBefore()).definitionHash(approval.hashAfter())
                .outcome("ok"));
    }

    private void changed(String requestId, String serverId, RegistryPlanner.Change change) {
        AuditEvent event = AuditEvent.of("admin_change", requestId, componentId).server(serverId).tool(change.tool())
                .reason(change.kind()).definitionHash(change.hash()).outcome("ok");
        audit.emit(event);
    }

    private void denied(String requestId, String serverId, String reason) {
        if (reason != null) {
            audit.emit(AuditEvent.of("admin_change", requestId, componentId).server(serverId).reason(reason).outcome("denied"));
        }
    }
}
