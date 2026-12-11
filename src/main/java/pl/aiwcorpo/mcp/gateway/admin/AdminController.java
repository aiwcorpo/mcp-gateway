package pl.aiwcorpo.mcp.gateway.admin;

import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.confirm.ConfirmationLevels;
import pl.aiwcorpo.mcp.gateway.authz.ToolAuthorizer;
import pl.aiwcorpo.mcp.gateway.authz.ToolDecision;
import pl.aiwcorpo.mcp.gateway.jwt.UuidV7;
import pl.aiwcorpo.mcp.gateway.killswitch.KillSwitches;
import pl.aiwcorpo.mcp.gateway.registry.DefinitionGuard;
import pl.aiwcorpo.mcp.gateway.registry.PrimitiveKind;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredEntry;
import pl.aiwcorpo.mcp.gateway.registry.RegistryService;
import pl.aiwcorpo.mcp.gateway.server.McpServer;
import pl.aiwcorpo.mcp.gateway.server.ServerRegistry;
import pl.aiwcorpo.mcp.gateway.server.ToolDefinition;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * C5 for the portal BFF on the internal TLS port: the catalog with the caller's access and the policy status.
 * "Caller" is the {@code sub} of the BFF's user token (aud mcp-gateway-admin); the mTLS client name was checked by
 * {@link AdminClientCertificateFilter}.
 */
@RestController
@RequestMapping("/admin/v1")
public class AdminController {

    private static final Pattern REQUEST_ID = Pattern.compile("^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$");

    private final ServerRegistry registry;
    private final ToolAuthorizer authorizer;
    private final JsonMapper json;
    private final String componentId;
    private final DefinitionGuard definitionGuard;
    private final KillSwitches killSwitches;
    private final RegistryService registered;
    private final ConfirmationLevels levels;

    public AdminController(ServerRegistry registry, ToolAuthorizer authorizer, JsonMapper json, String componentId,
                           DefinitionGuard definitionGuard, KillSwitches killSwitches, RegistryService registered) {
        this(registry, authorizer, json, componentId, definitionGuard, killSwitches, registered, ConfirmationLevels.writesOnly());
    }

    /** @param levels the confirmation level of the caller, for {@code requiresConfirmation} of each tool */
    public AdminController(ServerRegistry registry, ToolAuthorizer authorizer, JsonMapper json, String componentId,
                           DefinitionGuard definitionGuard, KillSwitches killSwitches, RegistryService registered,
                           ConfirmationLevels levels) {
        this.levels = levels;
        this.registered = registered;
        this.registry = registry;
        this.authorizer = authorizer;
        this.json = json;
        this.componentId = componentId;
        this.definitionGuard = definitionGuard;
        this.killSwitches = killSwitches;
    }

    @GetMapping("/catalog")
    public ResponseEntity<String> catalog(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        GatewayUser user = GatewayUser.from(token);
        // Without the state of the switches the catalog could show a switched tool as available (fail-closed, CC-194).
        if (!killSwitches.readable()) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE).header("X-Request-Id", requestId(request))
                    .header("Retry-After", "10").cacheControl(CacheControl.noStore()).contentType(MediaType.APPLICATION_JSON)
                    .body("{\"error\":\"upstream_unavailable\"}");
        }
        ObjectNode body = json.createObjectNode();
        ArrayNode servers = body.putArray("servers");
        ConfirmationLevels.Rule codeRule = levels.forUser(user);
        for (McpServer server : registry.all()) {
            ObjectNode entry = servers.addObject();
            entry.put("serverId", server.serverId());
            entry.put("system", server.system());
            entry.put("version", server.version());
            ArrayNode tools = entry.putArray("tools");
            for (ToolDefinition tool : server.tools().values()) {
                ToolDecision decision = authorizer.forCatalog(user, server, tool);
                ObjectNode item = tools.addObject();
                item.put("name", server.qualifiedName(tool));
                if (tool.title() != null) {
                    item.put("title", tool.title());
                }
                item.put("description", tool.description());
                item.put("risk", tool.risk().name());
                item.put("action", tool.action());
                item.put("access", decision.allowed() ? "granted" : "denied");
                item.set("requiredEntitlements", json.valueToTree(authorizer.requiredEntitlements(server, tool)));
                // The first reason of the list wins when several apply (CC-194): an emergency switch, a definition waiting for approval,
                // the settings of the server or an overrides policy.
                String disabledBy = killSwitches.status(server.serverId(), tool.name()) == KillSwitches.Status.ON ? "kill_switch"
                        : !definitionGuard.lastKnownIntact(server.serverId(), tool.name()) ? "approval"
                        : !decision.allowed() && "tool_disabled".equals(decision.reason()) ? "configuration" : null;
                item.put("disabled", disabledBy != null);
                if (disabledBy != null) {
                    item.put("disabledBy", disabledBy);
                }
                item.put("requiresConfirmation", codeRule.of(server.serverId(), tool.name(), tool.risk().name()).required());
            }
            catalogEntries(user, server, entry);
        }
        return respond(HttpStatus.OK, requestId(request), body);
    }

    /**
     * The approved resources, templates and prompts of a server (CC-265). {@code access} is the decision of Cedar ({@code read_resource} or
     * {@code get_prompt}) for the user at the level of the entry, and the groups that usually grant it are the one of the system for reading
     * and the {@code additionalGroup} of the entry, as for a tool.
     */
    private void catalogEntries(GatewayUser user, McpServer server, ObjectNode serverNode) {
        registered.registered(server.serverId()).ifPresent(state -> {
            for (PrimitiveKind kind : PrimitiveKind.values()) {
                List<RegisteredEntry> approved = state.entries(kind).values().stream().filter(e -> e.approved() != null).toList();
                if (approved.isEmpty()) {
                    continue;
                }
                ArrayNode list = serverNode.putArray(kind.field());
                for (RegisteredEntry entry : approved) {
                    JsonNode definition = entry.approved().entry().path("definition");
                    ObjectNode item = list.addObject();
                    item.put("name", kind == PrimitiveKind.PROMPT ? server.system() + "__" + entry.name() : entry.name());
                    if (definition.path("title").isString()) {
                        item.put("title", definition.path("title").asString());
                    }
                    item.put("description", definition.path("description").asString());
                    if (kind == PrimitiveKind.RESOURCE) {
                        item.put("uri", definition.path("uri").asString());
                    } else if (kind == PrimitiveKind.RESOURCE_TEMPLATE) {
                        item.put("uriTemplate", definition.path("uriTemplate").asString());
                    }
                    boolean allowed = kind == PrimitiveKind.PROMPT
                            ? Optional.ofNullable(server.primitives().prompts().get(entry.name())).map(p -> authorizer.getForCatalog(user, server, p).allowed()).orElse(false)
                            : Optional.ofNullable(server.primitives().resources().get(entry.name())).map(r -> authorizer.readForCatalog(user, server, r).allowed()).orElse(false);
                    item.put("access", allowed ? "granted" : "denied");
                    ArrayNode entitlements = item.putArray("requiredEntitlements");
                    entitlements.add("mcp-" + server.system() + "-read");
                    String additionalGroup = entry.approved().entry().path("additionalGroup").asString(null);
                    if (additionalGroup != null) {
                        entitlements.add(additionalGroup);
                    }
                    KillSwitches.Status status = kind == PrimitiveKind.PROMPT ? killSwitches.statusOfPrompt(server.serverId(), entry.name())
                            : killSwitches.statusOfResource(server.serverId(), entry.name());
                    String disabledBy = status == KillSwitches.Status.ON ? "kill_switch" : entry.pending() != null ? "approval"
                            : !server.enabled() ? "configuration" : null;
                    item.put("disabled", disabledBy != null);
                    if (disabledBy != null) {
                        item.put("disabledBy", disabledBy);
                    }
                }
            }
        });
    }

    /** The revision of the policy data in force on this instance (C5 getPolicyStatus); other instances report themselves. */
    @GetMapping("/policy/status")
    public ResponseEntity<String> policyStatus(HttpServletRequest request) {
        ObjectNode body = json.createObjectNode();
        ObjectNode instance = body.putArray("instances").addObject();
        instance.put("instanceId", componentId + "-" + instanceName());
        instance.put("revision", authorizer.policyRevision());
        return respond(HttpStatus.OK, requestId(request), body);
    }

    private static String instanceName() {
        String host = System.getenv("HOSTNAME");
        return host == null || host.isBlank() ? "0" : host.replaceAll("[^A-Za-z0-9.-]", "");
    }

    /** The BFF's UUIDv7 (CC-047) when it is one, else a fresh one; always returned in X-Request-Id. */
    private static String requestId(HttpServletRequest request) {
        String offered = request.getHeader("X-Request-Id");
        return offered != null && REQUEST_ID.matcher(offered).matches() ? offered : UuidV7.next();
    }

    private ResponseEntity<String> respond(HttpStatus status, String requestId, JsonNode body) {
        return ResponseEntity.status(status).header("X-Request-Id", requestId).cacheControl(CacheControl.noStore())
                .contentType(MediaType.APPLICATION_JSON).body(json.writeValueAsString(body));
    }
}
