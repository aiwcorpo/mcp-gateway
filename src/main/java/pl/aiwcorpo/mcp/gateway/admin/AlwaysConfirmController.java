package pl.aiwcorpo.mcp.gateway.admin;

import java.util.regex.Pattern;

import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import pl.aiwcorpo.mcp.gateway.audit.AuditEvent;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.confirm.AlwaysConfirmMarks;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredServer;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredTool;
import pl.aiwcorpo.mcp.gateway.registry.RegistryService;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * C5 mark "always with a code" of a tool (group {@code mcp-platform-admin}). Setting the mark tightens, so it needs no fresh MFA; removing it
 * loosens, so the fresh MFA is asked for before anything else. The mark belongs to the (server, tool) address and outlives its tool, which is why a
 * mark can be removed and listed after the tool left the registry.
 */
@RestController
public class AlwaysConfirmController {

    private static final Pattern SERVER_ID = Pattern.compile("^mcp-[a-z][a-z0-9]{1,30}$");
    private static final Pattern TOOL_NAME = Pattern.compile("^[a-z][a-z0-9]*(_[a-z0-9]+)*$");

    private final AlwaysConfirmMarks marks;
    private final RegistryService registry;
    private final AuditLog audit;
    private final String componentId;
    private final FreshMfa mfa;
    private final AdminResponses responses;
    private final JsonMapper json;

    public AlwaysConfirmController(AlwaysConfirmMarks marks, RegistryService registry, AuditLog audit, String componentId, JsonMapper json, FreshMfa mfa) {
        this.marks = marks;
        this.registry = registry;
        this.audit = audit;
        this.componentId = componentId;
        this.mfa = mfa;
        this.responses = new AdminResponses(json);
        this.json = json;
    }

    @GetMapping("/admin/v1/always-confirm")
    public ResponseEntity<String> list(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        String requestId = AdminResponses.requestId(request);
        if (!RegistryController.administrator(token)) {
            return responses.error(HttpStatus.FORBIDDEN, requestId, "access_denied", null, null);
        }
        ObjectNode body = json.createObjectNode();
        ArrayNode out = body.putArray("marks");
        marks.all().forEach(mark -> {
            ObjectNode item = out.addObject();
            item.put("serverId", mark.serverId());
            item.put("tool", mark.tool());
            if (tool(mark.serverId(), mark.tool()) == null) {
                item.put("registered", false);
            }
        });
        return responses.ok(requestId, body);
    }

    @PutMapping("/admin/v1/registry/servers/{serverId}/tools/{tool}/always-confirm")
    public ResponseEntity<String> put(@PathVariable String serverId, @PathVariable String tool, @AuthenticationPrincipal Jwt token,
                                      HttpServletRequest request) {
        String requestId = AdminResponses.requestId(request);
        if (!RegistryController.administrator(token)) {
            return responses.error(HttpStatus.FORBIDDEN, requestId, "access_denied", null, null);
        }
        if (!valid(serverId, tool)) {
            return responses.error(HttpStatus.BAD_REQUEST, requestId, "invalid_request", null, null);
        }
        RegisteredTool registered = tool(serverId, tool);
        if (registered == null) {
            return responses.error(HttpStatus.NOT_FOUND, requestId, "not_found_or_denied", null, null);
        }
        if (registered.approved() == null) {
            return responses.error(HttpStatus.UNPROCESSABLE_ENTITY, requestId, "tool_not_approved", null, null);
        }
        if ("READ_ONLY".equals(registered.approved().entry().path("risk").asString(""))) {
            return responses.error(HttpStatus.UNPROCESSABLE_ENTITY, requestId, "always_confirm_not_applicable", null, null);
        }
        GatewayUser administrator = GatewayUser.from(token);
        if (marks.put(serverId, tool, administrator.sub())) {
            audit.emit(AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(administrator).server(serverId).tool(tool)
                    .reason("always_confirm_set").outcome("ok"));
        }
        return responses.noContent(requestId);
    }

    @DeleteMapping("/admin/v1/registry/servers/{serverId}/tools/{tool}/always-confirm")
    public ResponseEntity<String> delete(@PathVariable String serverId, @PathVariable String tool, @AuthenticationPrincipal Jwt token,
                                         HttpServletRequest request) {
        String requestId = AdminResponses.requestId(request);
        if (!RegistryController.administrator(token)) {
            return responses.error(HttpStatus.FORBIDDEN, requestId, "access_denied", null, null);
        }
        if (!mfa.fresh(token)) {
            mfa.refused(token, requestId, "deleteToolAlwaysConfirm");
            return responses.error(HttpStatus.UNAUTHORIZED, requestId, "step_up_required", null, null);
        }
        if (!valid(serverId, tool)) {
            return responses.error(HttpStatus.BAD_REQUEST, requestId, "invalid_request", null, null);
        }
        // The mark outlives its tool: it is looked up by address, and a tool the registry no longer knows does not make a mark unremovable.
        GatewayUser administrator = GatewayUser.from(token);
        if (marks.delete(serverId, tool)) {
            audit.emit(AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(administrator).server(serverId).tool(tool)
                    .reason("always_confirm_removed").outcome("ok"));
            return responses.noContent(requestId);
        }
        if (tool(serverId, tool) == null) {
            return responses.error(HttpStatus.NOT_FOUND, requestId, "not_found_or_denied", null, null);
        }
        return responses.noContent(requestId);
    }

    private RegisteredTool tool(String serverId, String tool) {
        RegisteredServer server = registry.registered(serverId).orElse(null);
        return server == null ? null : server.tools().get(tool);
    }

    private static boolean valid(String serverId, String tool) {
        return SERVER_ID.matcher(serverId).matches() && tool.length() <= 64 && TOOL_NAME.matcher(tool).matches();
    }

    @ExceptionHandler(DataAccessException.class)
    ResponseEntity<String> database(DataAccessException e, HttpServletRequest request) {
        org.slf4j.LoggerFactory.getLogger(AlwaysConfirmController.class).error("always-confirm database error: {}", e.getClass().getName());
        return responses.unavailable(AdminResponses.requestId(request), 10);
    }
}
