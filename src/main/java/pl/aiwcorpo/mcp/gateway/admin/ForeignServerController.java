package pl.aiwcorpo.mcp.gateway.admin;

import java.io.IOException;
import java.net.URI;
import java.util.regex.Pattern;

import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.registry.ForeignServerAdmin;
import pl.aiwcorpo.mcp.gateway.registry.Outcome;
import pl.aiwcorpo.mcp.gateway.registry.ServerAdmin;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * C5 foreign servers: {@code POST /admin/v1/foreign-servers} (the only place where one is registered), {@code GET} and {@code PATCH
 * /admin/v1/foreign-servers/{serverId}}. Group {@code mcp-platform-admin}; the add and a change need a fresh MFA (a change that only switches the
 * server off does not), and the document has an {@code ETag} that {@code PATCH} sends back in {@code If-Match}. Approving the connection, refreshing
 * and removing are the operations of {@code /admin/v1/servers}.
 */
@RestController
@RequestMapping("/admin/v1/foreign-servers")
public class ForeignServerController {

    private static final int MAX_BODY = 64 * 1024;
    private static final Pattern SERVER_ID = Pattern.compile("^mcp-[a-z][a-z0-9]{1,30}$");

    private final FreshMfa mfa;
    private final ForeignServerAdmin foreign;
    private final ServerAdmin servers;
    private final AdminResponses responses;
    private final JsonMapper json;

    /** @param servers shows the {@code ServerConfig} that the add answers with */
    public ForeignServerController(ForeignServerAdmin foreign, ServerAdmin servers, JsonMapper json, FreshMfa mfa) {
        this.mfa = mfa;
        this.foreign = foreign;
        this.servers = servers;
        this.responses = new AdminResponses(json);
        this.json = json;
    }

    @PostMapping
    public ResponseEntity<String> create(@AuthenticationPrincipal Jwt token, HttpServletRequest request) throws IOException {
        String requestId = AdminResponses.requestId(request);
        if (!RegistryController.administrator(token)) {
            return responses.error(HttpStatus.FORBIDDEN, requestId, "access_denied", null, null);
        }
        if (!mfa.fresh(token)) {
            mfa.refused(token, requestId, "createForeignServer");
            return responses.error(HttpStatus.UNAUTHORIZED, requestId, "step_up_required", null, null);
        }
        Outcome<ServerAdmin.Item> outcome = foreign.create(requestId, body(request), GatewayUser.from(token));
        if (outcome.status() == Outcome.Status.CREATED) {
            ServerAdmin.Item item = outcome.value();
            return withEtag(HttpStatus.CREATED, requestId, item).header(HttpHeaders.LOCATION,
                    URI.create("/admin/v1/foreign-servers/" + item.config().serverId()).toString()).body(json.writeValueAsString(
                            servers.view(item.config())));
        }
        return ServerController.failure(responses, outcome, requestId);
    }

    @GetMapping("/{serverId}")
    public ResponseEntity<String> get(@PathVariable String serverId, @AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        String requestId = AdminResponses.requestId(request);
        if (!RegistryController.administrator(token)) {
            return responses.error(HttpStatus.FORBIDDEN, requestId, "access_denied", null, null);
        }
        if (!SERVER_ID.matcher(serverId).matches()) {
            return responses.error(HttpStatus.BAD_REQUEST, requestId, "invalid_request", null, null);
        }
        return foreign.get(serverId)
                .map(item -> withEtag(HttpStatus.OK, requestId, item).body(json.writeValueAsString(foreign.view(item.config()))))
                .orElseGet(() -> responses.error(HttpStatus.NOT_FOUND, requestId, "not_found_or_denied", null, null));
    }

    @PatchMapping("/{serverId}")
    public ResponseEntity<String> update(@PathVariable String serverId, @AuthenticationPrincipal Jwt token, HttpServletRequest request)
            throws IOException {
        String requestId = AdminResponses.requestId(request);
        if (!RegistryController.administrator(token)) {
            return responses.error(HttpStatus.FORBIDDEN, requestId, "access_denied", null, null);
        }
        String ifMatch = request.getHeader(HttpHeaders.IF_MATCH);
        if ((ifMatch != null && !PolicyService.wellFormedEtag(ifMatch)) || !SERVER_ID.matcher(serverId).matches()) {
            return responses.error(HttpStatus.BAD_REQUEST, requestId, "invalid_request", null, null);
        }
        JsonNode body = body(request);
        // Turning noneAgentsAllowed on needs the fresh MFA whatever else the body holds: such a body names auth, so it is never one that only disables.
        if (!FreshMfa.onlyDisables(body) && !mfa.fresh(token)) {
            mfa.refused(token, requestId, "updateForeignServer");
            return responses.error(HttpStatus.UNAUTHORIZED, requestId, "step_up_required", null, null);
        }
        Outcome<ServerAdmin.Item> outcome = foreign.update(requestId, serverId, ifMatch, body, GatewayUser.from(token));
        if (outcome.status() == Outcome.Status.OK) {
            return withEtag(HttpStatus.OK, requestId, outcome.value()).body(json.writeValueAsString(foreign.view(outcome.value().config())));
        }
        return ServerController.failure(responses, outcome, requestId);
    }

    private ResponseEntity.BodyBuilder withEtag(HttpStatus status, String requestId, ServerAdmin.Item item) {
        return ResponseEntity.status(status).header("X-Request-Id", requestId).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .header(HttpHeaders.ETAG, item.etag()).contentType(MediaType.APPLICATION_JSON);
    }

    /** The JSON body, or null when it is too large or not JSON: the operation answers 400. */
    private JsonNode body(HttpServletRequest request) throws IOException {
        byte[] raw = request.getInputStream().readNBytes(MAX_BODY + 1);
        if (raw.length > MAX_BODY) {
            return null;
        }
        try {
            return json.readTree(raw);
        } catch (JacksonException e) {
            return null;
        }
    }

    @ExceptionHandler({DataAccessException.class, ForeignServerAdmin.BrokerUnavailable.class})
    ResponseEntity<String> unavailable(RuntimeException e, HttpServletRequest request) {
        org.slf4j.LoggerFactory.getLogger(ForeignServerController.class).error("foreign server operation unavailable: {}", e.getClass().getName());
        return responses.unavailable(AdminResponses.requestId(request), 10);
    }
}
