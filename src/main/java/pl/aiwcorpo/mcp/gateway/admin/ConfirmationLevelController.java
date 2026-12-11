package pl.aiwcorpo.mcp.gateway.admin;

import java.io.IOException;
import java.util.Optional;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import pl.aiwcorpo.mcp.gateway.audit.AuditEvent;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.config.GatewayProperties;
import pl.aiwcorpo.mcp.gateway.confirm.ConfirmationLevels;
import pl.aiwcorpo.mcp.gateway.confirm.ConfirmationPolicy;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings.Level;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettingsService;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * C5 {@code getConfirmationLevel} and {@code putConfirmationLevel} for the calling user, the {@code sub} of the BFF's user token:
 * the confirmation policy of the security settings in force and the user's own level. A user only raises it from the floor; a change that lowers the effective level
 * needs a fresh MFA (C5 Fresh MFA), raising needs nothing. A change is audited as {@code admin_change} with reason
 * {@code confirmation_level_changed} with {@code levelBefore} and {@code levelAfter}.
 */
@RestController
@RequestMapping("/admin/v1/me/confirmation-level")
public class ConfirmationLevelController {

    private static final int MAX_BODY = 1024;

    private final ConfirmationLevels levels;
    private final ObjectProvider<SecuritySettingsService> settings;
    private final FreshMfa mfa;
    private final AuditLog audit;
    private final String componentId;
    private final AdminResponses responses;
    private final JsonMapper json;
    private final JsonMapper requestJson;

    public ConfirmationLevelController(ConfirmationLevels levels, ObjectProvider<SecuritySettingsService> settings, FreshMfa mfa, AuditLog audit,
                                       GatewayProperties properties, JsonMapper json, @Qualifier("requestJson") JsonMapper requestJson) {
        this.levels = levels;
        this.settings = settings;
        this.mfa = mfa;
        this.audit = audit;
        this.componentId = properties.componentId();
        this.responses = new AdminResponses(json);
        this.json = json;
        this.requestJson = requestJson;
    }

    @GetMapping
    public ResponseEntity<String> get(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        String requestId = AdminResponses.requestId(request);
        Optional<Level> stored = levels.stored(GatewayUser.from(token).sub());
        return responses.ok(requestId, view(levels.policy(), stored.orElse(null)));
    }

    @PutMapping
    public ResponseEntity<String> put(@AuthenticationPrincipal Jwt token, HttpServletRequest request) throws IOException {
        String requestId = AdminResponses.requestId(request);
        JsonNode body = body(request);
        if (body == null || !body.isObject() || body.size() != 1 || !body.has("level") || !(body.get("level").isString() || body.get("level").isNull())) {
            return responses.error(HttpStatus.BAD_REQUEST, requestId, "invalid_request", null, null);
        }
        GatewayUser user = GatewayUser.from(token);
        String requested = body.get("level").isNull() ? null : body.get("level").asString();
        Level current = levels.stored(user.sub()).orElse(null);
        // The service needs the database and is asked for at the first request, as in DeploymentConfiguration. read() throws when the store does not answer (503); the fail-closed values of effective() would turn that into a false 409 here.
        ConfirmationPolicy policy = ConfirmationPolicy.of(settings.getObject().read().view().settings());
        ConfirmationPolicy.Choice choice = policy.choose(current, requested, mfa.fresh(token));
        if (!choice.ok()) {
            if (choice.status() == 401) {
                mfa.refused(token, requestId, "putConfirmationLevel");
            }
            return responses.error(HttpStatus.valueOf(choice.status()), requestId, choice.error(), null, null);
        }
        if (choice.stored() != current) {
            levels.store(user.sub(), choice.stored());
            audit.emit(AuditEvent.of("admin_change", requestId, componentId).userWithoutClient(user).reason("confirmation_level_changed")
                    .confirmationLevel(current == null ? null : current.wire(), choice.stored() == null ? null : choice.stored().wire())
                    .outcome("ok"));
        }
        return responses.ok(requestId, view(policy, choice.stored()));
    }

    /** {@code userLevel} is the stored choice, also without {@code userChoice}: a choice above the default still counts then. */
    private ObjectNode view(ConfirmationPolicy policy, Level userLevel) {
        ObjectNode view = json.createObjectNode();
        view.put("floor", policy.floor().wire());
        view.put("default", policy.defaultLevel().wire());
        view.put("userChoice", policy.userChoice());
        if (userLevel != null) {
            view.put("userLevel", userLevel.wire());
        } else {
            view.putNull("userLevel");
        }
        view.put("effectiveLevel", policy.effective(userLevel).wire());
        return view;
    }

    private JsonNode body(HttpServletRequest request) throws IOException {
        byte[] raw = request.getInputStream().readNBytes(MAX_BODY + 1);
        if (raw.length > MAX_BODY) {
            return null;
        }
        try {
            return requestJson.readTree(raw);
        } catch (JacksonException e) {
            return null;
        }
    }

    @ExceptionHandler(DataAccessException.class)
    ResponseEntity<String> database(DataAccessException e, HttpServletRequest request) {
        org.slf4j.LoggerFactory.getLogger(ConfirmationLevelController.class).error("confirmation level database error: {}", e.getClass().getName());
        return responses.unavailable(AdminResponses.requestId(request), 10);
    }
}
