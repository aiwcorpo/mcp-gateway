package pl.aiwcorpo.mcp.gateway.admin;

import java.io.IOException;

import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettingsRules;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettingsService;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * C5 security settings of the installation ({@code GET}, {@code PUT /admin/v1/settings/security}): one document with an {@code ETag} and
 * {@code If-Match}, group {@code mcp-platform-admin}. A document that loosens anything needs a fresh MFA, judged with the window in force before
 * the write; the portal asks for it and the gateway checks it on the token it gets.
 */
@RestController
@RequestMapping("/admin/v1/settings/security")
public class SecuritySettingsController {

    private static final int MAX_BODY = 4096;

    private final SecuritySettingsService settings;
    private final FreshMfa mfa;
    private final AdminResponses responses;
    private final JsonMapper json;
    private final JsonMapper requestJson;

    public SecuritySettingsController(SecuritySettingsService settings, JsonMapper json, JsonMapper requestJson, FreshMfa mfa) {
        this.settings = settings;
        this.mfa = mfa;
        this.responses = new AdminResponses(json);
        this.json = json;
        this.requestJson = requestJson;
    }

    @GetMapping
    public ResponseEntity<String> get(@AuthenticationPrincipal Jwt token, HttpServletRequest request) {
        String requestId = AdminResponses.requestId(request);
        if (!RegistryController.administrator(token)) {
            return responses.error(HttpStatus.FORBIDDEN, requestId, "access_denied", null, null);
        }
        return document(requestId, settings.read());
    }

    @PutMapping
    public ResponseEntity<String> put(@AuthenticationPrincipal Jwt token, HttpServletRequest request) throws IOException {
        String requestId = AdminResponses.requestId(request);
        if (!RegistryController.administrator(token)) {
            return responses.error(HttpStatus.FORBIDDEN, requestId, "access_denied", null, null);
        }
        String ifMatch = request.getHeader(HttpHeaders.IF_MATCH);
        if (ifMatch != null && !PolicyService.wellFormedEtag(ifMatch)) {
            return responses.error(HttpStatus.BAD_REQUEST, requestId, "invalid_request", null, null);
        }
        byte[] raw = request.getInputStream().readNBytes(MAX_BODY + 1);
        SecuritySettings requested = null;
        if (raw.length <= MAX_BODY) {
            try {
                requested = SecuritySettings.parse(requestJson.readTree(raw)).orElse(null);
            } catch (JacksonException e) {
                requested = null;
            }
        }
        if (requested == null) {
            return responses.error(HttpStatus.BAD_REQUEST, requestId, "invalid_request", null, null);
        }
        SecuritySettingsService.PutResult result = settings.put(requestId, ifMatch, requested,
                view -> mfa.fresh(token, java.time.Duration.ofSeconds(view.settings().adminMfaMaxAge()), view.adminMfaOff()), GatewayUser.from(token));
        return switch (result) {
            case SecuritySettingsService.PutResult.Done done -> document(requestId, done.document());
            case SecuritySettingsService.PutResult.PreconditionRequired required ->
                    responses.error(HttpStatus.PRECONDITION_REQUIRED, requestId, "precondition_required", null, null);
            case SecuritySettingsService.PutResult.PreconditionFailed failed ->
                    responses.error(HttpStatus.PRECONDITION_FAILED, requestId, "precondition_failed", null, null);
            case SecuritySettingsService.PutResult.Refused refused -> refusal(requestId, refused.refusal());
            case SecuritySettingsService.PutResult.StepUpRequired stepUp -> {
                mfa.refused(token, requestId, "putSecuritySettings");
                yield responses.error(HttpStatus.UNAUTHORIZED, requestId, "step_up_required", null, null);
            }
        };
    }

    private ResponseEntity<String> document(String requestId, SecuritySettingsService.Document document) {
        SecuritySettingsRules.View view = document.view();
        ObjectNode body = view.settings().toJson(json);
        SecuritySettingsRules.Bounds bounds = view.bounds();
        ObjectNode out = body.putObject("bounds");
        out.putObject("adminMfaMaxAge").put("min", bounds.adminMfaMaxAgeMin()).put("max", bounds.adminMfaMaxAgeMax());
        out.put("confirmationFloorMinimum", bounds.confirmationFloorMinimum().wire());
        out.put("confirmationUserChoiceAllowed", bounds.confirmationUserChoiceAllowed());
        out.put("autoAcceptDescriptionChangesAllowed", bounds.autoAcceptDescriptionChangesAllowed());
        if (view.adminMfaOff()) {
            body.put("adminMfaOff", true);
        }
        return ResponseEntity.ok().header("X-Request-Id", requestId).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .header(HttpHeaders.ETAG, document.etag()).contentType(MediaType.APPLICATION_JSON).body(json.writeValueAsString(body));
    }

    private ResponseEntity<String> refusal(String requestId, SecuritySettingsRules.Refusal refusal) {
        ObjectNode body = json.createObjectNode();
        body.put("error", refusal.error());
        if (refusal.min() != null) {
            body.put("min", refusal.min());
            body.put("max", refusal.max());
        }
        if (refusal.minimum() != null) {
            body.put("minimum", refusal.minimum());
        }
        return ResponseEntity.status(HttpStatus.UNPROCESSABLE_ENTITY).header("X-Request-Id", requestId).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .contentType(MediaType.APPLICATION_JSON).body(json.writeValueAsString(body));
    }

    @ExceptionHandler({DataAccessException.class, IllegalStateException.class})
    ResponseEntity<String> database(RuntimeException e, HttpServletRequest request) {
        org.slf4j.LoggerFactory.getLogger(SecuritySettingsController.class).error("security settings error: {}", e.getClass().getName());
        return responses.unavailable(AdminResponses.requestId(request), 10);
    }
}
