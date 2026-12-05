package pl.aiwcorpo.mcp.gateway.jwt;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.function.LongSupplier;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;

/**
 * Issues the internal JWT (C2): a new token for every HTTP request to a server or the broker. {@code tool} only for tools/call and the
 * broker resolve (CC-038); the service variant only where C2 allows it, which the callers decide. The claim {@code use} says what the
 * token is for (CC-249): {@code call} for the MCP endpoint of a server and for the broker, {@code policy-data} for
 * {@code POST /.well-known/mcp-policy-data}. The manifest of a server is pulled without a token. A receiver refuses a token
 * of another purpose, so a token minted for one request cannot be replayed for another kind.
 */
public final class InternalTokenIssuer {

    public static final String SERVICE_SUBJECT = "system:mcp-gateway";

    public static final String CALL = "call";
    public static final String POLICY_DATA = "policy-data";
    public static final String CONNECTOR_CONFIG = "connector-config";

    /** The value of {@code pty} for an autonomous agent (CC-260); a human carries no {@code pty}, and {@code user} is not a valid value. */
    public static final String AGENT = "agent";

    private final SigningKeys keys;
    private final String issuer;
    private final Duration lifetime;
    private final LongSupplier policyRevision;
    private final Clock clock;

    public InternalTokenIssuer(SigningKeys keys, String issuer, Duration lifetime, LongSupplier policyRevision, Clock clock) {
        if (lifetime.isNegative() || lifetime.isZero() || lifetime.compareTo(Duration.ofSeconds(60)) > 0) {
            throw new IllegalStateException("internal JWT lifetime must be in (0, 60 s] (C2)");
        }
        this.keys = keys;
        this.issuer = issuer;
        this.lifetime = lifetime;
        this.policyRevision = policyRevision;
        this.clock = clock;
    }

    /** User variant; {@code tool} is the server-side name or null. The token carries no endpoint filter (C2 has no claim for it). */
    public String forUser(String audience, GatewayUser user, String tool, String requestId) {
        return forUser(audience, user, tool, requestId, null, null);
    }

    /**
     * As above; {@code risk} and {@code action} are the classification of the administrator of a tool of an adapter (CC-226), given by the
     * caller only for a server in adapter mode. They become {@code mcp_risk} and {@code mcp_action} only together, only as a pair that fits and
     * only with a {@code tool}: anything else is left out, and the sidecar then refuses the call.
     */
    public String forUser(String audience, GatewayUser user, String tool, String requestId, String risk, String action) {
        return forUser(audience, user, tool, null, requestId, risk, action);
    }

    /**
     * As above with the claim {@code resource} (CC-260): the URI a {@code resources/read} asks for, which the server must find equal to
     * {@code params.uri}. At most one of {@code tool} and {@code resource}; a token for a resource carries no classification.
     * An agent gets {@code pty: agent}. Only a receiver at contractsVersion 8.0.0 or later may be sent it, so the senders ({@code UpstreamSessions},
     * {@code BrokerClient}) refuse an agent before they build a token for an older one.
     */
    public String forUser(String audience, GatewayUser user, String tool, String resource, String requestId, String risk, String action) {
        if (tool != null && resource != null) {
            throw new IllegalArgumentException("a token names a tool or a resource, not both");
        }
        JWTClaimsSet.Builder claims = common(audience, requestId)
                .subject(user.sub())
                .claim("usr", user.username())
                .claim("grp", user.mcpGroups())
                .claim("azp", user.client());
        if (user.isAgent()) {
            claims.claim("pty", AGENT);
        }
        if (tool != null) {
            claims.claim("tool", tool);
            if (fits(risk, action)) {
                claims.claim("mcp_risk", risk).claim("mcp_action", action);
            }
        }
        if (resource != null) {
            claims.claim("resource", resource);
        }
        return sign(claims.build());
    }

    /** READ_ONLY with read, UPDATE with update or admin, DESTRUCTIVE with delete or admin (CC-207). */
    private static boolean fits(String risk, String action) {
        return risk != null && action != null && switch (risk) {
            case "READ_ONLY" -> "read".equals(action);
            case "UPDATE" -> "update".equals(action) || "admin".equals(action);
            case "DESTRUCTIVE" -> "delete".equals(action) || "admin".equals(action);
            default -> false;
        };
    }

    /** Service variant (no user) for a call: C2 allows it for initialize, tools/list, ping and the broker's GET /v1/systems. */
    public String forService(String audience, String requestId) {
        return service(audience, requestId, CALL, policyRevision.getAsLong());
    }

    /** The push of policy data: {@code prv} is the revision of the body that goes with the token, not the revision this instance last read. */
    public String forPolicyData(String audience, String requestId, long revision) {
        return service(audience, requestId, POLICY_DATA, revision);
    }

    /**
     * The push and the removal of the configuration of a foreign server at the connector: the service variant, {@code aud} the serverId of the path,
     * {@code prv} the revision of the body (for the removal the last revision of the gateway).
     */
    public String forConnectorConfig(String audience, String requestId, long revision) {
        return service(audience, requestId, CONNECTOR_CONFIG, revision);
    }

    private String service(String audience, String requestId, String use, long revision) {
        return sign(common(audience, requestId, use, revision).subject(SERVICE_SUBJECT).claim("grp", List.of()).build());
    }

    private JWTClaimsSet.Builder common(String audience, String requestId) {
        return common(audience, requestId, CALL, policyRevision.getAsLong());
    }

    private JWTClaimsSet.Builder common(String audience, String requestId, String use, long revision) {
        Instant now = Instant.now(clock);
        return new JWTClaimsSet.Builder()
                .issuer(issuer)
                .audience(audience)
                .claim("use", use)
                .claim("rid", requestId)
                .claim("prv", revision)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plus(lifetime)))
                .jwtID(UuidV7.next());
    }

    private String sign(JWTClaimsSet claims) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(keys.active().getKeyID())
                    .type(JOSEObjectType.JWT).build(), claims);
            jwt.sign(new ECDSASigner(keys.active()));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Signing the internal JWT failed", e);
        }
    }
}
