package pl.aiwcorpo.mcp.gateway.broker;

import java.util.List;
import java.util.function.BooleanSupplier;

import io.micrometer.core.instrument.MeterRegistry;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.server.CredentialPolicy;

/**
 * Credential for one tool call: cache first (only while the invalidation subscription is live), then the
 * broker. A credential of a type the server configuration does not accept is treated as a broker error.
 */
public class CredentialService {

    private final BrokerClient broker;
    private final TokenExchangeClient exchange;
    private final CredentialCache cache;
    private final BooleanSupplier invalidationsLive;
    private final MeterRegistry meters;

    public CredentialService(BrokerClient broker, TokenExchangeClient exchange, CredentialCache cache,
                             BooleanSupplier invalidationsLive, MeterRegistry meters) {
        this.broker = broker;
        this.exchange = exchange;
        this.cache = cache;
        this.invalidationsLive = invalidationsLive;
        this.meters = meters;
    }

    /** Whether the broker may be sent the claims of 8.0.0 ({@code pty}); asked before an agent's call, so that a refusal needs no traffic. */
    public boolean brokerAcceptsNewClaims() {
        return broker.acceptsNewClaims();
    }

    public Resolution resolve(GatewayUser user, String system, CredentialPolicy policy, String tool, String requestId) {
        return resolve(user, system, policy, tool, requestId, true);
    }

    /**
     * @param keepInCache false for a call that will not use the credential (the first call of a DESTRUCTIVE tool, which only creates
     *                    the pending confirmation): its result is not stored, the call with the code resolves again under its own requestId
     */
    public Resolution resolve(GatewayUser user, String system, CredentialPolicy policy, String tool, String requestId,
                              boolean keepInCache) {
        return resolve(user, system, policy, tool, null, requestId, keepInCache);
    }

    /** {@code resource}: the URI of a {@code resources/read} in place of the tool the broker is told the credential is for. */
    public Resolution resolve(GatewayUser user, String system, CredentialPolicy policy, String tool, String resource, String requestId,
                              boolean keepInCache) {
        List<String> scopes = policy.scopes().stream().sorted().toList();
        CredentialCache.Key key = new CredentialCache.Key(user.sub(), system, scopes, user.isAgent());
        boolean cacheUsable = invalidationsLive.getAsBoolean();
        long generation = cache.generation();
        if (cacheUsable) {
            Credential cached = cache.get(key);
            if (cached != null) {
                meters.counter("mcp.gateway.credential.cache", "result", "hit").increment();
                return new Resolution.Granted(cached, true);
            }
            meters.counter("mcp.gateway.credential.cache", "result", "miss").increment();
        } else {
            meters.counter("mcp.gateway.credential.cache", "result", "bypass").increment();
        }

        String subjectToken = null;
        if (policy.tokenExchange()) {
            subjectToken = exchange.exchange(user.accessToken());
            if (subjectToken == null) {
                return record(new Resolution.Unavailable("token_exchange_failed"));
            }
        }
        Resolution resolution = broker.resolve(user, system, scopes, subjectToken, tool, resource, requestId);
        if (resolution instanceof Resolution.Granted granted) {
            if (!policy.acceptedTypes().contains(granted.credential().type())) {
                return record(new Resolution.TypeMismatch(granted.credential().type()));
            }
            if (keepInCache && cacheUsable && granted.credential().cacheTtlSeconds() > 0) {
                cache.put(key, granted.credential(), generation);
            }
        }
        return record(resolution);
    }

    private Resolution record(Resolution resolution) {
        String outcome = switch (resolution) {
            case Resolution.Granted g -> "granted";
            case Resolution.Required r -> "credential_required";
            case Resolution.Denied d -> "denied";
            case Resolution.TypeMismatch t -> "type_mismatch";
            case Resolution.Unavailable u -> "unavailable";
            case Resolution.Failed f -> "failed";
        };
        meters.counter("mcp.gateway.broker.resolve", "outcome", outcome).increment();
        return resolution;
    }
}
