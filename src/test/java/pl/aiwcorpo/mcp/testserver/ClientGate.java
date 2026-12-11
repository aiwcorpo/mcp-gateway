package pl.aiwcorpo.mcp.testserver;

import java.util.Collection;

/**
 * The check of {@code azp} a server makes against the pushed policy data (C14): a token without {@code pty} must name a client of
 * {@code allowedClients}, a token with {@code pty} (agent or delegated) a client of {@code allowedAgentClients}. The test server
 * and the vectors of policy-data-gate run the same function.
 */
public final class ClientGate {

    private ClientGate() {
    }

    public static boolean allows(String pty, String azp, Collection<String> allowedClients, Collection<String> allowedAgentClients) {
        Collection<String> allowed = pty == null ? allowedClients : allowedAgentClients;
        return azp != null && allowed.contains(azp);
    }
}
