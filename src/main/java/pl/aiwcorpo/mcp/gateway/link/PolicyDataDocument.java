package pl.aiwcorpo.mcp.gateway.link;

import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.primitive.ContractsVersion;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The body of {@code POST /.well-known/mcp-policy-data} (C14 {@code PolicyData}): the revision, the hash of the policies approved for the
 * server, the scope mapping reduced to the namespace of the server, the allowed clients, the active agents and the overrides aimed at the
 * server or at all servers. The object is closed on the receiving side, so {@code allowedAgentClients} is written only for a server that
 * takes it ({@code contractsVersion} of its manifest at least 8.0.0) and is left out entirely for any other.
 */
public final class PolicyDataDocument {

    private PolicyDataDocument() {
    }

    public static ObjectNode of(JsonMapper json, PolicyService.ServerData data, String contractsVersion) {
        ObjectNode body = json.createObjectNode();
        body.put("revision", data.revision());
        if (data.approvedPoliciesHash() != null) {
            body.put("approvedPoliciesHash", data.approvedPoliciesHash());
        }
        ArrayNode mapping = body.putArray("scopeMapping");
        data.scopeMapping().asMap().forEach((group, scopes) -> {
            ObjectNode entry = mapping.addObject();
            entry.put("group", group);
            ArrayNode list = entry.putArray("scopes");
            scopes.forEach(list::add);
        });
        ArrayNode clients = body.putArray("allowedClients");
        data.allowedClients().forEach(clients::add);
        if (takesAgentClients(contractsVersion)) {
            ArrayNode agents = body.putArray("allowedAgentClients");
            data.allowedAgentClients().forEach(agents::add);
        }
        ArrayNode overrides = body.putArray("overrides");
        data.overrides().forEach(override -> overrides.addObject().put("id", override.id()).put("text", override.text()));
        return body;
    }

    public static boolean takesAgentClients(String contractsVersion) {
        return ContractsVersion.supportsNewClaims(contractsVersion);
    }
}
