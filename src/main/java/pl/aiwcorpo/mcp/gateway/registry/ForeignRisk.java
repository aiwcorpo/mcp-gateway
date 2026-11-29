package pl.aiwcorpo.mcp.gateway.registry;

import pl.aiwcorpo.mcp.gateway.server.Risk;
import pl.aiwcorpo.mcp.manifest.RiskHint;
import tools.jackson.databind.JsonNode;

/**
 * The hint of the risk of a tool of a foreign server, computed from its annotations and its local name by the rule the contract pins (the connector writes
 * the annotations from the same rule). The hint is never applied by itself: it is the floor of the approval, per (serverId, name).
 */
public final class ForeignRisk {

    private static final com.fasterxml.jackson.databind.ObjectMapper READER = new com.fasterxml.jackson.databind.ObjectMapper();

    private ForeignRisk() {
    }

    /** @param entry a tool entry of a manifest: its {@code name} is the local one and the annotations are in its {@code definition} */
    public static Risk hint(JsonNode entry) {
        JsonNode annotations = entry.path("definition").path("annotations");
        com.fasterxml.jackson.databind.JsonNode legacy = null;
        if (annotations.isObject()) {
            try {
                legacy = READER.readTree(annotations.toString());
            } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
                legacy = null;
            }
        }
        return Risk.valueOf(RiskHint.of(legacy, entry.path("name").asString("")));
    }
}
