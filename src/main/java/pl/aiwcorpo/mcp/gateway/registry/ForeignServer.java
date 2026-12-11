package pl.aiwcorpo.mcp.gateway.registry;

import java.time.Instant;
import java.util.List;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * What a server of kind foreign adds to its row: the settings the connector is given (the address of the foreign server, how it is
 * authenticated, the selection of tools, resources, templates and prompts, the limits), the id of the registration, the revision last pushed and
 * what the connector last reported. {@code settings} holds the fields of the add request without {@code system} and {@code adoptServer}; a field
 * the administrator left out is absent, and the connector applies the defaults of the contract.
 *
 * @param settings    {@code foreignUrl}, {@code allowPlainHttp}, {@code auth}, and the optional {@code discovery}, {@code tools}, {@code resources},
 *                    {@code resourceTemplates}, {@code prompts}, {@code schemaLimits}, {@code limits}
 * @param configId    the UUID of this registration: a configuration with another id replaces the held one at the connector whatever its revision
 * @param observation the last {@code foreign} and {@code catalog} parts of the answer of the connector, or null
 */
public record ForeignServer(ObjectNode settings, String configId, long configRevision, Instant lastPushAt, JsonNode observation) {

    public static final List<String> CHANGEABLE = List.of("auth", "discovery", "tools", "resources", "resourceTemplates", "prompts", "schemaLimits",
            "limits");

    public String foreignUrl() {
        return settings.path("foreignUrl").asString();
    }

    public boolean allowPlainHttp() {
        return settings.path("allowPlainHttp").asBoolean(false);
    }

    public JsonNode auth() {
        return settings.path("auth");
    }

    public String authMode() {
        return auth().path("mode").asString();
    }

    public boolean noneAgentsAllowed() {
        return auth().path("noneAgentsAllowed").asBoolean(false);
    }

    public JsonNode discovery() {
        return settings.path("discovery");
    }

    public ForeignServer withSettings(ObjectNode changed) {
        return new ForeignServer(changed, configId, configRevision, lastPushAt, observation);
    }

    public ForeignServer withConfigRevision(long revision) {
        return new ForeignServer(settings, configId, revision, lastPushAt, observation);
    }

    /** The revision of the next configuration: above the last one, and not below the clock, so a registration that starts over cannot fall behind. */
    public static long nextRevision(long previous, long nowMillis) {
        return Math.max(previous + 1, nowMillis);
    }
}
