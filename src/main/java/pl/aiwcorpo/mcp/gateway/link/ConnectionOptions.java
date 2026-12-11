package pl.aiwcorpo.mcp.gateway.link;

import java.util.Locale;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * How the gateway reaches one server beyond its address: where the well-known documents are, which header carries the internal JWT and
 * which secret file of the operator holds the credentials of an intermediary gateway or reverse proxy that stands in front of the server.
 * The defaults are the behaviour without an intermediary. One model for every kind of server: the column {@code servers.connection_options}
 * holds only what differs from the defaults.
 *
 * @param wellKnownLocation {@code origin} (the well-known paths at the origin of the address) or {@code path} (next to the MCP endpoint)
 * @param jwtHeader         the header of the internal JWT, {@code Authorization} by default
 * @param intermediaryRef   the name of the file {@code <ref>.json} in the directory of bound secrets, or null
 */
public record ConnectionOptions(String wellKnownLocation, String jwtHeader, String intermediaryRef) {

    public static final String ORIGIN = "origin";
    public static final String PATH = "path";
    public static final String AUTHORIZATION = "Authorization";
    private static final String UNUSABLE_REFERENCE = "?unusable";
    public static final ConnectionOptions DEFAULT = new ConnectionOptions(ORIGIN, AUTHORIZATION, null);

    public ConnectionOptions {
        wellKnownLocation = wellKnownLocation == null ? ORIGIN : wellKnownLocation;
        jwtHeader = jwtHeader == null ? AUTHORIZATION : jwtHeader;
    }

    public boolean wellKnownUnderPath() {
        return PATH.equals(wellKnownLocation);
    }

    public boolean jwtInAuthorization() {
        return AUTHORIZATION.equalsIgnoreCase(jwtHeader);
    }

    public boolean hasIntermediary() {
        return intermediaryRef != null;
    }

    public ConnectionOptions withJwtHeader(String name) {
        return new ConnectionOptions(wellKnownLocation, name, intermediaryRef);
    }

    public ConnectionOptions withIntermediary(String ref) {
        return new ConnectionOptions(wellKnownLocation, jwtHeader, ref);
    }

    /** The stored form: an object with the options that are not the default. */
    public String toJson(JsonMapper json) {
        ObjectNode node = json.createObjectNode();
        if (wellKnownUnderPath()) {
            node.put("wellKnownLocation", wellKnownLocation);
        }
        if (!jwtInAuthorization()) {
            node.put("jwtHeader", jwtHeader);
        }
        if (intermediaryRef != null) {
            node.put("intermediaryRef", intermediaryRef);
        }
        return json.writeValueAsString(node);
    }

    /**
     * What the column holds. A value that the API would not have accepted (a hand-edited row) fails closed: the options then name an
     * intermediary file that cannot exist, so every request to the server fails before anything is sent.
     */
    public static ConnectionOptions fromJson(JsonNode node) {
        if (node == null || !node.isObject()) {
            return DEFAULT;
        }
        String location = node.path("wellKnownLocation").asString(null);
        String header = node.path("jwtHeader").asString(null);
        String ref = node.path("intermediaryRef").asString(null);
        boolean valid = (location == null || ORIGIN.equals(location) || PATH.equals(location))
                && (header == null || HeaderNames.allowed(header, HeaderNames.Use.JWT_HEADER))
                && (ref == null || BoundSecrets.REFERENCE.matcher(ref).matches());
        return valid ? new ConnectionOptions(location, header, ref) : new ConnectionOptions(ORIGIN, AUTHORIZATION, UNUSABLE_REFERENCE);
    }

    @Override
    public String toString() {
        return "ConnectionOptions[" + wellKnownLocation + ", " + jwtHeader.toLowerCase(Locale.ROOT) + ", " + intermediaryRef + "]";
    }
}
