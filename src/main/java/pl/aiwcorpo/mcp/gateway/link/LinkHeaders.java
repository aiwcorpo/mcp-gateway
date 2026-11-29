package pl.aiwcorpo.mcp.gateway.link;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The headers that authenticate a request of the gateway to a server: the internal JWT in the header of the connection options, and the token
 * of an intermediary gateway or reverse proxy in {@code Authorization}. The internal JWT never goes to {@code Authorization} when another
 * header is configured, and the manifest carries none: the server serves it openly.
 */
public final class LinkHeaders {

    /** Which request: the MCP endpoint, the push of policy data, the push of a connector configuration or the pull of the manifest. */
    public enum Request { MCP, POLICY_DATA, MANIFEST, CONNECTOR_CONFIG }

    private LinkHeaders() {
    }

    /**
     * Whether the token of an intermediary may leave for this leg: only over {@code https}, and either the connection is approved, or it is not
     * yet and the certificate validates as {@code ca} (chain and host name). A certificate that the server chose is no place for the token.
     */
    public static boolean tokenMayLeave(String scheme, boolean approved, boolean validatesAsCa) {
        return "https".equals(scheme) && (approved || validatesAsCa);
    }

    /**
     * @param jwtHeader         the header of the internal JWT
     * @param jwt               the internal JWT
     * @param intermediaryToken the token of the intermediary, or null when there is none or it may not leave
     */
    public static Map<String, String> authentication(Request request, String jwtHeader, String jwt, String intermediaryToken) {
        Map<String, String> headers = new LinkedHashMap<>();
        boolean jwtInAuthorization = ConnectionOptions.AUTHORIZATION.equalsIgnoreCase(jwtHeader);
        if (request != Request.MANIFEST) {
            if (jwtInAuthorization) {
                headers.put(ConnectionOptions.AUTHORIZATION, "Bearer " + jwt);
            } else {
                headers.put(jwtHeader, jwt);
            }
        }
        if (intermediaryToken != null && (!jwtInAuthorization || request == Request.MANIFEST)) {
            headers.put(ConnectionOptions.AUTHORIZATION, "Bearer " + intermediaryToken);
        }
        return headers;
    }
}
