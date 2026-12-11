package pl.aiwcorpo.mcp.gateway.link;

import java.net.URI;
import java.time.Duration;

import pl.aiwcorpo.mcp.gateway.registry.ForeignRules;
import pl.aiwcorpo.mcp.gateway.registry.ServerConfig;
import pl.aiwcorpo.mcp.gateway.tls.ServerTls;

/**
 * Where the connector is and how the gateway trusts it (the operator's settings {@code MCP_CONNECTOR_*}). Every foreign server is reached
 * at {@code <base>/s/<serverId>/mcp}; the address is computed at each use, so a change of {@code MCP_CONNECTOR_URL} leaves no old address behind.
 * The leg from the gateway to the connector uses these settings only: {@code https} with the {@code ca} trust, or {@code http} when the operator
 * allows it (Compose, inside the network of the gateway). The approval of a connection of a foreign server is about the leg from the connector to
 * the foreign server and never changes this one.
 *
 * @param base         {@code MCP_CONNECTOR_URL} without a trailing slash, or null when no connector is configured
 * @param allowPlainHttp {@code MCP_CONNECTOR_ALLOW_PLAIN_HTTP}
 * @param catalogWait  how long the gateway waits for the first catalog of a foreign server ({@code MCP_CONNECTOR_CATALOG_WAIT})
 */
public record ConnectorEndpoint(URI base, boolean allowPlainHttp, Duration catalogWait) {

    public static final ConnectorEndpoint NONE = new ConnectorEndpoint(null, false, Duration.ofSeconds(30));

    /**
     * The settings of the operator as an endpoint. An empty address means no connector. A setting that cannot work stops the start: an address
     * that is not {@code https} (or {@code http} with the flag), has user info, a query, a fragment or a trailing slash, or that makes the
     * address of the server with the longest id overflow the column {@code internal_url}.
     */
    public static ConnectorEndpoint of(String url, boolean allowPlainHttp, Duration catalogWait) {
        if (url == null || url.isBlank()) {
            return new ConnectorEndpoint(null, allowPlainHttp, catalogWait);
        }
        URI parsed;
        try {
            parsed = new URI(url.strip());
        } catch (java.net.URISyntaxException e) {
            throw new IllegalStateException("gateway.connector.url (MCP_CONNECTOR_URL) is not an address");
        }
        boolean https = "https".equalsIgnoreCase(parsed.getScheme());
        boolean http = "http".equalsIgnoreCase(parsed.getScheme());
        if ((!https && !http) || (http && !allowPlainHttp) || parsed.getHost() == null || parsed.getRawUserInfo() != null || parsed.getRawQuery() != null
                || parsed.getRawFragment() != null || url.strip().endsWith("/")) {
            throw new IllegalStateException("gateway.connector.url (MCP_CONNECTOR_URL) must be https (http only with MCP_CONNECTOR_ALLOW_PLAIN_HTTP) "
                    + "without user info, query, fragment or a trailing slash");
        }
        ForeignRules.Startup startup = ForeignRules.startup(url.strip());
        if (!startup.start()) {
            throw new IllegalStateException("gateway.connector.url (MCP_CONNECTOR_URL) is too long: the address of the longest server id would be "
                    + startup.length() + " characters, the limit is 255");
        }
        return new ConnectorEndpoint(parsed, allowPlainHttp, catalogWait);
    }

    public boolean configured() {
        return base != null;
    }

    public URI internalUrl(String serverId) {
        return URI.create(base.toString() + "/s/" + serverId + "/mcp");
    }

    /** The trust of the leg to the connector, as the approved connection of a server that the clients of the gateway read it from. */
    public ServerConfig.Connection trust() {
        return new ServerConfig.Connection("https".equalsIgnoreCase(base.getScheme()) ? ServerTls.CA : ServerTls.PLAIN, null, null, null, java.util.List.of(), null,
                null, null);
    }
}
