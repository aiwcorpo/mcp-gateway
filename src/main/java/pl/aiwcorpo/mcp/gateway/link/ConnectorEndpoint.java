package pl.aiwcorpo.mcp.gateway.link;

import java.net.URI;
import java.time.Duration;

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

    public boolean configured() {
        return base != null;
    }

    public URI internalUrl(String serverId) {
        return URI.create(base + "/s/" + serverId + "/mcp");
    }

    /** The trust of the leg to the connector, as the approved connection of a server that the clients of the gateway read it from. */
    public ServerConfig.Connection trust() {
        return new ServerConfig.Connection("https".equals(base.getScheme()) ? ServerTls.CA : ServerTls.PLAIN, null, null, null, java.util.List.of(), null,
                null, null);
    }
}
