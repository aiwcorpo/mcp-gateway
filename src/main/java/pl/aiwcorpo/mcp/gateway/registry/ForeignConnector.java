package pl.aiwcorpo.mcp.gateway.registry;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import pl.aiwcorpo.mcp.gateway.link.BoundSecrets;
import pl.aiwcorpo.mcp.gateway.link.ConnectorEndpoint;
import pl.aiwcorpo.mcp.gateway.link.ServerLinks;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The gateway's side of the connector: it builds the configuration of a foreign server, pushes it, removes it and pulls the manifest the connector
 * built. Every request goes to the address computed from {@code MCP_CONNECTOR_URL} under the trust the operator set for it; the approval of a
 * connection of a foreign server is the leg from the connector to the foreign server and is part of the body, not of this leg.
 */
public final class ForeignConnector implements ForeignRegistration.Gate {

    /** The well-known documents of a server under the connector are next to its MCP endpoint, whatever the server is. */
    static final pl.aiwcorpo.mcp.gateway.link.ConnectionOptions OPTIONS = new pl.aiwcorpo.mcp.gateway.link.ConnectionOptions(
            pl.aiwcorpo.mcp.gateway.link.ConnectionOptions.PATH, null, null);

    private final ServerLinks links;
    private final RegistryStore store;
    private final ConnectorEndpoint endpoint;
    private final BoundSecrets secrets;
    private final AddressPolicy addresses;
    private final Supplier<List<String>> ownAddresses;
    private final Clock clock;
    private final JsonMapper json;

    /**
     * @param ownAddresses the addresses of the gateway and of the connector, which the connector must never connect a foreign server to
     */
    public ForeignConnector(ServerLinks links, RegistryStore store, ConnectorEndpoint endpoint, BoundSecrets secrets, AddressPolicy addresses,
                            Supplier<List<String>> ownAddresses, Clock clock, JsonMapper json) {
        this.links = links;
        this.store = store;
        this.endpoint = endpoint;
        this.secrets = secrets;
        this.addresses = addresses;
        this.ownAddresses = ownAddresses;
        this.clock = clock;
        this.json = json;
        if (addresses.refusedEntries().size() > MAX_OWN_REFUSED) {
            throw new IllegalStateException("MCP_SERVER_REFUSED_ADDRESSES has " + addresses.refusedEntries().size() + " entries, at most " + MAX_OWN_REFUSED
                    + " fit the address policy the connector accepts (256 with the addresses of the gateway and of the connector)");
        }
    }

    private static final int MAX_OWN_REFUSED = 200;

    private ServerLinks.Target target(ServerConfig config) {
        return new ServerLinks.Target(config.serverId(), endpoint.internalUrl(config.serverId()), config.options());
    }

    /**
     * The body of {@code POST .../mcp-connector-config}: the settings of the registration, the trust the administrator approved for the leg to the
     * foreign server, the value of the discovery file (the only secret in it) and the addresses the connector refuses.
     */
    ObjectNode body(ServerConfig config) {
        ForeignServer foreign = config.foreign();
        ObjectNode body = json.createObjectNode();
        body.put("configId", foreign.configId());
        body.put("revision", foreign.configRevision());
        body.put("serverId", config.serverId());
        body.put("system", config.system());
        ObjectNode target = body.putObject("foreign");
        target.put("url", foreign.foreignUrl());
        target.put("allowPlainHttp", foreign.allowPlainHttp());
        ObjectNode approved = target.putObject("tls");
        ServerConfig.Connection connection = config.connection();
        if (connection == null) {
            approved.putNull("approved");
        } else {
            ObjectNode mode = approved.putObject("approved");
            mode.put("mode", connection.tlsMode());
            if (connection.fingerprint() == null) {
                mode.putNull("fingerprint");
            } else {
                mode.put("fingerprint", connection.fingerprint());
            }
        }
        ObjectNode auth = body.putObject("auth");
        auth.put("mode", foreign.authMode());
        if (foreign.auth().has("header")) {
            auth.set("header", foreign.auth().get("header").deepCopy());
        }
        JsonNode discovery = foreign.discovery();
        if (discovery.isObject()) {
            BoundSecrets.DiscoverySecret secret = discoverySecret(foreign);
            if (secret != null) {
                body.putObject("discovery").put("headerName", secret.headerName()).put("headerValue", secret.headerValue());
            }
        }
        List<String> refused = new ArrayList<>(addresses.refusedEntries());
        refused.addAll(ownAddresses.get());
        body.putObject("addressPolicy").putArray("refused").addAll(refused.stream().distinct().map(json::valueToTree).map(JsonNode.class::cast).toList());
        for (String group : ForeignBodies.SELECTION_FIELDS) {
            body.set(group, foreign.settings().path(group).isObject() ? foreign.settings().get(group).deepCopy() : json.createObjectNode());
        }
        return body;
    }

    /** The entry of the operator file the discovery of the server refers to, or null when it is gone or no longer bound to this address and header. */
    private BoundSecrets.DiscoverySecret discoverySecret(ForeignServer foreign) {
        JsonNode discovery = foreign.discovery();
        BoundSecrets.DiscoverySecret secret = secrets.discovery(discovery.path("credentialRef").asString());
        return secret != null && secret.foreignUrl().equals(foreign.foreignUrl())
                && secret.headerName().equalsIgnoreCase(discovery.path("headerName").asString()) ? secret : null;
    }

    @Override
    public ForeignRegistration.Pushed push(ServerConfig config) {
        if (config.foreign().discovery().isObject() && discoverySecret(config.foreign()) == null) {
            return ForeignRegistration.Pushed.rejected("discovery_unavailable");
        }
        long revision = config.foreign().configRevision();
        ServerLinks.ConfigPush sent = links.pushConnectorConfig(target(config), endpoint.trust().tlsMode(), config.serverId(), revision, body(config));
        if (!sent.reached()) {
            return ForeignRegistration.Pushed.unreachable();
        }
        if (sent.rejected()) {
            String reason = sent.body() == null ? null : sent.body().path("reason").asString(null);
            return ForeignRegistration.Pushed.rejected(reason == null || !reason.matches("^[a-z][a-z0-9_]{0,63}$") ? "unknown" : reason);
        }
        if (!sent.accepted()) {
            return ForeignRegistration.Pushed.unreachable();
        }
        JsonNode ack = sent.body();
        if (ServerLinks.serverHoldsNewer(ack, revision)) {
            return ForeignRegistration.Pushed.unreachable();
        }
        store.recordPush(config.serverId(), clock.instant(), observation(ack));
        return ForeignRegistration.Pushed.accepted(ack);
    }

    private static final int OBSERVED_TEXT = 256;
    private static final int OBSERVED_SANS = 8;
    private static final int OBSERVED_FIELDS = 32;

    /**
     * The parts of an answer the view shows: what the connector saw of the foreign server and of its catalog. The connector sends a certificate
     * with long names and up to 100 alternative names, so only a bounded projection is stored (it must fit the size limit of the column).
     */
    static ObjectNode observation(JsonNode ack) {
        ObjectNode seen = JsonMapper.builder().build().createObjectNode();
        ObjectNode foreign = scalars(ack.path("foreign"));
        JsonNode certificate = ack.path("foreign").path("certificate");
        if (certificate.isObject()) {
            ObjectNode kept = scalars(certificate);
            JsonNode sans = certificate.path("sans");
            if (sans.isArray()) {
                var names = kept.putArray("sans");
                int count = 0;
                for (JsonNode name : sans) {
                    if (count++ < OBSERVED_SANS) {
                        names.add(bounded(name.asString("")));
                    }
                }
                kept.put("sanCount", count);
            }
            foreign.set("certificate", kept);
        }
        seen.set("foreign", foreign);
        seen.set("catalog", scalars(ack.path("catalog")));
        return seen;
    }

    private static String bounded(String text) {
        return text.length() <= OBSERVED_TEXT ? text : text.substring(0, OBSERVED_TEXT);
    }

    private static ObjectNode scalars(JsonNode node) {
        ObjectNode kept = JsonMapper.builder().build().createObjectNode();
        if (!node.isObject()) {
            return kept;
        }
        int fields = 0;
        for (var entry : node.properties()) {
            JsonNode value = entry.getValue();
            if (fields >= OBSERVED_FIELDS || !value.isValueNode() || value.isNull()) {
                continue;
            }
            fields++;
            if (value.isString()) {
                kept.put(bounded(entry.getKey()), bounded(value.asString()));
            } else {
                kept.set(bounded(entry.getKey()), value);
            }
        }
        return kept;
    }

    @Override
    public ForeignRegistration.Pulled pull(String serverId) {
        ServerLinks.Target target = new ServerLinks.Target(serverId, endpoint.internalUrl(serverId), OPTIONS);
        ServerLinks.ConnectorManifest pulled = links.pullConnectorManifest(target, endpoint.trust().tlsMode());
        if (pulled.ready()) {
            return ForeignRegistration.Pulled.ready(pulled.manifest());
        }
        return pulled.catalogPending() ? ForeignRegistration.Pulled.pending() : ForeignRegistration.Pulled.failed(pulled.status(), pulled.error());
    }

    @Override
    public void delete(ServerConfig config) {
        links.deleteConnectorConfig(target(config), endpoint.trust().tlsMode(), config.serverId(), config.foreign().configRevision());
    }
}
