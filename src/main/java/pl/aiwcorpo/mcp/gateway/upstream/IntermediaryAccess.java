package pl.aiwcorpo.mcp.gateway.upstream;

import java.util.Optional;

import tools.jackson.databind.JsonNode;

/**
 * The token of an intermediary gateway or reverse proxy in front of a server, as the client of the MCP endpoint uses it. A server without an
 * intermediary has {@link #NONE}.
 */
public interface IntermediaryAccess {

    IntermediaryAccess NONE = new IntermediaryAccess() {
        @Override
        public Optional<String> token() {
            return Optional.empty();
        }

        @Override
        public void unauthorized(String sentToken, JsonNode body) {
            // no token to forget
        }
    };

    /** The token for {@code Authorization: Bearer}, empty when the server has no intermediary; fails when there is one and no token can be had. */
    Optional<String> token() throws UpstreamException;

    /** The server answered 401 to a request that carried {@code sentToken}; {@code body} is its JSON body or null. */
    void unauthorized(String sentToken, JsonNode body);
}
