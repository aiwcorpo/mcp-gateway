package pl.aiwcorpo.mcp.gateway.mcp;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.authz.AgentCeilingAuthorizer;
import pl.aiwcorpo.mcp.gateway.link.ConnectionOptions;
import pl.aiwcorpo.mcp.gateway.server.CredentialPolicy;
import pl.aiwcorpo.mcp.gateway.server.McpServer;
import pl.aiwcorpo.mcp.gateway.server.Primitives;
import pl.aiwcorpo.mcp.gateway.server.Risk;
import pl.aiwcorpo.mcp.gateway.server.ToolDefinition;
import pl.aiwcorpo.mcp.gateway.support.Vectors;
import tools.jackson.databind.JsonNode;

/**
 * The agents at a foreign server in the authentication mode none ({@code foreign-eligibility/}): the broker is not asked in that mode, so the gateway
 * refuses an agent unless the administrator allowed it. The refusal of a tool is run through the eligibility of the call; a read and a prompt are
 * refused by the same flag on the server in the services of their own, which need the whole request path. The delegated principal has no
 * counterpart in this gateway and its vector is not run.
 */
class ForeignEligibilityVectorsTest {

    private static final GatewayUser HUMAN = new GatewayUser("6f1c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", "alice", "claude-code", List.of("mcp-wiki-read"), "raw");
    private static final GatewayUser AGENT = new GatewayUser("6f1c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", "alice", "claude-code", List.of("mcp-wiki-read"), "raw",
            new GatewayUser.Agent("ci-agent", "6f1c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11"));

    @TestFactory
    List<DynamicTest> theDecisionAtACall() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("foreign-eligibility")) {
            JsonNode input = vector.document().path("input");
            if (!"decision".equals(vector.document().path("kind").asString()) || "delegated".equals(input.path("pty").asString(null))) {
                continue;
            }
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> {
                boolean none = "none".equals(input.path("mode").asString());
                McpServer server = new McpServer("mcp-wiki", "wiki", URI.create("https://connector.test/s/mcp-wiki/mcp"), "1.0.0", true,
                        new CredentialPolicy(!none, Set.of(), List.of(), false, none ? null : input.path("mode").asString()), Map.of(), true, null,
                        Primitives.NONE, ConnectionOptions.DEFAULT, true, true, none && !input.path("noneAgentsAllowed").asBoolean(false));
                ToolDefinition tool = new ToolDefinition("get_page", Risk.READ_ONLY, "read", null, "", false, List.of());

                GatewayUser caller = "agent".equals(input.path("pty").asString(null)) ? AGENT : HUMAN;
                boolean expected = vector.document().path("expected").path("allowed").asBoolean();

                // In a mode with a credential the broker decides, so the flag is never set there and this rule has nothing to refuse.
                assertThat(!(caller.isAgent() && server.noneAgentsRefused())).as(vector.document().path("description").asString()).isEqualTo(expected);
                if (none && input.path("event").asString().equals("tools/call")) {
                    assertThat(AgentCeilingAuthorizer.eligible(caller, server, tool)).isEqualTo(expected);
                }
            }));
        }
        assertThat(tests).hasSize(6);
        return tests;
    }
}
