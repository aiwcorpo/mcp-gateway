package pl.aiwcorpo.mcp.gateway.link;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import pl.aiwcorpo.mcp.cedar.entities.ScopeMapping;
import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.support.Vectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

class PolicyDataDocumentTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private static PolicyService.ServerData data(List<String> agents) {
        return new PolicyService.ServerData(7, null, ScopeMapping.empty(), List.of("claude-code"), List.of(), agents);
    }

    @Test
    void theFieldIsWrittenForAServerOfEightZeroZeroOrNewerEvenWhenEmpty() {
        ObjectNode body = PolicyDataDocument.of(JSON, data(List.of()), "8.0.0");

        assertThat(body.has("allowedAgentClients")).isTrue();
        assertThat(body.path("allowedAgentClients").isArray()).isTrue();
        assertThat(body.path("allowedAgentClients")).isEmpty();
    }

    @Test
    void theFieldIsLeftOutForAnOlderOrUnknownVersion() {
        for (String version : new String[] {null, "", "7.9.9", "8.0.0-rc.1", "8.0", "not-a-version"}) {
            assertThat(PolicyDataDocument.of(JSON, data(List.of("agent-reports")), version).has("allowedAgentClients"))
                    .as("contractsVersion %s", version).isFalse();
        }
        assertThat(PolicyDataDocument.of(JSON, data(List.of("agent-reports")), null).propertyNames())
                .containsExactlyInAnyOrder("revision", "scopeMapping", "allowedClients", "overrides");
    }

    @Test
    void theAgentsAreWrittenInTheOrderOfTheData() {
        ObjectNode body = PolicyDataDocument.of(JSON, data(List.of("agent-a", "agent-b")), "9.0.0");

        assertThat(body.path("allowedAgentClients").toString()).isEqualTo("[\"agent-a\",\"agent-b\"]");
    }

    @TestFactory
    List<DynamicTest> theVectorsOfAllowedAgentClients() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("policy-data-push")) {
            JsonNode input = vector.document().path("input");
            if (!input.has("agents")) {
                continue;
            }
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> {
                List<String> active = new ArrayList<>();
                input.path("agents").forEach(agent -> {
                    if ("active".equals(agent.path("status").asString())) {
                        active.add(agent.path("clientId").asString());
                    }
                });
                JsonNode expected = vector.document().path("expected");

                ObjectNode body = PolicyDataDocument.of(JSON, data(active), input.path("contractsVersion").asString(null));

                assertThat(body.has("allowedAgentClients")).as(vector.document().path("description").asString())
                        .isEqualTo(expected.path("includesAllowedAgentClients").asBoolean());
                if (expected.path("includesAllowedAgentClients").asBoolean()) {
                    assertThat(body.path("allowedAgentClients")).isEqualTo(expected.path("allowedAgentClients"));
                }
            }));
        }
        assertThat(tests).hasSize(6);
        return tests;
    }
}
