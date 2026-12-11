package pl.aiwcorpo.mcp.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.support.Contracts;
import tools.jackson.databind.JsonNode;

/**
 * {@code allowedAgentClients} of the policy data against a server of its own, {@code mcp-docs}, whose manifest has
 * {@code contractsVersion} 8.0.0: the active agents, sorted, pushed after every creation, suspension, resumption and removal, and left out
 * once the server reports an older version.
 */
class PolicyDataAgentClientsTest extends DocsServerTestBase {

    private static final String AGENT_CLIENTS = "/admin/v1/agent-clients";

    @Autowired
    PolicyService policies;

    private long revision() {
        return policies.snapshot().revision();
    }

    private void create(String clientId) throws Exception {
        String body = "{\"clientId\":\"" + clientId + "\",\"serviceAccountSub\":\"" + UUID.randomUUID() + "\",\"ownerSub\":\"owner-1\"}";
        assertThat(adminCall("POST", AGENT_CLIENTS, body).statusCode()).isEqualTo(201);
    }

    private JsonNode pushedSince(long revision) {
        List<JsonNode> found = new ArrayList<>();
        await().atMost(Duration.ofSeconds(10)).untilAsserted(() -> {
            found.clear();
            server.policyPushes().stream().filter(push -> push.status() == 200).map(push -> JSON.readTree(push.body()))
                    .filter(body -> body.path("revision").asLong() >= revision).forEach(found::add);
            assertThat(found).isNotEmpty();
        });
        return found.getLast();
    }

    private List<String> agentsPushedSince(long revision) {
        JsonNode push = pushedSince(revision);
        assertThat(Contracts.serverInterfaceErrors("PolicyData", push)).isEmpty();
        assertThat(push.has("allowedAgentClients")).as("the manifest names 8.0.0, so the field is sent").isTrue();
        List<String> agents = new ArrayList<>();
        push.path("allowedAgentClients").forEach(agent -> agents.add(agent.asString()));
        return agents;
    }

    @Test
    void everyChangeOfTheRegistryRaisesTheRevisionAndPushesTheActiveAgentsSorted() throws Exception {
        long start = revision();
        create("agent-zeta");
        create("agent-alpha");
        long created = revision();
        assertThat(created).isGreaterThan(start);
        assertThat(agentsPushedSince(created)).containsExactly("agent-alpha", "agent-zeta");
        assertThat(pushedSince(created).path("allowedClients").toString()).as("an agent is not a human client").doesNotContain("agent-");

        assertThat(adminCall("PUT", AGENT_CLIENTS + "/agent-zeta/kill-switch", "{\"reason\":\"Unexpected volume of calls\"}").statusCode()).isEqualTo(204);
        long suspended = revision();
        assertThat(suspended).isGreaterThan(created);
        assertThat(agentsPushedSince(suspended)).as("a suspended agent is not listed").containsExactly("agent-alpha");

        assertThat(adminCall("DELETE", AGENT_CLIENTS + "/agent-zeta/kill-switch", null).statusCode()).isEqualTo(204);
        long resumed = revision();
        assertThat(resumed).isGreaterThan(suspended);
        assertThat(agentsPushedSince(resumed)).containsExactly("agent-alpha", "agent-zeta");

        assertThat(adminCall("DELETE", AGENT_CLIENTS + "/agent-alpha", null).statusCode()).isEqualTo(204);
        long deleted = revision();
        assertThat(deleted).isGreaterThan(resumed);
        assertThat(agentsPushedSince(deleted)).containsExactly("agent-zeta");

        assertThat(adminCall("DELETE", AGENT_CLIENTS + "/agent-zeta", null).statusCode()).isEqualTo(204);
        assertThat(agentsPushedSince(revision())).as("no agent left: an empty array, not a missing field").isEmpty();
    }

    @Test
    void aServerThatReportsAnOlderVersionGetsTheDataWithoutTheField() throws Exception {
        create("agent-alpha");
        assertThat(agentsPushedSince(revision())).containsExactly("agent-alpha");
        int pushesBefore = server.policyPushes().size();

        server.reportContractsVersion("7.2.0");
        refresh();

        await().atMost(Duration.ofSeconds(15)).untilAsserted(() -> {
            List<JsonNode> later = server.policyPushes().stream().skip(pushesBefore).filter(push -> push.status() == 200)
                    .map(push -> JSON.readTree(push.body())).toList();
            assertThat(later).isNotEmpty();
            assertThat(later.getLast().has("allowedAgentClients")).isFalse();
            assertThat(later.getLast().has("allowedClients")).isTrue();
        });
    }
}
