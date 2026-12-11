package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.link.BoundSecrets;
import pl.aiwcorpo.mcp.gateway.link.ConnectionOptions;
import pl.aiwcorpo.mcp.gateway.link.IntermediaryTokens;
import pl.aiwcorpo.mcp.gateway.link.WellKnown;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.support.Manifests;
import pl.aiwcorpo.mcp.gateway.support.Manifests.Tool;
import pl.aiwcorpo.mcp.gateway.support.Vectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The vectors of {@code server-connection/} (CC-249): the approval of a connection, what a certificate does to an approved connection, the
 * first connection (everything pending), and when a tool is listed and callable.
 */
class ServerConnectionVectorsTest {

    private static String text(JsonNode node) {
        return node == null || node.isNull() ? null : node.asString();
    }

    @TestFactory
    List<DynamicTest> theVectors() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("server-connection")) {
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> {
                JsonNode document = vector.document();
                switch (document.path("kind").asString()) {
                    case "emission" -> emission(document);
                    case "approve" -> approve(document);
                    case "check" -> check(document);
                    case "availability" -> availability(document);
                    case "firstConnection" -> firstConnection(document);
                    case "addSystem" -> addSystem(document);
                    case "createServer" -> createServer(document);
                    case "connectionOptionsView" -> connectionOptionsView(document);
                    case "deriveCredential" -> deriveCredential(document);
                    default -> throw new AssertionError("unknown kind in " + vector.name());
                }
            }));
        }
        assertThat(tests).hasSize(56);
        return tests;
    }

    /**
     * The condition for the claims 8.0.0 added (CC-260, step 5): the contractsVersion of the approved manifest of a server, or the version of the
     * broker the operator confirmed, is at least 8.0.0. This slice sends the claim {@code resource} under it; {@code pty} and {@code act} wait for the
     * slice that emits agents.
     */
    private void emission(JsonNode vector) {
        JsonNode input = vector.path("input").path("emission");
        String version = "broker".equals(input.path("receiver").asString()) ? text(input.get("confirmedBrokerVersion")) : text(input.get("contractsVersion"));
        boolean connectorClaim = Set.of("prompt", "connector-config").contains(input.path("claim").asString(""));
        boolean supported = connectorClaim ? pl.aiwcorpo.mcp.gateway.primitive.ContractsVersion.supportsConnectorClaims(version)
                : pl.aiwcorpo.mcp.gateway.primitive.ContractsVersion.supportsNewClaims(version);
        assertThat(supported).as(vector.path("description").asString()).isEqualTo(vector.path("expected").path("emit").asBoolean());
    }

    private static final JsonMapper JSON = JsonMapper.builder().build();

    /** The rule of {@code ServerAdmin.create}: a path of one segment is refused before anything is resolved, otherwise the manifest is pulled from here. */
    private void createServer(JsonNode vector) {
        JsonNode input = vector.path("input").path("createServer");
        JsonNode expected = vector.path("expected");
        String why = vector.path("description").asString();
        if (input.path("manifest").has("source")) {
            assertThat(expected.path("error").asString()).as(why).isEqualTo("server_rejected");
            assertThat(expected.path("reason").asString()).as(why).isEqualTo("manifest_invalid");
            assertThat(ServerAdmin.adapterRefusal(input.path("manifest"))).as(why).isEqualTo(expected.path("manifestReason").asString());
            return;
        }
        if (input.has("manifest")) {
            manifestReason(input.path("manifest").path("failedRule").asString(), expected, why);
            return;
        }
        ConnectionOptions options = new ConnectionOptions(input.path("wellKnownLocation").asString(null), null, null);
        String internalUrl = input.path("internalUrl").asString();

        boolean refused = options.wellKnownUnderPath() && !WellKnown.pathUsable(internalUrl);

        assertThat(refused).as(why).isEqualTo(expected.path("status").asInt() == 422);
        assertThat(!refused).as(why).isEqualTo(expected.path("created").asBoolean());
        if (refused) {
            assertThat(expected.path("error").asString()).isEqualTo("server_rejected");
            assertThat(expected.path("reason").asString()).isEqualTo("internal_url_path_invalid");
        } else {
            assertThat(WellKnown.of(URI.create(internalUrl), options, WellKnown.MANIFEST).toString()).as(why)
                    .isEqualTo(expected.path("manifestPulledFrom").asString());
        }
    }

    private static void manifestReason(String failedRule, JsonNode expected, String why) {
        String reason = ManifestValidator.reasonOf(failedRule);
        assertThat(expected.path("error").asString()).as(why).isEqualTo("server_rejected");
        assertThat(expected.path("reason").asString()).as(why).isEqualTo("manifest_invalid");
        assertThat(reason).as(why).isEqualTo(expected.path("manifestReason").asString(null));
    }

    private void connectionOptionsView(JsonNode vector) {
        JsonNode input = vector.path("input").path("connectionOptionsView");
        JsonNode expected = vector.path("expected");
        String why = vector.path("description").asString();
        ConnectionOptions options = new ConnectionOptions(input.path("wellKnownLocation").asString(null), input.path("jwtHeader").asString(null),
                input.path("intermediary").path("credentialRef").asString(null));
        ForeignServer foreign = null;
        if ("foreign".equals(input.path("kind").asString(null))) {
            ObjectNode settings = JSON.createObjectNode().put("foreignUrl", "https://wiki.corp.local/mcp").put("allowPlainHttp", false);
            settings.putObject("auth").put("mode", "none");
            foreign = new ForeignServer(settings, "3f0c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", 1L, null, null);
        }
        ServerAdmin admin = new ServerAdmin(null, null, null, null, new AddressPolicy(false), null, new AuditLog(), "mcp-gateway", JSON, Clock.systemUTC(),
                Duration.ZERO, id -> { }, new IntermediaryTokens(BoundSecrets.unconfigured(JSON), new AddressPolicy(false), null, JSON));
        ServerConfig config = new ServerConfig("mcp-gateway-test", "jira", URI.create("https://gateway.corp.local/jira/mcp"),
                new ServerConfig.Credential(false, List.of(), "none"), true, false, false, ServerConfig.PENDING_APPROVAL, null, null, null, null, options, foreign);

        ObjectNode view = admin.view(config);

        for (String field : List.of("wellKnownLocation", "jwtHeader", "intermediary", "kind")) {
            assertThat(view.has(field)).as(why + " " + field).isEqualTo(expected.has(field));
            if (expected.has(field)) {
                assertThat(view.get(field)).as(why + " " + field).isEqualTo(expected.get(field));
            }
        }
    }

    /** The credential of the registry derived from the manifest of a server: no type for a server that needs none, else the first accepted type. */
    private void deriveCredential(JsonNode vector) {
        JsonNode input = vector.path("input").path("deriveCredential");
        JsonNode manifest = JSON.createObjectNode().set("credential", input);

        ServerConfig.Credential derived = ServerAdmin.derived(manifest);

        ObjectNode shown = JSON.createObjectNode();
        shown.put("required", derived.required());
        shown.putArray("acceptedTypes").addAll(derived.acceptedTypes().stream().map(JSON::valueToTree).map(JsonNode.class::cast).toList());
        if (derived.type() != null) {
            shown.put("type", derived.type());
        }
        assertThat(shown).as(vector.path("description").asString()).isEqualTo(vector.path("expected"));
    }

    private void addSystem(JsonNode vector) {
        JsonNode input = vector.path("input").path("addSystem");
        JsonNode expected = vector.path("expected");

        boolean refused = ServerAdmin.systemMismatch(text(input.get("expectedSystem")), input.path("manifestSystem").asString());

        String why = vector.path("description").asString();
        assertThat(refused).as(why).isEqualTo(expected.path("status").asInt() == 422);
        if (refused) {
            assertThat(expected.path("error").asString()).isEqualTo("server_rejected");
            assertThat(expected.path("reason").asString()).isEqualTo("system_mismatch");
        }
    }

    private void approve(JsonNode vector) {
        JsonNode input = vector.path("input").path("approve");
        JsonNode expected = vector.path("expected");
        JsonNode pending = input.path("pending");
        ServerConfig.PendingConnection waiting = pending.isNull() ? null : new ServerConfig.PendingConnection(pending.path("tlsMode").asString(),
                text(pending.get("fingerprint")), null, null, List.of(), null, pending.path("validatesAsCa").asBoolean(), "first_connection", Instant.now());
        boolean https = !"http".equals(input.path("scheme").asString("https"));

        ConnectionRules.Approval answer = ConnectionRules.approve(waiting, input.path("body").path("tlsMode").asString(),
                text(input.path("body").get("fingerprint")), https, input.path("addedWithAllowPlainHttp").asBoolean(false));

        String why = vector.path("description").asString();
        if (expected.path("status").asInt() == 200) {
            assertThat(answer).as(why).isInstanceOf(ConnectionRules.Approval.Accepted.class);
            ConnectionRules.Approval.Accepted accepted = (ConnectionRules.Approval.Accepted) answer;
            assertThat(accepted.tlsMode()).isEqualTo(expected.path("connection").path("tlsMode").asString());
            assertThat(accepted.fingerprint()).isEqualTo(text(expected.path("connection").get("fingerprint")));
        } else {
            assertThat(answer).as(why).isInstanceOf(ConnectionRules.Approval.Refused.class);
            ConnectionRules.Approval.Refused refused = (ConnectionRules.Approval.Refused) answer;
            assertThat(refused.status()).isEqualTo(expected.path("status").asInt());
            assertThat(refused.error()).isEqualTo(expected.path("error").asString());
            assertThat(refused.reason()).isEqualTo(text(expected.get("reason")));
        }
    }

    private void check(JsonNode vector) {
        JsonNode input = vector.path("input").path("check");
        JsonNode expected = vector.path("expected");

        ConnectionRules.Check verdict = ConnectionRules.check(input.path("approved").path("tlsMode").asString(),
                text(input.path("approved").get("fingerprint")), new ConnectionRules.Seen(text(input.path("presented").get("fingerprint")),
                        input.path("presented").path("validatesAsCa").asBoolean()));

        String why = vector.path("description").asString();
        assertThat(verdict.status()).as(why).isEqualTo(expected.path("status").asString());
        if (expected.has("pendingConnection")) {
            assertThat(verdict.pendingMode()).isEqualTo(expected.path("pendingConnection").path("tlsMode").asString());
            assertThat(verdict.pendingReason()).isEqualTo(expected.path("pendingConnection").path("reason").asString());
        } else {
            assertThat(verdict.pendingMode()).as(why).isNull();
        }
        if (expected.has("connectionRefreshed")) {
            assertThat(verdict.refreshed()).as(why).isEqualTo(expected.path("connectionRefreshed").asBoolean());
        }
    }

    private void availability(JsonNode vector) {
        JsonNode input = vector.path("input").path("availability");
        JsonNode expected = vector.path("expected");

        ConnectionRules.Availability answer = ConnectionRules.availability(input.path("connectionApproved").asBoolean(),
                input.path("policiesApproved").asBoolean(), input.path("toolStatus").asString(), text(input.get("serverStatus")));

        String why = vector.path("description").asString();
        assertThat(answer.listed()).as(why).isEqualTo(expected.path("listed").asBoolean());
        assertThat(answer.errorCode()).as(why).isEqualTo(text(expected.get("errorCode")));
        assertThat(answer.disabledBy()).as(why).isEqualTo(text(expected.get("disabledBy")));
    }

    /** A pulled manifest of a server that was just added: every tool is pending, the policies are pending, the connection is proposed. */
    private void firstConnection(JsonNode vector) {
        JsonNode input = vector.path("input").path("firstConnection");
        JsonNode expected = vector.path("expected");
        List<Tool> tools = new ArrayList<>();
        for (JsonNode tool : input.path("tools")) {
            tools.add(new Tool(tool.path("name").asString(), tool.path("risk").asString(), "Does " + tool.path("name").asString() + "."));
        }
        ObjectNode manifest = Manifests.jira("1.0.0", tools.toArray(new Tool[0]));

        RegistryPlanner.Plan plan = RegistryPlanner.plan(manifest, "{}", Map.of(), Map.of(), false);

        String mode = input.path("tlsMode").asString();
        assertThat(ConnectionRules.proposal(!"plain".equals(mode), "ca".equals(mode))).isEqualTo(expected.path("pendingConnection").path("tlsMode").asString());
        assertThat(expected.path("status").asString()).isEqualTo(ServerConfig.PENDING_APPROVAL);
        assertThat(expected.path("connection").isNull()).isTrue();
        Map<String, String> states = new LinkedHashMap<>();
        List<String> listed = new ArrayList<>();
        plan.tools().forEach((name, tool) -> {
            String state = tool.approved() != null ? "approved" : "pending_approval";
            states.put(name, state);
            if (ConnectionRules.availability(false, false, state, null).listed()) {
                listed.add(name);
            }
        });
        expected.path("tools").propertyNames().forEach(name -> assertThat(states).containsEntry(name, expected.path("tools").path(name).asString()));
        List<String> wanted = new ArrayList<>();
        expected.path("listed").forEach(name -> wanted.add(name.asString()));
        assertThat(listed).isEqualTo(wanted);
    }
}
