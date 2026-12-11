package pl.aiwcorpo.mcp.gateway.admin;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.HashMap;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import pl.aiwcorpo.mcp.gateway.registry.RegisteredServer;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredTool;
import pl.aiwcorpo.mcp.gateway.registry.RegistryStore;
import pl.aiwcorpo.mcp.gateway.server.Risk;
import pl.aiwcorpo.mcp.gateway.support.Vectors;
import pl.aiwcorpo.mcp.manifest.RiskHint;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The vectors of {@code registry-list/}: what the admin list shows for a pending entry, a foreign one in particular. The floor the gateway keeps
 * per name already holds the hint of every version seen, the pending one included, so the test keeps it that way and checks that the list does not
 * call the entry lowered because of its own hint.
 */
class RegistryListVectorsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    static Stream<Vectors.Vector> vectors() {
        return Vectors.of("registry-list").stream();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("vectors")
    void theListShowsWhatTheContractExpects(Vectors.Vector vector) {
        JsonNode input = vector.document().path("input");
        JsonNode expected = vector.document().path("expected");
        String hint = input.path("riskHint").asString();
        String source = input.path("source").asString();
        boolean foreign = "foreign".equals(input.path("serverKind").asString());

        int floor = ordinal(hint);
        int approvedRisk = -1;
        for (JsonNode risk : input.path("approvedRisks")) {
            floor = Math.max(floor, ordinal(risk.asString()));
            approvedRisk = Math.max(approvedRisk, ordinal(risk.asString()));
        }
        for (JsonNode earlier : input.path("earlierHints")) {
            floor = Math.max(floor, ordinal(earlier.asString()));
        }

        ObjectNode entry = entry(hint);
        RegisteredTool.Approved approved = approvedRisk < 0 ? null : new RegisteredTool.Approved(approvedEntry(Risk.values()[approvedRisk].name()), "sha256:" + "a".repeat(64),
                "1.0.0", "{}", "admin", java.time.Instant.EPOCH);
        RegisteredTool tool = new RegisteredTool("do_it", approved, new RegisteredTool.Pending(entry, "sha256:" + "b".repeat(64), "1.1.0",
                approved == null ? "new" : "changed", source, "{}"));
        RegisteredServer server = new RegisteredServer("mcp-wiki", "wiki", "1.1.0", JSON.createObjectNode(), "manifest", Map.of("do_it", tool),
                RegistryStore.StoredPolicies.none(), Map.of(), null);
        Map<String, Integer> floors = new HashMap<>();
        floors.put("do_it", floor);

        JsonNode listed = RegistryViews.server(JSON, server, false, floors, foreign).path("tools").get(0);

        assertThat(listed.has("riskHint")).isEqualTo(expected.has("riskHint"));
        if (expected.has("riskHint")) {
            assertThat(listed.path("riskHint").asString()).isEqualTo(expected.path("riskHint").asString());
        }
        if (foreign && "adapter".equals(source)) {
            assertThat(listed.path("riskLowered").asBoolean(false)).isEqualTo(expected.path("riskLowered").asBoolean(false));
        } else if (!"adapter".equals(source)) {
            assertThat(listed.has("riskLowered")).as("a manifest entry is judged by the pull rule, not here").isFalse();
        }
    }

    private static int ordinal(String risk) {
        return Risk.valueOf(risk).ordinal();
    }

    private static ObjectNode entry(String hint) {
        ObjectNode entry = JSON.createObjectNode();
        entry.put("name", "do_it");
        ObjectNode annotations = entry.putObject("definition").put("name", "do_it").putObject("annotations");
        RiskHint.annotationsFor(hint).forEach(annotations::put);
        entry.putArray("resourceRefs");
        return entry;
    }

    private static ObjectNode approvedEntry(String risk) {
        ObjectNode entry = entry(risk);
        entry.put("risk", risk);
        return entry;
    }

    @org.junit.jupiter.api.Test
    void everyVectorOfTheDirectoryIsRun() {
        assertThat(vectors().map(Vectors.Vector::name)).hasSize(9).contains("foreign-hint-below-approved-lowered.json");
    }
}
