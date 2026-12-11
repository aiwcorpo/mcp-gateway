package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import pl.aiwcorpo.mcp.gateway.support.Vectors;
import pl.aiwcorpo.mcp.manifest.RiskHint;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** The hint of the risk of a foreign tool and the floor that the hints of every version raise, as the planner of the registry applies them. */
class ForeignRiskVectorsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private static ObjectNode tool(String name, JsonNode annotations, String hash) {
        ObjectNode entry = JSON.createObjectNode();
        entry.put("name", name);
        entry.put("definitionHash", hash);
        ObjectNode definition = entry.putObject("definition");
        definition.put("name", name);
        if (annotations != null && annotations.isObject()) {
            definition.set("annotations", annotations);
        }
        return entry;
    }

    private static ObjectNode manifest(ObjectNode... tools) {
        ObjectNode manifest = JSON.createObjectNode();
        manifest.put("version", "1.0.0");
        manifest.putArray("tools").addAll(List.of(tools));
        return manifest;
    }

    @TestFactory
    List<DynamicTest> theHintOfATool() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("risk-hint")) {
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> {
                JsonNode input = vector.document().path("input");
                JsonNode expected = vector.document().path("expected");

                String hint = ForeignRisk.hint(tool(input.path("name").asString(), input.get("annotations"), "sha256:" + "a".repeat(64))).name();

                assertThat(hint).as(vector.document().path("description").asString()).isEqualTo(expected.path("riskHint").asString());
                assertThat(RiskHint.annotationsFor(hint)).containsEntry("readOnlyHint", expected.path("annotations").path("readOnlyHint").asBoolean())
                        .containsEntry("destructiveHint", expected.path("annotations").path("destructiveHint").asBoolean());
            }));
        }
        assertThat(tests).hasSize(14);
        return tests;
    }

    @Test
    void theFloorHoldsTheHintOfEveryVersionAndTheNameKeepsItAcrossANewHash() {
        ObjectNode update = tool("create_page", JSON.createObjectNode().put("readOnlyHint", false).put("destructiveHint", false), "sha256:" + "1".repeat(64));
        Map<String, RegisteredTool> existing = new HashMap<>();
        Map<String, Integer> floors = new HashMap<>();

        RegistryPlanner.Plan first = RegistryPlanner.plan(manifest(update), "{}", existing, floors, true, true, false);

        assertThat(first.risks()).containsEntry("create_page", 1);
        assertThat(first.tools().get("create_page").pending().riskLowered()).isFalse();

        ObjectNode readOnlyAgain = tool("create_page", JSON.createObjectNode().put("readOnlyHint", true), "sha256:" + "2".repeat(64));
        floors.putAll(first.risks());
        RegistryPlanner.Plan second = RegistryPlanner.plan(manifest(readOnlyAgain), "{}", first.tools(), floors, true, true, false);

        assertThat(second.risks().get("create_page")).as("the lower hint of the new version does not lower the floor the registry keeps")
                .isLessThanOrEqualTo(floors.get("create_page"));
        assertThat(second.tools().get("create_page").pending().hash()).isEqualTo("sha256:" + "2".repeat(64));
    }

    @Test
    void aServerOfKindServerNeverRaisesAFloorFromAHint() {
        ObjectNode wipe = tool("wipe_space", null, "sha256:" + "3".repeat(64));

        RegistryPlanner.Plan plan = RegistryPlanner.plan(manifest(wipe), "{}", new HashMap<>(), new HashMap<>(), true, false, false);

        assertThat(plan.risks()).isEmpty();
    }

    @Test
    void takingOverDemotesAnApprovedReadWhoseHintIsHigher() {
        ObjectNode entry = tool("update_page", JSON.createObjectNode().put("destructiveHint", false), "sha256:" + "4".repeat(64));
        ObjectNode classified = entry.deepCopy();
        classified.put("risk", "READ_ONLY");
        classified.put("action", "read");
        Map<String, RegisteredTool> existing = new HashMap<>();
        existing.put("update_page", new RegisteredTool("update_page", new RegisteredTool.Approved(classified, "sha256:" + "4".repeat(64), "1.0.0", "{}"), null));

        RegistryPlanner.Plan adopted = RegistryPlanner.plan(manifest(entry), "{}", existing, new HashMap<>(), true, true, true);
        RegistryPlanner.Plan pulled = RegistryPlanner.plan(manifest(entry), "{}", existing, new HashMap<>(), true, true, false);

        assertThat(adopted.tools().get("update_page").approved()).isNull();
        assertThat(adopted.tools().get("update_page").pending().riskLowered()).isTrue();
        assertThat(adopted.risks()).containsEntry("update_page", 1);
        assertThat(pulled.tools().get("update_page").approved()).isNotNull();
    }

    @Test
    void takingOverKeepsAnApprovalWhoseHintIsTheSameRead() {
        ObjectNode entry = tool("search_pages", JSON.createObjectNode().put("readOnlyHint", true), "sha256:" + "5".repeat(64));
        ObjectNode classified = entry.deepCopy();
        classified.put("risk", "READ_ONLY");
        classified.put("action", "read");
        Map<String, RegisteredTool> existing = new HashMap<>();
        existing.put("search_pages", new RegisteredTool("search_pages", new RegisteredTool.Approved(classified, "sha256:" + "5".repeat(64), "1.0.0", "{}"), null));

        RegistryPlanner.Plan adopted = RegistryPlanner.plan(manifest(entry), "{}", existing, new HashMap<>(), true, true, true);

        assertThat(adopted.tools().get("search_pages").approved()).isNotNull();
        assertThat(adopted.tools().get("search_pages").pending()).isNull();
    }
}
