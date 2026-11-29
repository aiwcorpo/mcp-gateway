package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import pl.aiwcorpo.mcp.gateway.support.Vectors;
import tools.jackson.databind.JsonNode;

/** The vectors for the rules of a foreign server that are decided in the gateway without a network: the header template and the flag for agents. */
class ForeignRulesVectorsTest {

    @TestFactory
    List<DynamicTest> theTemplateOfTheHeader() {
        List<DynamicTest> tests = new ArrayList<>();
        int connectorChecks = 0;
        for (Vectors.Vector vector : Vectors.of("header-template")) {
            if (!"template".equals(vector.document().path("kind").asString())) {
                // How the value is built from the credential is the connector's; the gateway only refuses a template that cannot be used.
                connectorChecks++;
                continue;
            }
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> assertThat(ForeignRules.templateValid(vector.document().path("input").path("template").asString()))
                    .as(vector.document().path("description").asString())
                    .isEqualTo(vector.document().path("expected").path("valid").asBoolean())));
        }
        assertThat(connectorChecks).isEqualTo(3);
        assertThat(tests).hasSize(14);
        return tests;
    }

    @TestFactory
    List<DynamicTest> theFlagForAgentsInTheModeNone() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("foreign-eligibility")) {
            if (!"change".equals(vector.document().path("kind").asString())) {
                // Refusing an agent at a call is the next slice: the decision needs the principal type of the call.
                continue;
            }
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> {
                JsonNode input = vector.document().path("input");
                JsonNode expected = vector.document().path("expected");

                boolean needsMfa = ForeignRules.noneAgentsAllowedTurnedOn(input.path("before").asBoolean(false), input.path("after").asBoolean(false));

                assertThat(needsMfa).as(vector.document().path("description").asString()).isEqualTo(expected.path("freshMfa").asBoolean());
            }));
        }
        assertThat(tests).hasSize(4);
        return tests;
    }
}
