package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class ForeignBodiesTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private static JsonNode body(String text) {
        return JSON.readTree(text);
    }

    private static final String AUTH = "\"auth\":{\"mode\":\"user-secret\",\"header\":{\"name\":\"Authorization\",\"template\":\"Bearer {credential}\"}}";

    @Test
    void anAddThatNamesOnlyTheRequiredFieldsStoresEmptyGroups() {
        var settings = ForeignBodies.addSettings(body("{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH + "}"), JSON);

        assertThat(settings).isPresent();
        assertThat(settings.get().path("allowPlainHttp").asBoolean(true)).isFalse();
        for (String group : ForeignBodies.SELECTION_FIELDS) {
            assertThat(settings.get().path(group).isObject()).as(group).isTrue();
            assertThat(settings.get().path(group)).as(group).isEmpty();
        }
    }

    @Test
    void theStoredAddressIsTheNormalFormTheAddressCheckJudged() {
        String[][] cases = {
                {"HTTPS://Wiki.Corp.Local/mcp", "https://wiki.corp.local/mcp"},
                {"http://0x7f.1/mcp", "http://127.0.0.1/mcp"},
                {"http://0177.0.0.1/mcp", "http://127.0.0.1/mcp"},
                {"http://127.1/mcp", "http://127.0.0.1/mcp"}};
        for (String[] c : cases) {
            var settings = ForeignBodies.addSettings(body("{\"system\":\"wiki\",\"foreignUrl\":\"" + c[0] + "\"," + AUTH + "}"), JSON);
            assertThat(settings).as(c[0]).isPresent();
            assertThat(settings.get().path("foreignUrl").asString()).as(c[0]).isEqualTo(c[1]);
        }
    }

    @Test
    void aBodyThatIsNotOfTheShapeIsNotAnAdd() {
        for (String refused : new String[] {
                "{\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH + "}",
                "{\"system\":\"wiki\"," + AUTH + "}",
                "{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"}",
                "{\"system\":\"wiki\",\"foreignUrl\":\"https://user@wiki.corp.local/mcp\"," + AUTH + "}",
                "{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp?x=1\"," + AUTH + "}",
                "{\"system\":\"Wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH + "}",
                "{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH + ",\"jwtHeader\":\"X-Token\"}",
                "{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH + ",\"allowPlainHttp\":\"yes\"}",
                "{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH + ",\"limits\":{\"maxConcurrentCalls\":65}}",
                "{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH + ",\"tools\":{\"stripPrefix\":\"a b\"}}",
                "{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH + ",\"discovery\":{\"headerName\":\"Api-Key\"}}",
                "[]"}) {
            assertThat(ForeignBodies.addSettings(body(refused), JSON)).as(refused).isEmpty();
        }
    }

    @Test
    void aReservedSystemOrHeaderNameIsTheRulesToRefuseAndNotTheShapes() {
        assertThat(ForeignBodies.addSettings(body("{\"system\":\"gateway\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH + "}"), JSON)).isPresent();
        assertThat(ForeignBodies.addSettings(body("{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\","
                + "\"auth\":{\"mode\":\"user-secret\",\"header\":{\"name\":\"Proxy-Authorization\",\"template\":\"{credential}\"}}}"), JSON)).isPresent();
    }

    @Test
    void aPatchChangesOnlyWhatItNamesAndNullRemovesTheDiscoveryHeader() {
        var current = ForeignBodies.addSettings(body("{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH
                + ",\"discovery\":{\"headerName\":\"Api-Key\",\"credentialRef\":\"wiki-discovery\"},\"tools\":{\"stripPrefix\":\"wiki_\"}}"), JSON).orElseThrow();

        var limited = ForeignBodies.patchSettings(body("{\"limits\":{\"maxConcurrentCalls\":2}}"), current, JSON).orElseThrow();
        var withoutDiscovery = ForeignBodies.patchSettings(body("{\"discovery\":null}"), current, JSON).orElseThrow();

        assertThat(limited.path("limits").path("maxConcurrentCalls").asInt()).isEqualTo(2);
        assertThat(limited.path("tools").path("stripPrefix").asString()).isEqualTo("wiki_");
        assertThat(limited.path("discovery").isObject()).isTrue();
        assertThat(withoutDiscovery.has("discovery")).isFalse();
        assertThat(current.path("limits")).as("the stored settings are not changed in place").isEmpty();
    }

    @Test
    void aPatchThatChangesAFieldThatNeverChangesIsNotAPatch() {
        var current = ForeignBodies.addSettings(body("{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\"," + AUTH + "}"), JSON).orElseThrow();
        for (String refused : new String[] {"{\"foreignUrl\":\"https://other.corp.local/mcp\"}", "{\"system\":\"other\"}", "{\"allowPlainHttp\":true}",
                "{\"jwtHeader\":\"X-Token\"}", "{\"credential\":{}}", "{}", "{\"enabled\":\"no\"}"}) {
            assertThat(ForeignBodies.patchSettings(body(refused), current, JSON)).as(refused).isEmpty();
        }
    }
}
