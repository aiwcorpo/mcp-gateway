package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;

import pl.aiwcorpo.mcp.gateway.GatewayTestBase;
import tools.jackson.databind.node.ObjectNode;

/** The migration that adds foreign servers and the rows the registry store writes for them: insert, adoption of an adapter row, and its undoing. */
class ForeignServerStoreTest extends GatewayTestBase {

    private static final String SERVER = "mcp-dbwiki";
    private static final String SYSTEM = "dbwiki";
    private static final String CONFIG_ID = "3f0c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11";

    @Autowired
    RegistryStore store;

    @BeforeEach
    @AfterEach
    void wipe() {
        for (String table : List.of("registry_tools", "registry_primitives", "registry_servers", "registry_risk_floor", "registry_policies",
                "registry_namespaces", "kill_switches", "kill_switches_primitive", "servers")) {
            jdbc.sql("DELETE FROM " + table + " WHERE server_id = ?").param(SERVER).update();
        }
    }

    private static ObjectNode settings(String limit) {
        return (ObjectNode) JSON.readTree("{\"foreignUrl\":\"https://wiki.corp.local/mcp\",\"allowPlainHttp\":false,\"auth\":{\"mode\":\"user-secret\","
                + "\"header\":{\"name\":\"Authorization\",\"template\":\"Bearer {credential}\"}},\"discovery\":{\"headerName\":\"X-Space\","
                + "\"credentialRef\":\"space\"},\"tools\":{\"stripPrefix\":\"wiki_\"},\"resources\":{},\"resourceTemplates\":{},\"prompts\":{},"
                + "\"schemaLimits\":{},\"limits\":{\"maxTools\":" + limit + "}}");
    }

    private static ServerConfig foreignRow(long revision) {
        return new ServerConfig(SERVER, SYSTEM, URI.create("http://127.0.0.1:9/s/" + SERVER + "/mcp"), ForeignRules.deriveCredential("user-secret"), true,
                true, true, ServerConfig.PENDING_APPROVAL, Instant.parse("2026-11-27T09:30:00Z"), null, null, null, ForeignConnector.OPTIONS,
                new ForeignServer(settings("100"), CONFIG_ID, revision, null, null));
    }

    private static ServerConfig adapterRow() {
        return new ServerConfig(SERVER, SYSTEM, URI.create("https://dbwiki.internal:8443/mcp"), new ServerConfig.Credential(true, List.of("user-secret"),
                "user-secret"), true, true, false, "connected", null, null, new ServerConfig.Connection("ca", null, null, null, List.of(), null, "test",
                Instant.parse("2026-11-08T00:00:00Z")), null);
    }

    private void save(ServerConfig row, boolean create) {
        store.locked(row.serverId(), tx -> {
            tx.saveConfig(row, create);
            return null;
        });
    }

    // --- the migration -------------------------------------------------------------------------------------

    @Test
    void theMigrationAddsTheColumnsOfAForeignServerAndAPlainServerKeepsTheDefaults() {
        List<String> columns = jdbc.sql("SELECT column_name FROM information_schema.columns WHERE table_name = 'servers'").query(String.class).list();
        assertThat(columns).contains("kind", "foreign_config", "config_id", "config_revision", "last_push_at", "foreign_observation");

        save(adapterRow(), true);

        Map<String, Object> row = jdbc.sql("SELECT kind, foreign_config, config_id, config_revision FROM servers WHERE server_id = ?").param(SERVER)
                .query().singleRow();
        assertThat(row.get("kind")).isEqualTo("server");
        assertThat(row.get("foreign_config")).isNull();
        assertThat(row.get("config_id")).isNull();
        assertThat(((Number) row.get("config_revision")).longValue()).isZero();
    }

    @Test
    void theConstraintsRefuseARowThatIsHalfForeign() {
        String insert = "INSERT INTO servers (server_id, system, internal_url, credential, enabled, adapter, allow_plain_http, status, kind, foreign_config, "
                + "config_id, config_revision) VALUES (?, ?, 'http://127.0.0.1:9/mcp', '{\"required\":false,\"acceptedTypes\":[],\"type\":null}'::jsonb, "
                + "true, true, true, 'pending_approval', ?, ?::jsonb, ?::uuid, ?)";
        String config = "{\"foreignUrl\":\"https://wiki.corp.local/mcp\"}";

        assertThatThrownBy(() -> jdbc.sql(insert).params(SERVER, SYSTEM, "bogus", config, CONFIG_ID, 1).update())
                .as("kind is server or foreign").isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbc.sql(insert).params(SERVER, SYSTEM, "foreign", null, CONFIG_ID, 1).update())
                .as("a foreign server has its settings").isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("servers_foreign_shape");
        assertThatThrownBy(() -> jdbc.sql(insert).params(SERVER, SYSTEM, "foreign", config, null, 1).update())
                .as("and its registration").isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("servers_foreign_shape");
        assertThatThrownBy(() -> jdbc.sql(insert).params(SERVER, SYSTEM, "server", config, CONFIG_ID, 1).update())
                .as("a plain server has neither").isInstanceOf(DataIntegrityViolationException.class).hasMessageContaining("servers_foreign_shape");
        assertThatThrownBy(() -> jdbc.sql(insert).params(SERVER, SYSTEM, "foreign", config, CONFIG_ID, -1).update())
                .as("a revision is not negative").isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbc.sql(insert).params(SERVER, SYSTEM, "foreign", "[]", CONFIG_ID, 1).update())
                .as("the settings are an object").isInstanceOf(DataIntegrityViolationException.class);
        String large = "{\"foreignUrl\":\"" + "a".repeat(131_100) + "\"}";
        assertThatThrownBy(() -> jdbc.sql(insert).params(SERVER, SYSTEM, "foreign", large, CONFIG_ID, 1).update())
                .as("the settings stay under 128 KiB").isInstanceOf(DataIntegrityViolationException.class);
        assertThat(jdbc.sql("SELECT count(*) FROM servers WHERE server_id = ?").param(SERVER).query(Long.class).single()).isZero();
    }

    @Test
    void theObservationOfTheConnectorIsBounded() {
        save(foreignRow(10), true);
        String large = "{\"foreign\":{\"status\":\"" + "a".repeat(9000) + "\"}}";

        assertThatThrownBy(() -> jdbc.sql("UPDATE servers SET foreign_observation = ?::jsonb WHERE server_id = ?").params(large, SERVER).update())
                .isInstanceOf(DataIntegrityViolationException.class);
        assertThatThrownBy(() -> jdbc.sql("UPDATE servers SET foreign_observation = '[]'::jsonb WHERE server_id = ?").param(SERVER).update())
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void aPromptOfAForeignServerMayWaitForApprovalFromTheAdapterSource() {
        save(foreignRow(10), true);

        int written = jdbc.sql("INSERT INTO registry_primitives (server_id, kind, name, pending_entry, pending_hash, pending_version, pending_change, "
                + "pending_source) VALUES (?, 'prompt', 'summarize', '{}'::jsonb, 'sha256:aa', '0.1.0', 'new', 'adapter')").param(SERVER).update();

        assertThat(written).isEqualTo(1);
        assertThatThrownBy(() -> jdbc.sql("INSERT INTO registry_primitives (server_id, kind, name, pending_entry, pending_hash, pending_version, "
                + "pending_change, pending_source) VALUES (?, 'prompt', 'other', '{}'::jsonb, 'sha256:bb', '0.1.0', 'new', 'server')").param(SERVER).update())
                .as("the sources stay a closed list").isInstanceOf(DataIntegrityViolationException.class);
    }

    // --- the store -----------------------------------------------------------------------------------------

    @Test
    void anInsertedForeignRowIsReadBackWithItsRegistration() {
        save(foreignRow(1795771800000L), true);

        ServerConfig read = store.config(SERVER).orElseThrow();

        assertThat(read.isForeign()).isTrue();
        assertThat(read.kind()).isEqualTo("foreign");
        assertThat(read.foreign().configId()).isEqualTo(CONFIG_ID);
        assertThat(read.foreign().configRevision()).isEqualTo(1795771800000L);
        assertThat(read.foreign().settings()).isEqualTo(settings("100"));
        assertThat(read.foreign().lastPushAt()).isNull();
        assertThat(read.internalUrl()).as("the address under the connector is computed from its settings, not read from the column")
                .hasToString(env.connector.url() + "/s/" + SERVER + "/mcp");
        assertThat(read.options().wellKnownUnderPath()).isTrue();
        assertThat(read.credential().type()).isEqualTo("user-secret");
    }

    @Test
    void aSecondInsertOfTheSameServerFailsAndASaveWithoutCreateChangesTheSettings() {
        save(foreignRow(10), true);

        assertThatThrownBy(() -> save(foreignRow(11), true)).isInstanceOf(DataIntegrityViolationException.class);

        ServerConfig changed = foreignRow(12).withForeign(foreignRow(12).foreign().withSettings(settings("50")));
        save(changed, false);
        ServerConfig read = store.config(SERVER).orElseThrow();
        assertThat(read.foreign().configRevision()).isEqualTo(12);
        assertThat(read.foreign().settings().path("limits").path("maxTools").asInt()).isEqualTo(50);
    }

    @Test
    void aPushIsRecordedWithTheBoundedObservation() {
        save(foreignRow(10), true);
        Instant at = Instant.parse("2026-11-27T10:00:00Z");
        ObjectNode seen = JSON.createObjectNode();
        seen.putObject("foreign").put("status", "ok");
        seen.putObject("catalog").put("status", "ready");

        store.recordPush(SERVER, at, seen);

        ServerForeign read = new ServerForeign(store.config(SERVER).orElseThrow().foreign());
        assertThat(read.at()).isEqualTo(at);
        assertThat(read.observation().path("foreign").path("status").asString()).isEqualTo("ok");
        assertThat(read.observation().path("catalog").path("status").asString()).isEqualTo("ready");
    }

    private record ServerForeign(ForeignServer foreign) {
        Instant at() {
            return foreign.lastPushAt();
        }

        tools.jackson.databind.JsonNode observation() {
            return foreign.observation();
        }
    }

    @Test
    void anAdoptionChangesTheRowInPlaceAndKeepsWhatTheRegistryHeldForIt() {
        save(adapterRow(), true);
        jdbc.sql("INSERT INTO registry_tools (server_id, tool, approved_entry, approved_hash, approved_version) VALUES (?, 'get_page', "
                + "'{\"name\":\"get_page\",\"risk\":\"READ_ONLY\",\"action\":\"read\"}'::jsonb, 'sha256:aa', '0.1.0')").param(SERVER).update();

        Boolean taken = store.locked(SERVER, tx -> {
            tx.adopt(foreignRow(20));
            return Boolean.TRUE;
        });

        assertThat(taken).isTrue();
        ServerConfig read = store.config(SERVER).orElseThrow();
        assertThat(read.isForeign()).isTrue();
        assertThat(read.foreign().configId()).isEqualTo(CONFIG_ID);
        assertThat(read.connection()).as("nothing is approved on the new leg").isNull();
        assertThat(read.internalUrl()).as("the address under the connector is computed from its settings, not read from the column")
                .hasToString(env.connector.url() + "/s/" + SERVER + "/mcp");
        assertThat(jdbc.sql("SELECT count(*) FROM registry_tools WHERE server_id = ?").param(SERVER).query(Long.class).single())
                .as("the entries stay").isEqualTo(1);
    }

    @Test
    void anUndoneAdoptionRestoresTheRowOfTheAdapterAsItWas() {
        ServerConfig original = adapterRow();
        save(original, true);
        store.locked(SERVER, tx -> {
            tx.adopt(foreignRow(20));
            return null;
        });

        store.locked(SERVER, tx -> {
            tx.restore(original);
            return null;
        });

        ServerConfig read = store.config(SERVER).orElseThrow();
        assertThat(read.isForeign()).isFalse();
        assertThat(read.foreign()).isNull();
        assertThat(read.internalUrl()).isEqualTo(original.internalUrl());
        assertThat(read.adapter()).isTrue();
        assertThat(read.connection().tlsMode()).isEqualTo("ca");
        assertThat(read.status()).isEqualTo("connected");
        assertThat(jdbc.sql("SELECT config_id, foreign_config, config_revision FROM servers WHERE server_id = ?").param(SERVER).query().singleRow())
                .containsEntry("config_id", null).containsEntry("foreign_config", null);
    }
}
