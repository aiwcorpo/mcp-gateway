package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import pl.aiwcorpo.mcp.gateway.GatewayTestBase;

/** The marks go with the server when it is removed, and a leftover under a claimed id is purged before the id is used again. */
class AlwaysConfirmMarksOfServerTest extends GatewayTestBase {

    private static final String SERVER = "mcp-marktest";

    @Autowired
    RegistryStore store;

    @BeforeEach
    void addTheServer() {
        removeEverything();
        store.locked(SERVER, tx -> {
            tx.saveConfig(new ServerConfig(SERVER, "marktest", URI.create("https://mcp-marktest.internal:8443/mcp"),
                    new ServerConfig.Credential(true, List.of("user-secret"), "user-secret"), true, false, false, "connected", null, null,
                    new ServerConfig.Connection("ca", null, null, null, List.of(), null, "test", Instant.parse("2026-11-08T00:00:00Z")), null), true);
            return null;
        });
        mark("mcp-marktest", "update_issue");
        mark("mcp-jira", "add_comment");
    }

    @AfterEach
    void removeEverything() {
        jdbc.sql("DELETE FROM always_confirm_marks WHERE tool IN ('update_issue', 'add_comment')").update();
        jdbc.sql("DELETE FROM servers WHERE server_id = ?").param(SERVER).update();
    }

    private void mark(String server, String tool) {
        jdbc.sql("INSERT INTO always_confirm_marks (server_id, tool, set_by) VALUES (?, ?, 'admin') ON CONFLICT DO NOTHING").params(server, tool).update();
    }

    private long marksOf(String server) {
        return jdbc.sql("SELECT count(*) FROM always_confirm_marks WHERE server_id = ?").param(server).query(Long.class).single();
    }

    @Test
    void removingTheServerRemovesItsMarksAndNoOthers() {
        store.locked(SERVER, tx -> {
            tx.deleteAll();
            return null;
        });

        assertThat(marksOf(SERVER)).isZero();
        assertThat(marksOf("mcp-jira")).as("the marks of other servers stay").isEqualTo(1);
    }

    @Test
    void purgingTheLeftoversOfAnIdRemovesItsMarks() {
        store.locked(SERVER, tx -> {
            tx.purgeLeftovers();
            return null;
        });

        assertThat(marksOf(SERVER)).isZero();
        assertThat(marksOf("mcp-jira")).isEqualTo(1);
    }
}
