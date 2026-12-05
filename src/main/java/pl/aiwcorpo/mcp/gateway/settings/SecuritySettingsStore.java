package pl.aiwcorpo.mcp.gateway.settings;

import java.util.Optional;

import org.springframework.jdbc.core.simple.JdbcClient;

import tools.jackson.databind.json.JsonMapper;

/**
 * Table {@code security_settings}: one row, or none before the first write. A write is a compare-and-set on the document the caller read, so the
 * check of the ETag and the write are one statement, also across gateway instances.
 */
public class SecuritySettingsStore {

    private final JdbcClient jdbc;
    private final JsonMapper json;

    public SecuritySettingsStore(JdbcClient jdbc, JsonMapper json) {
        this.jdbc = jdbc;
        this.json = json;
    }

    /**
     * The stored document; empty before the first write. A row that does not hold a valid document is an {@link IllegalStateException}: the
     * callers fail closed instead of reading it as the initial values.
     */
    public Optional<SecuritySettings> read() {
        Optional<String> row = jdbc.sql("SELECT document::text FROM security_settings WHERE id = 1").query(String.class).optional();
        if (row.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(SecuritySettings.parse(json.readTree(row.get()))
                .orElseThrow(() -> new IllegalStateException("the stored security settings are not a valid document")));
    }

    /** First write: stores the document only when there is still no row. */
    public boolean insert(SecuritySettings next, String by) {
        return jdbc.sql("INSERT INTO security_settings (id, document, updated_by) VALUES (1, ?::jsonb, ?) ON CONFLICT (id) DO NOTHING")
                .params(json.writeValueAsString(next.toJson(json)), by).update() == 1;
    }

    /** Replaces the row only while it still holds {@code expected}; false when another write got there first. */
    public boolean replace(SecuritySettings expected, SecuritySettings next, String by) {
        return jdbc.sql("UPDATE security_settings SET document = ?::jsonb, updated_by = ?, updated_at = now() WHERE id = 1 AND document = ?::jsonb")
                .params(json.writeValueAsString(next.toJson(json)), by, json.writeValueAsString(expected.toJson(json))).update() == 1;
    }
}
