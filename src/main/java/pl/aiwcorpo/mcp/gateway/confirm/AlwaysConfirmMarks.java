package pl.aiwcorpo.mcp.gateway.confirm;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.simple.JdbcClient;

/**
 * The tools an administrator marked to always need a confirmation code (table {@code always_confirm_marks}). A mark belongs to the address (server,
 * tool): pulling a manifest, approving and changing a definition leave it, and it stays when the tool leaves the registry. The rule that decides a
 * call asks {@link #isMarked}: a code is required when the level of the caller asks for one for the risk of the tool or the tool is marked, and
 * never for a {@code READ_ONLY} tool.
 *
 * <p>The marks are kept for at most {@code ttl} on an instance, so a mark set elsewhere is in force here within that time; a mark set or lifted on
 * this instance is in force at once. When the marks cannot be read, every tool counts as marked: asking for a code too often is the safe error.
 */
public class AlwaysConfirmMarks {

    private static final Logger log = LoggerFactory.getLogger(AlwaysConfirmMarks.class);
    private static final long RETRY_AFTER_FAILURE_NANOS = Duration.ofSeconds(1).toNanos();

    public record Mark(String serverId, String tool, String setBy, Instant setAt) {
    }

    private record Snapshot(Set<String> keys, long readAtNanos) {
    }

    private final Supplier<Set<String>> reader;
    private final JdbcClient jdbc;
    private final long ttlNanos;
    private final LongSupplier nanoTime;
    private volatile Snapshot snapshot;
    private volatile long failedAtNanos;
    private volatile boolean failed;
    /** Moves whenever this instance sets or lifts a mark; a copy read before it moved is not kept. */
    private final AtomicLong generation = new AtomicLong();

    public AlwaysConfirmMarks(JdbcClient jdbc, Duration ttl, LongSupplier nanoTime) {
        this(jdbc, ttl, nanoTime, null);
    }

    /** @param reader reads every key of the marks; null reads them from the database (a seam for tests of the race with a write) */
    AlwaysConfirmMarks(JdbcClient jdbc, Duration ttl, LongSupplier nanoTime, Supplier<Set<String>> reader) {
        this.reader = reader != null ? reader : () -> {
            Set<String> keys = new java.util.HashSet<>();
            jdbc.sql("SELECT server_id, tool FROM always_confirm_marks").query((rs, row) -> keys.add(key(rs.getString(1), rs.getString(2)))).list();
            return keys;
        };
        this.jdbc = jdbc;
        this.ttlNanos = ttl.toNanos();
        this.nanoTime = nanoTime;
    }

    /** Whether the tool carries the mark; true when the marks cannot be read. */
    public boolean isMarked(String serverId, String tool) {
        Snapshot current = fresh();
        return current == null || current.keys().contains(key(serverId, tool));
    }

    /** The marked tools of a server for its list, as they are now; unreadable marks are a database error for the caller. */
    public Set<String> toolsOf(String serverId) {
        return Set.copyOf(jdbc.sql("SELECT tool FROM always_confirm_marks WHERE server_id = ?").param(serverId).query(String.class).list());
    }

    /** Every mark in server and tool order. */
    public List<Mark> all() {
        return jdbc.sql("SELECT server_id, tool, set_by, set_at FROM always_confirm_marks ORDER BY server_id, tool")
                .query((rs, row) -> new Mark(rs.getString("server_id"), rs.getString("tool"), rs.getString("set_by"), rs.getTimestamp("set_at").toInstant()))
                .list();
    }

    /** @return true when the mark was not set before (only that is a change) */
    public boolean put(String serverId, String tool, String setBy) {
        boolean set = jdbc.sql("INSERT INTO always_confirm_marks (server_id, tool, set_by) VALUES (?, ?, ?) ON CONFLICT (server_id, tool) DO NOTHING")
                .params(serverId, tool, setBy).update() == 1;
        invalidate();
        return set;
    }

    /** @return true when a mark was set and is gone now */
    public boolean delete(String serverId, String tool) {
        boolean removed = jdbc.sql("DELETE FROM always_confirm_marks WHERE server_id = ? AND tool = ?").params(serverId, tool).update() == 1;
        invalidate();
        return removed;
    }

    /** Forgets the copy, and makes a read that is running now drop its result: it may have started before the write. */
    void invalidate() {
        generation.incrementAndGet();
        snapshot = null;
    }

    private Snapshot fresh() {
        Snapshot current = snapshot;
        long now = nanoTime.getAsLong();
        if (current != null && now - current.readAtNanos() <= ttlNanos) {
            return current;
        }
        if (failed && now - failedAtNanos < RETRY_AFTER_FAILURE_NANOS) {
            return null;
        }
        try {
            long before = generation.get();
            Snapshot read = new Snapshot(Set.copyOf(reader.get()), now);
            if (generation.get() == before) {
                snapshot = read;
            }
            failed = false;
            return read;
        } catch (RuntimeException e) {
            log.error("the always-confirm marks cannot be read, every tool counts as marked until they can: {}", e.getClass().getName());
            snapshot = null;
            failed = true;
            failedAtNanos = nanoTime.getAsLong();
            return null;
        }
    }

    private static String key(String serverId, String tool) {
        return serverId + "\u0000" + tool;
    }
}
