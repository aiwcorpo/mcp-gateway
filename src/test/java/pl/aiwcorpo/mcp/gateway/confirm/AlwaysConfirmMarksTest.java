package pl.aiwcorpo.mcp.gateway.confirm;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;

/** The copy of the marks that an instance keeps never outlives a write of this instance, also when a read of the copy was running during the write. */
class AlwaysConfirmMarksTest {

    private static String key(String server, String tool) {
        return server + "\u0000" + tool;
    }

    @Test
    void aReadThatStartedBeforeAWriteDoesNotKeepItsStaleResult() {
        AtomicReference<Set<String>> database = new AtomicReference<>(Set.of());
        AtomicReference<AlwaysConfirmMarks> marks = new AtomicReference<>();
        AtomicReference<Boolean> writeDuringTheRead = new AtomicReference<>(true);
        marks.set(new AlwaysConfirmMarks(null, Duration.ofSeconds(5), System::nanoTime, () -> {
            Set<String> seen = database.get();
            if (writeDuringTheRead.getAndSet(false)) {
                database.set(Set.of(key("mcp-jira", "add_comment")));
                marks.get().invalidate();
            }
            return seen;
        }));

        assertThat(marks.get().isMarked("mcp-jira", "add_comment")).as("the read that was running when the mark was set may still miss it").isFalse();
        assertThat(marks.get().isMarked("mcp-jira", "add_comment")).as("the next one reads again and sees it at once").isTrue();
    }

    @Test
    void aCopyThatNoWriteTouchedIsKeptForItsTime() {
        int[] reads = {0};
        AlwaysConfirmMarks marks = new AlwaysConfirmMarks(null, Duration.ofSeconds(5), System::nanoTime, () -> {
            reads[0]++;
            return Set.of(key("mcp-jira", "add_comment"));
        });

        assertThat(marks.isMarked("mcp-jira", "add_comment")).isTrue();
        assertThat(marks.isMarked("mcp-jira", "get_issue")).isFalse();

        assertThat(reads[0]).isEqualTo(1);
    }
}
