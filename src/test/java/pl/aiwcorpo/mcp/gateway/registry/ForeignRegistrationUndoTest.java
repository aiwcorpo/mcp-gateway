package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import pl.aiwcorpo.mcp.gateway.link.BoundSecrets;
import pl.aiwcorpo.mcp.gateway.link.ConnectorEndpoint;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

class ForeignRegistrationUndoTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-27T09:30:00Z"), ZoneOffset.UTC);

    @TempDir
    Path dir;

    private final List<String> events = new ArrayList<>();

    private ForeignRegistration registration(ForeignRegistration.ManifestCheck check, JsonNode certificate) throws Exception {
        ObjectNode ack = JSON.createObjectNode();
        ack.putObject("foreign").put("status", "ok").set("certificate", certificate);
        ack.put("trustDigest", "digest");
        JsonNode manifest = JSON.readTree("{\"source\":\"adapter\",\"system\":\"wiki\",\"version\":\"1\"}");
        ForeignRegistration.Rows rows = new ForeignRegistration.Rows() {
            @Override
            public boolean exists(String serverId) {
                return false;
            }

            @Override
            public boolean insert(ServerConfig row) {
                events.add("insert");
                return true;
            }

            @Override
            public void saveObservation(ServerConfig row) {
                events.add("observation");
            }

            @Override
            public void remove(String serverId) {
                events.add("remove");
            }

            @Override
            public boolean adopt(ServerConfig adopted) {
                events.add("adopt");
                return true;
            }

            @Override
            public void restore(ServerConfig original) {
                events.add("restore");
            }
        };
        ForeignRegistration.Gate gate = new ForeignRegistration.Gate() {
            @Override
            public ForeignRegistration.Pushed push(ServerConfig row) {
                return ForeignRegistration.Pushed.accepted(ack);
            }

            @Override
            public ForeignRegistration.Pulled pull(String serverId) {
                return ForeignRegistration.Pulled.ready(manifest);
            }

            @Override
            public void delete(ServerConfig row) {
                events.add("delete");
            }
        };
        InetAddress publicAddress = InetAddress.getByAddress(new byte[] {93, (byte) 184, (byte) 216, 34});
        AddressPolicy policy = new AddressPolicy(false, host -> List.of(publicAddress), List.of());
        ConnectorEndpoint endpoint = new ConnectorEndpoint(URI.create("https://connector.corp.local"), false, Duration.ofSeconds(0));
        return new ForeignRegistration(endpoint, policy, List::of, "digest", rows, system -> Set.of(), new BoundSecrets(dir, JSON), gate, check,
                () -> { }, CLOCK);
    }

    private static ObjectNode settings() {
        return ForeignBodies.addSettings(JSON.readTree(
                "{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\",\"auth\":{\"mode\":\"none\",\"noneAcknowledged\":true}}"), JSON).orElseThrow();
    }

    @Test
    void anExceptionAfterTheRowWasStoredRemovesTheRowAndTheConfiguration() throws Exception {
        ForeignRegistration registration = registration((manifest, row) -> {
            throw new IllegalStateException("check failed");
        }, JSON.createObjectNode().put("fingerprint", "ab"));

        assertThatThrownBy(() -> registration.add("wiki", settings())).isInstanceOf(IllegalStateException.class);

        assertThat(events).containsSubsequence("insert", "delete", "remove");
    }

    @Test
    void anExceptionAfterAnAdoptionRestoresTheOriginalRow() throws Exception {
        ForeignRegistration registration = registration((manifest, row) -> {
            throw new IllegalStateException("check failed");
        }, JSON.createObjectNode().put("fingerprint", "ab"));
        ServerConfig original = new ServerConfig("mcp-wiki", "wiki", URI.create("https://wiki.corp.local/mcp"),
                new ServerConfig.Credential(true, List.of("user-secret"), "user-secret"), true, true, false, ServerConfig.CONNECTED, null, null, null, null);

        assertThatThrownBy(() -> registration.adopt("wiki", settings(), original)).isInstanceOf(IllegalStateException.class);

        assertThat(events).containsSubsequence("adopt", "delete", "restore");
        assertThat(events).doesNotContain("remove");
    }

    @Test
    void aCertificateDateThatDoesNotParseDoesNotFailTheAdd() throws Exception {
        ForeignRegistration registration = registration((manifest, row) -> Optional.empty(),
                JSON.createObjectNode().put("fingerprint", "ab").put("notAfter", "not a date"));

        var result = registration.add("wiki", settings());
        assertThat(result.reason()).isNull();
        assertThat(result.status()).isEqualTo(201);
    }

    @Test
    void theObservationOfAnOversizedCertificateFitsTheColumn() {
        ObjectNode certificate = JSON.createObjectNode().put("fingerprint", "ab").put("subject", "s".repeat(1024)).put("issuer", "i".repeat(1024))
                .put("validatesAsCa", true).put("notAfter", "2027-01-01T00:00:00Z");
        var sans = certificate.putArray("sans");
        for (int i = 0; i < 100; i++) {
            sans.add("n".repeat(255));
        }
        ObjectNode ack = JSON.createObjectNode();
        ack.putObject("foreign").put("status", "ok").set("certificate", certificate);
        ack.putObject("catalog").put("tools", 3).putArray("names").add("x".repeat(100_000));

        JsonNode seen = ForeignConnector.observation(ack);

        assertThat(JSON.writeValueAsString(seen).length()).isLessThan(8192);
        assertThat(seen.path("foreign").path("status").asString()).isEqualTo("ok");
        assertThat(seen.path("foreign").path("certificate").path("sanCount").asInt()).isEqualTo(100);
        assertThat(seen.path("foreign").path("certificate").path("fingerprint").asString()).isEqualTo("ab");
        assertThat(seen.path("catalog").path("tools").asInt()).isEqualTo(3);
    }
}
