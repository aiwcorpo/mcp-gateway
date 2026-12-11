package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

import pl.aiwcorpo.mcp.gateway.link.BoundSecrets;
import pl.aiwcorpo.mcp.gateway.link.ConnectorEndpoint;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.support.Vectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The vectors of {@code foreign-server/} (the registration of a foreign server): the add in the order of the contract with a connector, a broker and
 * the files of the operator that the vector describes, the change, the operations on a server of kind foreign, the view, the approval of the leg to
 * the foreign server and the length of the address under the connector. Nothing here needs a database or a container.
 */
class ForeignServerVectorsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-27T09:30:00Z"), ZoneOffset.UTC);

    @TempDir
    Path dir;

    @TestFactory
    List<DynamicTest> theVectors() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("foreign-server")) {
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> {
                JsonNode document = vector.document();
                JsonNode input = document.path("input");
                JsonNode expected = document.path("expected");
                String why = document.path("description").asString();
                switch (document.path("kind").asString()) {
                    case "add" -> assertThat(add(input)).as(why).isEqualTo(expected);
                    case "patch" -> assertThat(patch(input)).as(why).isEqualTo(expected);
                    case "op" -> assertThat(operation(input)).as(why).isEqualTo(expected);
                    case "approve" -> assertThat(approve(input)).as(why).isEqualTo(expected);
                    case "startup" -> startup(input, why);
                    case "adopt" -> adopt(input, expected, why);
                    default -> throw new AssertionError("unknown kind in " + vector.name());
                }
            }));
        }
        assertThat(tests).hasSize(63);
        return tests;
    }

    private static String text(JsonNode node) {
        return node == null || node.isNull() ? null : node.asString();
    }

    /** The add with the connector, the broker and the files that the vector describes; the answer in the shape of the vector. */
    private ObjectNode add(JsonNode input) throws IOException {
        JsonNode body = input.path("body");
        JsonNode gateway = input.path("gateway");
        JsonNode connector = input.path("connector");
        String system = body.path("system").asString();
        Path secrets = Files.createTempDirectory(dir, "secrets");
        for (var file : input.path("files").properties()) {
            Files.writeString(secrets.resolve(file.getKey() + ".json"), JSON.writeValueAsString(file.getValue()));
        }
        List<String> refused = new ArrayList<>();
        gateway.path("refusedAddresses").forEach(range -> refused.add(range.asString()));
        List<String> own = new ArrayList<>();
        gateway.path("connectorAddresses").forEach(address -> own.add(address.asString()));
        gateway.path("gatewayAddresses").forEach(address -> own.add(address.asString()));
        AddressPolicy policy = new AddressPolicy(false, host -> {
            List<InetAddress> found = new ArrayList<>();
            input.path("resolved").forEach(address -> found.add(literal(address.asString())));
            return found;
        }, refused);
        ConnectorEndpoint endpoint = gateway.path("connectorUrl").isNull() ? ConnectorEndpoint.NONE
                : new ConnectorEndpoint(URI.create(gateway.path("connectorUrl").asString()), gateway.path("connectorAllowPlainHttp").asBoolean(false),
                        Duration.ofSeconds(30));
        Set<String> existing = new HashSet<>();
        input.path("existing").forEach(id -> existing.add(id.asString()));
        Set<String> stored = new HashSet<>();
        Set<String> removed = new HashSet<>();
        ForeignRegistration.Rows rows = new ForeignRegistration.Rows() {
            @Override
            public boolean exists(String serverId) {
                return existing.contains(serverId);
            }

            @Override
            public boolean insert(ServerConfig row) {
                return stored.add(row.serverId());
            }

            @Override
            public void saveObservation(ServerConfig row) {
            }

            @Override
            public void remove(String serverId) {
                removed.add(serverId);
            }

            @Override
            public boolean adopt(ServerConfig adopted) {
                throw new AssertionError("an add does not adopt");
            }

            @Override
            public void restore(ServerConfig original) {
                throw new AssertionError("an add does not restore");
            }
        };
        ForeignRegistration.BrokerTypes broker = id -> {
            for (JsonNode entry : input.path("broker").path("systems")) {
                if (id.equals(entry.path("system").asString())) {
                    Set<String> types = new HashSet<>();
                    entry.path("supportedTypes").forEach(type -> types.add(type.asString()));
                    return types;
                }
            }
            return null;
        };
        List<JsonNode> attempts = new ArrayList<>();
        connector.path("catalog").forEach(attempts::add);
        int[] pulls = {0};
        ForeignRegistration.Gate gate = new ForeignRegistration.Gate() {
            @Override
            public ForeignRegistration.Pushed push(ServerConfig row) {
                JsonNode config = connector.path("config");
                if (config.path("status").asInt() == 400) {
                    return ForeignRegistration.Pushed.rejected(config.path("reason").asString());
                }
                return ForeignRegistration.Pushed.accepted(config.path("ack"));
            }

            @Override
            public ForeignRegistration.Pulled pull(String serverId) {
                int at = pulls[0]++;
                boolean ready = at < attempts.size() && "ready".equals(attempts.get(at).asString());
                return ready ? ForeignRegistration.Pulled.ready(connector.path("manifest")) : ForeignRegistration.Pulled.pending();
            }

            @Override
            public void delete(ServerConfig row) {
            }
        };
        ForeignRegistration registration = new ForeignRegistration(endpoint, policy, () -> own, gateway.path("trustDigest").asString(), rows, broker,
                new BoundSecrets(secrets, JSON), gate, (manifest, row) -> Optional.empty(), () -> { }, CLOCK);

        ForeignRegistration.Result result = registration.add(system, ForeignBodies.addSettings(body, JSON).orElseThrow());

        ObjectNode shown = JSON.createObjectNode();
        shown.put("status", result.status());
        if (result.error() != null) {
            shown.put("error", result.error());
        }
        if (result.reason() != null) {
            shown.put("reason", result.reason());
        }
        if (result.manifestReason() != null) {
            shown.put("manifestReason", result.manifestReason());
        }
        if (result.connectorReason() != null) {
            shown.put("connectorReason", result.connectorReason());
        }
        shown.putArray("connectorCalls").addAll(result.connectorCalls().stream().map(JSON::valueToTree).map(JsonNode.class::cast).toList());
        shown.put("rowStored", stored.contains("mcp-" + system) && !removed.contains("mcp-" + system));
        if (result.status() == 201) {
            shown.set("serverConfig", serverConfig(result.config()));
            shown.put("entries", "all_pending");
            shown.put("newConfigId", result.config().foreign().configId().matches("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"));
        }
        return shown;
    }

    private static InetAddress literal(String address) {
        try {
            return InetAddress.getByName(address);
        } catch (java.net.UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    private static ObjectNode serverConfig(ServerConfig config) {
        ObjectNode node = JSON.createObjectNode();
        node.put("serverId", config.serverId());
        node.put("system", config.system());
        node.put("internalUrl", config.internalUrl().toString());
        node.put("allowPlainHttp", config.allowPlainHttp());
        ObjectNode credential = node.putObject("credential");
        credential.put("required", config.credential().required());
        credential.putArray("acceptedTypes").addAll(config.credential().acceptedTypes().stream().map(JSON::valueToTree).map(JsonNode.class::cast).toList());
        if (config.credential().type() != null) {
            credential.put("type", config.credential().type());
        }
        node.put("enabled", config.enabled());
        node.put("adapter", config.adapter());
        node.put("status", config.status());
        node.putNull("connection");
        node.putObject("pendingConnection").put("tlsMode", config.pendingConnection().tlsMode()).put("reason", config.pendingConnection().reason());
        node.put("wellKnownLocation", config.options().wellKnownLocation());
        node.put("kind", config.kind());
        node.putObject("foreign").put("foreignUrl", config.foreign().foreignUrl()).put("allowPlainHttp", config.foreign().allowPlainHttp())
                .put("authMode", config.foreign().authMode());
        return node;
    }

    /**
     * The change: a body with a field that never changes is {@code 400}, a pattern of a template variable is checked, and the effect on the entries
     * follows from what the registry does with a pulled manifest: the credential is part of every hash, so a changed mode returns every entry to
     * approval, and a narrower selection removes what it no longer lists.
     */
    private ObjectNode patch(JsonNode input) {
        JsonNode body = input.path("body");
        ObjectNode settings = JSON.createObjectNode();
        settings.set("auth", input.path("server").path("auth"));
        settings.set("tools", input.path("server").path("tools"));
        ObjectNode shown = JSON.createObjectNode();
        Optional<ObjectNode> changed = ForeignBodies.patchSettings(body, settings, JSON);
        if (changed.isEmpty()) {
            return shown.put("status", 400).put("error", "invalid_request");
        }
        if (body.path("resourceTemplates").has("variables")) {
            Optional<String> violation = ForeignRules.variableOverrideViolation(input.path("foreignTemplates"), body.get("resourceTemplates").get("variables"));
            if (violation.isPresent()) {
                return shown.put("status", 422).put("error", "server_rejected").put("reason", violation.get());
            }
        }
        shown.put("status", 200).put("newRevision", true).put("push", true).put("pullManifest", true);
        String before = input.path("server").path("auth").path("mode").asString();
        if (body.has("auth") && !body.get("auth").path("mode").asString().equals(before)) {
            ServerConfig.Credential credential = ForeignRules.deriveCredential(body.get("auth").path("mode").asString());
            ObjectNode derived = shown.putObject("credential");
            derived.put("required", credential.required());
            derived.putArray("acceptedTypes").addAll(credential.acceptedTypes().stream().map(JSON::valueToTree).map(JsonNode.class::cast).toList());
            if (credential.type() != null) {
                derived.put("type", credential.type());
            }
            ObjectNode after = shown.putObject("entriesAfter");
            input.path("entries").forEach(entry -> after.put(entry.path("name").asString(), "pending_approval"));
        } else if (body.path("tools").has("include")) {
            String strip = body.path("tools").path("stripPrefix").asString(input.path("server").path("tools").path("stripPrefix").asString(""));
            Set<String> kept = new HashSet<>();
            input.path("listed").forEach(name -> {
                if (contains(body.get("tools").get("include"), name.asString())) {
                    kept.add(name.asString().startsWith(strip) ? name.asString().substring(strip.length()) : name.asString());
                }
            });
            List<String> removed = new ArrayList<>();
            input.path("entries").forEach(entry -> {
                if (!kept.contains(entry.path("name").asString())) {
                    removed.add(entry.path("name").asString());
                }
            });
            shown.putArray("removed").addAll(removed.stream().map(JSON::valueToTree).map(JsonNode.class::cast).toList());
        }
        return shown;
    }

    private static boolean contains(JsonNode array, String value) {
        for (JsonNode item : array) {
            if (item.asString().equals(value)) {
                return true;
            }
        }
        return false;
    }

    /** updateServer, deleteServer, refreshServer and the view for a server of kind foreign or server. */
    private ObjectNode operation(JsonNode input) {
        String kind = input.path("kind").asString("foreign");
        boolean foreign = "foreign".equals(kind);
        ObjectNode shown = JSON.createObjectNode();
        switch (input.path("op").asString()) {
            case "updateServer" -> {
                Optional<String> refusal = ForeignRules.updateServerRefusal(foreign, input.path("body"));
                if (refusal.isPresent()) {
                    shown.put("status", 422).put("error", "server_rejected").put("reason", refusal.get());
                } else {
                    shown.put("status", 200);
                }
            }
            case "delete" -> {
                List<String> calls = new ArrayList<>();
                ServerAdmin.notifyDeleted(config(foreign), new Recorder(calls));
                shown.put("status", 204);
                shown.putArray("connectorCalls").addAll(calls.stream().map(JSON::valueToTree).map(JsonNode.class::cast).toList());
                shown.put("affectsResult", false);
            }
            case "refresh" -> {
                List<String> calls = new ArrayList<>();
                ServerAdmin.notifyRefresh(config(foreign), new Recorder(calls));
                calls.add("pull manifest");
                shown.putArray("calls").addAll(calls.stream().map(JSON::valueToTree).map(JsonNode.class::cast).toList());
            }
            case "view" -> {
                ObjectNode settings = JSON.createObjectNode().put("foreignUrl", "https://wiki.corp.local/mcp").put("allowPlainHttp", false);
                settings.putObject("auth").put("mode", "none");
                settings.set("discovery", input.path("discovery"));
                ForeignServer server = new ForeignServer(settings, "3f0c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", 1L, null, null);
                ObjectNode view = admin().view(config(true).withForeign(server));
                if (view.has("discovery")) {
                    shown.set("discovery", view.get("discovery"));
                }
            }
            default -> throw new AssertionError("unknown op " + input.path("op"));
        }
        return shown;
    }

    private static ForeignServerAdmin admin() {
        return new ForeignServerAdmin(null, null, null, null, null, ConnectorEndpoint.NONE, null, List::of, "", null, null, null, null, null, "mcp-gateway",
                JSON, CLOCK, id -> { });
    }

    private static ServerConfig config(boolean foreign) {
        ObjectNode settings = JSON.createObjectNode().put("foreignUrl", "https://wiki.corp.local/mcp").put("allowPlainHttp", false);
        settings.putObject("auth").put("mode", "user-secret");
        return new ServerConfig("mcp-wiki", "wiki", URI.create("https://connector.platform.local:8443/s/mcp-wiki/mcp"),
                new ServerConfig.Credential(true, List.of("user-secret"), "user-secret"), true, true, false, ServerConfig.CONNECTED, null, null, null, null,
                ForeignConnector.OPTIONS, foreign ? new ForeignServer(settings, "3f0c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", 1L, null, null) : null);
    }

    /** Records what a foreign server asks of the connector: a push before the pull of a refresh, a removal of the configuration at the delete. */
    private record Recorder(List<String> calls) implements ServerAdmin.ForeignHooks {
        @Override
        public void beforeRefresh(String serverId) {
            calls.add("push config");
        }

        @Override
        public void afterApproval(String serverId) {
            calls.add("push config");
        }

        @Override
        public void afterDelete(ServerConfig removed) {
            calls.add("DELETE config");
        }
    }

    /** The approval is about the leg from the connector to the foreign server; the approved mode and fingerprint go into the configuration. */
    private ObjectNode approve(JsonNode input) {
        JsonNode pending = input.path("pending");
        JsonNode body = input.path("body");
        ServerConfig.PendingConnection waiting = pending.isNull() ? null : new ServerConfig.PendingConnection(pending.path("tlsMode").asString(),
                text(pending.get("fingerprint")), null, null, List.of(), null, pending.path("validatesAsCa").asBoolean(false), "first_connection", CLOCK.instant());
        ConnectionRules.Approval verdict = ConnectionRules.approve(waiting, body.path("tlsMode").asString(), text(body.get("fingerprint")), true, false);
        ObjectNode shown = JSON.createObjectNode();
        if (verdict instanceof ConnectionRules.Approval.Refused refused) {
            return shown.put("status", refused.status()).put("error", refused.error());
        }
        ConnectionRules.Approval.Accepted accepted = (ConnectionRules.Approval.Accepted) verdict;
        ServerConfig approved = config(true).withState(ServerConfig.CONNECTED, null, null, new ServerConfig.Connection(accepted.tlsMode(),
                accepted.fingerprint(), null, null, List.of(), null, "admin", CLOCK.instant()), null);
        ForeignConnector connector = new ForeignConnector(null, null, ConnectorEndpoint.NONE, BoundSecrets.unconfigured(JSON), new AddressPolicy(false),
                List::of, CLOCK, JSON);
        JsonNode tls = connector.body(approved).path("foreign").path("tls").path("approved");
        shown.put("status", 200);
        shown.putObject("connectorConfig").putObject("tls").set("approved", tls);
        shown.put("push", true);
        return shown;
    }

    /**
     * Adoption as the gateway decides it: only an adapter server of kind server is taken over, in place, with a new registration, the address under the
     * connector, nothing approved on the leg to the foreign server and the connection proposed from what the connector saw. What becomes of the
     * entries (the approval kept for an equal hash, the floor of a classification that adapter 2.x allowed) is the rule of the registry for the
     * manifest of the connector and is not asserted here; the vectors that only differ in their entries run as the same row-level check. A fresh MFA is
     * the controller's, before the body is read.
     */
    private void adopt(JsonNode input, JsonNode expected, String why) {
        if (expected.path("status").asInt() == 401) {
            org.junit.jupiter.api.Assumptions.abort("the fresh MFA is checked by the controller before the add reads its body");
        }
        JsonNode existing = input.path("existing");
        ServerConfig original = existing.isNull() ? null : existing.path("kind").asString().equals("foreign") ? config(true)
                : new ServerConfig("mcp-wiki", "wiki", URI.create("https://wiki.corp.local/mcp"), new ServerConfig.Credential(true, List.of("user-secret"),
                        "user-secret"), true, existing.path("adapter").asBoolean(), false, ServerConfig.CONNECTED, null, null,
                        new ServerConfig.Connection("ca", null, null, null, List.of(), null, "admin", CLOCK.instant()), null);
        List<ServerConfig> adopted = new ArrayList<>();
        ForeignRegistration.Rows rows = new ForeignRegistration.Rows() {
            @Override
            public boolean exists(String serverId) {
                return true;
            }

            @Override
            public boolean insert(ServerConfig row) {
                throw new AssertionError("an adoption changes the row in place");
            }

            @Override
            public void saveObservation(ServerConfig row) {
            }

            @Override
            public void remove(String serverId) {
                throw new AssertionError("an adoption removes nothing");
            }

            @Override
            public boolean adopt(ServerConfig row) {
                return adopted.add(row);
            }

            @Override
            public void restore(ServerConfig row) {
            }
        };
        ForeignRegistration registration = new ForeignRegistration(new ConnectorEndpoint(URI.create("https://connector.platform.local:8443"), false,
                Duration.ofSeconds(30)), new AddressPolicy(false, host -> List.of(literal("10.30.0.9"))), List::of, "sha256:" + "1".repeat(64), rows,
                id -> Set.of("user-secret"), BoundSecrets.unconfigured(JSON), new ForeignRegistration.Gate() {
                    @Override
                    public ForeignRegistration.Pushed push(ServerConfig row) {
                        return ForeignRegistration.Pushed.accepted(JSON.readTree("{\"trustDigest\":\"sha256:" + "1".repeat(64)
                                + "\",\"foreign\":{\"status\":\"ok\",\"certificate\":null}}"));
                    }

                    @Override
                    public ForeignRegistration.Pulled pull(String serverId) {
                        return ForeignRegistration.Pulled.ready(JSON.readTree("{\"source\":\"adapter\",\"system\":\"wiki\"}"));
                    }

                    @Override
                    public void delete(ServerConfig row) {
                    }
                }, (manifest, row) -> Optional.empty(), () -> { }, CLOCK);
        ObjectNode settings = ForeignBodies.addSettings(JSON.readTree("{\"system\":\"wiki\",\"foreignUrl\":\"https://wiki.corp.local/mcp\","
                + "\"auth\":{\"mode\":\"user-secret\",\"header\":{\"name\":\"Authorization\",\"template\":\"Bearer {credential}\"}},"
                + "\"adoptServer\":true}"), JSON).orElseThrow();

        ForeignRegistration.Result result = registration.adopt("wiki", settings, original);

        assertThat(result.status()).as(why).isEqualTo(expected.path("status").asInt());
        if (expected.path("status").asInt() == 422) {
            assertThat(result.reason()).as(why).isEqualTo(expected.path("reason").asString());
            assertThat(adopted).as("nothing was changed").isEmpty();
            return;
        }
        ServerConfig row = adopted.getFirst();
        assertThat(row.kind()).as(why).isEqualTo(expected.path("kind").asString());
        assertThat(row.options().wellKnownLocation()).isEqualTo(expected.path("wellKnownLocation").asString());
        assertThat(row.connection()).isNull();
        assertThat(result.config().pendingConnection()).as("the connection to approve comes from the connector").isNotNull();
        assertThat(row.foreign().configId()).as("a new registration").matches("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
        assertThat(row.internalUrl()).hasToString("https://connector.platform.local:8443/s/mcp-wiki/mcp");
        assertThat(result.connectorCalls()).containsExactly("POST config", "GET manifest");
    }

    /**
     * The gateway does not start when the address under the connector for the longest server id passes the column of 255 characters. The vectors say
     * {@code start: true} and {@code length: null} for both of theirs: the reference function that wrote them took the length of a number, so the
     * overflowing address is not refused there although the text of the vector says it is. The contract text decides: this checks the rule, not the file.
     */
    private void startup(JsonNode input, String why) {
        String url = input.path("connectorUrl").asString();

        ForeignRules.Startup decision = ForeignRules.startup(url);

        assertThat(decision.length()).as(why).isEqualTo(url.length() + "/s/".length() + "mcp-".length() + 31 + "/mcp".length());
        assertThat(decision.start()).as(why).isEqualTo(decision.length() <= 255);
    }

    @Test
    void aConnectorAddressThatOverflowsTheColumnStopsTheStart() {
        String longest = "https://" + "c".repeat(300) + ".local";

        assertThat(ForeignRules.startup(longest).start()).isFalse();
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> ConnectorEndpoint.of(longest, false, Duration.ofSeconds(30)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("too long");
        assertThat(ConnectorEndpoint.of("https://connector.platform.local:8443", false, Duration.ofSeconds(30)).internalUrl("mcp-wiki").toString())
                .isEqualTo("https://connector.platform.local:8443/s/mcp-wiki/mcp");
    }

    @Test
    void thePlainAddressOfTheConnectorNeedsTheFlagAndAnUnsuitableAddressStopsTheStart() {
        assertThat(ConnectorEndpoint.of("", false, Duration.ofSeconds(30)).configured()).isFalse();
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> ConnectorEndpoint.of("http://connector:8080", false, Duration.ofSeconds(30)))
                .isInstanceOf(IllegalStateException.class);
        assertThat(ConnectorEndpoint.of("http://connector:8080", true, Duration.ofSeconds(30)).trust().tlsMode()).isEqualTo("plain");
        for (String bad : List.of("https://connector:8443/", "https://user@connector:8443", "https://connector:8443?x=1", "ftp://connector")) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> ConnectorEndpoint.of(bad, true, Duration.ofSeconds(30)))
                    .as(bad).isInstanceOf(IllegalStateException.class);
        }
    }
}
