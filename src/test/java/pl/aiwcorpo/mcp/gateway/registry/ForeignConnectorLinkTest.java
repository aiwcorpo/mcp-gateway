package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpServer;

import pl.aiwcorpo.mcp.gateway.jwt.InternalTokenIssuer;
import pl.aiwcorpo.mcp.gateway.jwt.SigningKeys;
import pl.aiwcorpo.mcp.gateway.link.BoundSecrets;
import pl.aiwcorpo.mcp.gateway.link.ConnectorEndpoint;
import pl.aiwcorpo.mcp.gateway.link.ServerLinks;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.tls.ServerTls;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The gateway against a connector stand-in over plain http (the operator's {@code MCP_CONNECTOR_ALLOW_PLAIN_HTTP}): where the configuration goes, the
 * token it carries, what the body holds and does not hold, the add up to the manifest, and what a look at a foreign server turns the answers into.
 */
class ForeignConnectorLinkTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-27T09:30:00Z"), ZoneOffset.UTC);
    private static final String DIGEST = "sha256:" + "1".repeat(64);

    @TempDir
    java.nio.file.Path secrets;

    private record Seen(String method, String path, String authorization, String body) {
    }

    private final List<Seen> seen = new CopyOnWriteArrayList<>();
    private volatile int configStatus = 200;
    private volatile String configAnswer;
    private volatile int manifestStatus = 200;
    private volatile String manifestAnswer;
    private HttpServer connector;
    private ForeignConnector gate;
    private ConnectorEndpoint endpoint;

    @BeforeEach
    void start() throws Exception {
        configAnswer = ack("ok", DIGEST);
        manifestAnswer = "{\"source\":\"adapter\",\"system\":\"wiki\"}";
        connector = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        connector.createContext("/s/mcp-wiki/.well-known/mcp-connector-config", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(new Seen(exchange.getRequestMethod(), exchange.getRequestURI().getPath(), exchange.getRequestHeaders().getFirst("Authorization"), body));
            byte[] answer = "DELETE".equals(exchange.getRequestMethod()) ? new byte[0] : configAnswer.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders("DELETE".equals(exchange.getRequestMethod()) ? 204 : configStatus, answer.length == 0 ? -1 : answer.length);
            if (answer.length > 0) {
                exchange.getResponseBody().write(answer);
            }
            exchange.close();
        });
        connector.createContext("/s/mcp-wiki/.well-known/mcp-manifest", exchange -> {
            seen.add(new Seen(exchange.getRequestMethod(), exchange.getRequestURI().getPath(), exchange.getRequestHeaders().getFirst("Authorization"), ""));
            byte[] answer = manifestAnswer.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(manifestStatus, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        connector.start();
        endpoint = ConnectorEndpoint.of("http://127.0.0.1:" + connector.getAddress().getPort(), true, Duration.ofSeconds(3));
        AddressPolicy addresses = new AddressPolicy(true);
        InternalTokenIssuer tokens = new InternalTokenIssuer(SigningKeys.load(null, null, false, false), "https://mcp-gateway.internal",
                Duration.ofSeconds(30), () -> 1L, CLOCK);
        ServerLinks links = new ServerLinks(addresses, new ServerTls(null), tokens, JSON, Duration.ofSeconds(3));
        gate = new ForeignConnector(links, org.mockito.Mockito.mock(RegistryStore.class), endpoint, new BoundSecrets(secrets, JSON), addresses, () -> List.of("10.20.0.5"), CLOCK, JSON);
    }

    @AfterEach
    void stop() {
        connector.stop(0);
    }

    private static String ack(String foreign, String digest) {
        return "{\"revision\":1,\"accepted\":true,\"configId\":\"3f0c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11\",\"trustDigest\":\"" + digest + "\","
                + "\"foreign\":{\"status\":\"" + foreign + "\",\"checkedAt\":\"2026-11-27T09:30:00Z\",\"certificate\":null},"
                + "\"catalog\":{\"status\":\"ready\",\"builtAt\":null,\"skipped\":0},\"discovery\":\"none\"}";
    }

    private ServerConfig row(String authJson, String extra) {
        ObjectNode settings = (ObjectNode) JSON.readTree("{\"foreignUrl\":\"http://wiki.corp.local/mcp\",\"allowPlainHttp\":true,\"auth\":" + authJson + extra
                + ",\"tools\":{\"stripPrefix\":\"wiki_\"},\"resources\":{},\"resourceTemplates\":{},\"prompts\":{},\"schemaLimits\":{},\"limits\":{}}");
        return new ServerConfig("mcp-wiki", "wiki", endpoint.internalUrl("mcp-wiki"), ForeignRules.deriveCredential(
                settings.path("auth").path("mode").asString()), true, true, true, ServerConfig.PENDING_APPROVAL, null, null, null, null,
                ForeignConnector.OPTIONS, new ForeignServer(settings, "3f0c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", 1795771800000L, null, null));
    }

    private static final String USER_SECRET = "{\"mode\":\"user-secret\",\"header\":{\"name\":\"Authorization\",\"template\":\"Bearer {credential}\"}}";

    private static JsonNode claims(String authorization) {
        String token = authorization.substring("Bearer ".length());
        return JSON.readTree(Base64.getUrlDecoder().decode(token.split("\\.")[1]));
    }

    @Test
    void theConfigurationGoesUnderThePathOfTheServerWithATokenOfItsPurpose() {
        ForeignRegistration.Pushed pushed = gate.push(row(USER_SECRET, ""));

        assertThat(pushed.kind()).isEqualTo(ForeignRegistration.Pushed.Kind.ACCEPTED);
        Seen request = seen.getFirst();
        assertThat(request.method()).isEqualTo("POST");
        assertThat(request.path()).isEqualTo("/s/mcp-wiki/.well-known/mcp-connector-config");
        JsonNode token = claims(request.authorization());
        assertThat(token.path("use").asString()).isEqualTo("connector-config");
        assertThat(token.path("aud").asString()).isEqualTo("mcp-wiki");
        assertThat(token.path("prv").asLong()).as("prv is the revision of the body").isEqualTo(1795771800000L);
        assertThat(token.path("sub").asString()).isEqualTo("system:mcp-gateway");
        assertThat(token.has("tool")).isFalse();
        JsonNode body = JSON.readTree(request.body());
        assertThat(body.path("revision").asLong()).isEqualTo(1795771800000L);
        assertThat(body.path("serverId").asString()).isEqualTo("mcp-wiki");
        assertThat(body.path("foreign").path("url").asString()).isEqualTo("http://wiki.corp.local/mcp");
        assertThat(body.path("foreign").path("tls").path("approved").isNull()).as("nothing approved yet").isTrue();
        assertThat(body.path("auth").path("header").path("template").asString()).isEqualTo("Bearer {credential}");
        assertThat(body.path("addressPolicy").path("refused")).extracting(JsonNode::asString).contains("10.20.0.5");
        assertThat(body.has("discovery")).isFalse();
    }

    @Test
    void theApprovedLegToTheForeignServerIsPartOfTheBody() {
        ServerConfig approved = row(USER_SECRET, "").withState(ServerConfig.CONNECTED, null, null, new ServerConfig.Connection("pinned",
                "sha256:" + "a".repeat(64), null, null, List.of(), null, "admin", CLOCK.instant()), null);

        gate.push(approved);

        JsonNode tls = JSON.readTree(seen.getFirst().body()).path("foreign").path("tls").path("approved");
        assertThat(tls.path("mode").asString()).isEqualTo("pinned");
        assertThat(tls.path("fingerprint").asString()).isEqualTo("sha256:" + "a".repeat(64));
    }

    @Test
    void theValueOfTheDiscoveryHeaderLeavesTheFileOnlyWhenTheFileIsBoundToTheAddress() throws IOException {
        java.nio.file.Files.writeString(secrets.resolve("wiki-discovery.json"), "{\"kind\":\"discovery\",\"foreignUrl\":\"http://wiki.corp.local/mcp\","
                + "\"headerName\":\"Api-Key\",\"headerValue\":\"test-header-value-0001\"}");
        String discovery = ",\"discovery\":{\"headerName\":\"api-key\",\"credentialRef\":\"wiki-discovery\"}";

        gate.push(row(USER_SECRET, discovery));

        JsonNode sent = JSON.readTree(seen.getFirst().body()).path("discovery");
        assertThat(sent.path("headerName").asString()).isEqualTo("Api-Key");
        assertThat(sent.path("headerValue").asString()).isEqualTo("test-header-value-0001");

        java.nio.file.Files.writeString(secrets.resolve("wiki-discovery.json"), "{\"kind\":\"discovery\",\"foreignUrl\":\"http://other.corp.local/mcp\","
                + "\"headerName\":\"Api-Key\",\"headerValue\":\"test-header-value-0001\"}");
        ForeignRegistration.Pushed unbound = gate.push(row(USER_SECRET, discovery));
        assertThat(unbound.kind()).as("a file bound to another address stops the push").isEqualTo(ForeignRegistration.Pushed.Kind.REJECTED);
        assertThat(unbound.reason()).isEqualTo("discovery_unavailable");
        assertThat(seen).as("nothing was sent").hasSize(1);
    }

    @Test
    void aRefusedBodyAndAnUnreachableConnectorAreToldApart() {
        configStatus = 400;
        configAnswer = "{\"error\":\"config_rejected\",\"reason\":\"limits_over_budget\"}";

        ForeignRegistration.Pushed rejected = gate.push(row(USER_SECRET, ""));

        assertThat(rejected.kind()).isEqualTo(ForeignRegistration.Pushed.Kind.REJECTED);
        assertThat(rejected.reason()).isEqualTo("limits_over_budget");

        connector.stop(0);
        assertThat(gate.push(row(USER_SECRET, "")).kind()).isEqualTo(ForeignRegistration.Pushed.Kind.UNREACHABLE);
    }

    @Test
    void aConnectorThatHoldsANewerRevisionIsNotADelivery() {
        configAnswer = ack("ok", DIGEST).replace("\"revision\":1,\"accepted\":true", "\"revision\":1795771800001,\"accepted\":false");

        assertThat(gate.push(row(USER_SECRET, "")).kind()).isEqualTo(ForeignRegistration.Pushed.Kind.UNREACHABLE);
    }

    @Test
    void theRemovalCarriesTheLastRevisionAndNeedsNoBody() {
        gate.delete(row(USER_SECRET, ""));

        Seen request = seen.getFirst();
        assertThat(request.method()).isEqualTo("DELETE");
        assertThat(claims(request.authorization()).path("use").asString()).isEqualTo("connector-config");
        assertThat(claims(request.authorization()).path("prv").asLong()).isEqualTo(1795771800000L);
    }

    @Test
    void theManifestIsPulledWithoutATokenAndAPendingCatalogIsNotAFailure() {
        manifestStatus = 503;
        manifestAnswer = "{\"error\":\"catalog_pending\"}";

        assertThat(gate.pull("mcp-wiki").kind()).isEqualTo(ForeignRegistration.Pulled.Kind.PENDING);
        manifestStatus = 200;
        manifestAnswer = "{\"source\":\"adapter\",\"system\":\"wiki\"}";
        ForeignRegistration.Pulled ready = gate.pull("mcp-wiki");

        assertThat(ready.kind()).isEqualTo(ForeignRegistration.Pulled.Kind.READY);
        assertThat(ready.manifest().path("system").asString()).isEqualTo("wiki");
        assertThat(seen).allSatisfy(request -> assertThat(request.authorization()).isNull());
    }

    @Test
    void theAddWaitsForTheCatalogAndLeavesNothingWhenTheConnectorDoesNotAnswerInTime() {
        manifestStatus = 503;
        manifestAnswer = "{\"error\":\"catalog_pending\"}";
        List<String> removed = new ArrayList<>();
        ForeignRegistration registration = registration(removed, new int[] {0});

        ForeignRegistration.Result result = registration.add("wiki", settings());

        assertThat(result.status()).isEqualTo(422);
        assertThat(result.reason()).isEqualTo("foreign_catalog_pending");
        assertThat(result.connectorCalls()).startsWith("POST config").endsWith("DELETE config").contains("GET manifest");
        assertThat(removed).containsExactly("mcp-wiki");
        assertThat(seen.stream().map(Seen::method)).contains("DELETE");
    }

    @Test
    void theAddEndsWithTheManifestOfTheConnector() {
        ForeignRegistration registration = registration(new ArrayList<>(), new int[] {0});

        ForeignRegistration.Result result = registration.add("wiki", settings());

        assertThat(result.status()).isEqualTo(201);
        assertThat(result.connectorCalls()).containsExactly("POST config", "GET manifest");
        assertThat(result.config().internalUrl()).hasToString(endpoint.internalUrl("mcp-wiki").toString());
        assertThat(result.config().options().wellKnownUnderPath()).isTrue();
        assertThat(result.config().pendingConnection().reason()).isEqualTo("first_connection");
    }

    private ObjectNode settings() {
        return ForeignBodies.addSettings(JSON.readTree("{\"system\":\"wiki\",\"foreignUrl\":\"http://wiki.corp.local/mcp\",\"allowPlainHttp\":true,\"auth\":"
                + USER_SECRET + "}"), JSON).orElseThrow();
    }

    private ForeignRegistration registration(List<String> removed, int[] unused) {
        AddressPolicy publicNames = new AddressPolicy(false, host -> List.of(address("10.30.0.9")));
        ForeignRegistration.Rows rows = new ForeignRegistration.Rows() {
            @Override
            public boolean exists(String serverId) {
                return false;
            }

            @Override
            public boolean insert(ServerConfig row) {
                return true;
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
                return false;
            }

            @Override
            public void restore(ServerConfig original) {
            }
        };
        return new ForeignRegistration(endpoint, publicNames, List::of, DIGEST, rows, system -> java.util.Set.of("user-secret"), BoundSecrets.unconfigured(JSON),
                gate, (manifest, row) -> Optional.empty(), () -> { }, CLOCK);
    }

    private static InetAddress address(String text) {
        try {
            return InetAddress.getByName(text);
        } catch (java.net.UnknownHostException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void aLookAtTheForeignServerReadsTheAnswerOfTheConnector() throws Exception {
        for (String[] case_ : new String[][] {{"address_refused", "foreign_address_refused"}, {"unreachable", "foreign_unreachable"},
                {"tls_handshake_failed", "foreign_tls_handshake_failed"}}) {
            seen.clear();
            configAnswer = ack(case_[0], DIGEST);
            ServerChecks.Observation observed = observation(row(USER_SECRET, ""));

            assertThat(observed.status()).isEqualTo(ServerConfig.UNREACHABLE);
            assertThat(observed.lastError()).as(case_[0]).isEqualTo(case_[1]);
            assertThat(seen.stream().map(Seen::method)).as("no pull while the foreign server is not reached").doesNotContain("GET");
        }
        configAnswer = ack("ok", "sha256:" + "2".repeat(64));
        assertThat(observation(row(USER_SECRET, "")).lastError()).isEqualTo("connector_policy_mismatch");
        configAnswer = ack("ok", DIGEST);
        ServerChecks.Observation ok = observation(row(USER_SECRET, ""));
        assertThat(ok.status()).isEqualTo(ServerConfig.CONNECTED);
        assertThat(ok.manifest()).isNotNull();
        assertThat(ok.pending().reason()).as("nothing approved yet: the leg is proposed").isEqualTo("first_connection");
    }

    private ServerChecks.Observation observation(ServerConfig config) {
        ServerChecks checks = new ServerChecks(null, null, null, null, "mcp-gateway", CLOCK, Duration.ofSeconds(60), Duration.ofHours(1));
        try {
            checks.useConnector(gate, DIGEST);
            return checks.observe(config, CLOCK.instant());
        } finally {
            checks.destroy();
        }
    }
}
