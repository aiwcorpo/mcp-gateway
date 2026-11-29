package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import pl.aiwcorpo.mcp.gateway.jwt.InternalTokenIssuer;
import pl.aiwcorpo.mcp.gateway.jwt.SigningKeys;
import pl.aiwcorpo.mcp.gateway.link.BoundSecrets;
import pl.aiwcorpo.mcp.gateway.link.ConnectorEndpoint;
import pl.aiwcorpo.mcp.gateway.link.ServerLinks;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.support.TestPki;
import pl.aiwcorpo.mcp.gateway.tls.ServerTls;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** The leg to the connector over https: it is trusted through the bundle of the operator and through nothing else. */
class ForeignConnectorHttpsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-27T09:30:00Z"), ZoneOffset.UTC);

    @TempDir
    Path dir;

    private final List<String> paths = new CopyOnWriteArrayList<>();
    private HttpsServer connector;
    private TestPki pki;

    @BeforeEach
    void start() throws Exception {
        pki = new TestPki(dir);
        Path identity = pki.issue("connector.p12", "connector", List.of("localhost"), true, false);
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (var in = java.nio.file.Files.newInputStream(identity)) {
            store.load(in, TestPki.PASSWORD);
        }
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, TestPki.PASSWORD);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        connector = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        connector.setHttpsConfigurator(new HttpsConfigurator(context));
        connector.createContext("/s/mcp-wiki/.well-known/mcp-connector-config", exchange -> {
            paths.add(exchange.getRequestMethod() + " " + exchange.getRequestURI().getPath());
            exchange.getRequestBody().readAllBytes();
            byte[] answer = ("{\"revision\":1795771800000,\"accepted\":true,\"configId\":\"3f0c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11\",\"trustDigest\":\"sha256:"
                    + "1".repeat(64) + "\",\"foreign\":{\"status\":\"ok\",\"checkedAt\":\"2026-11-27T09:30:00Z\",\"certificate\":null},"
                    + "\"catalog\":{\"status\":\"ready\",\"builtAt\":null,\"skipped\":0},\"discovery\":\"none\"}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        connector.start();
    }

    @AfterEach
    void stop() {
        connector.stop(0);
    }

    private ForeignConnector gate(ServerTls tls, ConnectorEndpoint endpoint) {
        AddressPolicy addresses = new AddressPolicy(true);
        InternalTokenIssuer tokens = new InternalTokenIssuer(SigningKeys.load(null, null, false, false), "https://mcp-gateway.internal",
                Duration.ofSeconds(30), () -> 1L, CLOCK);
        ServerLinks links = new ServerLinks(addresses, tls, tokens, JSON, Duration.ofSeconds(3));
        return new ForeignConnector(links, org.mockito.Mockito.mock(RegistryStore.class), endpoint, new BoundSecrets(dir, JSON), addresses, () -> List.of(),
                CLOCK, JSON);
    }

    private ServerConfig row(ConnectorEndpoint endpoint) {
        ObjectNode settings = (ObjectNode) JSON.readTree("{\"foreignUrl\":\"https://wiki.corp.local/mcp\",\"allowPlainHttp\":false,"
                + "\"auth\":{\"mode\":\"none\"},\"tools\":{},\"resources\":{},\"resourceTemplates\":{},\"prompts\":{},\"schemaLimits\":{},\"limits\":{}}");
        return new ServerConfig("mcp-wiki", "wiki", endpoint.internalUrl("mcp-wiki"), ForeignRules.deriveCredential("none"), true, true, false,
                ServerConfig.PENDING_APPROVAL, null, null, null, null, ForeignConnector.OPTIONS,
                new ForeignServer(settings, "3f0c2a9e-4d4b-4c51-9a53-1e0f0c7d2b11", 1795771800000L, null, null));
    }

    @Test
    void theConfigurationIsPushedOverHttpsToAConnectorTheBundleVouchesFor() throws Exception {
        ConnectorEndpoint endpoint = ConnectorEndpoint.of("https://localhost:" + connector.getAddress().getPort(), false, Duration.ofSeconds(3));
        ServerTls tls = new ServerTls(pki.caPem("connector-ca"));

        ForeignRegistration.Pushed pushed = gate(tls, endpoint).push(row(endpoint));

        assertThat(pushed.kind()).isEqualTo(ForeignRegistration.Pushed.Kind.ACCEPTED);
        assertThat(paths).containsExactly("POST /s/mcp-wiki/.well-known/mcp-connector-config");
    }

    @Test
    void aConnectorWhoseCertificateNoBundleVouchesForIsNotReached() {
        ConnectorEndpoint endpoint = ConnectorEndpoint.of("https://localhost:" + connector.getAddress().getPort(), false, Duration.ofSeconds(3));

        ForeignRegistration.Pushed pushed = gate(new ServerTls(null), endpoint).push(row(endpoint));

        assertThat(pushed.kind()).isEqualTo(ForeignRegistration.Pushed.Kind.UNREACHABLE);
        assertThat(paths).isEmpty();
    }

    @Test
    void plainHttpToTheConnectorIsRefusedAtStartWithoutTheFlag() {
        assertThatThrownBy(() -> ConnectorEndpoint.of("http://connector.corp.local:8443", false, Duration.ofSeconds(3)))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("MCP_CONNECTOR_ALLOW_PLAIN_HTTP");
    }
}
