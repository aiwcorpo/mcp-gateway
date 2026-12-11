package pl.aiwcorpo.mcp.gateway.link;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;

import pl.aiwcorpo.mcp.gateway.jwt.InternalTokenIssuer;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.support.TestPki;
import pl.aiwcorpo.mcp.gateway.tls.ServerTls;
import pl.aiwcorpo.mcp.gateway.upstream.IntermediaryAccess;
import pl.aiwcorpo.mcp.gateway.upstream.StreamableHttpClient;
import pl.aiwcorpo.mcp.gateway.upstream.UpstreamException;
import pl.aiwcorpo.mcp.gateway.upstream.UpstreamRequest;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Where the internal JWT and the token of an intermediary go on each leg to a server, when the token is withheld, and which answers drop the
 * cached token. One HTTPS stub plays the intermediary: the token endpoint, the MCP endpoint and the well-known documents.
 */
class IntermediaryLinkTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String JWT = "internal.jwt.value";

    private record Seen(String path, Map<String, String> headers) {
        String header(String name) {
            return headers.get(name.toLowerCase());
        }
    }

    @TempDir
    Path dir;

    private HttpsServer server;
    private int port;
    private Path keystore;
    private final List<Seen> seen = new CopyOnWriteArrayList<>();
    private final AtomicInteger fetches = new AtomicInteger();
    private volatile int mcpStatus = 200;
    private volatile String mcpBody = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}";
    private volatile int manifestStatus = 200;
    private IntermediaryTokens tokens;
    private ServerLinks links;
    private Path secrets;

    @BeforeEach
    void start() throws Exception {
        keystore = TestPki.selfSigned(dir, "stub.p12", "localhost", List.of("localhost", "127.0.0.1"));
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(keystore)) {
            store.load(in, TestPki.PASSWORD);
        }
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, TestPki.PASSWORD);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        server = HttpsServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 10);
        server.setHttpsConfigurator(new HttpsConfigurator(context));
        server.createContext("/", this::answer);
        server.start();
        port = server.getAddress().getPort();

        Path bundle = dir.resolve("ca.pem");
        Certificate certificate = store.getCertificate(store.aliases().nextElement());
        Files.writeString(bundle, "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(certificate.getEncoded()) + "\n-----END CERTIFICATE-----\n");
        secrets = Files.createDirectory(dir.resolve("secrets"));
        writeSecret("proxy", "https://localhost:" + port + "/token", "https://localhost:" + port);

        AddressPolicy addresses = new AddressPolicy(true);
        ServerTls tls = new ServerTls(bundle);
        tokens = new IntermediaryTokens(new BoundSecrets(secrets, JSON), addresses, tls, JSON);
        InternalTokenIssuer issuer = mock(InternalTokenIssuer.class);
        when(issuer.forPolicyData(anyString(), anyString(), anyLong())).thenReturn(JWT);
        links = new ServerLinks(addresses, tls, issuer, JSON, Duration.ofSeconds(5), tokens);
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private void writeSecret(String ref, String tokenUrl, String... origins) throws IOException {
        String listed = String.join(",", java.util.Arrays.stream(origins).map(o -> "\"" + o + "\"").toList());
        Files.writeString(secrets.resolve(ref + ".json"), "{\"kind\":\"intermediary\",\"tokenUrl\":\"" + tokenUrl
                + "\",\"clientId\":\"gateway\",\"clientSecret\":\"s3cret\",\"origins\":[" + listed + "]}");
    }

    private void answer(HttpExchange exchange) throws IOException {
        Map<String, String> headers = new java.util.HashMap<>();
        exchange.getRequestHeaders().forEach((name, values) -> headers.put(name.toLowerCase(), values.get(0)));
        String path = exchange.getRequestURI().getPath();
        seen.add(new Seen(path, headers));
        exchange.getRequestBody().readAllBytes();
        int status = 200;
        String body = "{}";
        switch (path) {
            case "/token" -> {
                body = "{\"access_token\":\"tok-" + fetches.incrementAndGet() + "\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
            }
            case "/mcp" -> {
                status = mcpStatus;
                body = mcpBody;
            }
            case "/.well-known/mcp-manifest" -> status = manifestStatus;
            case "/.well-known/mcp-policy-data" -> body = "{\"accepted\":true,\"revision\":1}";
            default -> status = 404;
        }
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    private URI url() {
        return URI.create("https://localhost:" + port + "/mcp");
    }

    private List<Seen> to(String path) {
        return seen.stream().filter(s -> s.path().equals(path)).toList();
    }

    private IntermediaryAccess access(String key, String ref) {
        return new IntermediaryAccess() {
            @Override
            public Optional<String> token() throws UpstreamException {
                IntermediaryTokens.Token token = tokens.token(key, ref, url());
                if (!token.present()) {
                    throw new UpstreamException(UpstreamException.Kind.UNAVAILABLE, "intermediary_token_failed");
                }
                return Optional.of(token.value());
            }

            @Override
            public void unauthorized(String sentToken, JsonNode body) {
                tokens.unauthorized(key, sentToken, body);
            }
        };
    }

    private StreamableHttpClient mcpClient(URI endpoint, HttpClient http, String jwtHeader, IntermediaryAccess intermediary) {
        return new StreamableHttpClient(endpoint, http, JSON, Duration.ofSeconds(5), 1 << 20, Optional::empty, jwtHeader, intermediary);
    }

    private static UpstreamRequest call() {
        return new UpstreamRequest(JWT, "req-1", null, null, null, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}");
    }

    @Test
    void aCustomJwtHeaderCarriesTheBareJwtAndAuthorizationCarriesOnlyTheTokenOfTheIntermediary() throws Exception {
        StreamableHttpClient client = mcpClient(url(), links.client("ca", null), "X-Gateway-Token", access("mcp-a", "proxy"));

        client.post(call(), JSON.readTree("1"));

        Seen request = to("/mcp").get(0);
        assertThat(request.header("x-gateway-token")).isEqualTo(JWT);
        assertThat(request.header("authorization")).isEqualTo("Bearer tok-1");
        assertThat(request.header("authorization")).doesNotContain(JWT);
    }

    @Test
    void withoutOptionsTheJwtStaysInAuthorizationAndNoTokenIsFetched() throws Exception {
        StreamableHttpClient client = mcpClient(url(), links.client("ca", null), "Authorization", IntermediaryAccess.NONE);

        client.post(call(), JSON.readTree("1"));

        assertThat(to("/mcp").get(0).header("authorization")).isEqualTo("Bearer " + JWT);
        assertThat(to("/token")).isEmpty();
    }

    @Test
    void theTokenGoesInAuthorizationOnThePolicyDataPushAndTheManifestPullAndTheJwtOnlyOnThePush() {
        ConnectionOptions options = new ConnectionOptions(null, "X-Gateway-Token", "proxy");
        ServerLinks.Target target = new ServerLinks.Target("mcp-a", url(), options);

        ServerLinks.Pull pull = links.pullManifest(target, "ca", null);
        ServerLinks.Push push = links.pushPolicyData(target, "mcp-a", "ca", null, 1, JSON.createObjectNode());

        assertThat(pull.failure()).isNull();
        assertThat(push.delivered()).isTrue();
        Seen manifest = to("/.well-known/mcp-manifest").get(0);
        assertThat(manifest.header("authorization")).isEqualTo("Bearer tok-1");
        assertThat(manifest.header("x-gateway-token")).isNull();
        Seen policy = to("/.well-known/mcp-policy-data").get(0);
        assertThat(policy.header("authorization")).isEqualTo("Bearer tok-1");
        assertThat(policy.header("x-gateway-token")).isEqualTo(JWT);
        assertThat(fetches.get()).as("one token serves the three legs").isEqualTo(1);
    }

    @Test
    void underAPinnedProposalTheTokenIsWithheldAndA401SaysSo() throws Exception {
        manifestStatus = 401;
        ServerLinks.Target target = new ServerLinks.Target("mcp-a", url(), new ConnectionOptions(null, "X-Gateway-Token", "proxy"));

        ServerLinks.Pull pull = links.pullManifestBeforeApproval(target, ServerTls.PINNED, TestPki.fingerprint(keystore));

        assertThat(pull.failure()).isEqualTo(ServerLinks.Failure.TOKEN_WITHHELD);
        assertThat(to("/.well-known/mcp-manifest").get(0).header("authorization")).isNull();
        assertThat(to("/token")).as("no token was even fetched").isEmpty();
        assertThat(tokens.lastError("mcp-a")).isEqualTo("intermediary_token_withheld_until_approval");
    }

    @Test
    void underACaProposalTheTokenGoesBeforeTheApproval() {
        ServerLinks.Target target = new ServerLinks.Target("mcp-a", url(), new ConnectionOptions(null, "X-Gateway-Token", "proxy"));

        ServerLinks.Pull pull = links.pullManifestBeforeApproval(target, ServerTls.CA, null);

        assertThat(pull.failure()).isNull();
        assertThat(to("/.well-known/mcp-manifest").get(0).header("authorization")).isEqualTo("Bearer tok-1");
    }

    @Test
    void aReceiverReasonKeepsTheCachedTokenAndAnyOther401DropsIt() throws Exception {
        assertThat(tokens.token("mcp-a", "proxy", url()).value()).isEqualTo("tok-1");

        tokens.unauthorized("mcp-a", "tok-1", JSON.readTree("{\"reason\":\"bad_signature\"}"));
        assertThat(tokens.token("mcp-a", "proxy", url()).value()).isEqualTo("tok-1");

        tokens.unauthorized("mcp-a", "tok-1", JSON.readTree("{\"reason\":\"prompt_missing\"}"));
        assertThat(tokens.token("mcp-a", "proxy", url()).value()).as("not a reason of the reference list").isEqualTo("tok-2");

        tokens.unauthorized("mcp-a", "tok-2", JSON.readTree("{\"error\":\"intermediary_token_invalid\"}"));
        assertThat(tokens.token("mcp-a", "proxy", url()).value()).isEqualTo("tok-3");
        assertThat(fetches.get()).isEqualTo(3);
    }

    @Test
    void aLate401ForAnOldTokenDoesNotDropANewerOne() throws Exception {
        tokens.token("mcp-a", "proxy", url());
        tokens.unauthorized("mcp-a", "tok-1", null);
        assertThat(tokens.token("mcp-a", "proxy", url()).value()).isEqualTo("tok-2");

        tokens.unauthorized("mcp-a", "tok-1", null);

        assertThat(tokens.token("mcp-a", "proxy", url()).value()).isEqualTo("tok-2");
        assertThat(fetches.get()).isEqualTo(2);
    }

    @Test
    void aCachedTokenIsNotUsedForAnotherFileOrAnotherOrigin() throws Exception {
        writeSecret("other", "https://localhost:" + port + "/token", "https://localhost:" + port, "https://127.0.0.1:" + port);
        assertThat(tokens.token("mcp-a", "proxy", url()).value()).isEqualTo("tok-1");

        assertThat(tokens.token("mcp-a", "other", url()).value()).as("another file").isEqualTo("tok-2");
        assertThat(tokens.token("mcp-a", "other", URI.create("https://127.0.0.1:" + port + "/mcp")).value()).as("another origin").isEqualTo("tok-3");
        assertThat(tokens.token("mcp-a", "other", URI.create("https://127.0.0.1:" + port + "/mcp")).value()).as("the same again").isEqualTo("tok-3");
    }

    @Test
    void aTokenUrlThatIsNotAUsableAddressIsRefusedWhenTheFileIsReadAndNeverThrows() throws Exception {
        for (String tokenUrl : List.of("https://idp.corp/a|b", "https://idp_x.corp/token", "https://idp.corp:99999/token", "https://idp.corp:0/token")) {
            writeSecret("broken", tokenUrl, "https://localhost:" + port);

            assertThat(new BoundSecrets(secrets, JSON).refusal("broken", url(), false, "X-Gateway-Token")).as(tokenUrl)
                    .contains("intermediary_secret_invalid");
            IntermediaryTokens.Token token = tokens.token("mcp-b", "broken", url());
            assertThat(token.present()).as(tokenUrl).isFalse();
            assertThat(token.failure()).as(tokenUrl).isEqualTo("intermediary_secret_invalid");
        }
    }

    @Test
    void anHttpEndpointWithAnIntermediaryFailsInsteadOfGoingOutWithoutTheToken() {
        StreamableHttpClient client = mcpClient(URI.create("http://localhost:" + port + "/mcp"), HttpClient.newHttpClient(), "X-Gateway-Token",
                access("mcp-a", "proxy"));

        assertThatThrownBy(() -> client.post(call(), JSON.readTree("1"))).isInstanceOf(UpstreamException.class)
                .hasMessageContaining("intermediary_token_failed");
        assertThat(seen).isEmpty();
    }

    @Test
    void aHandEditedRowFailsClosed() throws Exception {
        for (String stored : List.of("{\"jwtHeader\":\"Cookie\"}", "{\"jwtHeader\":\"X bad\"}", "{\"intermediaryRef\":\"../x\"}",
                "{\"wellKnownLocation\":\"elsewhere\"}")) {
            ConnectionOptions options = ConnectionOptions.fromJson(JSON.readTree(stored));

            assertThat(options.hasIntermediary()).as(stored).isTrue();
            assertThat(new BoundSecrets(secrets, JSON).intermediary(options.intermediaryRef()).found()).as(stored).isFalse();
        }
        assertThat(ConnectionOptions.fromJson(JSON.readTree("{\"jwtHeader\":\"X-Gateway-Token\",\"intermediaryRef\":\"proxy\"}")))
                .isEqualTo(new ConnectionOptions("origin", "X-Gateway-Token", "proxy"));
    }
}
