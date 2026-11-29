package pl.aiwcorpo.mcp.gateway.link;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.io.TempDir;

import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.support.Vectors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The vectors of {@code header-name/}, {@code bound-secret/}, {@code server-links/} and {@code intermediary-token/}: which header names an
 * administrator may pick, when a secret file may be used for an address, which headers each request carries, and how the token of an
 * intermediary is fetched, cached and dropped.
 */
class ConnectionVectorsTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    @TempDir
    Path dir;

    @TestFactory
    List<DynamicTest> headerNames() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("header-name")) {
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> {
                JsonNode input = vector.document().path("input");
                HeaderNames.Use use = switch (input.path("use").asString("jwt-header")) {
                    case "foreign-auth" -> HeaderNames.Use.FOREIGN_AUTH;
                    case "discovery" -> HeaderNames.Use.DISCOVERY;
                    default -> HeaderNames.Use.JWT_HEADER;
                };
                assertThat(HeaderNames.allowed(input.path("name").asString(), use)).as(vector.document().path("description").asString())
                        .isEqualTo(vector.document().path("expected").path("allowed").asBoolean());
            }));
        }
        assertThat(tests).isNotEmpty();
        return tests;
    }

    @TestFactory
    List<DynamicTest> boundSecrets() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("bound-secret")) {
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> {
                JsonNode input = vector.document().path("input");
                JsonNode expected = vector.document().path("expected");
                Path secrets = Files.createTempDirectory(dir, "secrets");
                if (!input.path("file").isNull() && input.has("file")) {
                    Files.writeString(secrets.resolve("ref.json"), JSON.writeValueAsString(input.get("file")));
                }
                JsonNode request = input.path("request");
                if ("discovery".equals(input.path("kind").asString(null))) {
                    Optional<String> discovery = new BoundSecrets(secrets, JSON).discoveryRefusal("ref", request.path("foreignUrl").asString(),
                            request.path("headerName").asString());
                    assertThat(discovery.orElse("ok")).as(vector.document().path("description").asString())
                            .isEqualTo(expected.path("ok").asBoolean() ? "ok" : expected.path("reason").asString());
                    return;
                }
                Optional<String> refusal = new BoundSecrets(secrets, JSON).refusal("ref", URI.create(request.path("internalUrl").asString()),
                        request.path("allowPlainHttp").asBoolean(false), request.path("jwtHeader").asString(null));
                assertThat(refusal.orElse("ok")).as(vector.document().path("description").asString())
                        .isEqualTo(expected.path("ok").asBoolean() ? "ok" : expected.path("reason").asString());
            }));
        }
        assertThat(tests).isNotEmpty();
        return tests;
    }

    @TestFactory
    List<DynamicTest> serverLinks() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("server-links")) {
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> {
                JsonNode input = vector.document().path("input");
                JsonNode expected = vector.document().path("expected");
                String why = vector.document().path("description").asString();
                if ("well-known".equals(vector.document().path("kind").asString())) {
                    String url = input.path("internalUrl").asString();
                    ConnectionOptions options = new ConnectionOptions(input.path("location").asString(), null, null);
                    if (options.wellKnownUnderPath() && !WellKnown.pathUsable(url)) {
                        assertThat(expected.path("refused").asString("")).as(why).isEqualTo("internal_url_path_invalid");
                        return;
                    }
                    assertThat(WellKnown.of(URI.create(url), options, input.path("name").asString()).toString()).as(why)
                            .isEqualTo(expected.path("url").asString());
                    return;
                }
                LinkHeaders.Request request = switch (input.path("request").asString()) {
                    case "mcp" -> LinkHeaders.Request.MCP;
                    case "manifest" -> LinkHeaders.Request.MANIFEST;
                    default -> LinkHeaders.Request.POLICY_DATA;
                };
                JsonNode connection = input.path("connection");
                boolean leaves = input.path("intermediary").asBoolean(false) && LinkHeaders.tokenMayLeave(input.path("scheme").asString("https"),
                        connection.path("approved").asBoolean(true), connection.path("validatesAsCa").asBoolean(false));
                String jwtHeader = input.path("jwtHeader").asString("Authorization");
                Map<String, String> got = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
                got.putAll(LinkHeaders.authentication(request, jwtHeader, "<internal-jwt>", leaves ? "<intermediary-token>" : null));
                Map<String, String> want = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
                expected.path("headers").properties().forEach(entry -> want.put(entry.getKey(), entry.getValue().asString()));
                assertThat(got).as(why + " " + input).isEqualTo(want);
            }));
        }
        assertThat(tests).isNotEmpty();
        return tests;
    }

    @TestFactory
    List<DynamicTest> intermediaryTokens() {
        List<DynamicTest> tests = new ArrayList<>();
        for (Vectors.Vector vector : Vectors.of("intermediary-token")) {
            tests.add(DynamicTest.dynamicTest(vector.name(), () -> token(vector.document())));
        }
        assertThat(tests).isNotEmpty();
        return tests;
    }

    private void token(JsonNode vector) throws Exception {
        JsonNode input = vector.path("input");
        JsonNode expected = vector.path("expected");
        String why = vector.path("description").asString();
        switch (vector.path("kind").asString()) {
            case "response" -> {
                IntermediaryTokens.Decision decision = IntermediaryTokens.decide(new IntermediaryTokens.Answer(input.path("status").asInt(),
                        input.path("redirect").asBoolean(false), input.path("bodyBytes").asLong(), input.get("body")));
                assertThat(decision.accepted()).as(why).isEqualTo(expected.path("accepted").asBoolean());
                if (decision.accepted()) {
                    assertThat(decision.expiresIn()).as(why).isEqualTo(expected.path("expiresIn").asInt());
                }
            }
            case "cache" -> {
                int expiresIn = input.path("expiresIn").asInt();
                assertThat(IntermediaryTokens.ttlSeconds(expiresIn)).as(why).isEqualTo(expected.path("ttlSeconds").asLong());
                assertThat(IntermediaryTokens.plan(new int[] {expiresIn}, input.path("ageSeconds").asLong(), false, -1)
                        == IntermediaryTokens.Plan.USE_CACHE).as(why).isEqualTo(expected.path("usable").asBoolean());
            }
            case "plan" -> {
                JsonNode cached = input.path("cached");
                int[] expiresIn = cached.isNull() || cached.isMissingNode() ? null : new int[] {cached.path("expiresIn").asInt()};
                long age = expiresIn == null ? 0 : cached.path("ageSeconds").asLong();
                IntermediaryTokens.Plan plan = IntermediaryTokens.plan(expiresIn, age, input.path("inFlight").asBoolean(false),
                        input.has("secondsSinceFailure") ? input.get("secondsSinceFailure").asLong() : -1);
                assertThat(plan.name().toLowerCase().replace('_', '-')).as(why + " " + input).isEqualTo(expected.path("action").asString());
            }
            case "on401" -> assertThat(IntermediaryTokens.clearsCache(input.get("body"))).as(why).isEqualTo(expected.path("clearCache").asBoolean());
            case "gate" -> {
                AddressPolicy policy = new AddressPolicy(false);
                List<byte[]> resolved = new ArrayList<>();
                for (JsonNode address : input.path("resolved")) {
                    resolved.add(InetAddress.getByName(address.asString()).getAddress());
                }
                Optional<String> refused = IntermediaryTokens.gate(input.path("fileState").asString(), () -> policy.checkResolved(resolved).isPresent());
                assertThat(refused.orElse("fetch")).as(why)
                        .isEqualTo(expected.path("fetch").asBoolean() ? "fetch" : expected.path("lastTokenError").asString());
            }
            default -> throw new AssertionError("unknown kind in " + why);
        }
    }
}
