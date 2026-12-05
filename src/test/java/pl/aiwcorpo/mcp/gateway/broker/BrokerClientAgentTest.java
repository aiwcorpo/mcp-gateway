package pl.aiwcorpo.mcp.gateway.broker;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;

import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.jwt.InternalTokenIssuer;
import pl.aiwcorpo.mcp.gateway.jwt.SigningKeys;
import tools.jackson.databind.json.JsonMapper;

/** What the broker is sent for an agent (CC-260 step 5, CC-261): nothing before its version is confirmed, and its refusal of the principal as C10 access_denied. */
class BrokerClientAgentTest {

    private static final GatewayUser AGENT = new GatewayUser("sa-1", "service-account-agent-reports", "agent-reports", List.of(), "raw",
            new GatewayUser.Agent("agent-reports", "owner-1"));
    private static final GatewayUser PERSON = new GatewayUser("p-1", "alice", "claude-code", List.of(), "raw");

    private final HttpClient http = mock(HttpClient.class);

    private BrokerClient broker(String confirmedVersion) {
        InternalTokenIssuer tokens = new InternalTokenIssuer(SigningKeys.load(null, null, false, false), "https://mcp-gateway.internal",
                Duration.ofSeconds(30), () -> 1L, Clock.systemUTC());
        return new BrokerClient(URI.create("https://broker.internal:8443"), http, tokens, JsonMapper.builder().build(), Duration.ofSeconds(2),
                confirmedVersion);
    }

    @SuppressWarnings("unchecked")
    private void answers(int status, String body) throws Exception {
        HttpResponse<InputStream> response = mock(HttpResponse.class);
        when(response.statusCode()).thenReturn(status);
        when(response.body()).thenReturn(new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)));
        when(http.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(response);
    }

    @Test
    void anAgentIsNotSentToABrokerWhoseVersionWasNotConfirmedAsEightOrLater() throws Exception {
        for (String version : new String[] {null, "", "7.9.0", "8.0.0-rc.1"}) {
            Resolution resolution = broker(version).resolve(AGENT, "jira", List.of(), null, "get_issue", "r-1");

            assertThat(resolution).as(String.valueOf(version)).isEqualTo(new Resolution.Unavailable("contracts_version_unsupported"));
        }
        verify(http, never()).send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class));
    }

    @Test
    void aPersonIsSentWhateverTheConfirmedVersion() throws Exception {
        answers(409, "{\"error\":\"credential_required\"}");

        broker(null).resolve(PERSON, "jira", List.of(), null, "get_issue", "r-1");

        verify(http).send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class));
    }

    @Test
    void theBrokerRefusalOfAnAgentIsAnExchangeLikeDenial() throws Exception {
        answers(403, "{\"error\":\"principal_not_eligible\"}");

        assertThat(broker("8.0.0").resolve(AGENT, "jira", List.of(), null, "get_issue", "r-1"))
                .isEqualTo(new Resolution.Denied("principal_not_eligible"));
    }
}
