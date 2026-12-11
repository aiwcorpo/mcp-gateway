package pl.aiwcorpo.mcp.gateway;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpResponse;
import java.util.List;

import org.junit.jupiter.api.Test;


/**
 * The profile enterprise of mcp-contracts 9.0.0 (the default, a gateway that sets nothing): the confirmation level is fixed at {@code writes}.
 */
class EnterpriseProfileTest extends GatewayTestBase {

    private static final String LEVEL = "/admin/v1/me/confirmation-level";

    @Test
    void theConfirmationLevelIsFixedAtWrites() throws Exception {
        HttpResponse<String> read = admin("GET", LEVEL, BOB_SUB, "bob", List.of("mcp-jira-read"), null);
        assertThat(read.statusCode()).isEqualTo(200);
        assertThat(JSON.readTree(read.body()).toString()).isEqualTo(
                "{\"floor\":\"writes\",\"default\":\"writes\",\"userChoice\":false,\"userLevel\":null,\"effectiveLevel\":\"writes\"}");
        HttpResponse<String> write = admin("PUT", LEVEL, BOB_SUB, "bob", List.of("mcp-jira-read"), "{\"level\":\"writes\"}");
        assertThat(write.statusCode()).isEqualTo(409);
        assertThat(JSON.readTree(write.body()).path("error").asString()).isEqualTo("confirmation_level_fixed");
        assertThat(admin("PUT", LEVEL, BOB_SUB, "bob", List.of("mcp-jira-read"), "{\"level\":1}").statusCode()).isEqualTo(400);
        assertThat(admin("PUT", LEVEL, BOB_SUB, "bob", List.of("mcp-jira-read"), "{}").statusCode()).isEqualTo(400);
    }
}
