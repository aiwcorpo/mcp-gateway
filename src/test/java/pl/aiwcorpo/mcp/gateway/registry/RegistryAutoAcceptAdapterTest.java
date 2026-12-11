package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import pl.aiwcorpo.mcp.gateway.GatewayTestBase;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.auth.GatewayUser;
import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.registry.RegistryService.Approval;
import pl.aiwcorpo.mcp.gateway.registry.RegistryService.Classification;
import pl.aiwcorpo.mcp.gateway.server.ServerRegistry;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettings.Level;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettingsService;
import pl.aiwcorpo.mcp.gateway.support.Manifests;
import pl.aiwcorpo.mcp.gateway.support.Manifests.Tool;
import tools.jackson.databind.node.ObjectNode;

/** What a server behind an adapter presents while running: an approved, classified tool whose text changed keeps the classification of the administrator. */
class RegistryAutoAcceptAdapterTest extends GatewayTestBase {

    private static final String SERVER = "mcp-autoad";
    private static final String SYSTEM = "autoad";
    private static final List<String> TABLES = List.of("registry_tools", "registry_primitives", "registry_servers", "registry_risk_floor",
            "registry_policies", "registry_namespaces", "kill_switches", "kill_switches_primitive", "servers");

    @Autowired
    RegistryStore store;

    @Autowired
    AuditLog audit;

    @Autowired
    PolicyService policies;

    private ServerRegistry servers;
    private RegistryService service;
    private final String requestId = pl.aiwcorpo.mcp.gateway.jwt.UuidV7.next();

    @BeforeEach
    void start() {
        wipe();
        ServerConfig config = new ServerConfig(SERVER, SYSTEM, URI.create("https://mcp-autoad.internal:8443/mcp"),
                new ServerConfig.Credential(true, List.of("user-secret"), "user-secret"), true, true, false, "connected", null, null,
                new ServerConfig.Connection("ca", null, null, null, List.of(), null, "test", java.time.Instant.parse("2026-11-08T00:00:00Z")), null);
        store.locked(SERVER, tx -> {
            tx.saveConfig(config, true);
            return null;
        });
        servers = new ServerRegistry();
        servers.replaceConfigs(List.of(config));
        service = new RegistryService(servers, store, new ManifestValidator(JSON, false), mock(ManifestFetcher.class),
                new DefinitionGuard(Clock.systemUTC(), Duration.ofSeconds(30)), new DefinitionCheck(JSON), audit, "mcp-gateway", JSON, policies);
        SecuritySettings on = new SecuritySettings(300, Level.WRITES, Level.WRITES, false, false, true);
        service.useSettings(() -> new SecuritySettingsService.Effective(on, false));
    }

    @AfterEach
    void wipe() {
        TABLES.forEach(table -> jdbc.sql("DELETE FROM " + table + " WHERE server_id = ?").param(SERVER).update());
    }

    @Test
    void aClassifiedToolOfAnAdapterKeepsItsClassificationWhenTheGatewayApprovesANewText() {
        ObjectNode manifest = Manifests.adapter(SERVER, SYSTEM, "0.3.0", Tool.readOnly("get_issue"));
        service.applyPulled(requestId, SERVER, manifest);
        String hash = service.registered(SERVER).orElseThrow().tools().get("get_issue").pending().hash();
        GatewayUser admin = new GatewayUser("3b0d6f2e-91c4-4d7a-8a52-6c1e4f7a9d10", "a.admin", "mcp-portal-bff", List.of("mcp-platform-admin"), "unused");
        assertThat(service.approve(requestId, SERVER, "get_issue", hash, false, new Classification("READ_ONLY", "read"), admin))
                .isInstanceOf(Approval.Approved.class);

        service.observe(servers.find(SERVER).orElseThrow(), Map.of("get_issue", Manifests.definition(Tool.readOnly("get_issue").described("Reads one issue."))),
                "0.3.1", RegistryService.PoliciesVerdict.UNKNOWN);

        RegisteredTool tool = service.registered(SERVER).orElseThrow().tools().get("get_issue");
        assertThat(tool.pending()).isNull();
        assertThat(tool.approved().entry().path("definition").path("description").asString()).isEqualTo("Reads one issue.");
        assertThat(tool.approved().entry().path("risk").asString()).isEqualTo("READ_ONLY");
        assertThat(tool.approved().entry().path("action").asString()).isEqualTo("read");
        assertThat(tool.approved().classifiedBy()).isEqualTo(admin.sub());
        assertThat(tool.approved().classifiedAt()).isNotNull();
        assertThat(servers.find(SERVER).orElseThrow().tools()).containsKey("get_issue");
    }
}
