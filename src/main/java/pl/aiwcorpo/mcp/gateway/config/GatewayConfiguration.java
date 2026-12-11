package pl.aiwcorpo.mcp.gateway.config;

import java.nio.file.Path;
import java.time.Clock;
import java.util.Optional;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.context.annotation.DependsOn;
import org.springframework.context.annotation.Primary;
import org.springframework.core.Ordered;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.transaction.PlatformTransactionManager;

import io.lettuce.core.RedisURI;
import jakarta.servlet.DispatcherType;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.tracing.Tracer;
import io.micrometer.tracing.propagation.Propagator;
import pl.aiwcorpo.mcp.gateway.admin.AdminController;
import pl.aiwcorpo.mcp.gateway.admin.ClientCertificateVerifier;
import pl.aiwcorpo.mcp.gateway.activity.ActivityAggregator;
import pl.aiwcorpo.mcp.gateway.activity.ActivityCursor;
import pl.aiwcorpo.mcp.gateway.activity.ActivityRecorder;
import pl.aiwcorpo.mcp.gateway.activity.ActivityRetention;
import pl.aiwcorpo.mcp.gateway.activity.ActivityService;
import pl.aiwcorpo.mcp.gateway.activity.ActivityStore;
import pl.aiwcorpo.mcp.gateway.admin.ActivityController;
import pl.aiwcorpo.mcp.gateway.audit.AuditLog;
import pl.aiwcorpo.mcp.gateway.admin.RegistryController;
import pl.aiwcorpo.mcp.gateway.registry.ChangeCounter;
import pl.aiwcorpo.mcp.gateway.stream.ToolStreams;
import pl.aiwcorpo.mcp.gateway.stream.UserPrimitiveLists;
import pl.aiwcorpo.mcp.gateway.stream.UserToolLists;
import pl.aiwcorpo.mcp.gateway.registry.ChangeWatcher;
import pl.aiwcorpo.mcp.gateway.registry.DefinitionCheck;
import pl.aiwcorpo.mcp.gateway.agent.AgentAdmin;
import pl.aiwcorpo.mcp.gateway.agent.AgentRegistry;
import pl.aiwcorpo.mcp.gateway.agent.AgentStore;
import pl.aiwcorpo.mcp.gateway.agent.PrincipalClassifier;
import pl.aiwcorpo.mcp.gateway.admin.AgentClientController;
import pl.aiwcorpo.mcp.gateway.killswitch.KillSwitchHealth;
import pl.aiwcorpo.mcp.gateway.killswitch.KillSwitchStore;
import pl.aiwcorpo.mcp.gateway.killswitch.KillSwitches;
import pl.aiwcorpo.mcp.gateway.admin.KillSwitchController;
import pl.aiwcorpo.mcp.gateway.registry.DefinitionGuard;
import pl.aiwcorpo.mcp.gateway.registry.ManifestFetcher;
import pl.aiwcorpo.mcp.gateway.registry.ManifestValidator;
import pl.aiwcorpo.mcp.gateway.registry.RegistryBootstrap;
import pl.aiwcorpo.mcp.gateway.registry.RegistryService;
import pl.aiwcorpo.mcp.gateway.registry.RegistryStore;
import pl.aiwcorpo.mcp.gateway.admin.ConfirmationAdminController;
import pl.aiwcorpo.mcp.gateway.confirm.ConfirmationService;
import pl.aiwcorpo.mcp.gateway.confirm.ConfirmationStore;
import pl.aiwcorpo.mcp.gateway.confirm.RedisConfirmationStore;
import pl.aiwcorpo.mcp.gateway.auth.PublicUrls;
import pl.aiwcorpo.mcp.gateway.auth.ResourceMetadata;
import pl.aiwcorpo.mcp.gateway.authz.CedarToolAuthorizer;
import pl.aiwcorpo.mcp.gateway.admin.AlwaysConfirmController;
import pl.aiwcorpo.mcp.gateway.admin.FreshMfa;
import pl.aiwcorpo.mcp.gateway.admin.SecuritySettingsController;
import pl.aiwcorpo.mcp.gateway.confirm.AlwaysConfirmMarks;
import pl.aiwcorpo.mcp.gateway.settings.OperatorSettings;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettingsService;
import pl.aiwcorpo.mcp.gateway.settings.SecuritySettingsStore;
import pl.aiwcorpo.mcp.gateway.admin.PolicyController;
import pl.aiwcorpo.mcp.gateway.admin.ForeignServerController;
import pl.aiwcorpo.mcp.gateway.admin.ServerController;
import pl.aiwcorpo.mcp.gateway.policy.PolicyDataStore;
import pl.aiwcorpo.mcp.gateway.policy.PolicyService;
import pl.aiwcorpo.mcp.gateway.registry.DevBootstrap;
import pl.aiwcorpo.mcp.gateway.registry.ForeignConnector;
import pl.aiwcorpo.mcp.gateway.registry.ForeignServerAdmin;
import pl.aiwcorpo.mcp.gateway.registry.ForeignRegistration;
import pl.aiwcorpo.mcp.gateway.registry.ServerAdmin;
import pl.aiwcorpo.mcp.gateway.registry.ServerConfig;
import pl.aiwcorpo.mcp.gateway.registry.ServerChecks;
import pl.aiwcorpo.mcp.gateway.link.BoundSecrets;
import pl.aiwcorpo.mcp.gateway.link.ConnectorEndpoint;
import pl.aiwcorpo.mcp.gateway.link.IntermediaryTokens;
import pl.aiwcorpo.mcp.gateway.link.PolicyDataPusher;
import pl.aiwcorpo.mcp.gateway.link.ServerLinks;
import pl.aiwcorpo.mcp.gateway.tracing.ClientLinkingReceiverHandler;
import pl.aiwcorpo.mcp.gateway.tracing.OutboundTracing;
import pl.aiwcorpo.mcp.gateway.tracing.PublicEdgeTraceFilter;
import pl.aiwcorpo.mcp.gateway.tracing.HealthProbeSpans;
import pl.aiwcorpo.mcp.gateway.tracing.RedactingSpanExporters;
import pl.aiwcorpo.mcp.gateway.tracing.RequestUrlFilter;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.tls.ServerTls;
import pl.aiwcorpo.mcp.gateway.authz.AgentCeilingAuthorizer;
import pl.aiwcorpo.mcp.gateway.authz.ToolAccess;
import pl.aiwcorpo.mcp.gateway.authz.ToolAuthorizer;
import pl.aiwcorpo.mcp.gateway.broker.BrokerClient;
import pl.aiwcorpo.mcp.gateway.broker.CredentialCache;
import pl.aiwcorpo.mcp.gateway.broker.CredentialService;
import pl.aiwcorpo.mcp.gateway.broker.InvalidationListener;
import pl.aiwcorpo.mcp.gateway.broker.SystemsCheck;
import pl.aiwcorpo.mcp.gateway.broker.TokenExchangeClient;
import pl.aiwcorpo.mcp.gateway.edge.JsonErrorReportValveCustomizer;
import pl.aiwcorpo.mcp.gateway.edge.PublicEdgeFilter;
import pl.aiwcorpo.mcp.gateway.edge.ConcurrencyLimitFilter;
import pl.aiwcorpo.mcp.gateway.edge.RemovedRouteFilter;
import pl.aiwcorpo.mcp.gateway.edge.WellKnownGuard;
import pl.aiwcorpo.mcp.gateway.jwt.InternalPortFilter;
import pl.aiwcorpo.mcp.gateway.jwt.InternalTokenIssuer;
import pl.aiwcorpo.mcp.gateway.jwt.SigningKeys;
import pl.aiwcorpo.mcp.gateway.mcp.ClientSessionStore;
import pl.aiwcorpo.mcp.gateway.mcp.McpGatewayService;
import pl.aiwcorpo.mcp.gateway.ratelimit.EndpointAuditThrottle;
import pl.aiwcorpo.mcp.gateway.mcp.ToolsListCursor;
import pl.aiwcorpo.mcp.gateway.mcp.ToolErrors;
import pl.aiwcorpo.mcp.gateway.server.McpServer;
import pl.aiwcorpo.mcp.gateway.server.ServerRegistry;
import pl.aiwcorpo.mcp.gateway.tls.InternalTls;
import pl.aiwcorpo.mcp.gateway.upstream.IntermediaryAccess;
import pl.aiwcorpo.mcp.gateway.upstream.StreamableHttpClient;
import pl.aiwcorpo.mcp.gateway.upstream.UpstreamException;
import pl.aiwcorpo.mcp.gateway.upstream.UpstreamSessions;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Configuration
public class GatewayConfiguration {

    @Bean
    Clock clock() {
        return Clock.systemUTC();
    }

    /**
     * The mapper for what the gateway stores and what servers answer: a stored document, which PostgreSQL returns as at most the
     * answer of a server allows, and the answer itself (gateway.upstream.max-response-bytes, never less than 4 MiB). A token takes at
     * least one byte, so the token count cannot be what stops a document of that size; the document length is. 100 levels and numbers of
     * 100 characters are far beyond any message.
     */
    @Bean
    @Primary
    JsonMapper gatewayJson(GatewayProperties properties) {
        int longest = Math.max(4 * 1024 * 1024, properties.upstream().maxResponseBytes());
        return mapper(longest, longest);
    }

    /**
     * The mapper for the bodies of requests that clients and administrators send, which come before anything is known about the
     * caller's data. A document holds at most one token per four bytes of the largest request (1 MiB, McpEndpoint and PolicyController):
     * real data of that size fits, and a body of empty objects no longer becomes a tree some thirty times its length.
     */
    @Bean
    JsonMapper requestJson() {
        return mapper(1024 * 1024, 1024 * 1024 / 4);
    }

    private static JsonMapper mapper(int longestDocument, int mostTokens) {
        StreamReadConstraints limits = StreamReadConstraints.builder()
                .maxDocumentLength(longestDocument)
                .maxStringLength(longestDocument)
                .maxTokenCount(mostTokens)
                .maxNestingDepth(100)
                .maxNumberLength(100)
                .build();
        return JsonMapper.builder(JsonFactory.builder().streamReadConstraints(limits).build()).build();
    }

    @Bean
    @DependsOn("devstackGuard")
    ServerRegistry serverRegistry(MeterRegistry meters, ConnectorEndpoint connector) {
        ServerRegistry registry = new ServerRegistry();
        registry.useConnector(connector);
        registry.bindTo(meters);
        return registry;
    }

    @Bean
    @DependsOn("devstackGuard")
    PublicUrls publicUrls(GatewayProperties properties) {
        return new PublicUrls(properties.publicUrl(), properties.allowPlainHttp());
    }

    @Bean
    ResourceMetadata resourceMetadata(PublicUrls urls) {
        return new ResourceMetadata(urls);
    }

    @Bean
    InternalConnector internalConnector(GatewayProperties properties) {
        return new InternalConnector(properties.internalEndpoint().port(), properties.tls().keystore(),
                properties.tls().storePassword());
    }

    @Bean
    ClientCertificateVerifier clientCertificateVerifier(GatewayProperties properties) {
        return new ClientCertificateVerifier(Path.of(properties.tls().truststore()), properties.tls().storePassword().toCharArray());
    }

    @Bean
    JsonErrorReportValveCustomizer jsonErrorReportValveCustomizer() {
        return new JsonErrorReportValveCustomizer();
    }

    @Bean
    FilterRegistrationBean<PublicEdgeFilter> publicEdgeFilter() {
        FilterRegistrationBean<PublicEdgeFilter> registration = new FilterRegistrationBean<>(new PublicEdgeFilter());
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        registration.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ERROR, DispatcherType.ASYNC);
        return registration;
    }

    @Bean
    FilterRegistrationBean<InternalPortFilter> internalPortFilter(GatewayProperties properties) {
        FilterRegistrationBean<InternalPortFilter> registration =
                new FilterRegistrationBean<>(new InternalPortFilter(properties.internalEndpoint().port()));
        // Same order as Boot's observation filter and it runs first, so a request it refuses (the actuator on the public port, any
        // path not served on 8443) is never observed: no span and no metric. Tracing tests rely on this.
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 1);
        return registration;
    }

    @Bean
    FilterRegistrationBean<WellKnownGuard> wellKnownGuard(ResourceMetadata metadata) {
        FilterRegistrationBean<WellKnownGuard> registration = new FilterRegistrationBean<>(new WellKnownGuard(metadata));
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 2);
        return registration;
    }

    /** After the authentication (the security chain is at -100), so that only authenticated requests take a place. */
    @Bean
    FilterRegistrationBean<ConcurrencyLimitFilter> concurrencyLimitFilter(GatewayProperties properties, MeterRegistry meters) {
        GatewayProperties.Mcp mcp = properties.mcp();
        FilterRegistrationBean<ConcurrencyLimitFilter> registration = new FilterRegistrationBean<>(new ConcurrencyLimitFilter(
                mcp.maxConcurrentRequests(), mcp.queueWait(), mcp.shedRetryAfterSeconds(), meters, System::nanoTime));
        registration.setOrder(-50);
        registration.setDispatcherTypes(DispatcherType.REQUEST);
        return registration;
    }

    /**
     * The queue of commands waiting for the shared Redis connection is bounded: when Redis answers slowly the commands of requests that
     * wait for it would otherwise pile up without limit (Lettuce's default). A full queue fails the command at once, which the callers
     * treat as an unavailable store (fail-closed).
     */
    @Bean
    org.springframework.boot.data.redis.autoconfigure.LettuceClientConfigurationBuilderCustomizer boundedRedisRequestQueue(GatewayProperties properties) {
        int size = Math.max(1024, properties.mcp().maxConcurrentRequests() * 16);
        return builder -> builder.clientOptions(io.lettuce.core.ClientOptions.builder().requestQueueSize(size).build());
    }

    @Bean
    FilterRegistrationBean<RemovedRouteFilter> removedRouteFilter() {
        FilterRegistrationBean<RemovedRouteFilter> registration = new FilterRegistrationBean<>(new RemovedRouteFilter());
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 3);
        return registration;
    }

    @Bean
    AdminController adminController(ServerRegistry registry, ToolAuthorizer authorizer, JsonMapper gatewayJson,
                                    GatewayProperties properties, DefinitionGuard definitionGuard, KillSwitches killSwitches,
                                    RegistryService registryService, pl.aiwcorpo.mcp.gateway.confirm.ConfirmationLevels confirmationLevels) {
        return new AdminController(registry, authorizer, gatewayJson, properties.componentId(), definitionGuard, killSwitches, registryService,
                confirmationLevels);
    }

    @Bean
    ChangeCounter changeCounter(JdbcClient jdbc) {
        return new ChangeCounter(jdbc);
    }

    @Bean
    KillSwitchStore killSwitchStore(JdbcClient jdbc, PlatformTransactionManager transactions, ChangeCounter changes) {
        return new KillSwitchStore(jdbc, transactions, changes);
    }

    @Bean
    KillSwitches killSwitches(KillSwitchStore store, GatewayProperties properties, MeterRegistry meters) {
        return new KillSwitches(store::all, properties.mcp().killSwitchCacheTtl(), System::nanoTime, meters);
    }

    @Bean
    KillSwitchHealth killSwitchHealth(KillSwitches killSwitches) {
        return new KillSwitchHealth(killSwitches);
    }

    @Bean
    KillSwitchController killSwitchController(KillSwitchStore store, KillSwitches killSwitches, ServerRegistry servers,
                                              RegistryService registryService, AuditLog audit, GatewayProperties properties,
                                              JsonMapper gatewayJson, FreshMfa mfa, AgentRegistry agentRegistry) {
        return new KillSwitchController(store, killSwitches, servers, registryService, audit, properties.componentId(), gatewayJson,
                killSwitches::refresh, mfa, agentRegistry);
    }

    @Bean
    AgentStore agentStore(JdbcClient jdbc, JsonMapper gatewayJson) {
        return new AgentStore(jdbc, gatewayJson);
    }

    /** Agents are suspended within the 5 s of every emergency switch (CC-266), so the copy lives as long as the one of the switches. */
    @Bean
    AgentRegistry agentRegistry(AgentStore store, GatewayProperties properties, MeterRegistry meters) {
        return new AgentRegistry(store::all, properties.mcp().killSwitchCacheTtl(), System::nanoTime, meters);
    }

    @Bean
    PrincipalClassifier principalClassifier(AgentRegistry agentRegistry, Clock clock) {
        return new PrincipalClassifier(agentRegistry, clock, java.time.Duration.ofSeconds(60));
    }

    @Bean
    AgentAdmin agentAdmin(AgentStore store, RegistryStore registryStore, AuditLog audit, GatewayProperties properties, JsonMapper gatewayJson,
                          Clock clock, AgentRegistry agentRegistry, PolicyService policies) {
        return new AgentAdmin(store, registryStore, audit, properties.componentId(), gatewayJson, clock, () -> {
            agentRegistry.refresh();
            policies.reload();
        });
    }

    @Bean
    AgentClientController agentClientController(AgentAdmin agents, JsonMapper gatewayJson, FreshMfa mfa) {
        return new AgentClientController(agents, gatewayJson, mfa);
    }

    @Bean
    UserToolLists userToolLists(ServerRegistry servers, ToolAccess access, KillSwitches killSwitches, DefinitionGuard guard) {
        return new UserToolLists(servers, access, killSwitches, guard);
    }

    @Bean
    UserPrimitiveLists userPrimitiveLists(ServerRegistry servers, ToolAuthorizer authorizer, KillSwitches killSwitches,
                                          pl.aiwcorpo.mcp.gateway.mcp.PrimitiveService primitives) {
        return new UserPrimitiveLists(servers, authorizer, killSwitches, primitives::lastKnownIntact);
    }

    /**
     * Whatever may change a list wakes the streams: the registry (a registration, an approval, a change made on another instance), an
     * emergency switch, the definitions a server presents, the policies (CC-192).
     */
    @Bean
    ToolStreams toolStreams(UserToolLists lists, UserPrimitiveLists primitiveLists, GatewayProperties properties, MeterRegistry meters, ClientSessionStore sessions,
                            JsonMapper gatewayJson, RegistryService registry, KillSwitches killSwitches, DefinitionGuard guard,
                            PolicyService policies, AgentRegistry agentRegistry, pl.aiwcorpo.mcp.gateway.mcp.PrimitiveService primitives) {
        ToolStreams streams = new ToolStreams(lists, primitiveLists, properties.mcp().sseHeartbeatInterval(), java.time.Duration.ofSeconds(1),
                System::currentTimeMillis, meters, id -> sessions.find(id).isPresent(), gatewayJson,
                properties.mcp().maxOpenStreams(), properties.mcp().maxOpenStreamsPerUser(), properties.mcp().streamRecomputeParallelism(),
                java.time.Duration.ofMillis(100));
        registry.onChange(streams::changed);
        killSwitches.onChange(streams::changed);
        primitives.onChange(streams::changed);
        // The decisions kept per identity do not know that an agent was suspended or got another ceiling, so they are made again.
        agentRegistry.onChange(() -> {
            lists.policiesChanged();
            primitiveLists.policiesChanged();
            streams.changed();
        });
        guard.onVerdictChange(streams::changed);
        policies.onChange(() -> {
            lists.policiesChanged();
            primitiveLists.policiesChanged();
            streams.changed();
        });
        return streams;
    }

    @Bean
    ChangeWatcher changeWatcher(ChangeCounter counter, RegistryService registry, KillSwitches killSwitches, PolicyService policies,
                                AgentRegistry agentRegistry, GatewayProperties properties) {
        return new ChangeWatcher(counter, registry, killSwitches, policies, agentRegistry, properties.mcp().changePollInterval(),
                java.util.List.of());
    }

    /** Created before anything that uses a relaxed setting: the start is refused here, not after a bundle was pulled over http. */
    @Bean
    DevstackGuard devstackGuard(GatewayProperties properties, org.springframework.core.env.Environment environment) {
        return DevstackGuard.check(properties, environment, System.getenv());
    }

    @Bean
    io.micrometer.core.instrument.binder.MeterBinder devstackMetric(org.springframework.core.env.Environment environment) {
        return registry -> DevstackGuard.bindMetric(environment, registry);
    }

    @Bean
    @DependsOn("devstackGuard")
    SigningKeys signingKeys(GatewayProperties properties, org.springframework.core.env.Environment environment) {
        GatewayProperties.InternalJwt jwt = properties.internalJwt();
        return SigningKeys.load(jwt.keysFile(), jwt.activeKid(), jwt.allowTestKeys(), DevstackGuard.devstackActive(environment));
    }

    @Bean
    PolicyDataStore policyDataStore(JdbcClient jdbc, JsonMapper gatewayJson) {
        return new PolicyDataStore(jdbc, gatewayJson);
    }

    /** Reads the policy data before the first request: without it every decision is a deny (policy_unavailable). */
    @Bean
    @DependsOn("devstackGuard")
    PolicyService policyService(RegistryStore store, PolicyDataStore data, AuditLog audit, JsonMapper gatewayJson, GatewayProperties properties,
                                AgentStore agentStore) {
        return new PolicyService(store, data, audit, properties.componentId(), gatewayJson, properties.allowedClients(), agentStore::all).start();
    }

    @Bean
    ToolAuthorizer toolAuthorizer(PolicyService policies, JsonMapper gatewayJson, AgentRegistry agentRegistry) {
        return new AgentCeilingAuthorizer(new CedarToolAuthorizer(policies, gatewayJson), agentRegistry);
    }

    @Bean
    ToolAccess toolAccess(ToolAuthorizer authorizer) {
        return new ToolAccess(authorizer);
    }

    @Bean
    InternalTokenIssuer internalTokenIssuer(SigningKeys keys, GatewayProperties properties, ToolAuthorizer authorizer,
                                            Clock clock) {
        return new InternalTokenIssuer(keys, properties.internalJwt().issuer(), properties.internalJwt().lifetime(),
                authorizer::policyRevision, clock);
    }

    @Bean
    InternalTls internalTls(GatewayProperties properties) {
        GatewayProperties.Tls tls = properties.tls();
        return new InternalTls(Path.of(tls.keystore()), Path.of(tls.truststore()), tls.storePassword().toCharArray());
    }

    @Bean
    HealthProbeSpans healthProbeSpans() {
        return new HealthProbeSpans();
    }

    @Bean
    RequestUrlFilter requestUrlFilter() {
        return new RequestUrlFilter();
    }

    @Bean
    static RedactingSpanExporters redactingSpanExporters() {
        return new RedactingSpanExporters();
    }

    @Bean
    FilterRegistrationBean<PublicEdgeTraceFilter> publicEdgeTraceFilter(GatewayProperties properties) {
        FilterRegistrationBean<PublicEdgeTraceFilter> registration =
                new FilterRegistrationBean<>(new PublicEdgeTraceFilter(properties.internalEndpoint().port()));
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        return registration;
    }

    @Bean
    @ConditionalOnProperty(name = "management.tracing.export.enabled", havingValue = "true")
    @Order(500)
    ClientLinkingReceiverHandler clientLinkingReceiverHandler(Tracer tracer, Propagator propagator) {
        return new ClientLinkingReceiverHandler(tracer, propagator);
    }

    @Bean
    OutboundTracing outboundTracing(ObjectProvider<Tracer> tracer, ObjectProvider<Propagator> propagator) {
        return new OutboundTracing(tracer.getIfAvailable(() -> Tracer.NOOP), propagator.getIfAvailable(() -> Propagator.NOOP));
    }

    @Bean
    BrokerClient brokerClient(GatewayProperties properties, InternalTls tls, InternalTokenIssuer tokens, JsonMapper gatewayJson,
                              OutboundTracing tracing) {
        GatewayProperties.Broker broker = properties.broker();
        if (!"https".equals(broker.url().getScheme())) {
            throw new IllegalStateException("gateway.broker.url must be https (mTLS, C4)");
        }
        return new BrokerClient(broker.url(), tracing.wrap(tls.clientFor(broker.tlsName(), broker.timeout()), OutboundTracing.BROKER),
                tokens, gatewayJson, broker.timeout(), broker.confirmedContractsVersion());
    }

    @Bean
    @DependsOn("devstackGuard")
    TokenExchangeClient tokenExchangeClient(GatewayProperties properties, JsonMapper gatewayJson) {
        GatewayProperties.Oidc oidc = properties.oidc();
        if (oidc.tokenUri() != null && !"https".equals(oidc.tokenUri().getScheme()) && !properties.allowPlainHttp()) {
            // Only token-exchange systems need it; refusing here would block servers that do not.
            org.slf4j.LoggerFactory.getLogger(GatewayConfiguration.class)
                    .warn("gateway.oidc.token-uri is not https: token exchange disabled (gateway.allow-plain-http=false)");
            return new TokenExchangeClient(null, null, null, oidc.exchangeAudience(), oidc.exchangeScope(),
                    java.net.http.HttpClient.newHttpClient(), gatewayJson, properties.broker().timeout());
        }
        return new TokenExchangeClient(oidc.tokenUri(), oidc.clientId(), oidc.clientSecret(), oidc.exchangeAudience(),
                oidc.exchangeScope(), java.net.http.HttpClient.newBuilder()
                        .followRedirects(java.net.http.HttpClient.Redirect.NEVER).build(),
                gatewayJson, properties.broker().timeout());
    }

    @Bean
    CredentialCache credentialCache(GatewayProperties properties, Clock clock, MeterRegistry meters) {
        CredentialCache cache = new CredentialCache(properties.broker().maxCacheTtl(), clock);
        cache.bindTo(meters);
        return cache;
    }

    @Bean
    InvalidationListener invalidationListener(GatewayProperties properties, CredentialCache cache, JsonMapper gatewayJson,
                                              org.springframework.boot.data.redis.autoconfigure.DataRedisConnectionDetails redisConnection) {
        GatewayProperties.Redis redis = properties.redis();
        org.springframework.boot.ssl.SslBundle tls = redisConnection.getSslBundle();
        RedisURI.Builder uri = RedisURI.builder().withHost(redis.host()).withPort(redis.port())
                .withTimeout(java.time.Duration.ofSeconds(2)).withSsl(tls != null);
        if (redis.password() != null && !redis.password().isEmpty()) {
            if (redis.username() != null && !redis.username().isEmpty()) {
                uri.withAuthentication(redis.username(), redis.password().toCharArray());
            } else {
                uri.withPassword(redis.password().toCharArray());
            }
        }
        return new InvalidationListener(uri.build(), redis.invalidationChannel(), cache, gatewayJson, redis.healthInterval(),
                tls == null ? null : redisSslOptions(tls));
    }

    /**
     * TLS of the connections to Redis that the gateway opens itself (the confirmation store with WAIT, the invalidation subscriber): the
     * same as the main connection, from spring.data.redis.ssl.enabled and .bundle, applied as Spring Boot applies it there.
     */
    private static io.lettuce.core.SslOptions redisSslOptions(org.springframework.boot.ssl.SslBundle bundle) {
        io.lettuce.core.SslOptions.Builder options = io.lettuce.core.SslOptions.builder()
                .keyManager(bundle.getManagers().getKeyManagerFactory())
                .trustManager(bundle.getManagers().getTrustManagerFactory());
        if (bundle.getOptions().getCiphers() != null) {
            options.cipherSuites(bundle.getOptions().getCiphers());
        }
        if (bundle.getOptions().getEnabledProtocols() != null) {
            options.protocols(bundle.getOptions().getEnabledProtocols());
        }
        return options.build();
    }

    @Bean
    CredentialService credentialService(BrokerClient broker, TokenExchangeClient exchange, CredentialCache cache,
                                        InvalidationListener invalidations, MeterRegistry meters) {
        return new CredentialService(broker, exchange, cache, invalidations::live, meters);
    }

    @Bean
    @ConditionalOnProperty(name = "gateway.broker.check-systems-at-startup", havingValue = "true", matchIfMissing = true)
    SystemsCheck systemsCheck(BrokerClient broker, ServerRegistry servers) {
        return new SystemsCheck(broker, servers);
    }

    @Bean
    @DependsOn("devstackGuard")
    AddressPolicy addressPolicy(GatewayProperties properties) {
        return new AddressPolicy(properties.servers().allowLoopback(), AddressPolicy.parseList(properties.servers().refusedAddresses()));
    }

    @Bean
    @DependsOn("devstackGuard")
    ServerTls serverTls(GatewayProperties properties) {
        String bundle = properties.servers().trustedCas();
        return new ServerTls(bundle == null || bundle.isBlank() ? null : Path.of(bundle));
    }

    @Bean
    IntermediaryTokens intermediaryTokens(AddressPolicy addresses, ServerTls serverTls, JsonMapper gatewayJson, GatewayProperties properties) {
        String directory = properties.servers().boundSecretsDir();
        BoundSecrets secrets = new BoundSecrets(directory == null || directory.isBlank() ? null : Path.of(directory), gatewayJson);
        return new IntermediaryTokens(secrets, addresses, serverTls, gatewayJson);
    }

    @Bean
    ServerLinks serverLinks(AddressPolicy addresses, ServerTls serverTls, InternalTokenIssuer tokens, JsonMapper gatewayJson,
                            IntermediaryTokens intermediaryTokens) {
        return new ServerLinks(addresses, serverTls, tokens, gatewayJson, intermediaryTokens);
    }

    @Bean
    PolicyDataPusher policyDataPusher(PolicyService policies, ServerRegistry servers, ServerLinks links, JsonMapper gatewayJson,
                                      GatewayProperties properties) {
        return new PolicyDataPusher(policies, servers, links, gatewayJson, properties.servers().loopPoll(),
                properties.servers().policyDataPushInterval(), java.time.Duration.ofSeconds(10), System::nanoTime);
    }

    @Bean
    UpstreamSessions upstreamSessions(GatewayProperties properties, ServerLinks links, PolicyDataPusher policyData,
                                      InternalTokenIssuer tokens, JsonMapper gatewayJson, Clock clock, OutboundTracing tracing,
                                      RegistryStore store, ForeignConnector foreignConnector) {
        GatewayProperties.Upstream upstream = properties.upstream();
        return new UpstreamSessions(server -> new StreamableHttpClient(server.internalUrl(),
                tracing.wrap(links.client(server.connection().tlsMode(), server.connection().fingerprint()), OutboundTracing.MCP_SERVER),
                gatewayJson, upstream.timeout(),
                upstream.maxResponseBytes(), () -> links.checkAddress(server.internalUrl()).map(refusal -> refusal.message()),
                server.options().jwtHeader(), intermediaryAccess(links, server)),
                policyData::push, server -> store.config(server.serverId()).filter(ServerConfig::isForeign)
                        .map(row -> foreignConnector.push(row).kind() == ForeignRegistration.Pushed.Kind.ACCEPTED).orElse(false),
                tokens, gatewayJson, properties.sessions().upstreamIdleTimeout(), clock, properties.componentId(), properties.version());
    }

    /** The token of the intermediary of a server for the client of its MCP endpoint; none for a server without an intermediary. */
    private static IntermediaryAccess intermediaryAccess(ServerLinks links, McpServer server) {
        if (!server.options().hasIntermediary()) {
            return IntermediaryAccess.NONE;
        }
        IntermediaryTokens tokens = links.intermediaryTokens();
        return new IntermediaryAccess() {
            @Override
            public Optional<String> token() throws UpstreamException {
                IntermediaryTokens.Token token = tokens.token(server.serverId(), server.options().intermediaryRef(), server.internalUrl());
                if (!token.present()) {
                    throw new UpstreamException(UpstreamException.Kind.UNAVAILABLE, "intermediary_token_failed");
                }
                return Optional.of(token.value());
            }

            @Override
            public void unauthorized(String sentToken, JsonNode body) {
                tokens.unauthorized(server.serverId(), sentToken, body);
            }
        };
    }

    @Bean
    ClientSessionStore clientSessionStore(StringRedisTemplate redis, JsonMapper gatewayJson, GatewayProperties properties) {
        return new ClientSessionStore(redis, gatewayJson, properties.redis().keyPrefix(),
                properties.sessions().clientIdleTimeout());
    }

    @Bean
    AuditLog auditLog() {
        return new AuditLog();
    }

    @Bean
    ToolErrors toolErrors(JsonMapper gatewayJson) {
        return new ToolErrors(gatewayJson);
    }

    @Bean
    ActivityStore activityStore(JdbcClient jdbc, JsonMapper gatewayJson) {
        return new ActivityStore(jdbc, gatewayJson);
    }

    @Bean
    ActivityRecorder activityRecorder(ActivityStore store, AuditLog audit, MeterRegistry meters) {
        ActivityRecorder recorder = new ActivityRecorder(store, meters);
        audit.listen(recorder::record);
        return recorder;
    }

    @Bean
    ActivityService activityService(ActivityStore store, JsonMapper gatewayJson, Clock clock, GatewayProperties properties) {
        return new ActivityService(store, new ActivityAggregator(gatewayJson), clock, properties.activity().retention());
    }

    /** Key of the cursor MAC: shared by all instances (M4 HA); without one a random key is made at start and cursors die with it. */
    @Bean
    ActivityCursor activityCursor(GatewayProperties properties, JsonMapper gatewayJson) {
        String configured = properties.activity().cursorKey();
        byte[] key = configured == null || configured.isBlank() ? randomKey() : configured.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return new ActivityCursor(key, gatewayJson);
    }

    private static byte[] randomKey() {
        byte[] key = new byte[32];
        new java.security.SecureRandom().nextBytes(key);
        return key;
    }

    /** Key of the tools/list cursor MAC: shared by all instances (HA); the dev stack may leave it empty and get one per process. */
    @Bean
    ToolsListCursor toolsListCursor(GatewayProperties properties, JsonMapper gatewayJson) {
        String configured = properties.mcp().listCursorKey();
        byte[] key = configured == null || configured.isBlank() ? randomKey() : configured.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return new ToolsListCursor(key, gatewayJson);
    }

    /** One event per user, reason and target in an interval for the refusals a client can repeat (CC-190, CC-191). */
    @Bean
    EndpointAuditThrottle endpointAuditThrottle(GatewayProperties properties, MeterRegistry meters, AuditLog audit, ToolAuthorizer authorizer) {
        return new EndpointAuditThrottle(properties.rateLimit().auditInterval(), properties.audit().throttleMaxTargetsPerUser(),
                System::currentTimeMillis, meters, audit, properties.componentId(), authorizer::policyRevision);
    }

    @Bean
    ActivityController activityController(ActivityService activity, ActivityCursor cursors, Clock clock, JsonMapper gatewayJson) {
        return new ActivityController(activity, cursors, clock, gatewayJson);
    }

    @Bean
    ActivityRetention activityRetention(ActivityStore store, Clock clock, GatewayProperties properties) {
        return new ActivityRetention(store, clock, properties.activity().retention());
    }

    @Bean
    ConfirmationStore confirmationStore(StringRedisTemplate redis, JsonMapper gatewayJson, GatewayProperties properties,
                                        org.springframework.boot.data.redis.autoconfigure.DataRedisConnectionDetails redisConnection) {
        GatewayProperties.Redis config = properties.redis();
        org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory dedicated = null;
        if (config.waitReplicas() > 0) {
            org.springframework.data.redis.connection.RedisStandaloneConfiguration standalone =
                    new org.springframework.data.redis.connection.RedisStandaloneConfiguration(config.host(), config.port());
            if (config.username() != null && !config.username().isEmpty()) {
                standalone.setUsername(config.username());
            }
            if (config.password() != null && !config.password().isEmpty()) {
                standalone.setPassword(config.password());
            }
            org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration.LettuceClientConfigurationBuilder client =
                    org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration.builder()
                            .commandTimeout(java.time.Duration.ofSeconds(2));
            org.springframework.boot.ssl.SslBundle tls = redisConnection.getSslBundle();
            if (tls != null) {
                client.useSsl();
                client.clientOptions(io.lettuce.core.ClientOptions.builder().timeoutOptions(io.lettuce.core.TimeoutOptions.enabled())
                        .sslOptions(redisSslOptions(tls)).build());
            }
            dedicated = new org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory(standalone, client.build());
            dedicated.setShareNativeConnection(false);
            dedicated.afterPropertiesSet();
        }
        return new RedisConfirmationStore(redis, gatewayJson, config.keyPrefix(), config.waitReplicas(), config.waitTimeout(), dedicated);
    }

    @Bean
    ConfirmationService confirmationService(ConfirmationStore store, BrokerClient broker, AuditLog audit, Clock clock,
                                            GatewayProperties properties, pl.aiwcorpo.mcp.gateway.confirm.ConfirmationLevels levels) {
        java.security.SecureRandom random = new java.security.SecureRandom();
        return new ConfirmationService(store, broker, audit, properties.componentId(), clock,
                properties.confirmations().pendingLimit(), () -> {
                    byte[] bytes = new byte[16];
                    random.nextBytes(bytes);
                    return "cnf_" + java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
                }, levels);
    }

    @Bean
    pl.aiwcorpo.mcp.gateway.offboarding.UserPurge userPurge(ConfirmationService confirmations,
                                                            ClientSessionStore sessions, UpstreamSessions upstream,
                                                            CredentialCache credentials, AuditLog audit, GatewayProperties properties,
                                                            ToolStreams streams, AgentAdmin agentAdmin) {
        return new pl.aiwcorpo.mcp.gateway.offboarding.UserPurge(confirmations, sessions, upstream, credentials, audit,
                properties.componentId(), streams, agentAdmin);
    }

    @Bean
    pl.aiwcorpo.mcp.gateway.admin.OffboardingController offboardingController(pl.aiwcorpo.mcp.gateway.offboarding.UserPurge purge) {
        return new pl.aiwcorpo.mcp.gateway.admin.OffboardingController(purge);
    }

    @Bean
    ConfirmationAdminController confirmationAdminController(ConfirmationService confirmations, JsonMapper gatewayJson) {
        return new ConfirmationAdminController(confirmations, gatewayJson);
    }

    @Bean
    McpGatewayService mcpGatewayService(ServerRegistry registry, PublicUrls urls, UpstreamSessions upstream,
                                        CredentialService credentials, ToolAuthorizer authorizer, AuditLog audit,
                                        ToolErrors errors, JsonMapper gatewayJson, MeterRegistry meters,
                                        GatewayProperties properties, ConfirmationService confirmations,
                                        RegistryService registryService, DefinitionGuard definitionGuard,
                                        pl.aiwcorpo.mcp.gateway.ratelimit.RateLimiter rateLimiter,
                                        pl.aiwcorpo.mcp.gateway.ratelimit.RateLimitAuditThrottle rateLimitAudit,
                                        EndpointAuditThrottle endpointAudit, ToolsListCursor listCursor, KillSwitches killSwitches,
                                        ToolAccess toolAccess, Clock clock, AgentRegistry agentRegistry) {
        return new McpGatewayService(registry, urls, upstream, credentials, authorizer, audit, errors, gatewayJson, meters,
                properties.componentId(), confirmations, registryService, definitionGuard, rateLimiter, rateLimitAudit, endpointAudit, listCursor,
                killSwitches, toolAccess, properties.mcp().toolsListTimeout(), clock, agentRegistry);
    }

    @Bean
    pl.aiwcorpo.mcp.gateway.mcp.PrimitiveService primitiveService(ServerRegistry registry, ToolAuthorizer authorizer, KillSwitches killSwitches,
                                                                  McpGatewayService service, AuditLog audit, EndpointAuditThrottle endpointAudit,
                                                                  UpstreamSessions upstream, CredentialService credentials, PublicUrls urls,
                                                                  ToolsListCursor listCursor, JsonMapper gatewayJson, MeterRegistry meters, Clock clock,
                                                                  GatewayProperties properties) {
        pl.aiwcorpo.mcp.gateway.mcp.PrimitiveService.checkLimits(properties.mcp().resourceMaxBytes(), properties.upstream().maxResponseBytes());
        return new pl.aiwcorpo.mcp.gateway.mcp.PrimitiveService(registry, authorizer, killSwitches, service, audit, endpointAudit, upstream, credentials,
                urls, listCursor, gatewayJson, meters, clock, properties.componentId(), properties.mcp().toolsListTimeout(),
                properties.registry().definitionCheckTtl(), properties.mcp().resourceMaxBytes(), properties.broker().confirmedContractsVersion());
    }

    @Bean
    pl.aiwcorpo.mcp.gateway.ratelimit.RateLimiter rateLimiter(StringRedisTemplate redis, GatewayProperties properties, MeterRegistry meters) {
        return new pl.aiwcorpo.mcp.gateway.ratelimit.RateLimiter(redis, properties.redis().keyPrefix(), properties::rateLimit, meters);
    }

    @Bean
    pl.aiwcorpo.mcp.gateway.ratelimit.RateLimitAuditThrottle rateLimitAuditThrottle(GatewayProperties properties, MeterRegistry meters) {
        return new pl.aiwcorpo.mcp.gateway.ratelimit.RateLimitAuditThrottle(properties.rateLimit().auditInterval(), System::nanoTime, meters);
    }

    @Bean
    DefinitionCheck definitionCheck(JsonMapper gatewayJson) {
        return new DefinitionCheck(gatewayJson);
    }

    @Bean
    DefinitionGuard definitionGuard(Clock clock, GatewayProperties properties) {
        return new DefinitionGuard(clock, properties.registry().definitionCheckTtl());
    }

    @Bean
    ConnectorEndpoint connectorEndpoint(GatewayProperties properties) {
        GatewayProperties.Connector connector = properties.connector();
        return ConnectorEndpoint.of(connector.url(), connector.allowPlainHttp(), connector.catalogWait());
    }

    @Bean
    RegistryStore registryStore(JdbcClient jdbc, JsonMapper gatewayJson, PlatformTransactionManager transactions, ChangeCounter changes,
                                PolicyDataStore policyData, ConnectorEndpoint connector) {
        RegistryStore store = new RegistryStore(jdbc, gatewayJson, transactions, changes, policyData);
        store.useConnector(connector);
        return store;
    }

    @Bean
    ManifestFetcher manifestFetcher(ServerLinks links) {
        return new ManifestFetcher(links);
    }

    @Bean
    ManifestValidator manifestValidator(JsonMapper gatewayJson, org.springframework.core.env.Environment environment) {
        return new ManifestValidator(gatewayJson, DevstackGuard.devstackActive(environment));
    }

    @Bean
    RegistryService registryService(ServerRegistry servers, RegistryStore store, ManifestFetcher fetcher, ManifestValidator validator,
                                    DefinitionGuard guard, DefinitionCheck definitionCheck, AuditLog audit, GatewayProperties properties,
                                    JsonMapper gatewayJson, PolicyService policies, SecuritySettingsService securitySettings) {
        RegistryService registry = new RegistryService(servers, store, validator, fetcher, guard, definitionCheck, audit,
                properties.componentId(), gatewayJson, policies, properties.registry().policyCheckFailures(),
                properties.registry().policyCheckMaxAge(), Clock.systemUTC());
        registry.useSettings(securitySettings::effective);
        store.reconcileForeignAddresses();
        registry.load();
        return registry;
    }

    @Bean
    ServerChecks serverChecks(RegistryStore store, RegistryService registry, ServerLinks links, AuditLog audit, GatewayProperties properties,
                              Clock clock, ForeignConnector foreignConnector, ServerTls serverTls) {
        ServerChecks checks = new ServerChecks(store, registry, links, audit, properties.componentId(), clock,
                properties.servers().manifestPullInterval(), properties.servers().loopPoll());
        checks.useConnector(foreignConnector, serverTls.trustDigest());
        return checks;
    }

    /** The addresses of the gateway and of the connector: a foreign server must not be at either, and the connector is told so. */
    private static java.util.function.Supplier<java.util.List<String>> ownAddresses(AddressPolicy addresses, ConnectorEndpoint endpoint, GatewayProperties properties) {
        return () -> {
            java.util.List<String> own = new java.util.ArrayList<>();
            if (endpoint.configured()) {
                own.addAll(addresses.literalsOf(ServerLinks.hostOf(endpoint.base())));
            }
            own.addAll(addresses.literalsOf(ServerLinks.hostOf(properties.publicUrl())));
            return own.stream().distinct().toList();
        };
    }

    @Bean
    ForeignConnector foreignConnector(ServerLinks links, RegistryStore store, ConnectorEndpoint endpoint, IntermediaryTokens intermediaryTokens,
                                      AddressPolicy addresses, GatewayProperties properties, Clock clock, JsonMapper gatewayJson) {
        return new ForeignConnector(links, store, endpoint, intermediaryTokens.secrets(), addresses, ownAddresses(addresses, endpoint, properties), clock,
                gatewayJson);
    }

    @Bean
    ForeignServerAdmin foreignServerAdmin(RegistryStore store, RegistryService registry, ServerChecks checks, ServerAdmin servers,
                                          ForeignConnector foreignConnector, ConnectorEndpoint endpoint, AddressPolicy addresses, ServerTls serverTls,
                                          BrokerClient broker, IntermediaryTokens intermediaryTokens, ManifestValidator validator,
                                          PolicyService policies, AuditLog audit, GatewayProperties properties, JsonMapper gatewayJson, Clock clock,
                                          UpstreamSessions upstream) {
        ForeignServerAdmin.Broker systems = (system, requestId) -> {
            try {
                for (tools.jackson.databind.JsonNode entry : broker.systems(requestId)) {
                    if (system.equals(entry.path("system").asString(null))) {
                        java.util.Set<String> types = new java.util.LinkedHashSet<>();
                        entry.path("supportedTypes").forEach(type -> types.add(type.asString()));
                        return types;
                    }
                }
                return null;
            } catch (java.io.IOException e) {
                throw new ForeignServerAdmin.BrokerUnavailable(e);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new ForeignServerAdmin.BrokerUnavailable(e);
            }
        };
        ForeignServerAdmin admin = new ForeignServerAdmin(store, registry, checks, servers, foreignConnector, endpoint, addresses,
                ownAddresses(addresses, endpoint, properties), serverTls.trustDigest(), systems, intermediaryTokens.secrets(), validator, policies,
                audit, properties.componentId(), gatewayJson, clock, upstream::forgetServer);
        servers.useForeign(admin);
        return admin;
    }

    @Bean
    ForeignServerController foreignServerController(ForeignServerAdmin foreignServers, ServerAdmin servers, JsonMapper gatewayJson, FreshMfa mfa) {
        return new ForeignServerController(foreignServers, servers, gatewayJson, mfa);
    }

    @Bean
    ServerAdmin serverAdmin(RegistryStore store, RegistryService registry, ServerChecks checks, ManifestValidator validator,
                            AddressPolicy addresses, PolicyService policies, AuditLog audit, GatewayProperties properties,
                            JsonMapper gatewayJson, Clock clock, UpstreamSessions upstream, IntermediaryTokens intermediaryTokens) {
        return new ServerAdmin(store, registry, checks, validator, addresses, policies, audit, properties.componentId(), gatewayJson, clock,
                properties.servers().refreshInterval(), upstream::forgetServer, intermediaryTokens);
    }

    @Bean
    ServerController serverController(ServerAdmin servers, JsonMapper gatewayJson, FreshMfa mfa) {
        return new ServerController(servers, gatewayJson, mfa);
    }

    /** The settings are asked for at the first check: they need the database, and the start-up checks (the key loader) come first. */
    @Bean
    FreshMfa freshMfa(GatewayProperties properties, Clock clock, AuditLog audit, ObjectProvider<SecuritySettingsService> securitySettings) {
        return new FreshMfa(properties.admin().mfaAcrValues(), properties.admin().mfaAmrValues(), clock, audit, properties.componentId(),
                () -> securitySettings.getObject().effective());
    }

    /** The bounds the operator fixed; a value the gateway cannot accept stops the start. The freshness check may be off only in dev mode (both consents). */
    @Bean
    OperatorSettings operatorSettings(GatewayProperties properties, org.springframework.core.env.Environment environment) {
        return OperatorSettings.fromEnvironment(environment, properties.internalJwt().allowTestKeys());
    }

    @Bean
    SecuritySettingsStore securitySettingsStore(JdbcClient jdbc, JsonMapper gatewayJson) {
        return new SecuritySettingsStore(jdbc, gatewayJson);
    }

    /** At start a stored value outside the bounds of the moment is written back inside them; of several instances only one writes and audits it. */
    @Bean
    SecuritySettingsService securitySettingsService(SecuritySettingsStore store, OperatorSettings operator, JsonMapper gatewayJson, AuditLog audit,
                                                    GatewayProperties properties) {
        SecuritySettingsService service = new SecuritySettingsService(store, operator, gatewayJson, audit, properties.componentId());
        service.clampStoredSettings();
        return service;
    }

    @Bean
    SecuritySettingsController securitySettingsController(SecuritySettingsService securitySettings, JsonMapper gatewayJson,
                                                          @Qualifier("requestJson") JsonMapper requestJson, FreshMfa mfa) {
        return new SecuritySettingsController(securitySettings, gatewayJson, requestJson, mfa);
    }

    /** The marks of tools that always need a code; the rule that decides a call asks {@link AlwaysConfirmMarks#isMarked}. */
    @Bean
    AlwaysConfirmMarks alwaysConfirmMarks(JdbcClient jdbc, GatewayProperties properties) {
        return new AlwaysConfirmMarks(jdbc, properties.mcp().killSwitchCacheTtl(), System::nanoTime);
    }

    @Bean
    AlwaysConfirmController alwaysConfirmController(AlwaysConfirmMarks marks, RegistryService registry, AuditLog audit, GatewayProperties properties,
                                                    JsonMapper gatewayJson, FreshMfa mfa) {
        return new AlwaysConfirmController(marks, registry, audit, properties.componentId(), gatewayJson, mfa);
    }

    @Bean
    PolicyController policyController(PolicyService policies, JsonMapper gatewayJson, @Qualifier("requestJson") JsonMapper requestJson,
                                      FreshMfa mfa) {
        return new PolicyController(policies, gatewayJson, requestJson, mfa);
    }

    /** Takes what other instances stored; in development it also approves what a server that was just added brought. */
    @Bean
    @DependsOn("devstackGuard")
    RegistryBootstrap registryBootstrap(RegistryService registry, ServerRegistry servers, ServerAdmin admin, RegistryStore store,
                                        JsonMapper gatewayJson, GatewayProperties properties) {
        Runnable development = properties.registry().bootstrapFromServer() ? new DevBootstrap(servers, registry, admin, store, gatewayJson) : null;
        return new RegistryBootstrap(registry, development, properties.registry().bootstrapRetry());
    }

    @Bean
    RegistryController registryController(RegistryService registry, ServerRegistry servers, JsonMapper gatewayJson, FreshMfa mfa,
                                          AlwaysConfirmMarks marks) {
        return new RegistryController(registry, servers, gatewayJson, mfa, marks);
    }
}
