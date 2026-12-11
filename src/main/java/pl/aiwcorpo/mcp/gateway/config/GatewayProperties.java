package pl.aiwcorpo.mcp.gateway.config;

import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.ConstructorBinding;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;

/** All gateway settings; environment variable names are in application.yml and in mcp-docs (docs/reference/env-gateway.md). */
@Validated
@ConfigurationProperties(prefix = "gateway")
public record GatewayProperties(
        @DefaultValue("mcp-gateway") @NotBlank String componentId,
        @DefaultValue("0.1.0") String version,
        /*
         * Public base URL as clients see it (publicBaseUrl of C5, CC-089): RFC 9728 resource, WWW-Authenticate,
         * MCP endpoint and portal addresses. Always configuration, never the Host of a request.
         */
        @NotNull URI publicUrl,
        @Valid @NotNull Oidc oidc,
        @Valid @NotNull InternalJwt internalJwt,
        @Valid @NotNull InternalEndpoint internalEndpoint,
        @Valid @NotNull Tls tls,
        @DefaultValue @Valid PublicTls publicTls,
        @Valid @NotNull Broker broker,
        @Valid @NotNull Redis redis,
        @Valid @NotNull Sessions sessions,
        @Valid @NotNull Upstream upstream,
        @Valid @NotNull Admin admin,
        @DefaultValue @Valid Mcp mcp,
        @Valid @NotNull Metrics metrics,
        @DefaultValue @Valid Audit audit,
        @DefaultValue @Valid Confirmations confirmations,
        @DefaultValue @Valid Activity activity,
        @DefaultValue @Valid RateLimit rateLimit,
        @DefaultValue @Valid Registry registry,
        @DefaultValue @Valid Servers servers,
        @DefaultValue @Valid Connector connector,
        /* Dev only: allows http for the IdP token endpoint (token exchange); never for the broker or servers. */
        @DefaultValue("false") boolean allowPlainHttp,
        @DefaultValue List<String> allowedOrigins,
        /*
         * AI clients (azp of the IdP token) that may call tools. Checked in code before Cedar (C7); a server gets the same list in its policy
         * data. A change raises the revision of the policy data.
         */
        @DefaultValue({"claude-code", "claude-ai"}) @NotEmpty List<String> allowedClients) {

    private static final java.util.regex.Pattern CLIENT_ID = java.util.regex.Pattern.compile("^[A-Za-z0-9._-]{1,128}$");

    public GatewayProperties {
        if (allowedClients.stream().anyMatch(client -> !CLIENT_ID.matcher(client).matches())) {
            throw new IllegalArgumentException("gateway.allowed-clients (MCP_ALLOWED_CLIENTS) holds a value that is not a client id: [A-Za-z0-9._-], 1 to 128 characters");
        }
        allowedClients = List.copyOf(allowedClients.stream().distinct().toList());
    }

    public record Oidc(
            @NotBlank String issuer,
            @NotNull URI jwksUri,
            @DefaultValue("mcp-gateway") @NotBlank String audience,
            /* Authorization server advertised in RFC 9728 metadata; defaults to the issuer. */
            String authorizationServer,
            URI tokenUri,
            String clientId,
            String clientSecret,
            @DefaultValue("mcp-credential-broker") String exchangeAudience,
            @DefaultValue("mcp-credential-broker-audience") String exchangeScope,
            /* Longest accepted C1 token lifetime (exp - iat); C1 says at most 60 min. */
            @DefaultValue("60m") Duration maxTokenLifetime,
            /*
             * IdP key set (CC-124): at most one fetch per retry interval (also the Retry-After of the 503, 1..60 s);
             * a copy is current for freshFor and still used for usableFor when the IdP cannot be reached.
             */
            @DefaultValue("10s") Duration jwksRetryInterval,
            @DefaultValue("5m") Duration jwksFreshFor,
            @DefaultValue("1h") Duration jwksUsableFor,
            /*
             * Clients (azp) whose tokens belong to the admin API only. On /s/ and /v/ such a token is refused whatever its
             * audience, so that allowing the portal's calls in the policy never allows tool calls with the portal's token.
             */
            @DefaultValue("mcp-portal-bff") List<String> c5OnlyClients) {

        public String advertisedAuthorizationServer() {
            return authorizationServer == null || authorizationServer.isBlank() ? issuer : authorizationServer;
        }
    }

    public record InternalJwt(
            @DefaultValue("https://mcp-gateway.internal") @NotBlank String issuer,
            @DefaultValue("30s") Duration lifetime,
            /* JWKS file with the private signing keys; empty = two ephemeral keys generated at start. */
            String keysFile,
            /* kid of the signing key in keysFile; the other keys are only published. */
            String activeKid,
            @DefaultValue("false") boolean allowTestKeys) {
    }

    public record InternalEndpoint(
            @DefaultValue("8443") @Min(0) @Max(65535) int port) {
    }

    public record Tls(
            @NotBlank String keystore,
            @NotBlank String truststore,
            @NotBlank String storePassword) {
    }

    /**
     * Optional TLS on the public port (proxy to gateway carries IdP tokens). PEM files; the connector itself is configured by
     * {@code server.ssl.*} in application.yml, which reads these values, so that {@link DevstackGuard} judges what the connector uses.
     */
    public record PublicTls(
            @DefaultValue("false") boolean enabled,
            String certificate,
            String privateKey,
            String privateKeyPassword) {
    }

    public record Broker(
            @NotNull URI url,
            @NotBlank String tlsName,
            @DefaultValue("5s") Duration timeout,
            @DefaultValue("60s") Duration maxCacheTtl,
            @DefaultValue("true") boolean checkSystemsAtStartup,
            /*
             * The contracts version the operator confirms the broker runs (CC-260, step 5): the broker has no manifest to say it. Only when it is at
             * least 8.0.0 does the gateway ask it to resolve a credential for a resources/read; empty means it does not, and such a read is refused.
             */
            String confirmedContractsVersion) {
    }

    public record Redis(
            @NotBlank String host,
            @DefaultValue("6379") int port,
            String username,
            String password,
            @DefaultValue("gw:") String keyPrefix,
            @DefaultValue("credential.invalidated") String invalidationChannel,
            /* PING interval on the invalidation subscription (half-open connection detection). */
            @DefaultValue("5s") Duration healthInterval,
            /*
             * Replicas that must have acknowledged a change of the confirmation state (WAIT) before the gateway goes on: a burned code or
             * a pending operation lost in a failover would let a code be used twice. 0 = no wait (one Redis, development). With more than
             * 0 a change that is not acknowledged within wait-timeout is answered as a store failure (fail-closed).
             */
            @DefaultValue("0") @Min(0) int waitReplicas,
            @DefaultValue("200ms") Duration waitTimeout) {
    }

    public record Sessions(
            @DefaultValue("1h") Duration clientIdleTimeout,
            @DefaultValue("30m") Duration upstreamIdleTimeout) {
    }

    public record Upstream(
            /*
             * Total time for one call to a server, headers and body (SSE included) of every request it makes (initialize, a repetition after
             * 409 or 404); the DELETEs that end the sessions of one client session share it too.
             */
            @DefaultValue("30s") Duration timeout,
            @DefaultValue("4194304") int maxResponseBytes) {
    }

    /** Admin API of C5 on the internal TLS port: mTLS client names and the audience of the BFF's user token. */
    public record Admin(
            @DefaultValue("mcp-gateway-admin") @NotBlank String audience,
            /* Client of the user token (azp): the BFF that exchanged it, nobody else. */
            @DefaultValue("mcp-portal-bff") @NotBlank String authorizedParty,
            /* Certificate names of the operations the contract gives to the BFF (x-allowed-client-cn). */
            @DefaultValue("mcp-portal-bff") @NotEmpty List<String> allowedClientCns,
            /* Certificate names of the offboarding call (x-allowed-client-cn of purgeUser). */
            @DefaultValue("mcp-offboarding") @NotEmpty List<String> offboardingClientCns,
            /* acr values of the administrator token that stand for MFA; empty = the acr proves nothing. */
            @DefaultValue List<String> mfaAcrValues,
            /* amr values that stand for MFA (RFC 8176): one of them in the token proves it. */
            @DefaultValue({"mfa", "otp", "hwk", "totp"}) List<String> mfaAmrValues) {
    }

    /** The client side of the aggregate endpoint (CC-180, CC-181). */
    public record Mcp(
            /* How long one server has to answer the read of its tools/list for a client's list; a server that does not is skipped. */
            @DefaultValue("3000ms") Duration toolsListTimeout,
            /* Key of the HMAC on the cursor of tools/list, at least 16 bytes; every instance must have the same one (HA). */
            String listCursorKey,
            /* The most MCP requests served at the same time; more are refused with 503 and Retry-After. Sized to the pools behind it (database, Redis). */
            @DefaultValue("128") int maxConcurrentRequests,
            /* How long a request waits for a place before it is refused. */
            @DefaultValue("100ms") Duration queueWait,
            @DefaultValue("2") int shedRetryAfterSeconds,
            /* Retry-After of the 503 given when the store of the MCP sessions does not answer (CC-199). */
            @DefaultValue("10") int sessionStoreRetryAfterSeconds,
            /* Comment line (: keepalive) on every open SSE stream, so that an intermediary does not close an idle one (CC-207). */
            @DefaultValue("15s") Duration sseHeartbeatInterval,
            /* How often every instance looks for changes made by another one: of the registry and of the emergency switches (CC-192, CC-194). */
            @DefaultValue("1s") Duration changePollInterval,
            /* The most bytes of text one resources/read may return (CC-259); a larger result is refused as result_too_large. */
            @DefaultValue("1048576") @Min(1) long resourceMaxBytes,
            /* The longest an instance trusts what it read of the emergency switches (CC-194, at most 5 s). */
            @DefaultValue("5s") Duration killSwitchCacheTtl,
            /* The most SSE streams open on one instance, both kinds together (decision of 2026-11-03); more are refused with 503 and Retry-After. */
            @DefaultValue("2000") int maxOpenStreams,
            /*
             * The most of them one user (sub) holds on one instance (CC-254), checked first; more get 429 rate_limited with Retry-After.
             * 20 is 1 % of the default cap: a client needs one stream and a reconnect may hold a second while the closed one waits for its
             * probe, so 20 covers several clients of one person, and filling an instance takes 100 accounts instead of one token.
             */
            @DefaultValue("20") int maxOpenStreamsPerUser,
            /* How many streams compute their list at the same time after a change; the rest wait their turn, so a change does not stop the instance. */
            @DefaultValue("4") int streamRecomputeParallelism) {

        public Mcp {
            if (maxConcurrentRequests < 1 || shedRetryAfterSeconds < 1 || sessionStoreRetryAfterSeconds < 1 || queueWait == null || queueWait.isNegative()) {
                throw new IllegalArgumentException("gateway.mcp.max-concurrent-requests and shed-retry-after-seconds must be at least 1, queue-wait not negative");
            }
            if (maxOpenStreams < 1 || maxOpenStreamsPerUser < 1 || streamRecomputeParallelism < 1) {
                throw new IllegalArgumentException("gateway.mcp.max-open-streams (MCP_MAX_OPEN_STREAMS), max-open-streams-per-user "
                        + "(MCP_MAX_OPEN_STREAMS_PER_USER) and stream-recompute-parallelism must be at least 1");
            }
            if (sseHeartbeatInterval == null || sseHeartbeatInterval.compareTo(Duration.ofSeconds(1)) < 0
                    || sseHeartbeatInterval.compareTo(Duration.ofSeconds(60)) > 0) {
                throw new IllegalArgumentException("gateway.mcp.sse-heartbeat-interval (MCP_SSE_HEARTBEAT_INTERVAL) must be between 1 s and 60 s");
            }
            if (changePollInterval == null || changePollInterval.compareTo(Duration.ofMillis(100)) < 0
                    || changePollInterval.compareTo(Duration.ofSeconds(4)) > 0) {
                throw new IllegalArgumentException("gateway.mcp.change-poll-interval (MCP_CHANGE_POLL_INTERVAL) must be between 100 ms and 4 s: a change has to reach every instance within 5 s");
            }
            if (killSwitchCacheTtl == null || killSwitchCacheTtl.isNegative() || killSwitchCacheTtl.isZero()
                    || killSwitchCacheTtl.compareTo(Duration.ofSeconds(5)) > 0) {
                throw new IllegalArgumentException("gateway.mcp.kill-switch-cache-ttl (MCP_KILL_SWITCH_CACHE_TTL) must be between 1 ms and 5 s (CC-194)");
            }
            if (toolsListTimeout == null || toolsListTimeout.isNegative() || toolsListTimeout.isZero()) {
                throw new IllegalArgumentException("gateway.mcp.tools-list-timeout (MCP_TOOLS_LIST_TIMEOUT, milliseconds) must be positive");
            }
        }
    }

    /** Confirmations of DESTRUCTIVE calls (C11); TTL, attempts and the validity of a code are fixed by the contract. */
    public record Confirmations(
            /* Pending confirmations of a risk other than DESTRUCTIVE (required by policy) per user. */
            @DefaultValue("3") @Min(1) int pendingLimit) {
    }

    /**
     * How the gateway reaches the MCP servers it connects to by address (C5, C14, CC-249). There is no client certificate on either side.
     */
    public record Servers(
            /*
             * PEM file with CA certificates that the {@code ca} trust accepts besides the default trust store of the JVM
             * (MCP_SERVER_TRUSTED_CAS); empty adds nothing.
             */
            String trustedCas,
            /*
             * Directory with the secret files of the intermediaries (MCP_BOUND_SECRETS_DIR); empty means that no server can use an intermediary.
             */
            @DefaultValue("") String boundSecretsDir,
            /*
             * Addresses and ranges (comma-separated, 10.9.0.0/16 or fd12::/16) that are never connected to, in addition to the built-in refusals
             * (MCP_SERVER_REFUSED_ADDRESSES); for the addresses of a deployment that a server must not be at, such as an internal metadata proxy.
             */
            @DefaultValue("") String refusedAddresses,
            /* Development only: the test servers listen on the loopback interface, which the address check refuses in production. */
            @DefaultValue("false") boolean allowLoopback,
            /* At most this long between two pulls of the manifest of a server by the runtime loop (C5: at most 60 s). */
            @DefaultValue("60s") Duration manifestPullInterval,
            /* At most this long between two pushes of the policy data to a server (C14: at most 60 s); a change of the revision is pushed at once. */
            @DefaultValue("60s") Duration policyDataPushInterval,
            /* How often the loops look at their timers. */
            @DefaultValue("1s") Duration loopPoll,
            /* The shortest time between two refreshes of one server (C5: 5 s). */
            @DefaultValue("5s") Duration refreshInterval) {

        public Servers {
            if (manifestPullInterval == null || manifestPullInterval.compareTo(Duration.ofSeconds(1)) < 0
                    || manifestPullInterval.compareTo(Duration.ofSeconds(60)) > 0) {
                throw new IllegalArgumentException("gateway.servers.manifest-pull-interval must be between 1 s and 60 s (C5)");
            }
            if (policyDataPushInterval == null || policyDataPushInterval.compareTo(Duration.ofSeconds(1)) < 0
                    || policyDataPushInterval.compareTo(Duration.ofSeconds(60)) > 0) {
                throw new IllegalArgumentException("gateway.servers.policy-data-push-interval must be between 1 s and 60 s (C14)");
            }
            if (loopPoll == null || loopPoll.compareTo(Duration.ofMillis(50)) < 0 || loopPoll.compareTo(Duration.ofSeconds(10)) > 0
                    || refreshInterval == null || refreshInterval.isNegative()) {
                throw new IllegalArgumentException("gateway.servers.loop-poll must be between 50 ms and 10 s and refresh-interval not negative");
            }
        }
    }

    /**
     * The connector, through which every foreign server is reached ({@code MCP_CONNECTOR_*}); without {@code url} a foreign server cannot be
     * added. The leg from the gateway to the connector uses these settings and nothing a server's approved connection says.
     */
    public record Connector(
            /*
             * Address of the connector without a trailing slash, MCP_CONNECTOR_URL; a foreign server is at this address plus /s/<serverId>/mcp.
             * https with the ca trust (the JVM trust store plus MCP_SERVER_TRUSTED_CAS) unless allowPlainHttp is set. Empty: no connector.
             */
            @DefaultValue("") String url,
            /* http to the connector, MCP_CONNECTOR_ALLOW_PLAIN_HTTP: only in Compose, inside the network of the gateway; the credential of a user travels this leg. */
            @DefaultValue("false") boolean allowPlainHttp,
            /* How long the first catalog of a foreign server is waited for when one is added, MCP_CONNECTOR_CATALOG_WAIT. */
            @DefaultValue("30s") Duration catalogWait) {

        public Connector {
            if (catalogWait == null || catalogWait.compareTo(Duration.ofSeconds(1)) < 0 || catalogWait.compareTo(Duration.ofMinutes(5)) > 0) {
                throw new IllegalArgumentException("gateway.connector.catalog-wait (MCP_CONNECTOR_CATALOG_WAIT) must be between 1 s and 5 min");
            }
        }
    }

    /** Approved definitions of the servers (C6). */
    public record Registry(
            /*
             * A server that was added and has nothing approved gets its connection, its policies and every tool its first pull brought
             * approved (trust on first use). Development only; in production an administrator approves each in the portal.
             */
            @DefaultValue("false") boolean bootstrapFromServer,
            @DefaultValue("10s") Duration bootstrapRetry,
            /* How long the last check of the live definitions of a server counts before a call checks them again. */
            @DefaultValue("30s") Duration definitionCheckTtl,
            /* Consecutive checks of a running server's manifest that could not verify its policies after which its tools are blocked. */
            @DefaultValue("3") @Min(1) int policyCheckFailures,
            /* The longest time since its policies were last verified before the tools of a running server are blocked. */
            @DefaultValue("5m") Duration policyCheckMaxAge) {
    }

    /** The activity views (C5 /activity/calls). */
    public record Activity(
            /* Key of the HMAC on the cursor, at least 16 bytes; empty = random per process (cursors do not survive a restart). */
            String cursorKey,
            /* How long the activity table keeps events (CC-134); a user who left keeps theirs until then. */
            @DefaultValue("30d") Duration retention) {
    }

    /**
     * Request limits (CC-135): per user, per (user, AI client) and per (user, tool), requests per window; a DESTRUCTIVE tool has its
     * own, lower limit and {@code tools} sets a limit for single tools by their name as the client sees it ({@code jira__delete_issue}).
     */
    public record RateLimit(
            @DefaultValue("true") boolean enabled,
            @DefaultValue("1m") Duration window,
            @DefaultValue("600") @Min(1) int perUser,
            @DefaultValue("300") @Min(1) int perClient,
            @DefaultValue("120") @Min(1) int perTool,
            @DefaultValue("10") @Min(1) int destructivePerTool,
            @DefaultValue Map<String, Integer> tools,
            /* One audit event per user and reason in this time; the rest is only counted. */
            @DefaultValue("10s") Duration auditInterval,
            /* An autonomous agent is counted per agent, and per (agent, tool), instead of per user and per client (CC-266, reason rate_limited_agent). */
            @DefaultValue("120") @Min(1) int perAgent,
            @DefaultValue("30") @Min(1) int perAgentTool) {

        public RateLimit(boolean enabled, Duration window, int perUser, int perClient, int perTool, int destructivePerTool, Map<String, Integer> tools,
                         Duration auditInterval) {
            this(enabled, window, perUser, perClient, perTool, destructivePerTool, tools, auditInterval, 120, 30);
        }

        @ConstructorBinding
        public RateLimit {
            if (window == null || window.compareTo(Duration.ofSeconds(1)) < 0 || window.compareTo(Duration.ofHours(1)) > 0) {
                throw new IllegalArgumentException("gateway.rate-limit.window must be between 1 s and 1 h");
            }
            if (destructivePerTool > perTool) {
                throw new IllegalArgumentException("gateway.rate-limit.destructive-per-tool must not exceed per-tool: a DESTRUCTIVE tool has the lower limit");
            }
            for (Map.Entry<String, Integer> own : tools.entrySet()) {
                if (own.getValue() == null || own.getValue() < 1) {
                    throw new IllegalArgumentException("gateway.rate-limit.tools." + own.getKey() + " must be at least 1");
                }
            }
        }
    }

    /** Caps on authentication events that cost the sender nothing (CC-120, CC-125). */
    public record Audit(
            /* Per second and per reason, for missing_token and malformed. */
            @DefaultValue("20") @Min(1) int unauthenticatedPerSecond,
            /* One client_certificate_rejected event per source address in this time on the admin port. */
            @DefaultValue("1m") Duration certificateRejectionInterval,
            /* Live keys (user, reason, target) of the audit of repeatable refusals per user and reason; further targets share one key (CC-191). */
            @DefaultValue("50") @Min(1) int throttleMaxTargetsPerUser) {
    }

    /** Prometheus endpoint on the internal port: only client certificates with these names (empty = nobody). */
    public record Metrics(
            @DefaultValue List<String> allowedClientCns) {
    }
}
