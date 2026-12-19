# mcp-gateway

[![aiwcorpo/mcp-gateway MCP server](https://glama.ai/mcp/servers/aiwcorpo/mcp-gateway/badges/score.svg)](https://glama.ai/mcp/servers/aiwcorpo/mcp-gateway)

> **Looking to install it?** Start with [MCP Platform](https://github.com/aiwcorpo/mcp-platform): it runs this gateway together with the
> identity provider, credential broker and portal it needs, with a 15-minute local quick start. This repository is the gateway
> component on its own, for teams that already run the rest.

Part of [MCP Platform](https://github.com/aiwcorpo/mcp-platform), a self-hosted MCP gateway for companies. Documentation: [mcp.aiwcorpo.pl](https://mcp.aiwcorpo.pl/).

The single entry point for AI clients on the aiwcorpo MCP platform: it signs the user in with the identity provider token, takes the user's credential from the credential broker and forwards the call to the MCP server.

## Quick start

The gateway is normally installed with the rest of the platform, through the Compose bundle in `mcp-platform`:

```bash
git clone https://github.com/aiwcorpo/mcp-platform.git
cd mcp-platform
cp platform.env .env        # set MCP_DOMAIN
docker compose up -d
```

Steps: [mcp-platform/README.md](https://github.com/aiwcorpo/mcp-platform#readme).

To run the gateway alone (with its own PostgreSQL and Redis, against an identity provider and a broker you already have):

```bash
cd deploy
# put certs/keystore.p12 and certs/truststore.p12 in place, fill in the empty values in gateway.env
docker compose up -d
docker compose logs init
```

Full steps: [deploy/README.md](deploy/README.md).

## Ports and endpoints

| Port | Who calls it | What it serves |
| --- | --- | --- |
| 8080 | AI clients, through your reverse proxy | `/mcp`, `/s/` (tools, resources and prompts), `/.well-known/oauth-protected-resource`, `/.well-known/mcp-jwks.json` (the keys that MCP servers use to verify the gateway) |
| 8443 | the platform, over TLS | `/admin/v1/*` (the portal), `/actuator/health`, `/actuator/prometheus` |

The public port serves no actuator, and the internal one serves no MCP paths. MCP servers are not listed in the configuration: an administrator adds one by its address in the portal.

## Configuration

Required, in `deploy/gateway.env`. The Compose files set the database, Redis and keystore settings and generate keys and passwords.

| Variable | Description |
| --- | --- |
| `MCP_PUBLIC_URL` | public address of the gateway, `https://<domain>` |
| `MCP_OIDC_ISSUER` | issuer of the identity provider |
| `MCP_OIDC_JWKS_URI` | key set of the identity provider |
| `MCP_BROKER_URL` | address of the credential broker, `https://<host>:8443` |
| `MCP_BROKER_TLS_NAME` | name in the broker certificate (default in the file: `mcp-credential-broker.internal`) |
| `MCP_BROKER_CONTRACTS_VERSION` | optional; set to the contracts version of the broker once it runs 8.0.0 or later; empty means agents get no tools or resource templates that need a credential |
| `MCP_TLS_STORE_PASSWORD` | password of both stores in `certs/` |

Optional settings (allowed AI clients, rate limits, own certificate on the public port, refused server addresses) are listed in `src/main/resources/application.yml`.

### Installation profile and confirmation levels

`MCP_DEPLOYMENT_PROFILE` is `enterprise` (the default) or `cloud`, the same value as for the broker and the portal. It decides the starting values below
and the bounds of the security settings; a setting the profile does not allow stops the start with the reason of the contract.

| Setting | `enterprise` | `cloud` | Meaning |
| --- | --- | --- | --- |
| `MCP_CONFIRMATION_FLOOR` | `writes` | `destructive` | Level nobody goes below. `cloud` refuses `none`. Set explicitly, it is also the lowest floor the administrator can write. |
| `MCP_CONFIRMATION_DEFAULT` | `writes` | `destructive` | Level of a user who chose nothing; not below the floor. |
| `MCP_CONFIRMATION_USER_CHOICE` | `false` | `true` | Whether a user may raise their own level (`PUT /admin/v1/me/confirmation-level`). Set explicitly to `false`, it also forbids the administrator to switch it on. |

`writes` asks for a code for every `UPDATE` and `DESTRUCTIVE` call, `destructive` for `DESTRUCTIVE` only, `none` for nothing. A user only raises the
level; lowering it again needs a fresh MFA. These variables are the starting values: a call follows the floor, default and user choice of the stored
security settings below. With the user choice switched off a stored level above the default still counts, one below it does not. A tool marked
"always confirm" needs a code at every level. Agents keep the rule of `writes` at every level.

### Servers behind an intermediary

A server can sit behind an intermediary gateway or reverse proxy. Three connection options of a server describe that: `wellKnownLocation` (`path` puts the well-known documents next to the MCP endpoint), `jwtHeader` (the header that carries the internal JWT, `Authorization` by default) and `intermediary.credentialRef` (the name of a file `<credentialRef>.json` in `MCP_BOUND_SECRETS_DIR`, which holds the client credentials of the intermediary and the origins its token may be sent to). The token of the intermediary goes in `Authorization` over https only, and the internal JWT then goes in the configured header.

`intermediary.lastTokenError` in the view of a server is kept per gateway instance: behind a load balancer it can be null on one replica and set on another.

Rolling deploy: an instance of an older version ignores these options and would send the internal JWT in `Authorization` to the intermediary. Set `jwtHeader` or `intermediary` on a server only after every instance runs this version, and remove them before any instance is rolled back.

### Foreign servers through the connector

A foreign MCP server (one that does not carry the starter library) is registered with `POST /admin/v1/foreign-servers`: its address, how the connector
authenticates to it (`auth.mode` `user-secret`, `service-account` or `token-exchange`, each with the header and its template, or `none` with an
acknowledgement), the selection of its tools, resources and prompts, and limits. The gateway stores the settings, pushes them to the connector and takes
the manifest the connector builds; everything in it waits for approval as for any server. The gateway reaches the connector at
`MCP_CONNECTOR_URL` plus `/s/<serverId>/mcp`, under the trust of `MCP_SERVER_TRUSTED_CAS` (or plain `http` with `MCP_CONNECTOR_ALLOW_PLAIN_HTTP` inside
the Compose network). A foreign server is never added at the address of the gateway or of the connector, and the value of a discovery header stays in the
file `MCP_BOUND_SECRETS_DIR/<credentialRef>.json`, bound to the address, never in the database or the API.

Settings of the leg to the connector (the gateway reads nothing else about it):

| Setting | Default | Meaning |
| --- | --- | --- |
| `MCP_CONNECTOR_URL` | empty | Address of the connector without a trailing slash. Empty: adding a foreign server is refused with `422 connector_not_configured`, servers that exist keep working. The gateway does not start when foreign servers exist and this is empty. |
| `MCP_CONNECTOR_ALLOW_PLAIN_HTTP` | `false` | `http` to the connector. Only for Compose inside the Docker network of the gateway: a user credential travels this leg. |
| `MCP_CONNECTOR_CATALOG_WAIT` | `30s` | How long an add waits while the connector answers `503 catalog_pending` for the manifest it is still building. |

Security settings. The window of the fresh MFA, the confirmation levels, the approvals that always need a fresh MFA and the automatic acceptance of
description changes are one stored document, read and written by a platform administrator with `GET` and `PUT /admin/v1/settings/security` (`ETag`
and `If-Match`). The operator sets the bounds and the starting values; an installation that sets nothing behaves as before, with a window of 300 s.

| Setting | Default | Meaning |
| --- | --- | --- |
| `MCP_DEPLOYMENT_PROFILE` | `enterprise` | `enterprise` or `cloud`; any other value stops the start. In `cloud` the administrator of the account moves inside the whole range. |
| `MCP_ADMIN_MFA_MAX_AGE_CAP` | `300` in `enterprise`, `900` in `cloud` | Upper bound of the window of the fresh MFA, an integer from 300 to 900. Anything else stops the start. |
| `MCP_CONFIRMATION_FLOOR`, `MCP_CONFIRMATION_DEFAULT`, `MCP_CONFIRMATION_USER_CHOICE` | profile | Starting values of the confirmation policy. They bound the administrator only when set explicitly: a set `MCP_CONFIRMATION_FLOOR` is the lowest floor an administrator can write (without it the minimum is the profile minimum, `none` in `enterprise`), and `MCP_CONFIRMATION_USER_CHOICE=false` forbids switching the user choice on. |
| `MCP_DESCRIPTION_AUTO_ACCEPT_ALLOWED` | not set (allowed) | `false` forbids the administrator to switch on the automatic acceptance of a change that only touches `title` or `description`. It never changes the starting value, which is off. |
| `MCP_ADMIN_MFA_OFF` | `false` | Development only: every token counts as a fresh MFA. The gateway does not start with `true` outside dev mode (the `devstack` profile and `allow-test-keys`). |

To keep the lock of earlier versions in `enterprise`, set `MCP_CONFIRMATION_USER_CHOICE=false`, `MCP_DESCRIPTION_AUTO_ACCEPT_ALLOWED=false` and
`MCP_CONFIRMATION_FLOOR=writes`. Starting the default below `writes` needs `MCP_CONFIRMATION_FLOOR` too, which then also bounds the administrator.

A settings row that cannot be read or is not a valid document stops the gateway at start (it fails closed); once running, an unreadable document
means the strictest values: a window of 300 s, every approval needing a fresh MFA, no automatic acceptance. The list of the registry
(`GET /admin/v1/registry/servers`) and `GET /admin/v1/always-confirm` answer `503 upstream_unavailable` when the always-confirm marks cannot be read, and a
call that asks whether a tool is marked counts every tool as marked until the marks can be read. The gateway approves at most 10 changes of text per
server in a minute by itself; the rest waits for an administrator, and the first one refused in a minute is audited as `admin_change` with reason
`description_change_auto_approve_limited`.

A stored value outside the bounds that apply now is read as the nearest value inside them, and at start the gateway writes that value back and audits it
(`security_settings_clamped`), so it does not return when the operator widens the bounds.

The gateway pushes the configuration of a foreign server to `POST /s/<serverId>/.well-known/mcp-connector-config` (and removes it with `DELETE`), with
an internal token of the use `connector-config` whose `prv` is the revision of the body. The push happens before the connection is approved and whether
or not the server is enabled, and again at every look of the loop, because the connector forgets a configuration after 15 minutes without a push. A
foreign certificate the connector saw comes back in the answer and goes through the same approval as for any server; the answer also carries a digest of
the CA bundle the connector trusts, which must equal the gateway's, or the server is shown as `connector_policy_mismatch`.

When the connector answers a call with `409 config_missing` (it restarted and lost the configuration), or with `503 connection_not_approved` while the
gateway holds the connection as approved, the gateway pushes the configuration and then the policy data, drops its sessions to that server and repeats
the request once in a new session with a new token, `tools/call` included (nothing was executed). Requests that meet the 409 together share one push. A
second refusal, or a failed push, ends the request as `upstream_unavailable`. A server of kind `server` gets no such retry.

Risk of the tools of a foreign server: the administrator gives `risk` and `action` when approving a tool, `READ_ONLY`, `UPDATE` or `DESTRUCTIVE`, each
with a fresh MFA. The pending entry shows `riskHint`, computed from the annotations and the name of the tool; it is never applied by itself. The risk
floor of a tool is kept per server and name and holds the hint of every version seen, so a server cannot lower the classification by changing a
description: approving below the floor needs `acceptRiskLowering`. Taking over an adapter server demotes an approved read whose hint is higher to
pending. An agent gets no tool, resource or prompt of a foreign server in the authentication mode `none` unless the administrator set
`noneAgentsAllowed`; the broker is not asked in that mode, so the gateway decides.

## Tracing

Off by default; no collector is needed. Set `MCP_OTLP_ENDPOINT` to the OTLP/HTTP traces URL of your collector, with the path, for example
`http://collector:4318/v1/traces`, and restart. Spans are exported under the service name `mcp-gateway`.

- A request on the public port always starts a new trace, and the gateway's sampler decides about it (10 % by default; change it with
  `MANAGEMENT_TRACING_SAMPLING_PROBABILITY`, 0.0 to 1.0). A client's `traceparent` is not continued and its sampled flag is not
  honoured: the request span carries it only as a span link, so a client can find its own trace from the gateway's trace but cannot
  choose the gateway's trace id or force sampling. A `tracestate` and `baggage` from the client are dropped and never reach the credential
  broker or an MCP server. The credential broker and the MCP server get a `traceparent` with the gateway's trace id and a span id of the
  gateway's own call to them, and no `tracestate`.
- A request on the internal port (8443: the admin API, the JWKS, the actuator) comes from a caller authenticated by mTLS and continues the
  `traceparent` it carries, as a child of the caller's span. The gateway tells the two apart by the local port of the connection.
  Spring Boot propagates the trace context only while span export is on, so `MANAGEMENT_TRACING_EXPORT_ENABLED=false` also stops the headers.
- An HTTP probe of `/actuator/health` (the Helm startup and readiness probes, on port 8443) exports no span; the `http.server.requests`
  metric still counts it. Only the canonical path `/actuator/health` or `/actuator/health/...` matches; a path with `//`, `..`, `;` or
  percent-encoding in it is traced like any request. The Compose health checks are TCP connects and create no span. Other requests to the
  public port, such as `/.well-known/oauth-protected-resource` that a health check may call, are traced. The public port serves no actuator:
  a request to `/actuator/*` there is refused before the observation starts, so it has neither span nor metric.
- Calls the gateway makes outside a client request (start-up check of the broker, manifest and policy data pushes to servers, the identity
  provider) start no span and carry no `traceparent`.
- `MANAGEMENT_OPENTELEMETRY_ENABLED=false` (the SDK and exporter) or `MANAGEMENT_TRACING_EXPORT_ENABLED=false` (the spans and the headers)
  switches tracing off even when `MCP_OTLP_ENDPOINT` is set. `management.tracing.enabled` has no effect in Spring Boot 4. Other exporter settings (headers for the
  collector, TLS bundle, timeouts, gRPC) are the Spring Boot properties under `management.opentelemetry.tracing.export.otlp.*`.

Recorded on the spans, and nothing else:

| Span | Attributes |
| --- | --- |
| request (server) | HTTP method, route template (`/s/{serverId}/mcp`, never the path with the real ids), status, outcome, exception class; on the public port a link to the client's trace context |
| call to the broker or to an MCP server (client) | `peer.service` (`mcp-credential-broker` or `mcp-server`), HTTP method, `server.address`, `server.port`, status, `error.type` on a failure |

No token, header, request or response body, tool name, tool argument or result, user id or URL path is recorded. The client span ends when
the response headers arrive. Spring Security, Redis and scheduled-task spans are switched off. A span of a failed call has the exception
class only: the message and stack trace, which can hold a response body or a URL, are removed before export, as are the status description
and any attribute that holds a URL (`http.url`, `url.full`, `http.target`, `url.query`). The `uri` tag keeps a route template without
query or credentials; a value that is not a template (literal query or user info) becomes `unknown`; on a call to another system the tag is kept only if it contains a template variable.

## Build

```bash
export JAVA_HOME=<path to JDK 25>
./mvnw -B verify
```

The jar is `target/mcp-gateway.jar`; `docker build -t mcp-gateway:dev .` builds the image. The tests start PostgreSQL and Redis with Testcontainers, so they need Docker. Working on the code: [CONTRIBUTING.md](CONTRIBUTING.md).

## More

- [deploy/README.md](deploy/README.md): installation, adding servers, upgrade
- [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md)

Apache License 2.0.
