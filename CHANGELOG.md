# Changelog

The gateway ships as a container image (`ghcr.io/aiwcorpo/mcp-gateway`); the version in `pom.xml` follows SemVer. Local and
integration builds tag the image `m6-<short sha>`.

## Unreleased

- Installation profile and confirmation levels (contracts 9.0.0): `MCP_DEPLOYMENT_PROFILE` is `enterprise` (the default, nothing changes) or `cloud`,
  the same value as for the broker and the portal; an unknown value stops the start (`deployment_profile_invalid`). The levels are `none`, `destructive`
  (a code for `DESTRUCTIVE` only) and `writes` (a code for `UPDATE` and `DESTRUCTIVE`, as before). A call follows the floor, default and user choice of
  the security settings in force below, which start from `writes`, `writes`, `false` in `enterprise` and `destructive`, `destructive`, `true` in `cloud`.
  `GET` and `PUT /admin/v1/me/confirmation-level` show and set the level of the calling user: only while the user choice is on (`409
  confirmation_level_fixed` otherwise), never below the floor (`422 confirmation_level_below_floor`), and a change that lowers the level needs a fresh MFA
  (`401 step_up_required`). The level of a user is `max(floor, choice ?? default)` with the user choice; without it a stored choice below the default
  stops counting and one above it stays, so switching the choice off never lowers anyone. `tools/list`, the catalog and `tools/call` follow the level of
  the caller; an `UPDATE` or `DESTRUCTIVE` call that runs without a code because the level does not ask for one is audited as `tool_call` with reason
  `confirmation_not_required`. Agents keep their ceiling and the code rule of `writes` at every level. A stored choice that cannot be read counts as
  `writes`. The offboarding purge removes a user's choice. TTL, attempts and the binding of a code are unchanged. Migration `V22`.
- Security settings (contracts 9.0.0): `GET` and `PUT /admin/v1/settings/security` read and write one stored document with the window of the fresh MFA
  (`adminMfaMaxAge`, 300 to 900 s), the confirmation floor, default and user choice, `requireMfaForAllApprovals` and
  `autoAcceptDescriptionChanges`, with `ETag` and `If-Match` (`428`, `412`), inside bounds that the response lists. A write that loosens anything needs a
  fresh MFA judged with the window in force before the write. The fixed 300 s of the fresh MFA is gone: every operation that asks for it uses the stored
  window, on the next request of every instance. With `requireMfaForAllApprovals` every approval of a tool, resource, resource template and prompt needs a
  fresh MFA. Migration `V21`. New operator settings: `MCP_DEPLOYMENT_PROFILE`, `MCP_ADMIN_MFA_MAX_AGE_CAP`, `MCP_ADMIN_MFA_OFF` (dev mode only, the
  gateway refuses to start with it otherwise), `MCP_DESCRIPTION_AUTO_ACCEPT_ALLOWED` and `MCP_CONFIRMATION_FLOOR`, `MCP_CONFIRMATION_DEFAULT`,
  `MCP_CONFIRMATION_USER_CHOICE` as starting values; what they forbid is described in the next entry. Nothing changes at start for an installation that sets nothing, but in `enterprise` an administrator can now loosen the settings (next entry). At start the gateway writes a
  stored value that is outside the bounds back inside them and audits it as `security_settings_clamped`; changes are `security_settings_changed` with
  `settingsBefore` and `settingsAfter`.
- Operators: in the `enterprise` profile the administrator, not an environment variable, now opens the user choice, the automatic acceptance of
  description changes and a confirmation floor and default lowered down to `none`. Each of these still needs a fresh MFA and is audited. The variables
  changed meaning from "opens" to "may forbid": `MCP_CONFIRMATION_USER_CHOICE=false` and `MCP_DESCRIPTION_AUTO_ACCEPT_ALLOWED=false` set explicitly keep the
  switch closed (`422` `confirmation_user_choice_not_allowed`, `auto_accept_not_allowed`), and an explicitly set `MCP_CONFIRMATION_FLOOR` stays the lowest
  floor an administrator can write (`confirmation_floor_below_minimum`). The starting values are unchanged (floor and default `writes`, user choice off,
  automatic acceptance off), so an installation that sets nothing behaves as before until an administrator changes the document. Before upgrading, if
  you rely on the old lock, set `MCP_CONFIRMATION_USER_CHOICE=false` and `MCP_DESCRIPTION_AUTO_ACCEPT_ALLOWED=false` and set `MCP_CONFIRMATION_FLOOR=writes`
  explicitly; `MCP_CONFIRMATION_DEFAULT` is only a starting value and is held at the floor or above anyway. `MCP_CONFIRMATION_USER_CHOICE=true` still also starts the choice switched on.
- With `autoAcceptDescriptionChanges` on, a pending tool, resource, resource template or prompt whose only difference from the approved definition is
  `title` or `description` is approved by the gateway (audit `description_change_auto_approved`, `definitionHashBefore` and `definitionHash`, no actor). Off by
  default. Tool descriptions are read by the model, so this accepts a text nobody has read: check it before switching it on. It never applies to a first
  approval, to any other changed member, to a rising risk or hint, to hidden characters, while policies wait or are presented changed together with the text,
  or while `requireMfaForAllApprovals` is on. At most 10 such approvals per server per minute; the rest waits for an administrator.
- A tool whose approved risk is `UPDATE` or `DESTRUCTIVE` can be marked to always need a confirmation code: `PUT` and `DELETE
  /admin/v1/registry/servers/{serverId}/tools/{tool}/always-confirm`, `GET /admin/v1/always-confirm`, `alwaysConfirm` in the registry list. Removing the
  mark needs a fresh MFA. The marks are stored (migration `V21`). A call to a marked tool needs a code at every confirmation level, in `tools/list`,
  the catalog and `tools/call`; when the marks cannot be read every `UPDATE` and `DESTRUCTIVE` tool needs one.
- The registry list shows `riskLowered` for a pending tool of a foreign server only when its `riskHint` is below the floor of the name.
- The internal JWT of an autonomous agent carries `pty: agent`, to servers and to the broker; a person's token is unchanged. It is sent only to a
  server whose approved manifest has `contractsVersion` 8.0.0 or later and to a broker confirmed at 8.0.0 or later in `MCP_BROKER_CONTRACTS_VERSION`
  (empty by default). A `tools/call` of an agent to any other receiver is not sent: `upstream_unavailable`, audit reason
  `contracts_version_unsupported`, decision deny. An agent's `tools/list` leaves out such a server. A tool or resource template that needs a credential
  is no longer refused to an agent by the gateway; the broker decides. Its `403 principal_not_eligible`, and a `409 credential_required`, reach the
  agent as `access_denied` (`principal_not_eligible` in the audit), never as a link to the portal. A tool that needs a confirmation stays refused.
  The credential cache keeps what the broker gave an agent apart from what it gave a person with the same `sub`, so a cached credential
  never skips the broker's judgement of the agent.
- Foreign servers (contracts 9.0.0): a server of kind `foreign` is registered with `POST /admin/v1/foreign-servers` and reached through the
  connector, one process that talks to the foreign MCP server on behalf of the gateway. `GET` and `PATCH /admin/v1/foreign-servers/{serverId}` show
  and change it (`If-Match` as for any server); approving its connection, refreshing it and removing it use `/admin/v1/servers`. The add and a change
  need a fresh MFA (a change that only switches the server off does not). The connection of a foreign server is the leg from the connector to the
  foreign server, and the gateway never decides it from the leg to the connector. Without `MCP_CONNECTOR_URL` the add is refused with
  `422 connector_not_configured`; servers that exist keep working. Audited as `admin_change` with `foreign_server_created`,
  `foreign_server_updated` (with `changedFields`, names only), `foreign_none_agents_allowed_enabled` and `config_rejected`. A call to a
  foreign server whose connector answers `409 config_missing` (or `503 connection_not_approved` while the connection is approved) pushes the
  configuration and the policy data again and is repeated once in a new session; one push at a time per server. Agents are refused at a foreign
  server in the mode `none` unless `noneAgentsAllowed` is set (`principal_not_eligible`, the same bytes as any other refusal). Not yet served for a
  foreign server: `prompts/get` through the connector.
- `adoptServer: true` in `POST /admin/v1/foreign-servers` takes over an existing server with `adapter: true` in place (fresh MFA, as for every add;
  otherwise `422 adopt_not_applicable`): the row becomes `kind: foreign` at the address under the connector, with a new registration and no approved
  connection (approve the one the connector saw), its entries stay, and the next manifest decides which of them keep their approval (an equal
  definition hash does). Audited as `foreign_server_adopted`. An approved `READ_ONLY` whose write hint is higher goes back to pending with the hint as
  floor.
- The tools of a foreign server can be approved as `UPDATE` or `DESTRUCTIVE` (fresh MFA for every classification, a read included). The pending entry
  shows `riskHint`, the audit event of the approval carries it, and the floor of a name holds the hint of every version of the tool. A server of kind
  `server` behind an adapter stays read only.
- New settings: `MCP_CONNECTOR_URL` (the address of the connector without a trailing slash, `https` with the same trust as `MCP_SERVER_TRUSTED_CAS`),
  `MCP_CONNECTOR_ALLOW_PLAIN_HTTP` (`http` to the connector, for Compose inside the Docker network of the gateway; a user credential travels this leg, so
  never set it with Helm) and `MCP_CONNECTOR_CATALOG_WAIT` (30 s). The gateway does not start when `MCP_CONNECTOR_URL` plus `/s/` and the longest server id
  plus `/mcp` is longer than 255 characters. The address of a foreign server is computed from `MCP_CONNECTOR_URL` each time it is read, so a changed
  URL needs no change of the data. The gateway does not start when foreign servers exist and `MCP_CONNECTOR_URL` is empty, and when
  `MCP_SERVER_REFUSED_ADDRESSES` has more than 200 entries.
- Flyway migration `V20__foreign_servers.sql` adds the columns `kind`, `foreign_config`, `config_id`, `config_revision`, `last_push_at` and
  `foreign_observation` to `servers`. It only adds; every existing row stays `kind = 'server'`. It follows `V19__server_connection_options.sql`. An
  older instance that runs next to a new one does not know a foreign server and would pull its manifest from the connector address as a native
  server: add the first foreign server after every instance runs this version (no mixed versions while foreign servers exist).
- `POST /admin/v1/servers` no longer takes a manifest with `source: adapter`: `422 manifest_invalid` with `manifestReason:
  adapter_requires_foreign_registration`. Servers registered that way before keep working and cannot be taken over by this release. A manifest of a
  server that needs no credential gives a `credential` of the registry without `type`.

- Built on `mcp-contracts` 8.0.0 (a major release). Step 2 of the 8.0.0 rollout (CC-260) was the reading, storing and approval of the new
  manifest entries; this release also serves them: `resources/list`, `resources/templates/list`, `resources/read`, `prompts/list` and
  `prompts/get` on `/mcp` and `/s/<serverId>/mcp` (items below). The claim `pty` and `allowedAgentClients` in the data pushed to servers
  are emitted (items above); `act` is not. Before upgrading, read the items below.
- Flyway migration `V17__registry_primitives.sql` adds the tables `registry_primitives` and `kill_switches_primitive` (both removed with the
  row of their server) and the column `registry_servers.contracts_version`. It only adds; it approves and hides nothing, and it needs no
  downtime. An instance of 2.1.x that runs next to a new one ignores the new tables, but it does more than refuse a new manifest: the
  manifest a new instance stored is checked again by the periodic reload of the old one, which does not know the new fields, and it then
  disables the whole server on that instance, so its tools fail for the clients routed there. Upgrade every instance before any server
  publishes `resources`, `resourceTemplates`, `prompts` or `contractsVersion`.
- A manifest may carry `resources`, `resourceTemplates`, `prompts` (up to 100 each), `contractsVersion` and resource types with
  `valueOnly: true` (CC-258), and `tools` may be empty when another list is not. The gateway checks them with the rules and the hash per
  kind of `mcp-manifest` 8.0.0. Every new or changed entry is `pending_approval`, a pulled manifest approves none, an entry that leaves the
  manifest is removed (audited as `resource_removed` or `prompt_removed`), and the `contractsVersion` of the last accepted manifest is
  stored. The manifest of an adapter may list resources and templates but no prompts. A manifest with only the old fields behaves as before.
- Admin API (CC-265): `getPendingResource`, `getPendingResourceTemplate`, `getPendingPrompt` and the matching `approve` operations
  (`/admin/v1/registry/servers/{serverId}/{resources|resource-templates|prompts}/{name}/pending` and `/approve`), with `409 hash_mismatch` for
  a hash that is not the pending one, `422 classification_not_allowed` for a body with `risk`, `action` or `acceptRiskLowering`, and `422`
  without a reason, audited as `hidden_characters`, for a name or text with a forbidden character. Approvals are audited as `admin_change`
  with `definition_approved` and the new fields `resourceTemplate` (also for a static resource) or `prompt`. A receiver of the audit log that
  validates events strictly needs the 8.0.0 schema before the first server publishes such an entry. `GET /admin/v1/registry/servers` lists the
  entries in `resources`, `resourceTemplates` and `prompts`, and `GET /admin/v1/catalog` lists the approved ones with the access of the caller (see below).
- Emergency switches of one resource (it also covers a template of that name) and one prompt: `PUT` and `DELETE` on
  `.../resources/{name}/kill-switch` and `.../prompts/{name}/kill-switch`; `GET /admin/v1/kill-switches` returns them with `scope` `resource`
  or `prompt`. Lifting needs a fresh MFA, putting does not. A client generated from an earlier contract does not know these `scope` values,
  so release the portal of 8.0.0 before anyone sets such a switch.
- Resources and prompts (CC-259), in both eras of the protocol. `initialize` and `server/discover` always declare `resources: {subscribe: false,
  listChanged: true}` and `prompts: {listChanged: true}`, whatever the registry holds, and never `completions`. `resources/subscribe`,
  `resources/unsubscribe`, `completion/complete`, sampling and elicitation still answer as an unknown method (`-32601`, HTTP 404 in the modern
  era, 200 in the legacy one). In the modern era `resources/list`, `resources/templates/list` and `prompts/list` carry `resultType: complete`,
  `ttlMs: 60000`, `cacheScope: private`, `resources/read` carries `ttlMs: 0` and `cacheScope: private`, and `prompts/get` only `resultType`;
  the legacy era has none of them. The three lists are paged (100 entries, `nextCursor` bound to `sub`, the filter and the kind of list;
  a cursor of another list, `tools` included, is `-32602 Invalid cursor`), ordered by `ServerId` and then by name, bytewise. They are built
  from approved entries, never from the lists of a server: an entry is listed when the server is served (its connection and policies are
  approved, it is enabled, no switch), the entry is approved, not switched off and Cedar allows `read_resource` or `get_prompt` for the user
  (`mcp-<system>-read`, `additionalGroup`). The gateway reads a server's own `resources/list` and `resources/templates/list` (at most every
  `MCP_REGISTRY_DEFINITION_CHECK_TTL`) only to compare each entry with its approved definition; a mismatch hides the entry (the reading is made with the token of the user who asked and kept for that user: the service variant of the token cannot be used inside a session, CC-070), and a server that
  does not answer in `MCP_TOOLS_LIST_TIMEOUT` is skipped. Prompts need no server. The address filter: `tools=` hides every entry, `access=write`
  hides them, `systems` and system entries of `exclude` apply, tool entries of `exclude` do not.
- `resources/read`: the URI is matched against the approved static resources and templates of the system named by its scheme (RFC 6570 level 1,
  each variable decoded once and checked against the `idPattern` of its type and the text hygiene, the expansion must equal the URI byte for
  byte, so a query, a fragment, an upper-case scheme, an encoded slash a type does not allow, `..` in a file path and a double encoding match
  nothing). Everything from there to the state of the entry (no match, a bad variable, no grant, a forbid, the address filter, an emergency
  switch, a server or entry that is not served, a changed definition) is one answer, `-32602 Resource not found` with `data.uri`, with the
  same bytes; the audit says which it was (`uri_no_match`, `variable_invalid`, `not_granted`, `policy_forbid`, `filter_scope`, `kill_switch`,
  `definition_changed`). An unreadable store of switches, a server that does not answer, a result the gateway refuses and a failed policy
  service are `-32603` with `data.error: upstream_unavailable`; a missing connection of the account is `-32603` with
  `data: {error: credential_required, system, connectUrl}`. In the modern era `Mcp-Name` must equal `params.uri` (`-32020`, HTTP 400, audit
  `header_mismatch`); the legacy era needs no header. A template with `credential.required` takes the credential of the user from the broker;
  a static resource is a document of the catalogue and never calls the broker. The server must return exactly one item of `contents` with the
  requested `uri` and a `text`; a `blob` (`blob_not_supported`), another shape (`result_invalid`), an `input_required` result and more than
  `MCP_RESOURCE_MAX_BYTES` (1 MiB, `result_too_large`) are refused. The content is passed on as the server gave it. Agents read resources the
  same way (`maxRisk` does not limit reading); for a template with `credential.required` the broker judges the agent by `pty`, and its refusal
  is `Resource not found` with the audit reason `principal_not_eligible`.
- The claim `resource` (CC-260). `resources/read` goes to a server with `resource` equal to `params.uri` in its token, and to the broker's
  `resolve` for a template that needs a credential, and only when the receiver is known to take it: the `contractsVersion` of the approved
  manifest of the server is at least 8.0.0, and for the broker `MCP_BROKER_CONTRACTS_VERSION` (empty by default) says it is. Otherwise
  nothing is sent: `-32603 upstream_unavailable` with the audit reason `contracts_version_unsupported`, and a server of an older contract has
  its resources and templates left out of the lists. Set `MCP_BROKER_CONTRACTS_VERSION=8.0.0` only after the broker was upgraded.
  The gate of the policy data (`409 policy_data_stale`, one push and one repeat) now also covers `resources/read`.
- `prompts/get` composes its result in the gateway from the approved `messages` of the manifest entry and calls no server. An unknown
  argument, a missing required one, a value that fails its `argumentRules` (`maxLength`, `pattern`, `type`), contains `<`, `>`, `{` or `}`,
  or has a TAB, LF or CR, is `-32602 Prompt not found` with the requested name in `data.name`, the same answer as for an unknown or a forbidden
  prompt (audit `argument_invalid`, `not_granted`, `policy_forbid`, `filter_scope`, `kill_switch`, `definition_changed`). A prompt whose
  text changed in the manifest is hidden until it is approved again. The events `resource_read` and `prompt_get` (CC-264) carry the name of the
  entry, `contentBytes` and `contentSha256` or `argsLength` and `definitionHash`, never a URI, an argument or a content; an agent's carry
  `principalType`. They are rows of the activity of the user (`kind` `resource` or `prompt`), and a request over a limit leaves one too.
- `notifications/resources/list_changed` and `notifications/prompts/list_changed` follow the rules of `tools/list_changed` (window of 1 s,
  the same triggers, none for a change the address filter cuts out). A legacy session stream announces all three lists; a
  `subscriptions/listen` asks for them with `resourcesListChanged` and `promptsListChanged` next to `toolsListChanged`.
- The catalog (`GET /admin/v1/catalog`) now says `granted` or `denied` for resources, templates and prompts from the decision of Cedar, with
  `mcp-<system>-read` and the `additionalGroup` of the entry as `requiredEntitlements`.
  The development bootstrap approves the pending resources, templates and prompts of a manifest together with its tools.
- Blocks of a `tools/call` result that point at a URI (`resource_link`, an embedded resource) whose scheme is not the system of the server
  (for an adapter `<system>+<scheme>`) are removed, and the `tool_call` event says `link_scheme_refused`. This changes the result of an existing
  tool that returned such a link.
- Registry of autonomous agents (CC-266, CC-261, CC-263; step 6 of the 8.0.0 rollout is the first agent, so do not register one yet, see the
  last item). Flyway migration `V18__agent_clients.sql` adds the table `agent_clients` (it only adds, no downtime; an instance of 2.1.x ignores
  it). New admin operations under `/admin/v1/agent-clients`: list (`owner=me` needs no group), create, get, change (`If-Match`, as for servers),
  delete, `key-rotated`, and `PUT`/`DELETE .../kill-switch` to suspend and resume. Create, change, delete, key rotation and resuming need a
  fresh MFA, suspending does not; the owner of an agent (`sub` equal to `ownerSub`) can read and suspend it and only an administrator lifts
  it; for anyone else the agent is `404 not_found_or_denied`. `422 agent_rejected` with `agent_group_not_allowed` for a group ending in
  `-destructive` or `mcp-platform-admin`, and with `max_risk_not_allowed` for `DESTRUCTIVE`. Suspended agents are listed in `agentSwitches`
  of `GET /admin/v1/kill-switches`. A client generated from an earlier contract needs the 8.0.0 portal first. The purge of an owner
  (`POST /admin/v1/users/{sub}/purge`) suspends the owner's agents.
- A token is an agent only when its `azp` is an active entry of the registry, `sub` is the service account recorded there, the identity
  provider put `principal_type: agent` in it and it lives at most 300 s. A known agent `azp` without the marker, the marker on an `azp` that
  is not registered, another `sub` and a longer lifetime are `401` (audit `authentication`, reasons `agent_not_registered` and
  `agent_token_lifetime`). The registry replaces `MCP_ALLOWED_CLIENTS` for these clients. A registry that cannot be read refuses agents
  with `503 upstream_unavailable`; people are not affected. A suspended agent lists no tools and every `tools/call` is `access_denied` with
  the reason `agent_suspended`, whatever tool it names. The registry is read at most every 5 s (`MCP_KILL_SWITCH_CACHE_TTL`), so a
  suspension holds on every instance within that time.
- The groups of the token are cut to `allowedGroups` of the agent before the internal token and Cedar are built. `maxRisk` (`READ_ONLY` by
  default) hides a tool above it in `tools/list` and refuses a call as `not_found_or_denied` with the audit reason `agent_max_risk`. With
  `maxRisk: UPDATE` an `UPDATE` tool is still refused, as `access_denied` with the reason `principal_not_eligible` and before the broker is
  asked: an agent has no authenticator to confirm with. Cedar gets the context `principalType` for every request (`user` for a person, `agent`
  for an agent) and the platform policy `agent-no-destructive` is in force.
- Rate limit of an agent: `MCP_RATE_LIMIT_PER_AGENT` (default 120 per window) and `MCP_RATE_LIMIT_PER_AGENT_TOOL` (default 30) replace the
  limits per user and per client for an agent; the answer is the same `429 rate_limited`, the audit reason is `rate_limited_agent` (also
  for the tool of an agent, which keeps the limits set for that tool in `gateway.rate-limit.tools` and for DESTRUCTIVE tools when they are lower).
- Audit: events of an agent carry `principalType: agent` and `agentOwner`; the management of agents is `admin_change` with the reasons
  `agent_registered`, `agent_updated`, `agent_key_rotated`, `agent_deleted`, `agent_kill_switch_set`, `agent_kill_switch_cleared` and
  `agent_owner_purged`, with `client` set to the agent. The text of a suspension is not in the event. A receiver that validates events
  strictly needs the 8.0.0 schema before the first agent exists; a person's events do not change.
- What an administrator creates in the identity provider for each agent (the registry does not check it, and it is not part of this
  release): a confidential client `agent-<name>` (the name is the `clientId` of the entry) with the client credentials flow and a service
  account, preferably authenticated with `private_key_jwt`; the audience `mcp-gateway`; a mapper that adds the claim `principal_type` with
  the value `agent`; an access token lifespan of at most 300 s; the service account in the groups the agent needs. Then register the client
  here with the `sub` of its service account (not its `preferred_username`).
- A tool that needs a credential is judged by the broker, which gets `pty: agent` (item above); with `MCP_BROKER_CONTRACTS_VERSION` empty the
  gateway sends nothing and the call is `upstream_unavailable` with the reason `contracts_version_unsupported`. Never add the `azp` of an agent to
  `MCP_ALLOWED_CLIENTS`: the registry is the only list for agents, and an agent that also appeared there would be a person's client for the
  servers. One service account belongs to one agent (a second entry for it is `409 agent_exists`).
- Not done yet, by design: the gateway sends no `act` claim (delegation).

- OpenTelemetry tracing, off by default. Set `MCP_OTLP_ENDPOINT` (the OTLP/HTTP traces URL of a collector, with the path) and restart to
  export spans. A request on the public port always starts a new trace that the gateway's sampler decides about; the client's
  `traceparent` is kept only as a span link, and its `tracestate` and `baggage` are dropped. A request on the internal port (8443)
  continues the caller's trace. The gateway sends a `traceparent` with a span id of its own to the credential broker and to MCP servers. A
  broker or server on a version with tracing continues the trace; an older one ignores the extra header. Spans carry method, route
  template, status, exception class and the peer's name only, never tokens, headers, bodies, tool arguments or results, exception messages
  or stack traces (README, "Tracing"). Requests for `/actuator/health` export no span (the metric stays). Nothing changes while the
  variable is unset.

## 2.1.0 - 2026-11-19

Built on `mcp-contracts` 7.2.0. Carries the audit fixes merged since 2.0.1: UPDATE tools need a confirmation code, one user's open
streams are capped, tool-error links are built by the gateway, and scope mapping entries a policy approval invalidates are removed.

- Approving the policies of a server removes from the stored scope mapping the scopes of its namespace that the approved declarations no
  longer accept (a type that is gone, a narrower `scopePattern`), audits each as `scope_mapping_entry_removed` and lists them in
  `ignoredMappingEntries` (CC-252). Before, they were only skipped and granted again, without an audit event, once a later approval declared
  the type again or widened the pattern. A removed scope has to be written again with `PUT /admin/v1/policy/scope-mapping`.
- The gateway builds every link of a tool error, also when a server reports the error (CC-253): `stepUpUrl`, `connectUrl` and `registerUrl`
  in a server's `step_up_required`, `credential_required` or `confirmation_required` are replaced by the portal links of the gateway, and
  `system` of `credential_required` by the system of the called tool; the server's `message` stays. A server's `confirmation_required` that
  names a pending call (`confirmationId`, `description`, `previewUrl`, `expiresAt`) reaches the client as `internal_error`.
- A tool of risk `UPDATE` needs a confirmation with the code of the authenticator app on every call, as a `DESTRUCTIVE` one does: the first
  call answers `confirmation_required` and nothing is sent to the server until the call is repeated with `confirmation_code`. `tools/list`
  adds `confirmation_code` to the input schema of these tools. A model steered by text a server returned can no longer write with the
  user's credential without the user typing a code. UPDATE confirmations follow the per-user limit of pending confirmations (3) and do
  not replace or block a pending `DESTRUCTIVE` one. Users who call UPDATE tools need a registered authenticator.
- One user holds at most `MCP_MAX_OPEN_STREAMS_PER_USER` (20) open streams on an instance, both kinds together (CC-254). A further one is
  refused with `429 rate_limited` and `Retry-After` (`MCP_SHED_RETRY_AFTER_SECONDS`), audited as `rate_limited_user` and counted in
  `mcp_gateway_streams_refused_total`; the share is checked before the instance limit, whose `503` is unchanged. Before, one token could take
  every place of `MCP_MAX_OPEN_STREAMS` until it expired. Before upgrading, check that no single account (a shared service account of several
  clients) needs more.
- A tool call is checked against the emergency switches and the registry again right before it is sent, after every wait on the server (the
  definitions read, a new session, a push of the policy data): a switch, a disable or a removal made while the call waited holds for it too
  (`tool_disabled`, audited as `kill_switch` or `tool_disabled`).
- `MCP_ALLOWED_CLIENTS` sets the allowed clients again: a start whose value differs from the list in the database writes it there and raises
  the revision, so a client taken out of the variable is refused on every instance and no longer served to the servers. Before upgrading,
  compare the variable with `SELECT allowed_clients FROM policy_state WHERE id = 1`; a client that is only in the database is removed at the
  first start. Every instance needs the same value; with different values the one that started last is in force.
- One upstream call has one deadline, `gateway.upstream.timeout` (30 s), for all the requests it makes (a new session, the policy data
  push, the call again after 409 or 404) instead of 30 s for each; a request that would start after it fails as `upstream_unavailable`.
  A tool that needs a new session and answers close to 30 s can now get that error. The DELETEs that end the sessions of one client
  share the same deadline and no longer wait for the server to close the response body.
- A server's `Mcp-Session-Id` outside visible ASCII (0x21 to 0x7E) or longer than 1024 characters is a protocol error and no session is
  created.
- The confirmation store's connection and the `credential.invalidated` subscriber use the TLS of the main Redis connection
  (`SPRING_DATA_REDIS_SSL_ENABLED` and the SSL bundle); before, they connected in plaintext even with TLS on.
- `MCP_SERVER_REFUSED_ADDRESSES` takes IPv4 only as four decimal numbers without leading zeros. Shorthand such as `10/8` or `192.168/16`
  was read as another range (`0.0.0.10/8`) and `010.0.0.0/8` as `8.0.0.0/8`; such an entry now stops the gateway at start. Before
  upgrading, write every entry out in full (`10.0.0.0/8`).
- A call that needs a confirmation is refused with `invalid_argument`, before anything is pending, when its arguments hold an integer
  beyond 2^53 - 1 at any depth (the RFC 8785 hash writes numbers as doubles, so two such integers could share one pending call) or
  more than 50 arguments (the preview shows at most 50). Before upgrading, check that no DESTRUCTIVE tool takes such arguments.
- Lifting a server or tool kill switch and approving a tool with `acceptRiskLowering` need a fresh MFA on the token, like the other operations
  that widen access: an older token gets `401 step_up_required` (audited). A plain tool approval is unchanged.
- Approving a definition that the server recorded after a change keeps the tool's `additionalGroup`; before, the recorded entry left it out
  and approving it removed the group requirement. Migration `V16` clears the pending entries recorded that way, and the next check of the
  server records them again with the group. Tools that already lost their group requirement through this bug are not found by the
  migration: an administrator has to check the tools whose manifest names an `additionalGroup` and restore it where it is missing.
- Approving a pending definition whose names or texts hold a control, format, bidirectional or tag character is refused with
  `422 manifest_rejected` (audited as `admin_change`, outcome `denied`, reason `hidden_characters`); the tool stays pending. A single U+FE0F
  directly after an emoji is allowed, as in the contract; anywhere else it is refused.
- The gateway no longer reads form bodies (Spring's form content filter is off): a PUT, PATCH or DELETE with a form body was read in
  full before authentication.
- The JSON of a request has limits: 262,144 tokens, 100 levels, numbers of at most 100 characters, and the existing size limits. A body
  over them is refused with 400 and -32700. Answers of servers and stored documents are not held to the token limit, only to
  `gateway.upstream.max-response-bytes`.
- A JSON-RPC `id` that is an object, an array or a boolean, or a string longer than 128 characters, is refused with 400 and -32600.
- The internal port (8443) runs on virtual threads, like the public one, and waits 10 s for what a peer sends, so keep-alive on it drops
  from 60 s to 10 s. A refused request's body is not read to its end: the answer carries `Connection: close` and the connection ends.
- Spring Boot 4.1.2 (Jackson 3.1.7, Tomcat 11.0.27).

## 2.0.1

- Clients on MCP 2026-07-28 accept the tool list again: `tools/list` carries `ttlMs` (60 s) and `cacheScope` `private`, and
  `server/discover` carries `ttlMs` (5 min) and `cacheScope` `public`, both required on cacheable results by that version. Claude
  Code 2.1.295 rejected the list without them and showed the server with no capabilities. Results for 2025-11-25, 2025-06-18 and
  2025-03-26 are unchanged. ([#1](https://github.com/aiwcorpo/mcp-gateway/issues/1))

## 2.0.0

Built on `mcp-contracts` 7.0.0. Servers, the scope mapping and emergency overrides are runtime data: a new MCP server is added to a running
platform, and removed again, without restarting anything and without a policy repository. Breaking change; read the upgrade notes.

- **Registry of servers in PostgreSQL** (`servers`, Flyway `V11`), the only list of servers. `GET`, `POST /admin/v1/servers` and `GET`,
  `PATCH`, `DELETE /admin/v1/servers/{serverId}` with `ETag` and `If-Match`; reserved system ids (`gateway`, `offboarding`, `portal`, `broker`,
  `prometheus`, `platform`, `admin`, `registry`, `adapter`, `internal`, `ci`) are refused. A change is visible to every instance within
  `MCP_CHANGE_POLL_INTERVAL`. Deleting a server removes its tools (`listChanged` to the clients), manifests, approvals, emergency switches,
  policy fragment and overrides aimed at it, the entries of the scope mapping for the types of its namespace (audited one by one), and frees its
  namespace. Every change is an `admin_change` event.
- **Policies of a server are approved with its tools.** The manifest brings the policy fragment and the resource type declarations;
  `policiesHash` covers both. A new or changed hash waits for `POST /admin/v1/registry/servers/{serverId}/policies/approve`
  (`GET .../policies/pending` shows the difference) and until then the tools of the server are blocked. The definition check of a running server
  also reads its manifest: other policies than the approved ones put the server back in `pending_approval` (source `server`). The
  resource types are the union of the approved declarations only; a namespace belongs to the first server that declared it
  (`namespace_conflict`).
- **Decisions on `call`** use the base schema, the platform policies of the contracts and the overrides aimed at the gateway. `User.scopes`
  comes from the scope mapping (entries that are no longer valid are skipped and audited), `Tool.requiredGroup` from the risk, `context.refs` is
  always present. Data that cannot be used (a namespace in two servers, an override that does not parse, a duplicate policy id) makes every
  decision a deny with an audit event. The AI clients that may call are `MCP_ALLOWED_CLIENTS` (default `claude-code,claude-ai`), checked in code
  before Cedar. Resource identifiers longer than 1024 characters are refused before any pattern is matched.
- **Scope mapping and overrides** (`/admin/v1/policy/scope-mapping`, `/admin/v1/policy/overrides/{id}`) with `If-Match`, validated against the
  approved declarations and against the base schema and the fragment of the target (`gateway`, `all-servers` or a `serverId`). One revision
  (an integer that only rises) is raised by every change of the mapping, the overrides, the allowed clients and the approvals; the internal JWT
  carries it as `prv`.
- **Policy data is pushed** to every server (`POST /.well-known/mcp-policy-data`, purpose `policy-data`, CC-249): the revision, the scope mapping
  reduced to the namespace of the server, the allowed clients, the overrides for that server and for all servers and the policies hash approved
  for it; after every change of the revision and at least every 60 s. A tool call answered `409 policy_data_stale` gets a push and one
  repetition with a new token.
- **A server is added by its address** (`createServer`, CC-249, contracts 7.0.0): the gateway checks the address (loopback, link-local,
  unspecified, multicast and broadcast refused for every resolved address and again at every connection; the metadata addresses 169.254.169.254,
  fd00:ec2::254, 100.100.100.200 and 192.0.0.192 too, in their embedded IPv6 forms as well, and whatever `MCP_SERVER_REFUSED_ADDRESSES` lists;
  the address is judged again right before each connection; TLS protects `ca` and `pinned` servers against DNS rebinding and `plain` accepts
  the remaining window), reads the certificate with a handshake
  that sends no client certificate, pulls `GET /.well-known/mcp-manifest` and takes `serverId` = `mcp-<system>` from it. The server starts
  `pending_approval` with everything pending, the `READ_ONLY` tools included; a pulled manifest approves nothing. The trust is chosen per server by
  `POST /admin/v1/servers/{serverId}/connection/approve` (fresh MFA): `ca` (default JVM trust store plus `MCP_SERVER_TRUSTED_CAS`, standard
  host name check), `pinned` (SHA-256 of the DER of one certificate) or `plain` (`http` with `allowPlainHttp`). `adapter` is derived from
  `source: adapter` of the first manifest and never changes. `POST .../refresh` (no MFA, one per 5 s per server, `429 refresh_too_frequent`).
  The gateway pulls the manifest again at least every 60 s: a changed hash is pending and the tools wait; a pinned server that presents another
  certificate is `certificate_changed` with the new fingerprint as `pendingConnection`; a `ca` renewal needs nothing. Flyway `V14` adds the
  connection to `servers` and renames the source `ci` to `manifest`.
- **Internal JWT purpose** (`use`): `call` for the MCP endpoint of a server and for the broker, `policy-data` for the push of policy data. The manifest is
  pulled without a token (add, refresh and the runtime loop): a server serves it openly, so there is no `use: manifest` and no `mcp-pending` audience. The public key set is served at `/.well-known/mcp-jwks.json` on the public port (servers fetch their keys from it).
- **Removed:** `PUT /admin/v1/registry/servers/{serverId}` and the certificate `mcp-registry-ci-<serverId>`, `PUT
  /admin/v1/registry/adapters/{serverId}` and `mcp-adapter-<serverId>`, `GET /internal/v1/policy-data` and its client certificate check, the
  pinning of the CN and SAN `<serverId>.internal` of a server (the broker keeps its pinned name), the `internalUrl` of `PATCH`, the automatic
  approval of `READ_ONLY` tools by a registration, and the `definition_registered` event.
- **Fresh MFA:** `approveServerPolicies`, `putScopeMapping`, `deleteOverride`, `createServer`, `deleteServer` and every `updateServer` except a
  body that only sets `enabled: false` need `auth_time` within 300 s and proof of a second factor in the token (an `amr` of `mfa`, `otp`, `hwk`
  or `totp`, or an `acr` listed in `MCP_ADMIN_MFA_ACR_VALUES`; `MCP_ADMIN_MFA_AMR_VALUES`); otherwise `401 step_up_required`, audited.
- **Namespaces** are claimed by the approval of policies, not by a registration; an approval that changes or frees one removes the grants of
  the freed namespace from the scope mapping (audited per entry). Risk floors survive `DELETE /admin/v1/servers/{serverId}`; rows a removal
  leaves behind are purged when the id is added again (rows of 1.x are taken again, once).
- **Allowed clients** are policy data in the database: `MCP_ALLOWED_CLIENTS` only seeds them, once, and a different value is logged; every
  instance enforces and serves the same list. The revision is `max(previous + 1, clock in ms)` and the policy state is read in one
  repeatable-read transaction.
- A running server whose `/mcp-manifest` could not be verified for `MCP_REGISTRY_POLICY_CHECK_FAILURES` (3) checks in a row, or for
  `MCP_REGISTRY_POLICY_CHECK_MAX_AGE` (5m), has its tools blocked (`policies_unverified`, audited) until a check finds it intact.
- Audit: override events carry `overrideId`, `overrideTarget` and `textSha256` (`textSha256Before`), `server_updated` the `changedFields`, the
  removal of a server one event for each tool, switch, policy, namespace, override and mapping entry (with its `group`); `policies_approved`
  is written before the data is read back. Overrides that an approval makes invalid are in the audit only (the answer has no place for them).
- Admin API input rules (CC-243, CC-244): a malformed `If-Match` or `If-None-Match` and a path identifier that does not fit its pattern are
  `400 invalid_request`, never `404`; replacing an override needs a fresh MFA (creating one does not); `GET
  /admin/v1/registry/servers/{serverId}/policies` returns the approved policies and declarations (null when nothing is approved); an override
  cannot target a reserved id such as `mcp-gateway`. A tool may name an `additionalGroup` in its manifest entry (CC-242): callers need it next
  to the group of the risk, and a change of it waits for approval with the definition. A registration that removes or changes the `additionalGroup` of a registered tool holds the entry for an administrator whatever its risk (it would widen access); adding one follows the normal rule (CC-245). The group is a floor (`registry_group_floor`, `V13`) like the risk floor: it outlives the tool and the server, so removing the tool and registering it again without the group, or deleting and adding the server, waits as well; an approval by an administrator updates it (CC-246).
- `deploy/`: no `gateway-state` volume or `/app/state` mount (nothing uses it); the systemd `StateDirectory` stays, it holds the generated secrets.
- `InvalidationListener` and the other places that listed systems use the generic pattern of a system id.
- **Removed:** the policy bundles (`mcp-policy-bundle`, `BundleFetcher`, the state directory, `MCP_POLICY_*`), the five static servers and their
  tool lists in `application.yml` (`MCP_SERVER_<SYSTEM>_*`, `MCP_REGISTRY_MODE`), `registry.mode=static`, the tool switches of the configuration.
  The `resource.parent` of a confirmation is no longer derived from an issue key: it knows no system.
- `deploy/`: no policy server or key in `gateway.env`, `compose.yaml` and the systemd file; `init` no longer checks MCP servers (they are
  registry data) and checks `MCP_ALLOWED_CLIENTS`. `deploy/README.md` says how to add and remove a server.
- `deploy/`: installation next to the component. `compose.yaml` with the gateway's own PostgreSQL and Redis (primary and replica),
  one configuration file `gateway.env` and the certificates in `certs/`; `systemd/` for a virtual machine. The release attaches it
  as `mcp-gateway-deploy.tar.gz`, together with the jar.
- `init` (`java -jar mcp-gateway.jar init <dir>`) runs before every start: it generates once what nothing outside the installation
  needs to know (PostgreSQL and Redis passwords, internal JWT keys, cursor keys) and checks the settings, the certificate files and the
  connections to the identity provider and the broker, with the likely cause of each failure.
- One Maven module instead of three; the test MCP server is test code. The image creates `/secrets/*` for the volumes of `init`.

### Upgrade from 1.x

1. Servers: nothing of `MCP_SERVER_<SYSTEM>_*` is read any more and the migration cannot copy it. Before users return, add each server with
   `POST /admin/v1/servers` (or in the portal) with the address and the credential
   (`required`, `acceptedTypes`, `type`) that the old configuration had; an adapter server gets `adapter: true`. Manifests and approvals
   stored under the same `serverId` are taken again, but a 1.x manifest has no policies: build the server with the starter 4.0.0, register
   its manifest and approve its policies.
2. The tool lists, titles and risks of the static configuration are gone: tools come from approved manifests only.
3. Policies: stop the policy server for the gateway. Gateway decisions are the platform policies of `mcp-contracts` plus overrides; policies of a
   system live in its server and are approved here. Group names are derived from the risk (`mcp-<system>-read`, `-write`, `-destructive`).
   Resource grants are the scope mapping (`PUT /admin/v1/policy/scope-mapping`), not group names inside a bundle.
4. Delete `MCP_POLICY_*`, `MCP_REGISTRY_MODE`, `MCP_SERVER_*` and `certs/policies-main.public.pem` from your configuration, and the
   volume that held `/app/state`. Set `MCP_ALLOWED_CLIENTS` only if the AI clients are not `claude-code` and `claude-ai` (it was a Cedar
   policy of the bundle). Every instance needs the same value.
5. Server certificates: each MCP server needs CN `<serverId>` and SAN `<serverId>.internal`, with `serverAuth` and `clientAuth`.
6. The portal token for the gateway must carry `auth_time` and `amr` (or an `acr` you list); without them the operations above are refused.
7. `prv` in the internal JWT and `policyRevision` in the audit events are integers now; a server on starter 3.x does not understand them.

## 1.0.0

First public release. Built on `mcp-contracts` 6.3.2.

- Single entry point for MCP clients: `/mcp` (all servers the user may see) and `/s/<serverId>/mcp` (one server), over the
  stateful and the stateless protocol. RFC 9728 metadata, `connectUrl` and `resource_metadata` come from `MCP_PUBLIC_URL` only.
- Authenticates the user with the token of an OIDC identity provider (Keycloak or Entra), fetches the user's credential for the
  target system from the credential broker, issues a short-lived internal JWT and forwards the call to the MCP server over
  mutual TLS. Public TLS on the client port is optional (`MCP_PUBLIC_TLS_ENABLED`, off by default).
- Authorizes every tool call with Cedar policies from signed bundles served by `mcp-policies`; rollback of a bundle is refused.
  The tool list a user sees is filtered by the same decisions. Destructive tools need a confirmation with the code of the
  authenticator app.
- Registry of servers and tools (PostgreSQL, Flyway migrations): static configuration, manifests approved by an administrator,
  hashes of definitions, `pending_approval` after a change, and servers behind an adapter whose tools an administrator
  classifies as read only. Admin API under `/admin/v1/*` on the internal port.
- Emergency switch of a server or a tool, checked after authorization, fail-closed, with a cache of at most 5 s.
- `listChanged` notifications on a stream (`GET` with a session, or `POST subscriptions/listen`), at most one per second and
  session, counted by `mcp_gateway_open_streams` and limited by `MCP_MAX_OPEN_STREAMS`.
- Rate and concurrency limits per user and instance; `503` carries `Retry-After`.
- Audit events for every call share one `requestId`; throttled audit summaries list `suppressedTargets`. Prometheus metrics and
  health on the internal port.
- Claims of the IdP token that nobody reads are never copied into the internal JWT.
- Catalog titles of the static registry match the titles the servers report.
- Licensed under Apache-2.0, with SBOM profile `release` and a release workflow for ghcr.io.
