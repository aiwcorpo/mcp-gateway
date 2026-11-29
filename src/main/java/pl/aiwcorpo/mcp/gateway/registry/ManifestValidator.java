package pl.aiwcorpo.mcp.gateway.registry;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;

import pl.aiwcorpo.mcp.cedar.entities.PolicyFragments;
import pl.aiwcorpo.mcp.cedar.entities.ResourceTypes;
import pl.aiwcorpo.mcp.gateway.server.McpServer;
import pl.aiwcorpo.mcp.manifest.ManifestRules;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * What the gateway checks before it takes a manifest it pulled (C5 createServer and refreshServer, C6): the JSON Schema (a title in every definition, a
 * closed and bounded inputSchema), the semantic rules of {@code mcp-manifest} (names, resource references, the hash recomputed
 * from the definition, the resource type declarations and the hash of the policies), the policy fragment of the server composed with
 * the base schema (PolicyFragments), the binding of the server to its entry in the registry of servers (serverId and system; the
 * {@code internalUrl} of a manifest is information only, the gateway connects to the address the administrator gave), the environment the server was built for (CC-138) and the credential types the gateway asks the broker for (CC-159).
 */
public final class ManifestValidator {

    private static final Schema SCHEMA = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12)
            .getSchema(SchemaLocation.of("classpath:mcp-contracts/schemas/server-manifest.schema.json"));

    private static final java.util.regex.Pattern SEMVER = java.util.regex.Pattern.compile(
            "(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\\+[0-9A-Za-z.-]+)?");

    public static final String ENVIRONMENT_MISMATCH = "environment_mismatch";
    public static final String CREDENTIAL_TYPE_MISMATCH = "credential_type_mismatch";
    public static final String POLICIES_INVALID = "policies_invalid";
    public static final String RESOURCE_TYPES_INVALID = "resource_types_invalid";
    public static final String PROMPTS_INVALID = "prompts_invalid";
    public static final String RESOURCES_INVALID = "resources_invalid";
    public static final String RESOURCE_TEMPLATES_INVALID = "resource_templates_invalid";
    public static final String NAMESPACE_CONFLICT = "namespace_conflict";
    public static final String ADAPTER_SOURCE_MISMATCH = "adapter_source_mismatch";
    public static final String ADAPTER_REQUIRES_FOREIGN_REGISTRATION = "adapter_requires_foreign_registration";
    public static final String FOREIGN_MANIFEST_MISMATCH = "foreign_manifest_mismatch";

    /** A refusal; {@code reason} is a value of {@code ManifestRejected.reason} or null for the older kinds (schema, rule, binding). */
    public record Rejection(String reason, String message) {
    }

    private final JsonMapper json;
    private final boolean devMode;

    /** @param devMode the devstack profile is in force: a manifest of environment dev is accepted only then */
    public ManifestValidator(JsonMapper json, boolean devMode) {
        this.json = json;
        this.devMode = devMode;
    }

    /** Why the manifest is refused for {@code configured}; empty when it is acceptable. Never quotes manifest values. */
    public List<Rejection> check(JsonNode manifest, McpServer configured) {
        List<Rejection> out = new ArrayList<>();
        if (!SCHEMA.validate(manifest).isEmpty()) {
            out.add(new Rejection(null, "schema"));
            return out;
        }
        // The schema pattern ends in $, which Java lets match before a final newline; the column's CHECK does not, and the pull must fail here.
        if (manifest.has("contractsVersion") && !SEMVER.matcher(manifest.path("contractsVersion").asString("")).matches()) {
            out.add(new Rejection(null, "contractsVersion"));
            return out;
        }
        ManifestRules.violations(json.writeValueAsString(manifest)).forEach(rule -> out.add(new Rejection(reasonOf(rule), rule)));
        // The rules of the contracts only ask that a prompt pattern compiles; one the engine can take exponential time or stack for is refused like an idPattern.
        for (JsonNode prompt : manifest.path("prompts")) {
            for (JsonNode rule : prompt.path("argumentRules")) {
                if (pl.aiwcorpo.mcp.manifest.PatternGrammar.violation(rule.path("pattern").asString("")) != null) {
                    out.add(new Rejection(PROMPTS_INVALID, "prompts-valid"));
                }
            }
        }
        if (out.isEmpty() && manifest.has("policies")) {
            out.addAll(fragmentErrors(manifest));
        }
        if (!configured.serverId().equals(manifest.path("serverId").asString())) {
            out.add(new Rejection(null, "serverId does not match the registry of servers"));
        }
        if (!configured.system().equals(manifest.path("system").asString())) {
            out.add(new Rejection(null, "system does not match the registry of servers"));
        }
        if ("dev".equals(manifest.path("environment").asString("production")) && !devMode) {
            out.add(new Rejection(ENVIRONMENT_MISMATCH, "the manifest of " + configured.serverId() + " declares environment dev"));
        }
        credentialMismatch(manifest, configured).ifPresent(out::add);
        return out;
    }

    /**
     * The hash of the policies and resource types of a manifest, recomputed from them; empty when the manifest has none or claims another
     * hash. This is what is compared with the approved hash (a hash the manifest merely names would prove nothing).
     */
    public Optional<String> policiesHashOf(JsonNode manifest) {
        if (!manifest.has("policies") || !manifest.has("resourceTypes") || !manifest.path("policiesHash").isString()) {
            return Optional.empty();
        }
        try {
            String computed = pl.aiwcorpo.mcp.manifest.PoliciesHash.of(json.writeValueAsString(manifest.get("policies")),
                    json.writeValueAsString(manifest.get("resourceTypes")));
            return computed.equals(manifest.get("policiesHash").asString()) ? Optional.of(computed) : Optional.empty();
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    /** Whether the fragment and the declarations of a manifest compose with the base schema and validate (C7); empty when they do. */
    public List<Rejection> policiesProblems(JsonNode manifest) {
        return manifest.has("policies") ? fragmentErrors(manifest) : List.of(new Rejection(POLICIES_INVALID, "no policies"));
    }

    static String reasonOf(String rule) {
        return switch (rule) {
            case "credential-types-not-mixed" -> CREDENTIAL_TYPE_MISMATCH;
            case ManifestRules.RESOURCE_TYPES_VALID, ManifestRules.RESOURCE_TYPES_NAMESPACE, ManifestRules.RESOURCE_TYPES_DECLARED -> RESOURCE_TYPES_INVALID;
            case ManifestRules.POLICIES_HASH_MATCHES, ManifestRules.POLICIES_FILES_SORTED_UNIQUE -> POLICIES_INVALID;
            case "prompts-valid", "prompt-placeholders-declared" -> PROMPTS_INVALID;
            case "resources-valid", "resource-uri-scheme" -> RESOURCES_INVALID;
            case "resource-templates-valid", "uri-template-level1", "uri-variables-bound", ManifestRules.ADAPTER_VARIABLE_PATTERN_TRAVERSAL,
                    ManifestRules.ADAPTER_TEMPLATE_AUTHORITY_FIXED -> RESOURCE_TEMPLATES_INVALID;
            default -> null;
        };
    }

    /** The fragment and the declarations compose with the base schema in strict mode (C6, C7); the cause stays in the log, not in the answer. */
    private List<Rejection> fragmentErrors(JsonNode manifest) {
        JsonNode policies = manifest.path("policies");
        try {
            ResourceTypes types = ResourceTypes.fromJson(json.writeValueAsString(manifest.path("resourceTypes")));
            java.util.Map<String, String> files = new java.util.LinkedHashMap<>();
            policies.path("files").forEach(file -> files.put(file.path("name").asString(), file.path("text").asString()));
            PolicyFragments.Result result = PolicyFragments.validateFragment(policies.path("namespace").asString(),
                    policies.path("schema").asString(), files, types);
            if (!result.ok()) {
                return List.of(new Rejection(POLICIES_INVALID, "policies: " + String.join("; ", result.errors())));
            }
            return List.of();
        } catch (IllegalArgumentException e) {
            return List.of(new Rejection(RESOURCE_TYPES_INVALID, "resourceTypes: " + e.getMessage()));
        }
    }

    /**
     * Every credential type the configuration allows for the system must be one the server's manifest accepts, or a credential the
     * broker may return would be refused by the server (CC-159 as amended by CC-166). A system that needs no credential is not checked.
     */
    private static Optional<Rejection> credentialMismatch(JsonNode manifest, McpServer configured) {
        Set<String> asked = new java.util.TreeSet<>(configured.credential().acceptedTypes());
        if (!configured.credential().required() || asked.isEmpty()) {
            return Optional.empty();
        }
        JsonNode credential = manifest.path("credential");
        Set<String> accepted = new java.util.TreeSet<>();
        credential.path("acceptedTypes").forEach(type -> accepted.add(type.asString()));
        if (credential.path("required").asBoolean(false) && accepted.containsAll(asked)) {
            return Optional.empty();
        }
        return Optional.of(new Rejection(CREDENTIAL_TYPE_MISMATCH, "the gateway allows " + String.join(", ", asked) + " for "
                + configured.system() + ", the manifest accepts " + (accepted.isEmpty() ? "none" : String.join(", ", accepted))));
    }

    /** The credential object of a manifest as it enters every hash of its tools; an absent object is JSON null. */
    public String credentialJson(JsonNode manifest) {
        return manifest.has("credential") ? json.writeValueAsString(manifest.get("credential")) : "null";
    }
}
