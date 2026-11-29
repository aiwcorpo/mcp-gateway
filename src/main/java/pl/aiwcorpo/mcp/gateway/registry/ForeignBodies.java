package pl.aiwcorpo.mcp.gateway.registry;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SpecificationVersion;

import pl.aiwcorpo.mcp.gateway.net.ServerUrl;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The shape of the bodies of createForeignServer and updateForeignServer, as the schemas of the contracts say it: closed objects, the groups of
 * {@code connector-config.schema.json}, the address without user info, query and fragment. What the shape allows and a rule refuses (a header
 * name that is reserved, a template with two credentials) is a {@code 422} and not decided here. {@code null} from a method means {@code 400}.
 */
final class ForeignBodies {

    private static final Set<String> ADD_FIELDS = Set.of("system", "foreignUrl", "allowPlainHttp", "auth", "discovery", "tools", "resources",
            "resourceTemplates", "prompts", "schemaLimits", "limits", "adoptServer");
    private static final Set<String> PATCH_FIELDS = Set.of("enabled", "auth", "discovery", "tools", "resources", "resourceTemplates", "prompts",
            "schemaLimits", "limits");
    private static final Pattern SYSTEM = Pattern.compile("^[a-z][a-z0-9]{1,30}$");
    private static final Pattern REFERENCE = Pattern.compile("^[a-z][a-z0-9-]{0,62}$");
    private static final String GROUPS = "classpath:mcp-contracts/schemas/connector-config.schema.json#/$defs/";
    private static final SchemaRegistry REGISTRY = SchemaRegistry.withDefaultDialect(SpecificationVersion.DRAFT_2020_12);
    private static final Schema AUTH = group("ForeignAuth");
    private static final java.util.Map<String, Schema> SELECTIONS = java.util.Map.of("tools", group("ForeignToolsSelection"),
            "resources", group("ForeignResourcesSelection"), "resourceTemplates", group("ForeignResourceTemplatesSelection"),
            "prompts", group("ForeignPromptsSelection"), "schemaLimits", group("ForeignSchemaLimits"), "limits", group("ForeignLimits"));

    /** The groups of settings that always have a value in the stored document, empty when the administrator gave none. */
    static final List<String> SELECTION_FIELDS = List.of("tools", "resources", "resourceTemplates", "prompts", "schemaLimits", "limits");

    private ForeignBodies() {
    }

    private static Schema group(String name) {
        return REGISTRY.getSchema(SchemaLocation.of(GROUPS + name));
    }

    /** A valid add request: the stored settings are in the result, {@code system}, {@code adoptServer} and the rest are read from the body. */
    static Optional<ObjectNode> addSettings(JsonNode body, JsonMapper json) {
        if (body == null || !body.isObject() || !body.propertyNames().stream().allMatch(ADD_FIELDS::contains)
                || !body.path("system").isString() || !SYSTEM.matcher(body.get("system").asString()).matches()
                || !body.path("foreignUrl").isString() || body.get("foreignUrl").asString().length() > 255
                || ServerUrl.parse(body.get("foreignUrl").asString()).map(url -> url.uri().getRawQuery() != null).orElse(true)
                || (body.has("allowPlainHttp") && !body.get("allowPlainHttp").isBoolean())
                || (body.has("adoptServer") && !body.get("adoptServer").isBoolean())
                || !body.has("auth")) {
            return Optional.empty();
        }
        ObjectNode settings = json.createObjectNode();
        // The normal form is what the address check judged; the raw text could denote another address to the connector's client.
        settings.put("foreignUrl", ServerUrl.parse(body.get("foreignUrl").asString()).orElseThrow().uri().toString());
        settings.put("allowPlainHttp", body.path("allowPlainHttp").asBoolean(false));
        return fill(settings, body, json);
    }

    /** The fields of a patch that the administrator sent, checked; {@code enabled} is not a setting and is not in the result. */
    static Optional<ObjectNode> patchSettings(JsonNode body, ObjectNode current, JsonMapper json) {
        if (body == null || !body.isObject() || body.isEmpty() || !body.propertyNames().stream().allMatch(PATCH_FIELDS::contains)
                || (body.has("enabled") && !body.get("enabled").isBoolean())) {
            return Optional.empty();
        }
        return fill(current.deepCopy(), body, json);
    }

    private static Optional<ObjectNode> fill(ObjectNode settings, JsonNode body, JsonMapper json) {
        if (body.has("auth")) {
            if (!valid(AUTH, body.get("auth"))) {
                return Optional.empty();
            }
            settings.set("auth", body.get("auth").deepCopy());
        }
        if (body.has("discovery")) {
            JsonNode discovery = body.get("discovery");
            if (discovery.isNull()) {
                settings.remove("discovery");
            } else if (discovery.isObject() && discovery.size() == 2 && discovery.path("headerName").isString()
                    && discovery.get("headerName").asString().matches("^[A-Za-z][A-Za-z0-9-]{0,63}$") && discovery.path("credentialRef").isString()
                    && REFERENCE.matcher(discovery.get("credentialRef").asString()).matches()) {
                settings.set("discovery", discovery.deepCopy());
            } else {
                return Optional.empty();
            }
        }
        for (String field : SELECTION_FIELDS) {
            if (body.has(field)) {
                if (!valid(SELECTIONS.get(field), body.get(field))) {
                    return Optional.empty();
                }
                settings.set(field, body.get(field).deepCopy());
            } else if (!settings.has(field)) {
                settings.set(field, json.createObjectNode());
            }
        }
        return Optional.of(settings);
    }

    private static boolean valid(Schema schema, JsonNode value) {
        return value != null && value.isObject() && schema.validate(value).isEmpty();
    }
}
