package pl.aiwcorpo.mcp.gateway.registry;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import pl.aiwcorpo.mcp.gateway.link.HeaderNames;
import pl.aiwcorpo.mcp.manifest.PatternGrammar;
import tools.jackson.databind.JsonNode;

/**
 * The rules of the registration of a foreign server that need no network and no database: what the schema of {@code ForeignAuth} cannot say,
 * the credential derived from the mode of authentication, the fields that never change, the patterns of template variables and the length of
 * the address under the connector.
 */
public final class ForeignRules {

    /** The id of the longest server: {@code mcp-} and 31 characters of the system. */
    private static final int LONGEST_SERVER_ID = "mcp-".length() + 31;
    private static final int MAX_INTERNAL_URL = 255;
    private static final Pattern TEMPLATE_CHARACTERS = Pattern.compile("^[ -~]{1,256}$");
    private static final List<String> TRAVERSAL_PROBES = List.of(".", "..", "./a", "../a", "a/.", "a/..", "a/./b", "a/../b", "/a", "a/", "a//b", "a\\b",
            "a%2Fb", "%2e%2e", "ab/../cd", "x/../y", "0/../9");

    /** Fields of a change that never change after the add; a body that holds one of them is not accepted. */
    public static final Set<String> IMMUTABLE_FIELDS = Set.of("system", "foreignUrl", "allowPlainHttp");

    private ForeignRules() {
    }

    /**
     * A template has exactly one {@code {credential}}, at most one {@code {scheme}} and no other brace; its characters are visible ASCII and
     * spaces, 1 to 256 of them.
     */
    public static boolean templateValid(String template) {
        if (template == null || !TEMPLATE_CHARACTERS.matcher(template).matches()) {
            return false;
        }
        int credential = count(template, "{credential}");
        int scheme = count(template, "{scheme}");
        String rest = template.replace("{credential}", "").replace("{scheme}", "");
        return credential == 1 && scheme <= 1 && !rest.contains("{") && !rest.contains("}");
    }

    private static int count(String text, String part) {
        int found = 0;
        for (int at = text.indexOf(part); at >= 0; at = text.indexOf(part, at + part.length())) {
            found++;
        }
        return found;
    }

    /**
     * The reasons of {@code 422 server_rejected} that the schema of {@code ForeignAuth} cannot express, or empty: the mode none takes no header and
     * needs the acknowledgement; the other modes need a header whose name the shared rule allows and whose template is valid.
     */
    public static Optional<String> authViolation(JsonNode auth) {
        if ("none".equals(auth.path("mode").asString())) {
            if (auth.has("header")) {
                return Optional.of("header_not_applicable");
            }
            return auth.path("noneAcknowledged").asBoolean(false) ? Optional.empty() : Optional.of("none_not_acknowledged");
        }
        if (!auth.has("header")) {
            return Optional.of("header_required");
        }
        JsonNode header = auth.get("header");
        if (!HeaderNames.allowed(header.path("name").asString(""), HeaderNames.Use.FOREIGN_AUTH)) {
            return Optional.of("header_name_not_allowed");
        }
        return templateValid(header.path("template").asString(null)) ? Optional.empty() : Optional.of("header_template_invalid");
    }

    /** The credential of the registry derived from the mode: no type for the mode none, which takes no credential. */
    public static ServerConfig.Credential deriveCredential(String mode) {
        return "none".equals(mode) ? new ServerConfig.Credential(false, List.of(), null)
                : new ServerConfig.Credential(true, List.of(mode), mode);
    }

    /**
     * {@code updateServer} of a foreign server takes {@code enabled} and nothing else: its credential follows the mode of authentication and the
     * connection options belong to the connector. {@code foreign_server_managed} or empty.
     */
    public static Optional<String> updateServerRefusal(boolean foreign, JsonNode body) {
        boolean onlyEnabled = body.propertyNames().stream().allMatch("enabled"::equals);
        return foreign && !onlyEnabled ? Optional.of("foreign_server_managed") : Optional.empty();
    }

    /** Turning {@code noneAgentsAllowed} on needs a fresh MFA whatever else a change holds, and has an audit event of its own; turning it off needs none. */
    public static boolean noneAgentsAllowedTurnedOn(boolean before, boolean after) {
        return !before && after;
    }

    /** What the gateway does with the address of the connector at start: it does not start when the longest address under it overflows the column. */
    public record Startup(boolean start, int length) {
    }

    public static Startup startup(String connectorUrl) {
        int longest = connectorUrl.length() + "/s/".length() + LONGEST_SERVER_ID + "/mcp".length();
        return new Startup(longest <= MAX_INTERNAL_URL, longest);
    }

    /**
     * An early refusal of an override of the pattern of a template variable and of a template with a variable in the authority; the check of the
     * value at run time stays the guarantee. {@code templates} is the list of templates the foreign server lists ({@code name}, {@code uriTemplate}),
     * {@code overrides} maps a template to a variable to its pattern. {@code variable_pattern_refused} or empty.
     */
    public static Optional<String> variableOverrideViolation(JsonNode templates, JsonNode overrides) {
        for (var entry : overrides.properties()) {
            for (JsonNode template : templates) {
                if (template.path("name").asString("").equals(entry.getKey()) && authorityHasVariable(template.path("uriTemplate").asString(""))) {
                    return Optional.of("variable_pattern_refused");
                }
            }
            for (var variable : entry.getValue().properties()) {
                String pattern = variable.getValue().path("pattern").asString("");
                if (!anchored(pattern) || PatternGrammar.violation(pattern) != null || traversalMatches(pattern)) {
                    return Optional.of("variable_pattern_refused");
                }
            }
        }
        return Optional.empty();
    }

    private static boolean traversalMatches(String pattern) {
        Pattern compiled;
        try {
            compiled = Pattern.compile(pattern);
        } catch (java.util.regex.PatternSyntaxException e) {
            return true;
        }
        return TRAVERSAL_PROBES.stream().anyMatch(probe -> compiled.matcher(probe).find());
    }

    /** A variable of a template must not stand in the authority part, between {@code ://} and the next {@code /}, {@code ?} or {@code #}. */
    public static boolean authorityHasVariable(String template) {
        int at = template.indexOf("://");
        if (at < 0) {
            return false;
        }
        String rest = template.substring(at + 3);
        int end = -1;
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                end = i;
                break;
            }
        }
        return (end < 0 ? rest : rest.substring(0, end)).contains("{");
    }

    /** One alternative from {@code ^} to {@code $}: a top-level {@code |} would let a part of the pattern match unanchored. */
    public static boolean anchored(String pattern) {
        if (pattern == null || !pattern.startsWith("^") || !pattern.endsWith("$")) {
            return false;
        }
        int backslashes = 0;
        for (int i = pattern.length() - 2; i >= 0 && pattern.charAt(i) == '\\'; i--) {
            backslashes++;
        }
        if (backslashes % 2 == 1) {
            return false;
        }
        int depth = 0;
        boolean inClass = false;
        for (int i = 0; i < pattern.length(); i++) {
            char c = pattern.charAt(i);
            if (c == '\\') {
                i++;
            } else if (inClass) {
                inClass = c != ']';
            } else if (c == '[') {
                inClass = true;
            } else if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
            } else if (c == '|' && depth == 0) {
                return false;
            }
        }
        return true;
    }
}
