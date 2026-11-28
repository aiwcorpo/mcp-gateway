package pl.aiwcorpo.mcp.gateway.link;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The names of headers that an administrator or the configuration of a foreign server picks, with one list of reserved names. The JDK HTTP
 * client refuses some of them with an exception, an intermediary removes the hop-by-hop ones and logs others, and a JWT in an access log
 * would be a leak.
 */
public final class HeaderNames {

    /** What the name is for: the header of the internal JWT, the header a foreign server is called with, or the one for its lists. */
    public enum Use { JWT_HEADER, FOREIGN_AUTH, DISCOVERY }

    private static final Set<String> RESERVED = Set.of("host", "content-type", "content-length", "content-encoding", "transfer-encoding",
            "connection", "upgrade", "expect", "te", "trailer", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate",
            "cookie", "set-cookie", "accept", "accept-encoding", "cache-control", "pragma", "user-agent", "referer", "origin", "via",
            "forwarded", "mcp-session-id", "mcp-protocol-version", "mcp-name", "last-event-id", "x-request-id", "x-real-ip", "true-client-ip",
            "x-rewrite-url", "x-http-method-override");
    private static final List<String> RESERVED_PREFIXES = List.of("x-mcp-", "x-forwarded-", "x-original-");
    private static final Set<String> FOREIGN_EXTRA = Set.of("api-key", "private-token");
    private static final Pattern SYNTAX = Pattern.compile("^[A-Za-z][A-Za-z0-9-]{0,63}$");
    private static final Pattern X_NAME = Pattern.compile("^x-[a-z0-9-]{1,62}$");

    private HeaderNames() {
    }

    public static boolean reserved(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return RESERVED.contains(lower) || RESERVED_PREFIXES.stream().anyMatch(lower::startsWith);
    }

    public static boolean allowed(String name, Use use) {
        if (!SYNTAX.matcher(name).matches()) {
            return false;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.equals("authorization")) {
            return true;
        }
        if (reserved(name)) {
            return false;
        }
        if (X_NAME.matcher(lower).matches()) {
            return true;
        }
        return use != Use.JWT_HEADER && FOREIGN_EXTRA.contains(lower);
    }

    /** The reason of {@code 422 server_rejected} for a name that is not allowed. */
    public static String reason(Use use) {
        return use == Use.JWT_HEADER ? "jwt_header_not_allowed" : "header_name_not_allowed";
    }
}
