package pl.aiwcorpo.mcp.gateway.link;

import java.net.URI;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Where the well-known documents of a server are. With {@code origin} they are at the origin of the {@code internalUrl}. With {@code path}
 * they are next to the MCP endpoint, at the base B of the path P of the address (P without its last segment): {@code /jira/mcp} gives
 * {@code /jira}. P needs two segments or more, no dot segment, no trailing slash, no percent encoding, no query and no fragment. A path of one
 * segment is a refusal and not a silent return to the origin: at the origin lies the manifest of a server exposed at the root, or none, and a
 * server would be registered under a {@code serverId} from the manifest of another one.
 */
public final class WellKnown {

    public static final String MANIFEST = "mcp-manifest";
    public static final String POLICY_DATA = "mcp-policy-data";
    public static final String CONNECTOR_CONFIG = "mcp-connector-config";

    private static final Pattern PATH = Pattern.compile("^(/[A-Za-z0-9._~-]+){2,}$");
    private static final Pattern AUTHORITY_AND_PATH = Pattern.compile("^https?://[^/?#]*([^?#]*)", Pattern.CASE_INSENSITIVE);

    private WellKnown() {
    }

    /** Whether the address can be used with {@code wellKnownLocation: path}; the rule reads the text, which a parser would normalise. */
    public static boolean pathUsable(String internalUrl) {
        Matcher parts = AUTHORITY_AND_PATH.matcher(internalUrl);
        if (!parts.find() || internalUrl.indexOf('?') >= 0 || internalUrl.indexOf('#') >= 0) {
            return false;
        }
        String path = parts.group(1);
        return PATH.matcher(path).matches() && java.util.Arrays.stream(path.split("/")).noneMatch(segment -> segment.equals(".") || segment.equals(".."));
    }

    /** The address of the document {@code name}; the address was checked when the server was added. */
    public static URI of(URI internalUrl, ConnectionOptions options, String name) {
        if (!options.wellKnownUnderPath()) {
            return internalUrl.resolve("/.well-known/" + name);
        }
        String path = internalUrl.getRawPath();
        return internalUrl.resolve(path.substring(0, path.lastIndexOf('/')) + "/.well-known/" + name);
    }
}
