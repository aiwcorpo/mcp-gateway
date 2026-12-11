package pl.aiwcorpo.mcp.gateway.link;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The files of the operator in {@code MCP_BOUND_SECRETS_DIR}: a secret together with the address it may go to, named
 * {@code <credentialRef>.json}. An administrator only names the file; where the secret is sent is never chosen through the API. The file is
 * read again at every use, so a rotation needs no restart. The directory holds these files only, it is not a settings directory.
 */
public final class BoundSecrets {

    public static final Pattern REFERENCE = Pattern.compile("^[a-z][a-z0-9-]{0,62}$");

    private static final long MAX_FILE_BYTES = 16 * 1024;
    private static final Set<String> INTERMEDIARY_FIELDS = Set.of("kind", "tokenUrl", "clientId", "clientSecret", "origins", "scope", "audience",
            "resource");
    private static final Pattern TOKEN_URL = Pattern.compile("^https://[^@?#\\s]+$");
    private static final Pattern CLIENT_ID = Pattern.compile("^[!-~]{1,255}$");
    private static final Pattern CLIENT_SECRET = Pattern.compile("^[!-~]{1,1024}$");
    private static final Pattern ORIGIN = Pattern.compile("^https://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?$");
    private static final Set<String> DISCOVERY_FIELDS = Set.of("kind", "foreignUrl", "headerName", "headerValue");
    private static final Pattern DISCOVERY_URL = Pattern.compile("^https?://.{0,248}$");
    private static final Pattern HEADER_VALUE = Pattern.compile("^[ -~]{1,1024}$");
    private static final Pattern RESOURCE = Pattern.compile("^https://[^#\\s]+$");

    /** Client credentials of an intermediary and the origins of {@code internalUrl} its token may be sent to. */
    public record IntermediarySecret(String tokenUrl, String clientId, String clientSecret, List<String> origins, String scope, String audience,
                                     String resource) {
        public IntermediarySecret {
            origins = List.copyOf(origins);
        }

        @Override
        public String toString() {
            return "IntermediarySecret[tokenUrl=" + tokenUrl + ", clientId=" + clientId + "]";
        }

        boolean bound(URI internalUrl) {
            String origin = originOf(internalUrl);
            return origins.stream().map(BoundSecrets::originOfText).anyMatch(origin::equals);
        }
    }

    /** What reading a file gave: the secret, or the reason of the refusal ({@code intermediary_secret_missing} and {@code ..._invalid}). */
    public record Read(IntermediarySecret secret, String reason) {
        public boolean found() {
            return secret != null;
        }
    }

    /** The header a foreign server needs for its lists, bound to the address it is sent to. */
    public record DiscoverySecret(String foreignUrl, String headerName, String headerValue) {
        @Override
        public String toString() {
            return "DiscoverySecret[foreignUrl=" + foreignUrl + ", headerName=" + headerName + "]";
        }
    }

    private final Path directory;
    private final JsonMapper json;

    /** @param directory the directory of the operator, or null when none is configured (every reference is then a missing file) */
    public BoundSecrets(Path directory, JsonMapper json) {
        this.directory = directory;
        this.json = json;
    }

    public static BoundSecrets unconfigured(JsonMapper json) {
        return new BoundSecrets(null, json);
    }

    /** Reads {@code <ref>.json} as the secret of an intermediary; a file of another kind is never used for it. */
    public Read intermediary(String ref) {
        if (directory == null || ref == null || !REFERENCE.matcher(ref).matches()) {
            return new Read(null, "intermediary_secret_missing");
        }
        Path file = directory.resolve(ref + ".json");
        try {
            if (Files.size(file) > MAX_FILE_BYTES) {
                return new Read(null, "intermediary_secret_invalid");
            }
            return parse(json.readTree(Files.readString(file, StandardCharsets.UTF_8)));
        } catch (NoSuchFileException e) {
            return new Read(null, "intermediary_secret_missing");
        } catch (IOException | JacksonException e) {
            return new Read(null, Files.isReadable(file) ? "intermediary_secret_invalid" : "intermediary_secret_missing");
        }
    }

    /**
     * The refusal of a request that names a discovery file: the file is missing, it is not valid (also a file of another kind), or it belongs to
     * another address or header name. The value is compared by address byte for byte and by name without regard to case; empty when it fits.
     */
    public Optional<String> discoveryRefusal(String ref, String foreignUrl, String headerName) {
        Path file = directory == null || ref == null || !REFERENCE.matcher(ref).matches() ? null : directory.resolve(ref + ".json");
        if (file == null) {
            return Optional.of("discovery_secret_missing");
        }
        JsonNode node;
        try {
            if (Files.size(file) > MAX_FILE_BYTES) {
                return Optional.of("discovery_secret_invalid");
            }
            node = json.readTree(Files.readString(file, StandardCharsets.UTF_8));
        } catch (NoSuchFileException e) {
            return Optional.of("discovery_secret_missing");
        } catch (IOException | JacksonException e) {
            return Optional.of(Files.isReadable(file) ? "discovery_secret_invalid" : "discovery_secret_missing");
        }
        DiscoverySecret secret = discovery(node);
        if (secret == null) {
            return Optional.of("discovery_secret_invalid");
        }
        boolean bound = secret.foreignUrl().equals(foreignUrl) && secret.headerName().equalsIgnoreCase(headerName);
        return bound ? Optional.empty() : Optional.of("discovery_secret_unbound");
    }

    /** The discovery secret a file holds, read again at each use; null when it is missing or not valid. Callers show only the name, never the value. */
    public DiscoverySecret discovery(String ref) {
        if (directory == null || ref == null || !REFERENCE.matcher(ref).matches()) {
            return null;
        }
        Path file = directory.resolve(ref + ".json");
        try {
            return Files.size(file) > MAX_FILE_BYTES ? null : discovery(json.readTree(Files.readString(file, StandardCharsets.UTF_8)));
        } catch (IOException | JacksonException e) {
            return null;
        }
    }

    private static DiscoverySecret discovery(JsonNode node) {
        if (!node.isObject() || !"discovery".equals(node.path("kind").asString(null))
                || !node.propertyNames().stream().allMatch(DISCOVERY_FIELDS::contains)) {
            return null;
        }
        String foreignUrl = text(node, "foreignUrl", DISCOVERY_URL, 255);
        String headerName = node.path("headerName").asString(null);
        String headerValue = text(node, "headerValue", HEADER_VALUE, 1024);
        if (foreignUrl == null || headerValue == null || headerName == null || !HeaderNames.allowed(headerName, HeaderNames.Use.DISCOVERY)) {
            return null;
        }
        return new DiscoverySecret(foreignUrl, headerName, headerValue);
    }

    private static Read parse(JsonNode node) {
        Read invalid = new Read(null, "intermediary_secret_invalid");
        if (!node.isObject() || !"intermediary".equals(node.path("kind").asString(null))
                || !node.propertyNames().stream().allMatch(INTERMEDIARY_FIELDS::contains)) {
            return invalid;
        }
        String tokenUrl = text(node, "tokenUrl", TOKEN_URL, 255);
        if (tokenUrl != null && !usableHttps(tokenUrl, false)) {
            return invalid;
        }
        String clientId = text(node, "clientId", CLIENT_ID, 255);
        String clientSecret = text(node, "clientSecret", CLIENT_SECRET, 1024);
        if (tokenUrl == null || clientId == null || clientSecret == null || !node.path("origins").isArray()) {
            return invalid;
        }
        JsonNode origins = node.get("origins");
        if (origins.isEmpty() || origins.size() > 32) {
            return invalid;
        }
        List<String> listed = new ArrayList<>();
        for (JsonNode origin : origins) {
            if (!origin.isString() || origin.asString().length() > 255 || !ORIGIN.matcher(origin.asString()).matches()
                    || !usableHttps(origin.asString(), true) || listed.contains(origin.asString())) {
                return invalid;
            }
            listed.add(origin.asString());
        }
        String scope = optional(node, "scope", null, 1024);
        String audience = optional(node, "audience", null, 255);
        String resource = optional(node, "resource", RESOURCE, 255);
        if ((node.has("scope") && scope == null) || (node.has("audience") && audience == null) || (node.has("resource") && resource == null)
                || (resource != null && !usableHttps(resource, true))) {
            return invalid;
        }
        return new Read(new IntermediarySecret(tokenUrl, clientId, clientSecret, listed, scope, audience, resource), null);
    }

    /**
     * Whether the text is an address the HTTP client can use: it parses as a URI, the scheme is {@code https}, the host is set (an underscore
     * in a host name parses, but leaves no host), there is no user info or fragment, and the port is 1 to 65535. A query is refused unless
     * {@code allowQuery}.
     */
    static boolean usableHttps(String text, boolean allowQuery) {
        try {
            URI uri = new URI(text);
            int port = uri.getPort();
            return "https".equalsIgnoreCase(uri.getScheme()) && uri.getHost() != null && uri.getRawUserInfo() == null
                    && uri.getRawFragment() == null && (allowQuery || uri.getRawQuery() == null) && (port == -1 || (port >= 1 && port <= 65535));
        } catch (URISyntaxException e) {
            return false;
        }
    }

    private static String text(JsonNode node, String name, Pattern shape, int max) {
        JsonNode value = node.get(name);
        if (value == null || !value.isString() || value.asString().length() > max || !shape.matcher(value.asString()).matches()) {
            return null;
        }
        return value.asString();
    }

    private static String optional(JsonNode node, String name, Pattern shape, int max) {
        JsonNode value = node.get(name);
        if (value == null || !value.isString() || value.asString().length() > max || (shape != null && !shape.matcher(value.asString()).matches())) {
            return null;
        }
        return value.asString();
    }

    /**
     * The refusals of adding or changing a server that uses an intermediary, in the order of the contract: the file is missing, the file is not
     * valid, the leg is plain http, the origin of the address is not listed, the JWT is in {@code Authorization} (the token of the intermediary
     * needs that header). Empty when the option may be set.
     */
    public Optional<String> refusal(String ref, URI internalUrl, boolean allowPlainHttp, String jwtHeader) {
        Read read = intermediary(ref);
        if (!read.found()) {
            return Optional.of(read.reason());
        }
        if (allowPlainHttp) {
            return Optional.of("intermediary_requires_tls");
        }
        if (!read.secret().bound(internalUrl)) {
            return Optional.of("intermediary_secret_unbound");
        }
        if (ConnectionOptions.AUTHORIZATION.equalsIgnoreCase(jwtHeader == null ? ConnectionOptions.AUTHORIZATION : jwtHeader)) {
            return Optional.of("jwt_header_conflict");
        }
        return Optional.empty();
    }

    /** {@code https://host[:port]} in the normal form: the host in lower case and no default port. */
    static String originOf(URI url) {
        int port = url.getPort();
        return url.getScheme().toLowerCase(Locale.ROOT) + "://" + url.getHost().toLowerCase(Locale.ROOT)
                + (port == -1 || ("https".equalsIgnoreCase(url.getScheme()) && port == 443) ? "" : ":" + port);
    }

    static String originOfText(String origin) {
        return originOf(URI.create(origin));
    }
}
