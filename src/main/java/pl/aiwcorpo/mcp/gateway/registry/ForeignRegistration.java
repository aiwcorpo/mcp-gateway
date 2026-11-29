package pl.aiwcorpo.mcp.gateway.registry;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

import pl.aiwcorpo.mcp.gateway.link.BoundSecrets;
import pl.aiwcorpo.mcp.gateway.link.ConnectorEndpoint;
import pl.aiwcorpo.mcp.gateway.link.HeaderNames;
import pl.aiwcorpo.mcp.gateway.net.AddressPolicy;
import pl.aiwcorpo.mcp.gateway.net.ServerUrl;
import pl.aiwcorpo.mcp.manifest.ReservedSystemIds;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * createForeignServer up to the manifest, in the order of the contract: the connector is configured, the address rule (with the addresses of the
 * gateway and of the connector refused as well), plain http, the system, the mode of authentication against the broker, the files of the operator,
 * then the row is stored, the configuration pushed to the connector and the manifest pulled from it. Every refusal after the row was stored removes
 * the row and sends {@code DELETE} of the configuration, so nothing stays after a {@code 422}. Everything outside the decisions (the database, the
 * connector, the broker, the clock) is behind the interfaces of this class.
 */
public final class ForeignRegistration {

    /** The connector: the push and the removal of a configuration, and the manifest it built. */
    public interface Gate {
        Pushed push(ServerConfig row);

        Pulled pull(String serverId);

        void delete(ServerConfig row);
    }

    /** The answer to a push: {@code accepted} carries the body of the {@code 200}, {@code rejected} the reason of the {@code 400}. */
    public record Pushed(Kind kind, JsonNode ack, String reason) {
        public enum Kind { ACCEPTED, REJECTED, UNREACHABLE }

        public static Pushed accepted(JsonNode ack) {
            return new Pushed(Kind.ACCEPTED, ack, null);
        }

        public static Pushed rejected(String reason) {
            return new Pushed(Kind.REJECTED, null, reason);
        }

        public static Pushed unreachable() {
            return new Pushed(Kind.UNREACHABLE, null, null);
        }
    }

    /** The answer to a pull of the manifest: ready, {@code 503 catalog_pending}, or anything else. */
    public record Pulled(Kind kind, JsonNode manifest, int status, JsonNode error) {
        public enum Kind { READY, PENDING, FAILED }

        public static Pulled ready(JsonNode manifest) {
            return new Pulled(Kind.READY, manifest, 200, null);
        }

        public static Pulled pending() {
            return new Pulled(Kind.PENDING, null, 503, null);
        }

        public static Pulled failed(int status, JsonNode error) {
            return new Pulled(Kind.FAILED, null, status, error);
        }
    }

    /** The rows of the registry that the flow touches. */
    public interface Rows {
        boolean exists(String serverId);

        /** False when a server with this id appeared meanwhile. */
        boolean insert(ServerConfig row);

        void saveObservation(ServerConfig row);

        void remove(String serverId);

        /** An adapter server becomes a foreign one in place; false when it is no longer an adapter server of kind server. */
        boolean adopt(ServerConfig adopted);

        /** The row as it was before an adoption that did not end. */
        void restore(ServerConfig original);
    }

    /** The credential types the broker supports for a system, or null when it does not know the system. */
    public interface BrokerTypes {
        Set<String> supportedTypes(String system);
    }

    /** What the checks of a manifest say: the cause, or empty when the manifest is acceptable. */
    public interface ManifestCheck {
        Optional<Refusal> check(JsonNode manifest, ServerConfig row);
    }

    public record Refusal(String message, String manifestReason) {
    }

    /** One second of waiting for the catalog of the connector. */
    public interface Pause {
        void second();
    }

    /**
     * What the add ended with. {@code connectorCalls} are the requests to the connector in order, {@code rowStored} whether a row stays,
     * {@code config} the server on {@code 201} and {@code manifest} the document to register.
     */
    public record Result(int status, String error, String reason, String manifestReason, String connectorReason, String message,
                         List<String> connectorCalls, boolean rowStored, ServerConfig config, JsonNode manifest) {
    }

    private final ConnectorEndpoint endpoint;
    private final AddressPolicy addresses;
    private final Supplier<List<String>> ownAddresses;
    private final String trustDigest;
    private final Rows rows;
    private final BrokerTypes broker;
    private final BoundSecrets secrets;
    private final Gate gate;
    private final ManifestCheck manifestCheck;
    private final Pause pause;
    private final Clock clock;

    public ForeignRegistration(ConnectorEndpoint endpoint, AddressPolicy addresses, Supplier<List<String>> ownAddresses, String trustDigest, Rows rows,
                               BrokerTypes broker, BoundSecrets secrets, Gate gate, ManifestCheck manifestCheck, Pause pause, Clock clock) {
        this.endpoint = endpoint;
        this.addresses = addresses;
        this.ownAddresses = ownAddresses;
        this.trustDigest = trustDigest;
        this.rows = rows;
        this.broker = broker;
        this.secrets = secrets;
        this.gate = gate;
        this.manifestCheck = manifestCheck;
        this.pause = pause;
        this.clock = clock;
    }

    private static Result refused(String reason) {
        return new Result(422, "server_rejected", reason, null, null, null, List.of(), false, null, null);
    }

    /**
     * @param system   the system of the request
     * @param settings the checked settings of the request (see {@link ForeignBodies})
     */
    public Result add(String system, ObjectNode settings) {
        return register(system, settings, null);
    }

    /**
     * Takes over the server {@code mcp-<system>} that was registered by its address with {@code source: adapter}: the same checks, then the row
     * changes in place (a new registration, the address under the connector, nothing approved on the leg to the foreign server) and its entries
     * stay. A refusal after that restores the row as it was. {@code original} is the row as it is now, null when there is none.
     */
    public Result adopt(String system, ObjectNode settings, ServerConfig original) {
        if (original == null || !original.adapter() || original.isForeign()) {
            return refused("adopt_not_applicable");
        }
        return register(system, settings, original);
    }

    private Result register(String system, ObjectNode settings, ServerConfig original) {
        if (!endpoint.configured()) {
            return refused("connector_not_configured");
        }
        String foreignUrl = settings.path("foreignUrl").asString();
        ServerUrl url = ServerUrl.parse(foreignUrl).orElseThrow();
        List<String> own = ownAddresses.get();
        if (addresses.plusRefused(own).check(url.host()).isPresent()) {
            return refused("address_refused");
        }
        boolean plain = !url.https();
        if (plain && !settings.path("allowPlainHttp").asBoolean(false)) {
            return refused("plain_http_not_allowed");
        }
        String serverId = "mcp-" + system;
        if (ReservedSystemIds.isReserved(system)) {
            return refused("system_reserved");
        }
        if (original == null && rows.exists(serverId)) {
            return new Result(409, "server_exists", null, null, null, null, List.of(), false, null, null);
        }
        JsonNode auth = settings.path("auth");
        Optional<String> violation = ForeignRules.authViolation(auth);
        if (violation.isPresent()) {
            return refused(violation.get());
        }
        String mode = auth.path("mode").asString();
        if (!"none".equals(mode)) {
            Set<String> supported = broker.supportedTypes(system);
            if (supported == null || !supported.contains(mode)) {
                return refused("credential_mode_not_configured");
            }
        }
        JsonNode discovery = settings.path("discovery");
        if (discovery.isObject()) {
            String name = discovery.path("headerName").asString();
            if (!HeaderNames.allowed(name, HeaderNames.Use.DISCOVERY)) {
                return refused("header_name_not_allowed");
            }
            Optional<String> unusable = secrets.discoveryRefusal(discovery.path("credentialRef").asString(), foreignUrl, name);
            if (unusable.isPresent()) {
                return refused(unusable.get());
            }
        }
        Instant now = clock.instant();
        ForeignServer foreign = new ForeignServer(settings, UUID.randomUUID().toString(),
                ForeignServer.nextRevision(0, now.toEpochMilli()), null, null);
        ServerConfig row = new ServerConfig(serverId, system, endpoint.internalUrl(serverId), ForeignRules.deriveCredential(mode),
                original == null || original.enabled(), true, endpoint.allowPlainHttp(), ServerConfig.PENDING_APPROVAL, now, null, null, null,
                ForeignConnector.OPTIONS, foreign);
        if (original == null ? !rows.insert(row) : !rows.adopt(row)) {
            return original == null ? new Result(409, "server_exists", null, null, null, null, List.of(), false, null, null)
                    : refused("adopt_not_applicable");
        }
        try {
            return afterStore(system, original, row, plain, now);
        } catch (RuntimeException e) {
            try {
                undone(row, original, List.of("POST config"), "connector_unreachable", null, null);
            } catch (RuntimeException suppressed) {
                e.addSuppressed(suppressed);
            }
            throw e;
        }
    }

    /** Everything after the row was stored: any exception here is undone by the caller, so no row or configuration stays behind. */
    private Result afterStore(String system, ServerConfig original, ServerConfig row, boolean plain, Instant now) {
        String serverId = row.serverId();
        List<String> calls = new ArrayList<>(List.of("POST config"));
        Pushed pushed = gate.push(row);
        if (pushed.kind() == Pushed.Kind.REJECTED) {
            return undone(row, original, calls, "config_rejected", null, pushed.reason());
        }
        if (pushed.kind() == Pushed.Kind.UNREACHABLE) {
            return undone(row, original, calls, "connector_unreachable", null, null);
        }
        JsonNode seen = pushed.ack().path("foreign");
        String observed = seen.path("status").asString("unreachable");
        if (!"ok".equals(observed)) {
            return undone(row, original, calls, switch (observed) {
                case "tls_handshake_failed" -> "foreign_tls_handshake_failed";
                case "address_refused" -> "foreign_address_refused";
                default -> "foreign_unreachable";
            }, null, null);
        }
        if (!trustDigest.equals(pushed.ack().path("trustDigest").asString(null))) {
            return undone(row, original, calls, "connector_policy_mismatch", null, null);
        }
        ServerConfig.PendingConnection pending = pending(seen.path("certificate"), plain, now);
        ServerConfig observedRow = row.withState(ServerConfig.PENDING_APPROVAL, now, null, null, pending);
        rows.saveObservation(observedRow);
        Pulled pulled = null;
        long attempts = endpoint.catalogWait().toSeconds() + 1;
        for (long attempt = 0; attempt < attempts; attempt++) {
            if (attempt > 0) {
                pause.second();
            }
            calls.add("GET manifest");
            pulled = gate.pull(serverId);
            if (pulled.kind() != Pulled.Kind.PENDING) {
                break;
            }
        }
        if (pulled.kind() == Pulled.Kind.PENDING) {
            return undone(row, original, calls, "foreign_catalog_pending", null, null);
        }
        if (pulled.kind() == Pulled.Kind.FAILED) {
            return undone(row, original, calls, "manifest_unreachable", null, null);
        }
        JsonNode manifest = pulled.manifest();
        if (!"adapter".equals(manifest.path("source").asString(null)) || !system.equals(manifest.path("system").asString(null))) {
            return undone(row, original, calls, "manifest_invalid", ManifestValidator.FOREIGN_MANIFEST_MISMATCH, null);
        }
        Optional<Refusal> rejected = manifestCheck.check(manifest, observedRow);
        if (rejected.isPresent()) {
            Result result = undone(row, original, calls, "manifest_invalid", rejected.get().manifestReason(), null);
            return new Result(result.status(), result.error(), result.reason(), result.manifestReason(), null, rejected.get().message(),
                    result.connectorCalls(), false, null, null);
        }
        return new Result(201, null, null, null, null, null, List.copyOf(calls), true, observedRow, manifest);
    }

    private Result undone(ServerConfig row, ServerConfig original, List<String> calls, String reason, String manifestReason, String connectorReason) {
        List<String> all = new ArrayList<>(calls);
        all.add("DELETE config");
        try {
            gate.delete(row);
        } finally {
            if (original == null) {
                rows.remove(row.serverId());
            } else {
                rows.restore(original);
            }
        }
        return new Result(422, "server_rejected", reason, manifestReason, connectorReason, null, List.copyOf(all), false, null, null);
    }

    /** The first connection of the leg to the foreign server: what the connector saw, and the mode proposed for it. */
    static ServerConfig.PendingConnection pending(JsonNode certificate, boolean plain, Instant now) {
        if (plain || !certificate.isObject()) {
            return new ServerConfig.PendingConnection(plain ? "plain" : "pinned", null, null, null, List.of(), null, false, "first_connection", now);
        }
        List<String> sans = new ArrayList<>();
        certificate.path("sans").forEach(name -> sans.add(name.asString()));
        boolean validatesAsCa = certificate.path("validatesAsCa").asBoolean(false);
        return new ServerConfig.PendingConnection(validatesAsCa ? "ca" : "pinned", certificate.path("fingerprint").asString(null),
                certificate.path("subject").asString(null), certificate.path("issuer").asString(null), sans,
                notAfter(certificate), validatesAsCa, "first_connection", now);
    }

    /** The certificate of an answer of the connector as the registry holds the certificate of a connection. */
    static pl.aiwcorpo.mcp.gateway.tls.ServerCertificate leaf(JsonNode certificate) {
        List<String> sans = new ArrayList<>();
        certificate.path("sans").forEach(name -> sans.add(name.asString()));
        return new pl.aiwcorpo.mcp.gateway.tls.ServerCertificate(certificate.path("fingerprint").asString(), certificate.path("subject").asString(null),
                certificate.path("issuer").asString(null), sans, notAfter(certificate));
    }

    private static Instant notAfter(JsonNode certificate) {
        if (!certificate.has("notAfter")) {
            return null;
        }
        try {
            return Instant.parse(certificate.get("notAfter").asString());
        } catch (java.time.format.DateTimeParseException e) {
            return null;
        }
    }
}
