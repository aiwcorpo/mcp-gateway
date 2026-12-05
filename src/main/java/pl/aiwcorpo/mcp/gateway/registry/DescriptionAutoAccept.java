package pl.aiwcorpo.mcp.gateway.registry;

import java.util.Optional;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import pl.aiwcorpo.mcp.manifest.DescriptionChange;
import tools.jackson.databind.JsonNode;

/**
 * Whether a pending definition is approved by the gateway itself because only its {@code title} and {@code description} differ from the approved
 * one (setting {@code autoAcceptDescriptionChanges}). The rule is {@link DescriptionChange}, the twin of the reference in mcp-contracts; this class
 * only puts the registry's entries into its input and refuses whatever does not hash as the registry says it does.
 */
final class DescriptionAutoAccept {

    private static final ObjectMapper JSON = new ObjectMapper();

    /** The entry that replaces the approved one, and the hashes for the audit event. */
    record Accepted(String approvedHash, String pendingHash) {
    }

    private DescriptionAutoAccept() {
    }

    /**
     * A tool. {@code foreign}: the server is of kind foreign, whose pending entries have a risk hint and no risk; {@code policiesPending}: the
     * policies of the server wait for approval.
     */
    static Optional<Accepted> tool(String system, RegisteredTool.Approved approved, RegisteredTool.Pending pending, boolean foreign,
                                   boolean policiesPending) {
        try {
            ObjectNode input = JSON.createObjectNode();
            input.put("enabled", true);
            input.put("kind", "tool");
            input.set("server", server(system, pending.credentialJson()));
            input.set("approved", side(approved.entry(), classified(approved), approved.credentialJson(), system));
            input.set("pending", side(pending.entry(), false, null, null));
            String approvedRisk = approved.entry().path("risk").asString(null);
            if (approvedRisk != null) {
                input.put("approvedRisk", approvedRisk);
            }
            if (foreign && "adapter".equals(pending.source())) {
                input.put("pendingHint", ForeignRisk.hint(pending.entry()).name());
            }
            input.put("riskLowered", pending.riskLowered());
            input.put("policiesPending", policiesPending);
            input.put("hiddenCharacters", DefinitionCheck.hidesText(pending.entry().path("definition")));
            return accepted(DescriptionChange.decide(input), approved.hash(), pending.hash());
        } catch (RuntimeException | java.io.IOException e) {
            return Optional.empty();
        }
    }

    /** A resource, a resource template or a prompt; {@code credentialJson} is the credential of the manifest, which these entries are hashed with. */
    static Optional<Accepted> entry(PrimitiveKind kind, String system, String credentialJson, RegisteredEntry.Approved approved,
                                    RegisteredEntry.Pending pending, boolean policiesPending) {
        try {
            ObjectNode input = JSON.createObjectNode();
            input.put("enabled", true);
            input.put("kind", switch (kind) {
                case RESOURCE -> "resource";
                case RESOURCE_TEMPLATE -> "resourceTemplate";
                case PROMPT -> "adapter".equals(pending.source()) ? "adapterPrompt" : "prompt";
            });
            input.set("server", server(system, credentialJson));
            input.set("approved", side(approved.entry(), false, null, null));
            input.set("pending", side(pending.entry(), false, null, null));
            input.put("policiesPending", policiesPending);
            input.put("hiddenCharacters", DefinitionCheck.hidesText(pending.entry()));
            return accepted(DescriptionChange.decide(input), approved.hash(), pending.hash());
        } catch (RuntimeException | java.io.IOException e) {
            return Optional.empty();
        }
    }

    /**
     * The decision counts only when the hashes it computed are the ones the registry stores: an entry that does not hash as it claims, or whose
     * credential changed since the approval, is left to an administrator.
     */
    private static Optional<Accepted> accepted(com.fasterxml.jackson.databind.JsonNode decision, String approvedHash, String pendingHash) {
        if (!decision.path("autoApprove").asBoolean(false) || !approvedHash.equals(decision.path("approvedHash").asText())
                || !pendingHash.equals(decision.path("pendingHash").asText())) {
            return Optional.empty();
        }
        return Optional.of(new Accepted(approvedHash, pendingHash));
    }

    /**
     * An entry classified by an administrator carries a risk and an action that its hash does not (the adapter's manifest has neither), so they are
     * left out of what is hashed again; the classification is passed as {@code approvedRisk}.
     */
    private static ObjectNode side(JsonNode entry, boolean classified, String credentialJson, String system) throws java.io.IOException {
        ObjectNode side = JSON.createObjectNode();
        ObjectNode copy = (ObjectNode) JSON.readTree(entry.toString());
        side.set("definition", copy.get("definition"));
        if (classified) {
            copy.remove("risk");
            copy.remove("action");
        }
        side.set("entry", copy);
        if (credentialJson != null) {
            side.set("server", server(system, credentialJson));
        }
        return side;
    }

    private static boolean classified(RegisteredTool.Approved approved) {
        return approved.classifiedBy() != null;
    }

    private static ObjectNode server(String system, String credentialJson) throws java.io.IOException {
        ObjectNode server = JSON.createObjectNode();
        server.put("system", system);
        server.set("credential", JSON.readTree(credentialJson));
        return server;
    }
}
