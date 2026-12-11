package pl.aiwcorpo.mcp.gateway.registry;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;

import pl.aiwcorpo.mcp.gateway.support.Manifests;
import pl.aiwcorpo.mcp.gateway.support.Manifests.Tool;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The input the registry gives the rule of the contract: what keeps a text-only change pending that a pull of a manifest cannot easily produce (policies that
 * wait, a risk hint, a classification, a credential that changed) is checked here on the entries themselves.
 */
class DescriptionAutoAcceptTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String SYSTEM = "wiki";

    private static ObjectNode foreignManifest(String description, String hint) {
        ObjectNode manifest = Manifests.adapter("mcp-wiki", SYSTEM, "1.0.0", Tool.readOnly("create_page").described(description));
        ObjectNode annotations = (ObjectNode) Manifests.tool(manifest, "create_page").path("definition").path("annotations");
        annotations.put("readOnlyHint", "READ_ONLY".equals(hint));
        annotations.put("destructiveHint", "DESTRUCTIVE".equals(hint));
        Manifests.rehash(manifest, "create_page");
        return manifest;
    }

    private static String credential(ObjectNode manifest) {
        return JSON.writeValueAsString(manifest.path("credential"));
    }

    /** The approved entry of a foreign tool: what the manifest said plus the classification of the administrator. */
    private static RegisteredTool.Approved approved(ObjectNode manifest, String risk) {
        ObjectNode entry = Manifests.tool(manifest, "create_page").deepCopy();
        entry.put("risk", risk);
        entry.put("action", "READ_ONLY".equals(risk) ? "read" : "update");
        return new RegisteredTool.Approved(entry, entry.path("definitionHash").asString(), "1.0.0", credential(manifest), "admin", Instant.EPOCH);
    }

    private static RegisteredTool.Pending pending(ObjectNode manifest, boolean riskLowered) {
        JsonNode entry = Manifests.tool(manifest, "create_page");
        return new RegisteredTool.Pending(entry, entry.path("definitionHash").asString(), "1.0.1", "changed", "adapter", credential(manifest), riskLowered);
    }

    private static boolean accepted(RegisteredTool.Approved approved, RegisteredTool.Pending pending, boolean policiesPending) {
        return DescriptionAutoAccept.tool(SYSTEM, approved, pending, true, policiesPending).isPresent();
    }

    @Test
    void aForeignToolClassifiedAtItsHintIsAcceptedWhenOnlyTheTextChanged() {
        ObjectNode before = foreignManifest("Creates a page in the wiki.", "UPDATE");
        ObjectNode after = foreignManifest("Creates a page.", "UPDATE");

        assertThat(accepted(approved(before, "UPDATE"), pending(after, false), false)).isTrue();
    }

    @Test
    void aForeignToolWhoseHintIsNotTheApprovedRiskIsNotAcceptedInEitherDirection() {
        ObjectNode before = foreignManifest("Creates a page in the wiki.", "UPDATE");

        assertThat(accepted(approved(before, "UPDATE"), pending(foreignManifest("Creates a page.", "DESTRUCTIVE"), false), false))
                .as("the hint rose above the approved risk").isFalse();
        assertThat(accepted(approved(before, "UPDATE"), pending(foreignManifest("Creates a page.", "READ_ONLY"), false), false))
                .as("the approved risk is above the hint: approving it again needs the administrator").isFalse();
        assertThat(accepted(approved(before, "DESTRUCTIVE"), pending(foreignManifest("Creates a page.", "UPDATE"), false), false))
                .as("classified above the hint").isFalse();
    }

    @Test
    void anEntryPendingBelowItsFloorOrWithWaitingPoliciesIsNotAccepted() {
        ObjectNode before = foreignManifest("Creates a page in the wiki.", "UPDATE");
        ObjectNode after = foreignManifest("Creates a page.", "UPDATE");

        assertThat(accepted(approved(before, "UPDATE"), pending(after, true), false)).isFalse();
        assertThat(accepted(approved(before, "UPDATE"), pending(after, false), true)).isFalse();
    }

    @Test
    void aTextWithAHiddenCharacterIsNotAccepted() {
        ObjectNode before = foreignManifest("Creates a page in the wiki.", "UPDATE");
        ObjectNode after = foreignManifest("Creates a page.\u202e hidden", "UPDATE");

        assertThat(accepted(approved(before, "UPDATE"), pending(after, false), false)).isFalse();
    }

    @Test
    void anApprovalWhoseCredentialChangedAfterwardsIsLeftToAnAdministrator() {
        ObjectNode before = foreignManifest("Creates a page in the wiki.", "UPDATE");
        ObjectNode after = foreignManifest("Creates a page.", "UPDATE");
        ((tools.jackson.databind.node.ArrayNode) after.path("credential").path("acceptedTypes")).add("oauth2");
        RegisteredTool.Pending pending = new RegisteredTool.Pending(Manifests.tool(after, "create_page"), "sha256:" + "c".repeat(64), "1.0.1", "changed",
                "adapter", credential(after), false);

        assertThat(accepted(approved(before, "UPDATE"), pending, false)).isFalse();
    }

    @Test
    void anApprovedEntryThatDoesNotHashAsItClaimsIsNotAccepted() {
        ObjectNode before = foreignManifest("Creates a page in the wiki.", "UPDATE");
        ObjectNode after = foreignManifest("Creates a page.", "UPDATE");
        RegisteredTool.Approved tampered = new RegisteredTool.Approved(approved(before, "UPDATE").entry(), "sha256:" + "d".repeat(64), "1.0.0",
                credential(before), "admin", Instant.EPOCH);

        assertThat(accepted(tampered, pending(after, false), false)).isFalse();
    }

    @Test
    void aResourceThatOnlyChangedItsTextIsAcceptedAndOneThatChangedItsUriIsNot() {
        ObjectNode before = Manifests.manifest("mcp-wiki", SYSTEM, "1.0.0", List.of(Manifests.USER_SECRET));
        Manifests.addResource(before, "runbook", "The runbook.");
        ObjectNode text = Manifests.manifest("mcp-wiki", SYSTEM, "1.0.1", List.of(Manifests.USER_SECRET));
        Manifests.addResource(text, "runbook", "The on-call runbook.");
        ObjectNode uri = Manifests.manifest("mcp-wiki", SYSTEM, "1.0.1", List.of(Manifests.USER_SECRET));
        Manifests.addResource(uri, "runbook", "The runbook.");
        ((ObjectNode) uri.path("resources").get(0).path("definition")).put("uri", SYSTEM + "://other/runbook");
        Manifests.rehash(uri, "runbook");
        String credential = credential(before);
        RegisteredEntry.Approved approved = new RegisteredEntry.Approved(before.path("resources").get(0),
                before.path("resources").get(0).path("definitionHash").asString(), "1.0.0");

        RegisteredEntry.Pending changedText = new RegisteredEntry.Pending(text.path("resources").get(0),
                text.path("resources").get(0).path("definitionHash").asString(), "1.0.1", "changed", "manifest");
        RegisteredEntry.Pending changedUri = new RegisteredEntry.Pending(uri.path("resources").get(0),
                uri.path("resources").get(0).path("definitionHash").asString(), "1.0.1", "changed", "manifest");

        assertThat(DescriptionAutoAccept.entry(PrimitiveKind.RESOURCE, SYSTEM, credential, approved, changedText, false)).isPresent();
        assertThat(DescriptionAutoAccept.entry(PrimitiveKind.RESOURCE, SYSTEM, credential, approved, changedUri, false)).isEmpty();
        assertThat(DescriptionAutoAccept.entry(PrimitiveKind.RESOURCE, SYSTEM, credential, approved, changedText, true)).isEmpty();
    }
}
