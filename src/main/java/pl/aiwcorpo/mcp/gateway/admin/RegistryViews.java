package pl.aiwcorpo.mcp.gateway.admin;

import java.time.temporal.ChronoUnit;

import pl.aiwcorpo.mcp.gateway.registry.PrimitiveKind;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredEntry;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredServer;
import pl.aiwcorpo.mcp.gateway.registry.RegisteredTool;
import pl.aiwcorpo.mcp.gateway.registry.RegistryStore;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/** The registry as C5 shows it: {@code RegistryServer} to the portal, {@code AdapterRegistryServer} to an adapter (CC-207). */
public final class RegistryViews {

    private RegistryViews() {
    }

    /**
     * Whether approving the pending entry lowers the risk: the entry says so, or it is the entry of an adapter, which is read only (CC-227) and
     * lies below the floor that a voided classification, or one from before the tool left the manifest, left behind (CC-167).
     */
    public static boolean lowers(RegisteredTool.Pending pending, int floor, int approvedRisk) {
        return pending.riskLowered() || ("adapter".equals(pending.source()) && Math.max(floor, approvedRisk) > 0);
    }

    /**
     * One row per tool. A tool with a pending entry shows that entry (status pending_approval, with the change and its source); the
     * definition in force is available through the pending endpoint for the diff. An adapter does not see who classified a tool and when:
     * that is the identity of administrators and none of its business.
     */
    public static ObjectNode server(JsonMapper json, RegisteredServer server, boolean forAdapter, java.util.Map<String, Integer> floors) {
        return server(json, server, forAdapter, floors, false);
    }

    /** @param foreign the server is of kind foreign: its pending entries of source adapter carry {@code riskHint} */
    public static ObjectNode server(JsonMapper json, RegisteredServer server, boolean forAdapter, java.util.Map<String, Integer> floors,
                                    boolean foreign) {
        ObjectNode view = json.createObjectNode();
        view.put("serverId", server.serverId());
        view.put("system", server.system());
        view.put("version", server.version());
        if (!forAdapter && !"adapter".equals(server.source())) {
            RegistryStore.StoredPolicies policies = server.policies();
            boolean pending = policies.pending() || !policies.approved();
            view.put("policiesStatus", pending ? "pending_approval" : "approved");
            if (policies.approved()) {
                view.put("policiesHash", policies.approvedHash());
            }
            if (pending && policies.pending()) {
                view.put("pendingPoliciesHash", policies.pendingHash());
            }
        }
        ArrayNode tools = view.putArray("tools");
        server.tools().values().forEach(tool -> {
            RegisteredTool.Approved approved = tool.approved();
            RegisteredTool.Pending pending = tool.pending();
            ObjectNode entry = ((ObjectNode) (pending != null ? pending.entry() : approved.entry())).deepCopy();
            if (pending != null) {
                entry.put("status", "pending_approval");
                entry.put("change", pending.change());
                entry.put("source", pending.source());
                if (lowers(pending, floors.getOrDefault(tool.name(), 0), tool.approvedRisk())) {
                    entry.put("riskLowered", true);
                }
                if (foreign && "adapter".equals(pending.source())) {
                    entry.put("riskHint", riskHint(pending.entry()));
                }
            } else {
                entry.put("status", "approved");
                if (!forAdapter && approved.classifiedBy() != null) {
                    entry.put("classifiedBy", approved.classifiedBy());
                    entry.put("classifiedAt", approved.classifiedAt().truncatedTo(ChronoUnit.SECONDS).toString());
                }
            }
            if (approved != null) {
                entry.put("approvedInVersion", approved.version());
            } else {
                entry.putNull("approvedInVersion");
            }
            tools.add(entry);
        });
        for (PrimitiveKind kind : PrimitiveKind.values()) {
            if (!server.entries(kind).isEmpty()) {
                ArrayNode list = view.putArray(kind.field());
                server.entries(kind).values().forEach(entry -> list.add(entry(entry)));
            }
        }
        return view;
    }

    /** The hint of a tool of a foreign server, as the connector wrote the annotations of its entry. */
    public static String riskHint(tools.jackson.databind.JsonNode entry) {
        return pl.aiwcorpo.mcp.gateway.registry.ForeignRisk.hint(entry).name();
    }

    /** A resource, template or prompt as RegistryServer lists it: the pending entry when there is one, else the approved one, and the status of both. */
    static ObjectNode entry(RegisteredEntry registered) {
        RegisteredEntry.Approved approved = registered.approved();
        RegisteredEntry.Pending pending = registered.pending();
        ObjectNode entry = ((ObjectNode) (pending != null ? pending.entry() : approved.entry())).deepCopy();
        if (pending != null) {
            entry.put("status", "pending_approval");
            entry.put("change", pending.change());
            entry.put("source", pending.source());
        } else {
            entry.put("status", "approved");
        }
        if (approved != null) {
            entry.put("approvedInVersion", approved.version());
        } else {
            entry.putNull("approvedInVersion");
        }
        return entry;
    }
}
