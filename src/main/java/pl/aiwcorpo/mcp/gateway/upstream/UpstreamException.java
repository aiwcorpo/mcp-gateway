package pl.aiwcorpo.mcp.gateway.upstream;

/** The MCP server could not be reached or answered outside the protocol; never carries server content. */
public class UpstreamException extends Exception {

    public enum Kind { UNAVAILABLE, REJECTED, PROTOCOL }

    private final Kind kind;
    private final String reason;

    public UpstreamException(Kind kind, String message) {
        this(kind, message, null);
    }

    /** {@code reason}: the audit reason of a failure that has one (config_missing), or null. */
    public UpstreamException(Kind kind, String message, String reason) {
        super(message);
        this.kind = kind;
        this.reason = reason;
    }

    public String reason() {
        return reason;
    }

    public Kind kind() {
        return kind;
    }
}
