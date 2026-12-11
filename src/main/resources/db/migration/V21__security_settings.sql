-- The security settings of the installation are one document (admin MFA window, confirmation levels, approvals that need a fresh MFA,
-- automatic acceptance of description changes). A missing row means "the initial values of the operator". A write replaces the row only when the document it was based on is still the stored one, so two administrators or two instances cannot
-- overwrite each other.
CREATE TABLE security_settings (
    id         smallint    PRIMARY KEY CHECK (id = 1),
    document   jsonb       NOT NULL CHECK (jsonb_typeof(document) = 'object' AND pg_column_size(document) <= 4096),
    updated_by text        CHECK (updated_by IS NULL OR char_length(updated_by) BETWEEN 1 AND 255),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- A tool an administrator marked to always need a confirmation code. The mark belongs to the address (server, tool) like a kill switch: it stays
-- when the tool leaves the manifest and returns with it, and goes with the server when the server is removed.
CREATE TABLE always_confirm_marks (
    server_id text        NOT NULL CHECK (server_id ~ '^mcp-[a-z][a-z0-9]{1,30}$'),
    tool      text        NOT NULL CHECK (char_length(tool) BETWEEN 1 AND 64),
    set_by    text        NOT NULL CHECK (char_length(set_by) BETWEEN 1 AND 255),
    set_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, tool)
);
