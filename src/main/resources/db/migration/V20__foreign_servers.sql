-- A server of kind foreign is a server the gateway reaches only through the connector (one process for many foreign MCP servers). The settings
-- of the foreign server (its address, how the connector authenticates to it, the selection of its tools, resources and prompts, the limits)
-- are one document; the gateway pushes it to the connector, which keeps it in memory. configId names one registration (a new one at every add
-- and at adoption), config_revision is the revision of the document that was last pushed, rising with each change. For a foreign server
-- connection and pending_connection describe the leg from the connector to the foreign server; internal_url is the address under the
-- connector and is computed from the configuration of the gateway, the column keeps it for the view.
ALTER TABLE servers ADD COLUMN kind text NOT NULL DEFAULT 'server' CHECK (kind IN ('server', 'foreign'));
ALTER TABLE servers ADD COLUMN foreign_config jsonb
    CHECK (foreign_config IS NULL OR (jsonb_typeof(foreign_config) = 'object' AND pg_column_size(foreign_config) <= 131072));
ALTER TABLE servers ADD COLUMN config_id uuid;
ALTER TABLE servers ADD COLUMN config_revision bigint NOT NULL DEFAULT 0 CHECK (config_revision >= 0);
ALTER TABLE servers ADD COLUMN last_push_at timestamptz;
ALTER TABLE servers ADD COLUMN foreign_observation jsonb
    CHECK (foreign_observation IS NULL OR (jsonb_typeof(foreign_observation) = 'object' AND pg_column_size(foreign_observation) <= 8192));
ALTER TABLE servers ADD CONSTRAINT servers_foreign_shape
    CHECK ((kind = 'foreign') = (foreign_config IS NOT NULL AND config_id IS NOT NULL));

-- A foreign server may have prompts: the connector serves them, and each one waits for approval like any other entry. V17 forbade a
-- pending prompt from the adapter source; the constraint has no name of its own, so it is found by what it says.
DO $$
DECLARE
    forbidden text;
BEGIN
    SELECT conname INTO forbidden FROM pg_constraint
    WHERE conrelid = 'registry_primitives'::regclass AND contype = 'c'
      AND pg_get_constraintdef(oid) LIKE '%prompt%' AND pg_get_constraintdef(oid) LIKE '%adapter%';
    IF forbidden IS NOT NULL THEN
        EXECUTE format('ALTER TABLE registry_primitives DROP CONSTRAINT %I', forbidden);
    END IF;
END $$;
