-- The choice of a user of the confirmation level (C11, mcp-contracts 9.0.0). Without the user choice of the security settings only a row above the
-- default counts; a row below the floor counts as the floor. The offboarding purge removes the row.
CREATE TABLE confirmation_levels (
    sub        text        PRIMARY KEY CHECK (char_length(sub) BETWEEN 1 AND 255),
    level      text        NOT NULL CHECK (level IN ('none', 'destructive', 'writes')),
    updated_at timestamptz NOT NULL DEFAULT now()
);

