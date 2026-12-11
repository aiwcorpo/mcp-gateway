-- How the gateway reaches one server beyond its address: where its well-known documents are (wellKnownLocation: path), which header carries the
-- internal JWT (jwtHeader) and the name of the secret file of the operator that holds the credentials of an intermediary gateway or reverse proxy
-- (intermediaryRef). One object for every kind of server; it holds only what differs from the defaults, so the rows that exist keep their
-- behaviour: the well-known documents at the origin, the JWT in Authorization, no intermediary. The secret itself is never in the database: the
-- file is in the directory of the operator, bound to the origins it may be sent to.
ALTER TABLE servers ADD COLUMN connection_options jsonb NOT NULL DEFAULT '{}'::jsonb
    CHECK (jsonb_typeof(connection_options) = 'object' AND pg_column_size(connection_options) <= 1024);
