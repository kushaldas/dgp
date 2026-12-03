-- Keep 0001 immutable so both fresh installs and upgrades receive this schema.
-- IF NOT EXISTS also accepts databases created by the pre-release federation branch.
CREATE TABLE IF NOT EXISTS oauth_federation_client (
    oauth_client_id uuid NOT NULL REFERENCES oauth_client(id) ON DELETE CASCADE,
    entity_id text NOT NULL CHECK (length(entity_id) BETWEEN 1 AND 2048),
    client jsonb NOT NULL,
    template_revision bigint NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (oauth_client_id, entity_id)
);
ALTER TABLE oauth_grant ADD COLUMN IF NOT EXISTS rp_client_id text;
ALTER TABLE oauth_grant ADD COLUMN IF NOT EXISTS subject text;
-- Legacy grants lack the original subject binding. Revoke them and require a
-- fresh authorization instead of reconstructing identity from mutable records.
UPDATE oauth_grant AS g SET
    rp_client_id = COALESCE(g.rp_client_id, client.name),
    subject = COALESCE(g.subject, ''),
    revoked = true
FROM oauth_client AS client WHERE client.id = g.client_id;
ALTER TABLE oauth_grant ALTER COLUMN rp_client_id SET NOT NULL;
ALTER TABLE oauth_grant ALTER COLUMN subject SET NOT NULL;
-- Pending flows predate mandatory signed request objects and isolated consent.
DELETE FROM oauth_pending;
-- All application containers must switch to Valkey together.
DROP TABLE IF EXISTS oauth_token_use;

-- Old approvals do not identify the RP that received consent. Require fresh
-- consent rather than risk assigning a federated approval to another client.
DELETE FROM oauth_consent;
ALTER TABLE oauth_consent ADD COLUMN protocol_client_id text NOT NULL;
ALTER TABLE oauth_consent DROP CONSTRAINT oauth_consent_pkey;
ALTER TABLE oauth_consent ADD PRIMARY KEY(person_id,client_id,protocol_client_id);
-- Re-resolve snapshots that may have widened the signed grant types.
DELETE FROM oauth_federation_client;
