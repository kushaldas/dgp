-- Federated RPs now always require consent, shown under their own name and
-- entity ID. Earlier approvals for them were collected on a screen that named
-- the local template, and templates with consent disabled issued grants with no
-- approval at all. Discard both so the next authorization asks the person.
DELETE FROM oauth_consent AS consent
USING oauth_client AS client
WHERE consent.client_id = client.id
  AND consent.protocol_client_id <> client.name;
UPDATE oauth_grant AS g SET revoked = true
FROM oauth_client AS client
WHERE g.client_id = client.id
  AND g.rp_client_id <> client.name
  AND NOT g.client_credentials
  AND NOT g.revoked;

-- Consent now covers the issued scope union, including supplemental scopes.
-- A pending consent records exactly what the person was shown; older pending
-- prompts lack it and must be restarted.
ALTER TABLE oauth_pending ADD COLUMN IF NOT EXISTS consent_scopes jsonb;
DELETE FROM oauth_pending WHERE NOT login;

-- Expired protocol rows are pruned at runtime and by `dgp database prune`.
CREATE INDEX IF NOT EXISTS oauth_pending_expiry ON oauth_pending(expires_at);
CREATE INDEX IF NOT EXISTS oauth_artifact_expiry ON oauth_artifact(expires_at);
CREATE INDEX IF NOT EXISTS oauth_grant_expiry ON oauth_grant(expires_at);
