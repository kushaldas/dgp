-- Old approvals do not identify the RP that received consent. Require fresh
-- consent rather than risk assigning a federated approval to another client.
DELETE FROM oauth_consent;
ALTER TABLE oauth_consent ADD COLUMN protocol_client_id text NOT NULL;
ALTER TABLE oauth_consent DROP CONSTRAINT oauth_consent_pkey;
ALTER TABLE oauth_consent ADD PRIMARY KEY(person_id,client_id,protocol_client_id);
-- Re-resolve snapshots that may have widened the signed grant types.
DELETE FROM oauth_federation_client;
