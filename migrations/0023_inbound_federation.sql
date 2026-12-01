-- Inbound trust is explicit and independent of outbound OAuth registrations.
CREATE TABLE federation_provider (
    id uuid PRIMARY KEY,
    name varchar(64) NOT NULL UNIQUE,
    config jsonb NOT NULL,
    metadata jsonb NOT NULL,
    secret text,
    revision bigint NOT NULL DEFAULT 1,
    deleted_at timestamptz
);
ALTER TABLE credential DROP CONSTRAINT credential_kind_check;
ALTER TABLE credential ADD CONSTRAINT credential_kind_check
    CHECK(kind IN ('mfa','passkey','attested_passkey','password','federated'));
ALTER TABLE credential ADD COLUMN federation_provider uuid REFERENCES federation_provider(id);
ALTER TABLE credential ADD CONSTRAINT credential_federation_kind
    CHECK ((kind='federated') = (federation_provider IS NOT NULL));
CREATE UNIQUE INDEX federation_subject_binding
    ON credential(federation_provider,(material->>'subject_hash'))
    WHERE kind='federated' AND revoked_at IS NULL;
CREATE TABLE federation_flow (
    state_hash text PRIMARY KEY,
    browser_hash text NOT NULL,
    credential_id uuid NOT NULL REFERENCES credential(id),
    provider_id uuid NOT NULL REFERENCES federation_provider(id),
    provider_revision bigint NOT NULL,
    reauth_session uuid REFERENCES user_session(id),
    secret text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes'
);
CREATE INDEX federation_flow_credential ON federation_flow(credential_id);
CREATE TABLE federation_attempt (
    bucket text PRIMARY KEY,
    window_start timestamptz NOT NULL,
    attempts integer NOT NULL
);
