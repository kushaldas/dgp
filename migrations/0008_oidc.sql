-- Secrets are encrypted with an application-specific purpose. Names cannot be
-- renamed: changing an issuer is a new application registration.
CREATE TABLE oauth_client (
    id uuid PRIMARY KEY,
    name varchar(64) NOT NULL UNIQUE,
    config jsonb NOT NULL,
    secret text,
    revision bigint NOT NULL DEFAULT 1,
    deleted_at timestamptz
);
CREATE TABLE oauth_key (
    id uuid PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_client(id),
    material text NOT NULL,
    public_jwk jsonb NOT NULL,
    activate_at timestamptz NOT NULL,
    signing_revoked boolean NOT NULL DEFAULT false,
    encryption_revoked boolean NOT NULL DEFAULT false
);
CREATE INDEX oauth_key_client ON oauth_key(client_id, activate_at DESC);
CREATE TABLE oauth_consent (
    person_id uuid NOT NULL REFERENCES person(id),
    client_id uuid NOT NULL REFERENCES oauth_client(id),
    scopes jsonb NOT NULL,
    PRIMARY KEY(person_id,client_id)
);
CREATE TABLE oauth_pending (
    token_hash text PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_client(id),
    session_hash text NOT NULL,
    request text NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed boolean NOT NULL DEFAULT false
);
-- Every artifact belongs to a grant whose original credential is re-evaluated
-- before exchange, refresh, introspection or UserInfo. No bearer secrets here.
CREATE TABLE oauth_grant (
    id uuid PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_client(id),
    principal_kind text NOT NULL CHECK(principal_kind IN ('session','service')),
    principal_hash text NOT NULL,
    requested_scopes jsonb NOT NULL,
    issued_scopes jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked boolean NOT NULL DEFAULT false
);
CREATE TABLE oauth_artifact (
    token_hash text PRIMARY KEY,
    grant_id uuid NOT NULL REFERENCES oauth_grant(id),
    key_id uuid NOT NULL REFERENCES oauth_key(id),
    kind text NOT NULL CHECK(kind IN ('code','access','refresh')),
    expires_at timestamptz NOT NULL,
    consumed boolean NOT NULL DEFAULT false
);
CREATE INDEX oauth_artifact_grant ON oauth_artifact(grant_id);
CREATE TABLE oauth_token_use (
    token_hash text PRIMARY KEY,
    expires_at timestamptz NOT NULL
);
ALTER TABLE oauth_pending ADD COLUMN login boolean NOT NULL DEFAULT false;
ALTER TABLE oauth_pending ADD COLUMN not_before timestamptz NOT NULL DEFAULT now();
ALTER TABLE oauth_artifact ADD COLUMN scopes jsonb NOT NULL DEFAULT '[]';
