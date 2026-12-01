-- Tokens are opaque random capabilities; only their digest is retained.
CREATE TABLE domain_security (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    bootstrap_enabled boolean NOT NULL DEFAULT true,
    session_epoch bigint NOT NULL DEFAULT 1
);
INSERT INTO domain_security DEFAULT VALUES;
CREATE TABLE credential (
    id uuid PRIMARY KEY,
    person_id uuid NOT NULL REFERENCES person(id),
    label varchar(128) NOT NULL,
    kind text NOT NULL CHECK (kind IN ('mfa','passkey','attested_passkey')),
    material jsonb NOT NULL,
    webauthn_id text UNIQUE,
    last_totp_step bigint NOT NULL DEFAULT -1,
    failures integer NOT NULL DEFAULT 0,
    locked_until timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX credential_person ON credential(person_id) WHERE revoked_at IS NULL;
CREATE TABLE user_session (
    id uuid PRIMARY KEY,
    token_hash text NOT NULL UNIQUE,
    person_id uuid NOT NULL REFERENCES person(id),
    credential_id uuid NOT NULL REFERENCES credential(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    elevated_at timestamptz,
    epoch bigint NOT NULL,
    revoked_at timestamptz
);
CREATE INDEX session_person ON user_session(person_id);
CREATE TABLE credential_reset (
    token_hash text PRIMARY KEY,
    person_id uuid NOT NULL REFERENCES person(id),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    actor text NOT NULL
);
CREATE TABLE credential_update (
    token_hash text PRIMARY KEY,
    person_id uuid NOT NULL REFERENCES person(id),
    reset_hash text REFERENCES credential_reset(token_hash),
    session_id uuid REFERENCES user_session(id),
    actor text NOT NULL,
    expires_at timestamptz NOT NULL,
    staged jsonb NOT NULL DEFAULT '{"add":[],"remove":[]}',
    pending jsonb
);
CREATE TABLE auth_challenge (
    token_hash text PRIMARY KEY,
    person_id uuid NOT NULL REFERENCES person(id),
    credential_id uuid NOT NULL REFERENCES credential(id),
    reauth_session uuid REFERENCES user_session(id),
    stage text NOT NULL CHECK (stage IN ('totp','password','passkey')),
    state jsonb,
    expires_at timestamptz NOT NULL
);
CREATE TABLE auth_event (
    id uuid PRIMARY KEY,
    person_id uuid,
    credential_id uuid,
    event text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX auth_event_time ON auth_event(occurred_at);
