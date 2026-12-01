-- Canonical manufacturer/model trust documents remain public configuration.
CREATE TABLE attestation_profile (
 id uuid PRIMARY KEY,
 name varchar(64) NOT NULL UNIQUE,
 trust jsonb NOT NULL,
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0),
 deleted_at timestamptz
);
CREATE TABLE attestation_event (
 id uuid PRIMARY KEY,
 profile_id uuid NOT NULL REFERENCES attestation_profile(id),
 actor text NOT NULL,
 operation text NOT NULL CHECK(operation IN ('create','replace','delete')),
 revision bigint NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT now()
);
