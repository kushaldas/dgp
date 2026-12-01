-- A single shared number supplies account UID/private GID and ordinary group GID.
-- Retain allocations after deletion: accidentally reusing a UID transfers file ownership.
CREATE TABLE unix_identity (
    entry_id uuid PRIMARY KEY REFERENCES directory_entry(id),
    gidnumber bigint NOT NULL UNIQUE CHECK(gidnumber BETWEEN 1 AND 2147483647),
    shell text NOT NULL DEFAULT '/bin/sh',
    revision bigint NOT NULL DEFAULT 1 CHECK(revision>0)
);
CREATE TABLE ssh_public_key (
    entry_id uuid NOT NULL REFERENCES directory_entry(id),
    label text NOT NULL CHECK(length(label) BETWEEN 1 AND 64),
    public_key text NOT NULL CHECK(length(public_key)<16384),
    fingerprint text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(entry_id,label), UNIQUE(entry_id,fingerprint)
);
CREATE TABLE unix_password (
    entry_id uuid PRIMARY KEY REFERENCES unix_identity(entry_id),
    material text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now(),
    failures integer NOT NULL DEFAULT 0,
    locked_until timestamptz,
    last_failure timestamptz
);
-- Public integration queries use one validity expression for both account classes.
CREATE VIEW dgp_live_account AS
    SELECT id,name,display_name,valid_from,expires_at,mail,'person'::text AS kind
      FROM person WHERE deleted_at IS NULL
    UNION ALL
    SELECT id,name,display_name,valid_from,expires_at,mail,'service'::text AS kind
      FROM service_account WHERE deleted_at IS NULL;
