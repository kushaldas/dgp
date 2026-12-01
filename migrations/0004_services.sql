CREATE TABLE service_account (
    id uuid PRIMARY KEY,
    name varchar(64) NOT NULL UNIQUE,
    display_name varchar(256) NOT NULL,
    mail jsonb NOT NULL DEFAULT '[]',
    entry_managed_by uuid NOT NULL REFERENCES directory_entry(id),
    valid_from timestamptz,
    expires_at timestamptz,
    deleted_at timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision>0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER service_registry BEFORE INSERT OR UPDATE ON service_account
FOR EACH ROW EXECUTE FUNCTION dgp_register_entry('service');
CREATE TABLE service_token (
    id uuid PRIMARY KEY,
    service_id uuid NOT NULL REFERENCES service_account(id),
    token_hash text NOT NULL UNIQUE,
    label varchar(128) NOT NULL,
    writable boolean NOT NULL DEFAULT false,
    roles jsonb NOT NULL,
    expires_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    epoch bigint NOT NULL
);
CREATE INDEX service_token_subject ON service_token(service_id);
