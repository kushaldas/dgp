-- LDAP settings have their own revision; the base is captured at startup.
CREATE TABLE ldap_config (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    basedn text,
    allow_password_bind boolean NOT NULL DEFAULT true,
    queryable_attrs integer NOT NULL DEFAULT 64 CHECK(queryable_attrs BETWEEN 1 AND 256),
    revision bigint NOT NULL DEFAULT 1
);
INSERT INTO ldap_config(singleton) VALUES(true);
CREATE TABLE password_application (
    id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE,
    display_name text NOT NULL,
    allow_group uuid NOT NULL REFERENCES directory_group(id),
    revision bigint NOT NULL DEFAULT 1,
    deleted_at timestamptz
);
-- Random 256-bit application credentials need only a digest, never encryption.
CREATE TABLE application_password (
    id uuid PRIMARY KEY,
    person_id uuid NOT NULL REFERENCES person(id),
    application_id uuid NOT NULL REFERENCES password_application(id),
    label text NOT NULL CHECK(length(label) BETWEEN 1 AND 64),
    password_hash text NOT NULL UNIQUE,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);
CREATE UNIQUE INDEX application_password_device ON application_password(person_id,application_id,label) WHERE revoked_at IS NULL;
