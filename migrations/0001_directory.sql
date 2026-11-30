CREATE TABLE person (
    id uuid PRIMARY KEY,
    name varchar(64) NOT NULL UNIQUE
        CHECK (name ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    display_name varchar(256) NOT NULL CHECK (length(trim(display_name)) > 0),
    legal_name varchar(256),
    mail jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(mail) = 'array'),
    name_history jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(name_history) = 'array'),
    valid_from timestamptz,
    expires_at timestamptz,
    deleted_at timestamptz,
    revision bigint NOT NULL CHECK (revision > 0),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);
-- Partial indexes bound UUID pagination and prefix search to the live directory.
CREATE INDEX person_live_id ON person (id) WHERE deleted_at IS NULL;
CREATE INDEX person_recycled_id ON person (id) WHERE deleted_at IS NOT NULL;
CREATE INDEX person_live_name ON person (name varchar_pattern_ops) WHERE deleted_at IS NULL;

CREATE TABLE audit_event (
    id uuid PRIMARY KEY,
    person_id uuid NOT NULL,
    actor text NOT NULL,
    action text NOT NULL CHECK (action IN ('create', 'update', 'recycle', 'revive')),
    revision bigint NOT NULL CHECK (revision > 0),
    occurred_at timestamptz NOT NULL,
    UNIQUE (person_id, revision)
);
