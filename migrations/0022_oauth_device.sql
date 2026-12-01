-- Device codes never carry authority without a live, session-bound approval.
CREATE TABLE oauth_device (
    device_hash text PRIMARY KEY,
    user_hash text NOT NULL UNIQUE,
    client_id uuid NOT NULL REFERENCES oauth_client(id),
    client_revision bigint NOT NULL,
    requested_scopes jsonb NOT NULL,
    approved_scopes jsonb,
    session_hash text,
    status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','denied','consumed')),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes',
    next_poll timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 seconds',
    poll_interval integer NOT NULL DEFAULT 5 CHECK(poll_interval>=5 AND poll_interval<=3600)
);
CREATE INDEX oauth_device_expiry ON oauth_device(expires_at);
CREATE TABLE oauth_device_confirmation (
    token_hash text PRIMARY KEY,
    device_hash text NOT NULL REFERENCES oauth_device(device_hash) ON DELETE CASCADE,
    session_hash text NOT NULL,
    scopes jsonb NOT NULL,
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes'
);
CREATE TABLE oauth_device_limit (
    bucket text PRIMARY KEY,
    window_start timestamptz NOT NULL DEFAULT clock_timestamp(),
    requests integer NOT NULL DEFAULT 1
);
CREATE INDEX oauth_device_confirmation_device ON oauth_device_confirmation(device_hash);
CREATE INDEX oauth_device_confirmation_expiry ON oauth_device_confirmation(expires_at);
CREATE INDEX oauth_device_limit_window ON oauth_device_limit(window_start);
