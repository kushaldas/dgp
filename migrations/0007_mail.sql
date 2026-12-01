-- Queue payloads include private addresses and capabilities; store only ciphertext.
CREATE TABLE message_queue (
    id uuid PRIMARY KEY,
    template text NOT NULL,
    payload text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    send_after timestamptz NOT NULL DEFAULT now(),
    sent_at timestamptz,
    delete_after timestamptz NOT NULL DEFAULT now()+interval '7 days',
    attempts integer NOT NULL DEFAULT 0,
    lease_hash text,
    lease_owner uuid,
    lease_until timestamptz
);
CREATE INDEX message_queue_due ON message_queue(send_after) WHERE sent_at IS NULL;
ALTER TABLE domain_config ADD COLUMN mail_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE domain_config ADD COLUMN allow_account_recovery boolean NOT NULL DEFAULT false;
ALTER TABLE domain_config ADD COLUMN allow_signup boolean NOT NULL DEFAULT false;
ALTER TABLE credential_reset ADD COLUMN delivery_mail_hash text;
CREATE TABLE signup_pending (
    token_hash text PRIMARY KEY,
    payload text NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz
);
CREATE TABLE public_request_rate (
    identity_hash text NOT NULL,
    bucket timestamptz NOT NULL,
    count integer NOT NULL,
    PRIMARY KEY(identity_hash,bucket)
);
CREATE INDEX public_request_rate_expiry ON public_request_rate(bucket);
