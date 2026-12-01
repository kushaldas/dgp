-- A service binding holds only the reference to an independently revocable API
-- credential. Replacing it retires client-credentials grants at their next use.
ALTER TABLE oauth_client ADD COLUMN service_hash text;
ALTER TABLE oauth_grant ADD COLUMN client_credentials boolean NOT NULL DEFAULT false;
-- Generated HTTP integration passwords are distinguishable from LDAP/API tokens.
ALTER TABLE service_token ADD COLUMN generated_password boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX service_one_generated_password ON service_token(service_id)
    WHERE generated_password AND revoked_at IS NULL;

CREATE INDEX oauth_live_machine_grant ON oauth_grant(client_id)
    WHERE client_credentials AND NOT revoked;
