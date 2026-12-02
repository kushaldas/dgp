-- DGP pre-release baseline schema. Future released changes must use new migrations.

-- People and audit history.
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

-- Shared directory registry, groups and membership.
-- A common namespace also provides foreign-key targets for polymorphic members.
CREATE TABLE directory_entry (
    id uuid PRIMARY KEY,
    name varchar(64) NOT NULL UNIQUE,
    kind text NOT NULL CHECK (kind IN ('person', 'service', 'group')),
    deleted_at timestamptz
);
CREATE TABLE directory_group (
    id uuid PRIMARY KEY,
    name varchar(64) NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    description text NOT NULL DEFAULT '',
    mail jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(mail) = 'array'),
    entry_managed_by uuid REFERENCES directory_entry(id),
    policy jsonb,
    builtin boolean NOT NULL DEFAULT false,
    deleted_at timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE group_member (
    group_id uuid NOT NULL REFERENCES directory_group(id),
    member_id uuid NOT NULL REFERENCES directory_entry(id),
    PRIMARY KEY (group_id, member_id),
    CHECK (group_id <> member_id)
);
CREATE INDEX group_member_reverse ON group_member(member_id, group_id);

-- Registry maintenance is part of every write, including later bulk imports.
CREATE FUNCTION dgp_register_entry() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO directory_entry(id, name, kind, deleted_at)
        VALUES (NEW.id, NEW.name, TG_ARGV[0], NEW.deleted_at);
    ELSE
        IF NEW.id <> OLD.id THEN RAISE EXCEPTION 'immutable directory UUID'; END IF;
        UPDATE directory_entry SET name = NEW.name, deleted_at = NEW.deleted_at WHERE id = NEW.id;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER person_registry BEFORE INSERT OR UPDATE ON person
FOR EACH ROW EXECUTE FUNCTION dgp_register_entry('person');
CREATE TRIGGER group_registry BEFORE INSERT OR UPDATE ON directory_group
FOR EACH ROW EXECUTE FUNCTION dgp_register_entry('group');

-- UUIDv5-like fixed values generated from names make built-ins stable across starts.
INSERT INTO directory_group(id, name, description, builtin)
SELECT md5('dgp:group:' || name)::uuid, name, description, true FROM (VALUES
 ('idm_all_persons', 'Every live person; carries the default account policy'),
 ('idm_all_accounts', 'Every live person and service account'),
 ('idm_high_privilege', 'Protects privileged entries from delegated administration'),
 ('idm_admins', 'People administration role'),
 ('system_admins', 'Platform administration role'),
 ('idm_service_desk', 'Ordinary-account validity and credential recovery'),
 ('domain_admins', 'Domain configuration'),
 ('idm_access_control_admins', 'Access-control rules and entry managers'),
 ('idm_account_policy_admins', 'Group account policies'),
 ('idm_group_admins', 'Create and manage ordinary groups'),
 ('idm_people_admins', 'Create and manage people, including privileged people'),
 ('idm_people_on_boarding', 'Create people and issue initial enrollment invitations'),
 ('idm_people_pii_read', 'Read legal names and email addresses'),
 ('idm_people_self_name_write', 'Edit own name and legal name'),
 ('idm_people_self_mail_write', 'Edit own email addresses'),
 ('idm_service_account_admins', 'Create and administer service accounts'),
 ('idm_oauth2_admins', 'OAuth and OIDC client administration'),
 ('idm_oauth2_client_admins', 'Inbound identity-provider trust configuration'),
 ('idm_oauth2_account_admins', 'External identity enrollment'),
 ('idm_application_admins', 'Applications using scoped passwords'),
 ('idm_unix_admins', 'POSIX attributes and numeric identifiers'),
 ('idm_unix_authentication_read', 'Read directory data for Unix login clients'),
 ('idm_radius_service_admins', 'RADIUS secret administration'),
 ('idm_radius_servers', 'Read RADIUS credentials for allowed accounts'),
 ('idm_mail_servers', 'Read distribution-list mail attributes'),
 ('idm_mail_service_admins', 'Authorize mail sending services'),
 ('idm_account_mail_read', 'Read account mail addresses'),
 ('idm_message_admins', 'Manage the outgoing message queue'),
 ('idm_message_senders', 'Claim and acknowledge outgoing messages'),
 ('idm_recycle_bin_admins', 'Inspect and restore recycled entries'),
 ('idm_schema_admins', 'Schema administration'),
 ('idm_client_certificate_admins', 'Enroll account client certificates'),
 ('idm_ui_enable_experimental_features', 'Enable experimental user interface features')
) AS groups(name, description);

INSERT INTO group_member(group_id, member_id)
SELECT id, md5('dgp:group:idm_admins')::uuid FROM directory_group
WHERE name IN ('idm_group_admins', 'idm_people_admins', 'idm_people_pii_read',
 'idm_account_policy_admins', 'idm_service_account_admins', 'idm_unix_admins',
 'idm_radius_service_admins', 'idm_oauth2_admins', 'idm_application_admins');
INSERT INTO group_member(group_id, member_id)
SELECT id, md5('dgp:group:system_admins')::uuid FROM directory_group
WHERE name IN ('domain_admins', 'idm_access_control_admins', 'idm_schema_admins',
 'idm_client_certificate_admins', 'idm_message_admins', 'idm_mail_service_admins',
 'idm_recycle_bin_admins', 'idm_oauth2_client_admins');
INSERT INTO group_member(group_id, member_id)
SELECT md5('dgp:group:idm_high_privilege')::uuid, id FROM directory_group
WHERE name NOT IN ('idm_high_privilege', 'idm_all_persons', 'idm_all_accounts',
 'idm_people_self_name_write', 'idm_people_self_mail_write', 'idm_ui_enable_experimental_features');
UPDATE directory_group SET policy = '{}' WHERE name = 'idm_all_persons';

-- Every consumer uses this live edge view, including the two implicit groups.
CREATE VIEW directory_edges AS
SELECT m.group_id, m.member_id FROM group_member m
JOIN directory_entry parent ON parent.id = m.group_id AND parent.deleted_at IS NULL
JOIN directory_entry child ON child.id = m.member_id AND child.deleted_at IS NULL
UNION
SELECT g.id, e.id FROM directory_group g CROSS JOIN directory_entry e
WHERE e.deleted_at IS NULL AND g.deleted_at IS NULL AND
 ((g.name = 'idm_all_persons' AND e.kind = 'person') OR
  (g.name = 'idm_all_accounts' AND e.kind IN ('person', 'service')));

CREATE FUNCTION dgp_memberof(subject uuid) RETURNS TABLE(id uuid) LANGUAGE sql STABLE AS $$
WITH RECURSIVE ancestors(id) AS (
 SELECT group_id FROM directory_edges WHERE member_id = subject
 UNION
 SELECT edge.group_id FROM directory_edges edge JOIN ancestors a ON edge.member_id = a.id
) SELECT id FROM ancestors
$$;

CREATE TABLE directory_audit (
    id uuid PRIMARY KEY,
    entry_id uuid NOT NULL,
    actor text NOT NULL,
    action text NOT NULL,
    revision bigint NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT now()
);

-- Local credentials, sessions and recovery.
-- Tokens are opaque random capabilities; only their digest is retained.
CREATE TABLE domain_security (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    bootstrap_enabled boolean NOT NULL DEFAULT true,
    session_epoch bigint NOT NULL DEFAULT 1
);
INSERT INTO domain_security DEFAULT VALUES;
-- Inbound trust is independent of outbound OAuth registrations.
CREATE TABLE federation_provider (
    id uuid PRIMARY KEY,
    name varchar(64) NOT NULL UNIQUE,
    config jsonb NOT NULL,
    metadata jsonb NOT NULL,
    secret text,
    revision bigint NOT NULL DEFAULT 1,
    deleted_at timestamptz
);
CREATE TABLE credential (
    id uuid PRIMARY KEY,
    person_id uuid NOT NULL REFERENCES person(id),
    label varchar(128) NOT NULL,
    kind text NOT NULL CHECK (kind IN ('mfa','passkey','attested_passkey','password','federated')),
    material jsonb NOT NULL,
    import_fingerprint text,
    federation_provider uuid REFERENCES federation_provider(id),
    webauthn_id text UNIQUE,
    last_totp_step bigint NOT NULL DEFAULT -1,
    failures integer NOT NULL DEFAULT 0,
    locked_until timestamptz,
    revoked_at timestamptz,
    password_changed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT credential_federation_kind
        CHECK ((kind='federated') = (federation_provider IS NOT NULL))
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
    actor text NOT NULL,
    delivery_mail_hash text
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

-- Service accounts and API credentials.
CREATE TABLE service_account (
    id uuid PRIMARY KEY,
    name varchar(64) NOT NULL UNIQUE,
    display_name varchar(256) NOT NULL,
    mail jsonb NOT NULL DEFAULT '[]',
    name_history jsonb NOT NULL DEFAULT '[]',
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
    epoch bigint NOT NULL,
    generated_password boolean NOT NULL DEFAULT false
);
CREATE INDEX service_token_subject ON service_token(service_id);

-- Domain configuration, protected names and branding.
-- Domain configuration is separate from authentication key material.
CREATE TABLE domain_config (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    display_name varchar(256) NOT NULL DEFAULT 'DGP',
    allow_easter_eggs boolean NOT NULL DEFAULT false,
    hmac_names boolean NOT NULL DEFAULT false,
    origin text,
    mail_enabled boolean NOT NULL DEFAULT false,
    allow_account_recovery boolean NOT NULL DEFAULT false,
    allow_signup boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 1
);
INSERT INTO domain_config DEFAULT VALUES;
CREATE TABLE denied_name (name varchar(64) PRIMARY KEY);
CREATE TABLE name_memorial (
    name_hash text PRIMARY KEY,
    owner uuid NOT NULL
);
INSERT INTO service_account(id,name,display_name,entry_managed_by)
VALUES(md5('dgp:account:anonymous')::uuid,'anonymous','Anonymous directory reader',md5('dgp:group:system_admins')::uuid);
CREATE TABLE branding_image (
    owner text PRIMARY KEY,
    mime text NOT NULL,
    data bytea NOT NULL CHECK (octet_length(data)<262144),
    digest text NOT NULL
);
CREATE TABLE breached_password (hash text PRIMARY KEY);
-- A mandatory seed, supplemented by zxcvbn's 30k common-password dictionary.
-- Administrators may import additional SHA-256 digests without retaining plaintext.
INSERT INTO breached_password(hash) VALUES
 ('5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8'),
 ('ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f'),
 ('b6ab32d1d15238e9d8e6e511f94c63bf9e7d77380155a405731d232787bf0de7');
-- Unix identities, SSH keys and machine passwords.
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
    last_failure timestamptz,
    import_fingerprint text
);
-- Public integration queries use one validity expression for both account classes.
CREATE VIEW dgp_live_account AS
    SELECT id,name,display_name,valid_from,expires_at,mail,'person'::text AS kind
      FROM person WHERE deleted_at IS NULL
    UNION ALL
    SELECT id,name,display_name,valid_from,expires_at,mail,'service'::text AS kind
      FROM service_account WHERE deleted_at IS NULL;

-- Outgoing messages, signup and public request admission.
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

-- OAuth and OpenID Connect clients, keys and grants.
-- Secrets are encrypted with an application-specific purpose. Names cannot be
-- renamed: changing an issuer is a new application registration.
CREATE TABLE oauth_client (
    id uuid PRIMARY KEY,
    name varchar(64) NOT NULL UNIQUE,
    config jsonb NOT NULL,
    secret text,
    service_hash text,
    revision bigint NOT NULL DEFAULT 1,
    deleted_at timestamptz
);
CREATE TABLE oauth_federation_client (
    oauth_client_id uuid NOT NULL REFERENCES oauth_client(id) ON DELETE CASCADE,
    entity_id text NOT NULL CHECK (length(entity_id) BETWEEN 1 AND 2048),
    client jsonb NOT NULL,
    template_revision bigint NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (oauth_client_id, entity_id)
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
    consumed boolean NOT NULL DEFAULT false,
    login boolean NOT NULL DEFAULT false,
    not_before timestamptz NOT NULL DEFAULT now()
);
-- Every artifact belongs to a grant whose original credential is re-evaluated
-- before exchange, refresh, introspection or UserInfo. No bearer secrets here.
CREATE TABLE oauth_grant (
    id uuid PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_client(id),
    rp_client_id text NOT NULL,
    subject text NOT NULL,
    principal_kind text NOT NULL CHECK(principal_kind IN ('session','service')),
    principal_hash text NOT NULL,
    requested_scopes jsonb NOT NULL,
    issued_scopes jsonb NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked boolean NOT NULL DEFAULT false,
    client_credentials boolean NOT NULL DEFAULT false
);
CREATE TABLE oauth_artifact (
    token_hash text PRIMARY KEY,
    grant_id uuid NOT NULL REFERENCES oauth_grant(id),
    key_id uuid NOT NULL REFERENCES oauth_key(id),
    kind text NOT NULL CHECK(kind IN ('code','access','refresh')),
    expires_at timestamptz NOT NULL,
    consumed boolean NOT NULL DEFAULT false,
    scopes jsonb NOT NULL DEFAULT '[]'
);
CREATE INDEX oauth_artifact_grant ON oauth_artifact(grant_id);
-- Service-bound OAuth clients.
-- A service binding holds only the reference to an independently revocable API
-- credential. Replacing it retires client-credentials grants at their next use.
-- Generated HTTP integration passwords are distinguishable from LDAP/API tokens.
CREATE UNIQUE INDEX service_one_generated_password ON service_token(service_id)
    WHERE generated_password AND revoked_at IS NULL;

CREATE INDEX oauth_live_machine_grant ON oauth_grant(client_id)
    WHERE client_credentials AND NOT revoked;

-- LDAP settings and application passwords.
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

-- RADIUS credentials and policy.
-- Network credentials never participate in interactive or machine authentication.
CREATE TABLE radius_secret (
    person_id uuid PRIMARY KEY REFERENCES person(id),
    material text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE radius_config (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    config jsonb NOT NULL DEFAULT '{"allowed_groups":[],"vlan_rules":[],"reply_attributes":{}}',
    revision bigint NOT NULL DEFAULT 1
);
INSERT INTO radius_config(singleton) VALUES(true);

-- Account client certificates.
-- A key can belong to only one immutable identity, including after revocation.
CREATE TABLE account_certificate (
    id uuid PRIMARY KEY,
    entry_id uuid NOT NULL REFERENCES directory_entry(id),
    spki_hash text NOT NULL UNIQUE CHECK(length(spki_hash)=64),
    label text NOT NULL CHECK(length(label) BETWEEN 1 AND 64),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);
CREATE INDEX account_certificate_owner ON account_certificate(entry_id);

-- Authoritative synchronization sources and ownership guards.
-- Source lifecycle and import checkpoints are independent of ordinary accounts.
CREATE TABLE sync_account (
 id uuid PRIMARY KEY, name text NOT NULL UNIQUE,
 yield_attributes jsonb NOT NULL DEFAULT '[]', credential_portal text,
 state text, revision bigint NOT NULL DEFAULT 1,
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','finalised','terminated')),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE sync_token (
 id uuid PRIMARY KEY, source_id uuid NOT NULL REFERENCES sync_account(id),
 label text NOT NULL, token_hash text NOT NULL UNIQUE,
 created_at timestamptz NOT NULL DEFAULT now(), revoked_at timestamptz
);
CREATE TABLE sync_entry (
 entry_id uuid PRIMARY KEY REFERENCES directory_entry(id),
 source_id uuid NOT NULL REFERENCES sync_account(id), external_id text NOT NULL,
 UNIQUE(source_id,external_id)
);
CREATE INDEX sync_entry_source ON sync_entry(source_id);
CREATE TABLE sync_batch (
 source_id uuid NOT NULL REFERENCES sync_account(id), id uuid NOT NULL,
 digest text NOT NULL, response jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(source_id,id)
);
-- A transaction-local, authenticated source identity never leaks to pooled callers.
CREATE FUNCTION dgp_sync_check(subject uuid, attribute text) RETURNS void LANGUAGE plpgsql AS $$
DECLARE owner uuid; yielded jsonb; source text;
BEGIN
 SELECT e.source_id,a.yield_attributes INTO owner,yielded FROM sync_entry e
 JOIN sync_account a ON a.id=e.source_id WHERE e.entry_id=subject;
 IF owner IS NULL THEN RETURN; END IF;
 source := current_setting('dgp.sync_source',true);
 IF source=owner::text AND NOT yielded ? attribute THEN RETURN; END IF;
 IF (source IS NULL OR source='') AND yielded ? attribute THEN RETURN; END IF;
 RAISE EXCEPTION USING ERRCODE='DG001', MESSAGE='attribute is managed by its authoritative source';
END $$;
CREATE FUNCTION dgp_sync_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE previous jsonb; current_row jsonb; subject uuid; attribute text; field text;
BEGIN
 previous := CASE WHEN TG_OP='INSERT' THEN '{}'::jsonb ELSE to_jsonb(OLD) END;
 current_row := CASE WHEN TG_OP='DELETE' THEN previous ELSE to_jsonb(NEW) END;
 subject := (current_row->>TG_ARGV[0])::uuid;
 IF TG_ARGV[1]='fields' THEN
   IF TG_OP='DELETE' THEN PERFORM dgp_sync_check(subject,'delete');
   ELSE
     FOREACH field IN ARRAY ARRAY['name','display_name','legal_name','mail','valid_from','expires_at','description','entry_managed_by','policy','deleted_at'] LOOP
       IF current_row->field IS DISTINCT FROM previous->field THEN
         PERFORM dgp_sync_check(subject,CASE WHEN field='deleted_at' THEN 'delete' ELSE field END);
       END IF;
     END LOOP;
   END IF;
 ELSE
   attribute := TG_ARGV[1];
   IF attribute='credentials' THEN
     attribute := CASE WHEN current_row->>'kind' IN ('passkey','attested_passkey') THEN 'passkeys' ELSE 'primary_password' END;
     -- Counter/soft-lock updates are authentication bookkeeping, not enrollment.
     IF TG_OP='UPDATE' AND current_setting('dgp.verified_credential',true)=current_row->>'id'
       AND (current_row - ARRAY['material','failures','locked_until','last_totp_step']) = (previous - ARRAY['material','failures','locked_until','last_totp_step']) THEN RETURN NEW; END IF;
     IF TG_OP='UPDATE' AND (current_row - ARRAY['failures','locked_until','last_totp_step']) = (previous - ARRAY['failures','locked_until','last_totp_step']) THEN RETURN NEW; END IF;
   ELSIF attribute='unix_password' AND TG_OP='UPDATE' THEN
     IF (current_row - ARRAY['failures','locked_until','last_failure']) = (previous - ARRAY['failures','locked_until','last_failure']) THEN RETURN NEW; END IF;
     IF current_setting('dgp.verified_unix_password',true)=subject::text
       AND (current_row - ARRAY['material','failures','locked_until','last_failure']) = (previous - ARRAY['material','failures','locked_until','last_failure']) THEN RETURN NEW; END IF;
   END IF;
   PERFORM dgp_sync_check(subject,attribute);
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER sync_person BEFORE UPDATE OR DELETE ON person FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('id','fields');
CREATE TRIGGER sync_group BEFORE UPDATE OR DELETE ON directory_group FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('id','fields');
CREATE TRIGGER sync_members BEFORE INSERT OR UPDATE OR DELETE ON group_member FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('group_id','member');
CREATE TRIGGER sync_posix BEFORE INSERT OR UPDATE OR DELETE ON unix_identity FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('entry_id','posix');
CREATE TRIGGER sync_ssh BEFORE INSERT OR UPDATE OR DELETE ON ssh_public_key FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('entry_id','ssh_public_keys');
CREATE TRIGGER sync_credentials BEFORE INSERT OR UPDATE OR DELETE ON credential FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('person_id','credentials');
CREATE TRIGGER sync_unix_password BEFORE INSERT OR UPDATE OR DELETE ON unix_password FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('entry_id','unix_password');
CREATE TRIGGER sync_app_password BEFORE INSERT OR UPDATE OR DELETE ON application_password FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('person_id','application_passwords');
CREATE TRIGGER sync_radius BEFORE INSERT OR UPDATE OR DELETE ON radius_secret FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('person_id','radius_secret');
CREATE TRIGGER sync_certificate BEFORE INSERT OR UPDATE OR DELETE ON account_certificate FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('entry_id','certificates');

-- Declarative entry assertions.
-- Only successfully committed contents suppress subsequent application.
CREATE TABLE entry_migration (
 id uuid PRIMARY KEY, digest text NOT NULL, filename text NOT NULL,
 applied_at timestamptz NOT NULL DEFAULT now()
);

-- Pairwise identity verification.
-- Short codes authenticate an explicitly selected pair; they never grant login rights.
CREATE TABLE identity_verification (
 id uuid PRIMARY KEY,
 initiator uuid NOT NULL REFERENCES person(id),
 initiator_session uuid NOT NULL REFERENCES user_session(id),
 recipient uuid NOT NULL REFERENCES person(id),
 recipient_session uuid REFERENCES user_session(id),
 invitation_hash text NOT NULL,
 confirmation_hash text,
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL,
 confirmed_at timestamptz,
 CHECK(initiator<>recipient),
 CHECK((recipient_session IS NULL)=(confirmation_hash IS NULL))
);
CREATE INDEX identity_verification_rate ON identity_verification(initiator,created_at);

-- Authenticator attestation policy.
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

-- Password feedback admission.
-- Only account counters are retained, never password preview inputs or estimates.
CREATE TABLE password_feedback_limit (
 person_id uuid PRIMARY KEY REFERENCES person(id),
 window_start timestamptz NOT NULL,
 requests smallint NOT NULL CHECK(requests BETWEEN 1 AND 30)
);

-- Built-in emergency administrators.
-- Emergency identities have no credential until an authorized enrollment ceremony.
-- Fail on any existing UUID/name collision instead of adopting another identity.
INSERT INTO person(id,name,display_name,revision,created_at,updated_at)
SELECT md5('dgp:person:' || name)::uuid,name,display_name,1,now(),now()
FROM (VALUES ('admin','Platform emergency administrator'),
             ('idm_admin','People emergency administrator')) AS accounts(name,display_name);
INSERT INTO audit_event(id,person_id,actor,action,revision,occurred_at)
SELECT md5('dgp:builtin-created:' || name)::uuid,id,'schema','create',1,now()
FROM person WHERE id IN (md5('dgp:person:admin')::uuid,md5('dgp:person:idm_admin')::uuid);
INSERT INTO group_member(group_id,member_id) VALUES
 (md5('dgp:group:system_admins')::uuid,md5('dgp:person:admin')::uuid),
 (md5('dgp:group:idm_admins')::uuid,md5('dgp:person:idm_admin')::uuid);

-- All writers, including declarations, must preserve these identities. Account
-- validity, credentials and policy remain subject to the ordinary live controls.
CREATE FUNCTION dgp_protect_builtin_person() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF OLD.id IN (md5('dgp:person:admin')::uuid,md5('dgp:person:idm_admin')::uuid) THEN
  IF TG_OP='DELETE' THEN
   RAISE EXCEPTION USING ERRCODE='DG002',MESSAGE='built-in identity cannot be removed';
  END IF;
  IF NEW.id<>OLD.id OR NEW.name<>OLD.name OR NEW.deleted_at IS NOT NULL THEN
   RAISE EXCEPTION USING ERRCODE='DG002',MESSAGE='built-in identity cannot be renamed or recycled';
  END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER builtin_person_guard BEFORE UPDATE OR DELETE ON person
FOR EACH ROW EXECUTE FUNCTION dgp_protect_builtin_person();

-- Membership replacement deletes and reinserts edges in one transaction. Check
-- the final graph, so retaining the mandatory member remains a valid replacement.
CREATE FUNCTION dgp_protect_builtin_membership() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF (OLD.group_id=md5('dgp:group:system_admins')::uuid AND OLD.member_id=md5('dgp:person:admin')::uuid)
 OR (OLD.group_id=md5('dgp:group:idm_admins')::uuid AND OLD.member_id=md5('dgp:person:idm_admin')::uuid) THEN
  IF NOT EXISTS(SELECT 1 FROM group_member WHERE group_id=OLD.group_id AND member_id=OLD.member_id) THEN
   RAISE EXCEPTION USING ERRCODE='DG002',MESSAGE='built-in administration membership is required';
  END IF;
 END IF;
 RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER builtin_membership_guard AFTER DELETE OR UPDATE ON group_member
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION dgp_protect_builtin_membership();

-- Portable primary-password imports.
-- A migration-only password is single factor even after upgrading its hash.
CREATE UNIQUE INDEX credential_imported_primary ON credential(person_id)
  WHERE kind='password' AND revoked_at IS NULL;

-- OAuth device authorization.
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

-- Inbound identity federation.
CREATE UNIQUE INDEX federation_subject_binding
    ON credential(federation_provider,(material->>'subject_hash'))
    WHERE kind='federated' AND revoked_at IS NULL;
CREATE TABLE federation_flow (
    state_hash text PRIMARY KEY,
    browser_hash text NOT NULL,
    credential_id uuid NOT NULL REFERENCES credential(id),
    provider_id uuid NOT NULL REFERENCES federation_provider(id),
    provider_revision bigint NOT NULL,
    reauth_session uuid REFERENCES user_session(id),
    secret text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL DEFAULT clock_timestamp()+interval '5 minutes'
);
CREATE INDEX federation_flow_credential ON federation_flow(credential_id);
CREATE TABLE federation_attempt (
    bucket text PRIMARY KEY,
    window_start timestamptz NOT NULL,
    attempts integer NOT NULL
);

-- Custom directory schema and entry extensions.
-- Custom definitions cannot replace built-in identity or credential schema.
CREATE TABLE custom_definition (
 id uuid PRIMARY KEY,
 kind text NOT NULL CHECK(kind IN ('attribute','class','profile')),
 name text NOT NULL CHECK(name ~ '^x_[a-z][a-z0-9_]{0,61}$'),
 config jsonb NOT NULL CHECK(jsonb_typeof(config)='object'),
 revision bigint NOT NULL DEFAULT 1 CHECK(revision>0),
 deleted_at timestamptz,
 UNIQUE(kind,name)
);
CREATE TABLE entry_extension (
 entry_id uuid PRIMARY KEY REFERENCES directory_entry(id),
 revision bigint NOT NULL CHECK(revision>0),
 classes jsonb NOT NULL DEFAULT '[]' CHECK(jsonb_typeof(classes)='array' AND jsonb_array_length(classes)<=16),
 attributes jsonb NOT NULL DEFAULT '{}' CHECK(jsonb_typeof(attributes)='object')
);
-- Operators never issue DDL from schema input. These indexes cover dependency
-- lookups and remain maintained automatically when values or classes change.
CREATE INDEX extension_classes ON entry_extension USING gin(classes);
CREATE INDEX extension_attributes ON entry_extension USING gin(attributes);
CREATE TRIGGER sync_extension BEFORE INSERT OR UPDATE OR DELETE ON entry_extension
 FOR EACH ROW EXECUTE FUNCTION dgp_sync_guard('entry_id','custom_attributes');

-- Authentication admission.
-- Authentication admission is durable across replicas and stores no raw peer or account names.
CREATE TABLE authentication_attempt (
    bucket text PRIMARY KEY CHECK(length(bucket) BETWEEN 1 AND 256),
    window_start timestamptz NOT NULL,
    attempts integer NOT NULL CHECK(attempts BETWEEN 1 AND 1000000)
);
