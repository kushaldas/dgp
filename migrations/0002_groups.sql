-- A common namespace also provides foreign-key targets for polymorphic members.
CREATE TABLE directory_entry (
    id uuid PRIMARY KEY,
    name varchar(64) NOT NULL UNIQUE,
    kind text NOT NULL CHECK (kind IN ('person', 'service', 'group')),
    deleted_at timestamptz
);
INSERT INTO directory_entry SELECT id, name, 'person', deleted_at FROM person;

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
