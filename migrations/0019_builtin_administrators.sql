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
