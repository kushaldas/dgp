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
   ELSIF attribute='unix_password' AND TG_OP='UPDATE' AND (current_row - ARRAY['failures','locked_until','last_failure']) = (previous - ARRAY['failures','locked_until','last_failure']) THEN RETURN NEW;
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
