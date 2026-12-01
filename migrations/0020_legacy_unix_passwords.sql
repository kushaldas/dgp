-- Keyed import fingerprints survive verification upgrades, never local replacement.
ALTER TABLE unix_password ADD COLUMN import_fingerprint text;
CREATE OR REPLACE FUNCTION dgp_sync_guard() RETURNS trigger LANGUAGE plpgsql AS $$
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
