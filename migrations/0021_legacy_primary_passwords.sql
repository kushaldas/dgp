-- A migration-only password is single factor even after upgrading its hash.
ALTER TABLE credential DROP CONSTRAINT credential_kind_check;
ALTER TABLE credential ADD CONSTRAINT credential_kind_check
  CHECK(kind IN ('mfa','passkey','attested_passkey','password'));
ALTER TABLE credential ADD COLUMN import_fingerprint text;
CREATE UNIQUE INDEX credential_imported_primary ON credential(person_id)
  WHERE kind='password' AND revoked_at IS NULL;
