-- Entry names that parse as UUIDs alias other entries in UUID-or-name lookups
-- and host group selectors. Hyphens are ignored so every form accepted by
-- PostgreSQL, Rust and Python UUID parsers is covered.
--
-- Existing conflicting names cannot be renamed automatically without breaking
-- the references administrators expect, so the upgrade stops and names them.
-- Rename those entries with the previous release, then run the migration again.
DO $$
DECLARE
    conflicting text;
BEGIN
    SELECT string_agg(kind || ' ' || id::text || ' (' || name || ')', ', ' ORDER BY id)
      INTO conflicting
      FROM directory_entry
     WHERE replace(name, '-', '') ~ '^[0-9a-fA-F]{32}$';
    IF conflicting IS NOT NULL THEN
        RAISE EXCEPTION 'entry names must not have the form of a UUID; rename these entries before upgrading: %', conflicting;
    END IF;
END $$;

-- Every person, group and service name is copied into directory_entry by the
-- registry trigger, including recycled entries, so one constraint covers them all.
ALTER TABLE directory_entry
    ADD CONSTRAINT directory_entry_name_not_uuid
    CHECK (replace(name, '-', '') !~ '^[0-9a-fA-F]{32}$');
