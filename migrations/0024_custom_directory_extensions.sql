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
