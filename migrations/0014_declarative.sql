-- Only successfully committed contents suppress subsequent application.
CREATE TABLE entry_migration (
 id uuid PRIMARY KEY, digest text NOT NULL, filename text NOT NULL,
 applied_at timestamptz NOT NULL DEFAULT now()
);
