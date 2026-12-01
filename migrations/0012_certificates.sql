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
