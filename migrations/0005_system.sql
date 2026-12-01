-- Domain configuration is separate from authentication key material.
CREATE TABLE domain_config (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    display_name varchar(256) NOT NULL DEFAULT 'DGP',
    allow_easter_eggs boolean NOT NULL DEFAULT false,
    hmac_names boolean NOT NULL DEFAULT false,
    revision bigint NOT NULL DEFAULT 1
);
INSERT INTO domain_config DEFAULT VALUES;
CREATE TABLE denied_name (name varchar(64) PRIMARY KEY);
CREATE TABLE name_memorial (
    name_hash text PRIMARY KEY,
    owner uuid NOT NULL
);
ALTER TABLE service_account ADD COLUMN name_history jsonb NOT NULL DEFAULT '[]';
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
ALTER TABLE domain_config ADD COLUMN origin text;
