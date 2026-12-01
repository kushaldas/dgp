-- Network credentials never participate in interactive or machine authentication.
CREATE TABLE radius_secret (
    person_id uuid PRIMARY KEY REFERENCES person(id),
    material text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE radius_config (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
    config jsonb NOT NULL DEFAULT '{"allowed_groups":[],"vlan_rules":[],"reply_attributes":{}}',
    revision bigint NOT NULL DEFAULT 1
);
INSERT INTO radius_config(singleton) VALUES(true);
