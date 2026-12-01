-- Short codes authenticate an explicitly selected pair; they never grant login rights.
CREATE TABLE identity_verification (
 id uuid PRIMARY KEY,
 initiator uuid NOT NULL REFERENCES person(id),
 initiator_session uuid NOT NULL REFERENCES user_session(id),
 recipient uuid NOT NULL REFERENCES person(id),
 recipient_session uuid REFERENCES user_session(id),
 invitation_hash text NOT NULL,
 confirmation_hash text,
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 5),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL,
 confirmed_at timestamptz,
 CHECK(initiator<>recipient),
 CHECK((recipient_session IS NULL)=(confirmation_hash IS NULL))
);
CREATE INDEX identity_verification_rate ON identity_verification(initiator,created_at);
