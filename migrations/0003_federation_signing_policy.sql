-- Older snapshots discarded signed ID token and UserInfo requirements. They
-- cannot be validated after the fact; require a fresh trust-anchor resolution.
DELETE FROM oauth_federation_client;
