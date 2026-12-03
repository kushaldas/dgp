-- Older snapshots discarded signed ID token and UserInfo requirements. They
-- cannot be validated after the fact; require a fresh trust-anchor resolution.
DELETE FROM oauth_federation_client;

-- Crypto-mode changes made before scheduled-key reconciliation was introduced
-- may have left a future rotation that conflicts with the configured signer.
-- Retained active keys remain available for verification; signer construction
-- fails closed if an incompatible key has already become primary.
DELETE FROM oauth_key AS scheduled_key
USING oauth_client AS client
WHERE scheduled_key.client_id = client.id
  AND scheduled_key.activate_at > now()
  AND scheduled_key.public_jwk->>'alg' IS DISTINCT FROM
      CASE WHEN client.config @> '{"legacy_crypto": true}'::jsonb
           THEN 'RS256' ELSE 'ES256' END;
