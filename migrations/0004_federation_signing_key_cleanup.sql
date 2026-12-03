-- Migration 0003 originally shipped without this cleanup and was later edited
-- in place, so databases that applied the first version never ran it. Repeat
-- it here; the statement only removes rows that are still incompatible, so
-- running it on a database that already applied the edited 0003 is harmless.
--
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
