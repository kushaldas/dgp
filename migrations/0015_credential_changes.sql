-- Keep enrollment time immutable; older passwords fall back to created_at.
ALTER TABLE credential ADD COLUMN password_changed_at timestamptz;
