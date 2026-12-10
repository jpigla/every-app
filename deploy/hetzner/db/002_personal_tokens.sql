CREATE TABLE personal_tokens (
  id uuid PRIMARY KEY,
  token_hash text NOT NULL UNIQUE,
  issuer text NOT NULL,
  subject text NOT NULL,
  email text NOT NULL,
  label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 80),
  app_id text NOT NULL,
  scope text NOT NULL CHECK (scope IN ('*', 'mcp:read')),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);

CREATE INDEX personal_tokens_member ON personal_tokens (issuer, subject);
CREATE INDEX personal_tokens_expiry ON personal_tokens (expires_at);

-- Re-enabling a member does not reactivate credentials from before deactivation.
CREATE FUNCTION revoke_disabled_member_credentials() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM sessions WHERE issuer=NEW.issuer AND subject=NEW.subject;
  UPDATE personal_tokens SET revoked_at=now()
    WHERE issuer=NEW.issuer AND subject=NEW.subject AND revoked_at IS NULL;
  RETURN NEW;
END;
$$;

CREATE TRIGGER revoke_disabled_member_credentials
  AFTER UPDATE OF enabled ON members
  FOR EACH ROW WHEN (OLD.enabled AND NOT NEW.enabled)
  EXECUTE FUNCTION revoke_disabled_member_credentials();
