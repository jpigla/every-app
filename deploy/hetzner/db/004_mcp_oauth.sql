CREATE TABLE mcp_oauth_codes (
  digest text PRIMARY KEY,
  issuer text NOT NULL,
  subject text NOT NULL,
  email text NOT NULL,
  client_id text NOT NULL,
  app_id text NOT NULL,
  redirect_uri text NOT NULL,
  challenge text NOT NULL,
  scope text NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '2 minutes',
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);

CREATE TABLE mcp_oauth_tokens (
  digest text PRIMARY KEY,
  id uuid NOT NULL UNIQUE,
  issuer text NOT NULL,
  subject text NOT NULL,
  email text NOT NULL,
  client_id text NOT NULL,
  app_id text NOT NULL,
  scope text NOT NULL CHECK (scope IN ('mcp:read','mcp:read mcp:write')),
  expires_at timestamptz NOT NULL DEFAULT now() + interval '1 hour',
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);

CREATE INDEX mcp_oauth_codes_member ON mcp_oauth_codes (issuer, subject);
CREATE INDEX mcp_oauth_tokens_member ON mcp_oauth_tokens (issuer, subject);
CREATE INDEX mcp_oauth_codes_expiry ON mcp_oauth_codes (expires_at);
CREATE INDEX mcp_oauth_tokens_expiry ON mcp_oauth_tokens (expires_at);

CREATE FUNCTION revoke_disabled_member_mcp_connections() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  DELETE FROM mcp_oauth_codes WHERE issuer=NEW.issuer AND subject=NEW.subject;
  DELETE FROM mcp_oauth_tokens WHERE issuer=NEW.issuer AND subject=NEW.subject;
  RETURN NEW;
END;
$$;

CREATE TRIGGER revoke_disabled_member_mcp_connections
  AFTER UPDATE OF enabled ON members
  FOR EACH ROW WHEN (OLD.enabled AND NOT NEW.enabled)
  EXECUTE FUNCTION revoke_disabled_member_mcp_connections();
