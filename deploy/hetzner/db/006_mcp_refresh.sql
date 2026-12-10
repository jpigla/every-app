ALTER TABLE openseo_mcp_oauth_grants ADD COLUMN offline boolean NOT NULL DEFAULT false;
ALTER TABLE openseo_mcp_oauth_grants ADD COLUMN family uuid;
CREATE INDEX openseo_mcp_oauth_family ON openseo_mcp_oauth_grants(family) WHERE family IS NOT NULL;

CREATE TABLE openseo_mcp_refresh (
  secret_hash text PRIMARY KEY,
  family uuid NOT NULL,
  issuer text NOT NULL,
  subject text NOT NULL,
  email text NOT NULL,
  client_id text NOT NULL,
  scope text NOT NULL CHECK (scope IN ('mcp:read','mcp:write')),
  expires_at timestamptz NOT NULL,
  rotate_after timestamptz NOT NULL DEFAULT now() + interval '30 seconds',
  used boolean NOT NULL DEFAULT false,
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);
CREATE INDEX openseo_mcp_refresh_family ON openseo_mcp_refresh(family);
CREATE INDEX openseo_mcp_refresh_member ON openseo_mcp_refresh(issuer, subject);
CREATE INDEX openseo_mcp_refresh_expiry ON openseo_mcp_refresh(expires_at);
