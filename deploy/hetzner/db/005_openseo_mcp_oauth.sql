CREATE TABLE openseo_mcp_oauth_grants (
  secret_hash text PRIMARY KEY,
  issuer text NOT NULL,
  subject text NOT NULL,
  email text NOT NULL,
  client_id text NOT NULL,
  redirect_uri text,
  challenge text,
  scope text NOT NULL CHECK (scope IN ('mcp:read', 'mcp:write')),
  expires_at timestamptz NOT NULL,
  CHECK ((redirect_uri IS NULL) = (challenge IS NULL)),
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);

CREATE INDEX openseo_mcp_oauth_member ON openseo_mcp_oauth_grants (issuer, subject);
CREATE INDEX openseo_mcp_oauth_expiry ON openseo_mcp_oauth_grants (expires_at);
