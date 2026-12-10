CREATE TABLE openseo_mcp_pending_consent (
  secret_hash text PRIMARY KEY,
  issuer text NOT NULL,
  subject text NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '5 minutes',
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);
CREATE INDEX openseo_mcp_pending_member ON openseo_mcp_pending_consent(issuer, subject);
CREATE INDEX openseo_mcp_pending_expiry ON openseo_mcp_pending_consent(expires_at);
