CREATE TABLE openseo_mcp_tokens (
  issuer text NOT NULL,
  subject text NOT NULL,
  token_hash text NOT NULL UNIQUE,
  email text NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '30 days',
  PRIMARY KEY (issuer, subject),
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);

CREATE INDEX openseo_mcp_tokens_expiry ON openseo_mcp_tokens(expires_at);
