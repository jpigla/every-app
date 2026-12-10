CREATE TABLE openseo_google_attempts (
  state_hash text PRIMARY KEY,
  session_hash text NOT NULL,
  issuer text NOT NULL,
  subject text NOT NULL,
  verifier text NOT NULL,
  return_to text NOT NULL,
  consumed_at timestamptz,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '10 minutes',
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);

CREATE INDEX openseo_google_attempts_expiry ON openseo_google_attempts(expires_at);

CREATE TABLE openseo_google_grants (
  issuer text NOT NULL,
  subject text NOT NULL,
  sealed text NOT NULL,
  PRIMARY KEY (issuer, subject),
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);
