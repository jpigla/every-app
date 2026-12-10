CREATE TABLE members (
  issuer text NOT NULL,
  subject text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  PRIMARY KEY (issuer, subject)
);

CREATE TABLE group_members (
  issuer text NOT NULL,
  subject text NOT NULL,
  group_name text NOT NULL,
  PRIMARY KEY (issuer, subject, group_name),
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);

CREATE TABLE app_grants (
  app_id text NOT NULL,
  issuer text NOT NULL,
  subject text NOT NULL,
  PRIMARY KEY (app_id, issuer, subject),
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);

CREATE TABLE group_grants (
  app_id text NOT NULL,
  group_name text NOT NULL,
  PRIMARY KEY (app_id, group_name)
);

CREATE TABLE sessions (
  token_hash text PRIMARY KEY,
  issuer text NOT NULL,
  subject text NOT NULL,
  email text NOT NULL,
  host text NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '30 minutes',
  FOREIGN KEY (issuer, subject) REFERENCES members ON DELETE CASCADE
);

CREATE INDEX sessions_expiry ON sessions(expires_at);
CREATE INDEX sessions_member ON sessions(issuer, subject);

CREATE TABLE login_attempts (
  state_hash text PRIMARY KEY,
  browser_hash text NOT NULL,
  host text NOT NULL,
  verifier text NOT NULL,
  nonce text NOT NULL,
  return_to text NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '5 minutes'
);

CREATE INDEX login_attempts_expiry ON login_attempts(expires_at);
