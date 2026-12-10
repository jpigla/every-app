CREATE TABLE workspace_invitation_mail_attempts (
  issuer text NOT NULL,
  day date NOT NULL,
  recipient_key text NOT NULL CHECK (recipient_key ~ '^[0-9a-f]{64}$')
);
CREATE INDEX workspace_invitation_mail_budget
  ON workspace_invitation_mail_attempts (issuer,day,recipient_key);
