ALTER TABLE members ADD COLUMN verified_email text;

UPDATE members m SET verified_email = recent.email
FROM (
  SELECT DISTINCT ON (issuer, subject) issuer, subject, email
  FROM sessions WHERE expires_at > now()
  ORDER BY issuer, subject, expires_at DESC
) recent
WHERE m.issuer = recent.issuer AND m.subject = recent.subject AND m.enabled;
