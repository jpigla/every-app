CREATE TABLE workspace_groups (
  id text PRIMARY KEY,
  issuer text NOT NULL,
  name text NOT NULL,
  description text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX workspace_groups_name ON workspace_groups (issuer, lower(name));

CREATE TABLE workspace_admin_audit (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  issuer text NOT NULL,
  actor text NOT NULL,
  at_ms bigint NOT NULL DEFAULT floor(extract(epoch FROM statement_timestamp()) * 1000),
  event_type text NOT NULL,
  target text,
  decision text,
  outcome text,
  risk text,
  app_id text
);
CREATE INDEX workspace_admin_audit_page ON workspace_admin_audit (issuer, at_ms DESC, id DESC);
CREATE INDEX workspace_admin_audit_retention ON workspace_admin_audit (at_ms);

-- Extend the existing ARD-42 deactivation trigger instead of relying
-- on writers to remember a separate cleanup call.
CREATE FUNCTION purge_workspace_member_credentials(member_issuer text, member_subject text)
RETURNS void LANGUAGE sql AS $$
  DELETE FROM sessions WHERE issuer=member_issuer AND subject=member_subject;
  DELETE FROM personal_tokens WHERE issuer=member_issuer AND subject=member_subject;
  DELETE FROM mcp_oauth_codes WHERE issuer=member_issuer AND subject=member_subject;
  DELETE FROM mcp_oauth_tokens WHERE issuer=member_issuer AND subject=member_subject;
  DELETE FROM openseo_mcp_tokens WHERE issuer=member_issuer AND subject=member_subject;
  DELETE FROM openseo_mcp_oauth_grants WHERE issuer=member_issuer AND subject=member_subject;
  DELETE FROM openseo_mcp_refresh WHERE issuer=member_issuer AND subject=member_subject;
  DELETE FROM openseo_mcp_pending_consent WHERE issuer=member_issuer AND subject=member_subject;
  DELETE FROM openseo_google_attempts WHERE issuer=member_issuer AND subject=member_subject;
  DELETE FROM openseo_google_grants WHERE issuer=member_issuer AND subject=member_subject;
$$;

CREATE OR REPLACE FUNCTION revoke_disabled_member_mcp_connections() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM purge_workspace_member_credentials(NEW.issuer, NEW.subject);
  RETURN NEW;
END;
$$;

SELECT purge_workspace_member_credentials(issuer, subject) FROM members WHERE NOT enabled;

ALTER TABLE openseo_google_grants ADD COLUMN connection_id uuid NOT NULL DEFAULT gen_random_uuid();
CREATE UNIQUE INDEX openseo_google_grants_connection ON openseo_google_grants (connection_id);
