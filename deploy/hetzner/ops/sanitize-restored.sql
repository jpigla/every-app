BEGIN;

TRUNCATE sessions, login_attempts;

DO $$
BEGIN
  IF to_regclass('public.workspace_provider_inflight') IS NOT NULL THEN
    UPDATE workspace_provider_inflight SET expires_at=now()-interval '1 second';
  END IF;
  IF to_regclass('public.workspace_invites') IS NOT NULL THEN TRUNCATE workspace_invites; END IF;
  IF to_regclass('public.personal_tokens') IS NOT NULL THEN TRUNCATE personal_tokens; END IF;
  IF to_regclass('public.mcp_oauth_tokens') IS NOT NULL THEN TRUNCATE mcp_oauth_tokens, mcp_oauth_codes; END IF;
  IF to_regclass('public.openseo_mcp_tokens') IS NOT NULL THEN TRUNCATE openseo_mcp_tokens; END IF;
  IF to_regclass('public.openseo_mcp_oauth_grants') IS NOT NULL THEN TRUNCATE openseo_mcp_oauth_grants; END IF;
  IF to_regclass('public.openseo_mcp_refresh') IS NOT NULL THEN TRUNCATE openseo_mcp_refresh; END IF;
  IF to_regclass('public.openseo_mcp_pending_consent') IS NOT NULL THEN TRUNCATE openseo_mcp_pending_consent; END IF;
END $$;

COMMIT;
