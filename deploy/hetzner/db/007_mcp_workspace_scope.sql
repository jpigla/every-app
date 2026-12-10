ALTER TABLE openseo_mcp_oauth_grants ADD COLUMN workspace boolean NOT NULL DEFAULT false;
ALTER TABLE openseo_mcp_refresh ADD COLUMN workspace boolean NOT NULL DEFAULT false;
