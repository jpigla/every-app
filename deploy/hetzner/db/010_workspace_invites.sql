CREATE TABLE workspace_invites (
  id uuid PRIMARY KEY,
  issuer text NOT NULL,
  email text NOT NULL,
  role text NOT NULL CHECK (role IN ('member','admin')),
  invited_by text NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '7 days',
  code_hash text UNIQUE,
  UNIQUE (issuer,email)
);
ALTER TABLE login_attempts ADD COLUMN invitation_hash text;

-- Same transaction lock as workspace-policy.mjs.
CREATE FUNCTION bootstrap_workspace_owner(realm text, member_id text) RETURNS boolean LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_advisory_xact_lock(704289330543);
  IF EXISTS (
    SELECT 1 FROM members m JOIN group_members g USING (issuer,subject)
    WHERE m.issuer=realm AND m.enabled AND g.group_name='workspace-owner'
  ) THEN RETURN false; END IF;
  PERFORM 1 FROM members WHERE issuer=realm AND subject=member_id AND enabled FOR UPDATE;
  IF NOT FOUND THEN RETURN false; END IF;
  INSERT INTO group_members VALUES (realm,member_id,'workspace-owner') ON CONFLICT DO NOTHING;
  INSERT INTO workspace_admin_audit (issuer,actor,event_type,target)
  VALUES (realm,'operator','workspace.owner_bootstrapped',member_id);
  RETURN true;
END;
$$;
