CREATE TABLE workspace_provider_caps (
  issuer text NOT NULL,
  app_id text NOT NULL,
  cap_micros bigint,
  unlimited boolean NOT NULL DEFAULT false,
  PRIMARY KEY (issuer,app_id),
  CHECK ((cap_micros IS NOT NULL AND cap_micros BETWEEN 10000 AND 1000000000000 AND NOT unlimited)
    OR (cap_micros IS NULL AND unlimited AND app_id<>''))
);
CREATE TABLE workspace_provider_usage (
  issuer text NOT NULL,
  app_id text NOT NULL,
  month text NOT NULL,
  provider text NOT NULL,
  subject text NOT NULL,
  calls bigint NOT NULL,
  unknown bigint NOT NULL,
  cost_micros bigint NOT NULL,
  PRIMARY KEY (issuer,app_id,month,provider,subject)
);
CREATE TABLE workspace_provider_inflight (
  id uuid PRIMARY KEY,
  issuer text NOT NULL,
  app_id text NOT NULL,
  month text NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT now() + interval '2 minutes'
);
CREATE INDEX workspace_provider_inflight_app ON workspace_provider_inflight (issuer,app_id,month);

ALTER TABLE workspace_provider_usage ADD COLUMN reconciled_unknown bigint NOT NULL DEFAULT 0;
CREATE INDEX workspace_provider_cap_audit ON workspace_admin_audit (issuer,app_id,target) WHERE event_type='cap.reached';

CREATE TABLE workspace_provider_reconciliations (
  issuer text NOT NULL,
  id uuid NOT NULL,
  app_id text NOT NULL,
  month text NOT NULL,
  extra_micros bigint NOT NULL,
  PRIMARY KEY (issuer,id)
);

-- Adds only verified provider costs that aren't already in the ledger.
CREATE FUNCTION reconcile_workspace_provider_usage(realm text, app text, utc_month text, verified_extra bigint, reconciliation_id uuid)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE
  recorded workspace_provider_reconciliations%ROWTYPE;
BEGIN
  IF app <> 'openseo' OR utc_month !~ '^\d{4}-(0[1-9]|1[0-2])$'
      OR reconciliation_id IS NULL OR verified_extra IS NULL OR verified_extra NOT BETWEEN 0 AND 1000000000000 THEN RETURN false; END IF;
  PERFORM pg_advisory_xact_lock(704289330543);
  SELECT * INTO recorded FROM workspace_provider_reconciliations WHERE issuer=realm AND id=reconciliation_id;
  IF FOUND THEN
    RETURN recorded.app_id=app AND recorded.month=utc_month AND recorded.extra_micros=verified_extra;
  END IF;
  IF EXISTS (SELECT 1 FROM workspace_provider_inflight
      WHERE issuer=realm AND app_id=app AND month=utc_month AND expires_at>now()) THEN RETURN false; END IF;
  INSERT INTO workspace_provider_reconciliations VALUES (realm,reconciliation_id,app,utc_month,verified_extra);
  UPDATE workspace_provider_usage SET reconciled_unknown=unknown
    WHERE issuer=realm AND app_id=app AND month=utc_month;
  DELETE FROM workspace_provider_inflight WHERE issuer=realm AND app_id=app AND month=utc_month;
  INSERT INTO workspace_provider_usage (issuer,app_id,month,provider,subject,calls,unknown,cost_micros)
  VALUES (realm,app,utc_month,'operator-reconciliation','',0,0,verified_extra)
  ON CONFLICT (issuer,app_id,month,provider,subject) DO UPDATE
    SET cost_micros=workspace_provider_usage.cost_micros+excluded.cost_micros;
  INSERT INTO workspace_admin_audit (issuer,actor,event_type,target,app_id)
  VALUES (realm,'operator','cap.reconciled',utc_month,app);
  RETURN true;
END;
$$;
