CREATE TABLE ai_request_quota (
  app_id text NOT NULL,
  utc_day date NOT NULL,
  calls integer NOT NULL CHECK (calls>0),
  PRIMARY KEY (app_id, utc_day)
);
