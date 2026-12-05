-- Rate-limit counters for pgstore.RateLimits. Each row holds the
-- theoretical arrival time (GCRA) of the next attempt for one key; a row
-- whose time has passed is the same as no row. The table is unlogged:
-- counters are disposable, so they skip the write-ahead log, and a crash
-- only resets them.
CREATE UNLOGGED TABLE auth_rate_limits (
  key text PRIMARY KEY,
  tat timestamptz NOT NULL
);

CREATE INDEX auth_rate_limits_tat ON auth_rate_limits (tat);
