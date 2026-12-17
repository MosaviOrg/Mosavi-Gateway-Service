-- =====================================================================
-- OPTIONAL MAINTENANCE SCRIPT. NOT PART OF SETUP.
--
-- Do not apply this file when you set up a database: it is not one of the
-- scripts in sql/, and a database created by the current gateway does not
-- need it. It is only for a database that an older gateway wrote to, which
-- stored the whole parsed User-Agent (device model, screen resolution,
-- language, ...) in the daily identity statistics.
--
-- The current gateway stores only these User-Agent keys:
--   Version, Build, OS, OSVersion (major version only), AppName, TimeZoneID
-- (internal/util/useragent/stats.go).
--
-- Section 1 is read-only. Sections 2, 3 and 4 delete or overwrite data and
-- cannot be undone: take a backup first and run them by hand, one at a time.
-- The schema name below is "gateway"; replace it if your gateway tables live
-- in another schema.
--
-- record_date is the date in UTC+9 as the gateway writes it
-- ("YYYY-MM-DD UTC+9"), so the age conditions below compare its first ten
-- characters with a UTC+9 date.
-- =====================================================================


-- ---------------------------------------------------------------------
-- 1. Read-only: how many rows still carry other keys, and their age
--    (run before and after the other sections)
-- ---------------------------------------------------------------------
SELECT 'user_daily_identity_first_stats' AS tbl,
       count(*)                                                    AS total_rows,
       count(*) FILTER (WHERE user_agent ?| array['Device','Resolution','Language','Env'])
                                                                   AS rows_with_device_keys,
       min(left(record_date, 10))                                  AS oldest_day,
       max(left(record_date, 10))                                  AS newest_day,
       count(*) FILTER (WHERE left(record_date, 10) <
             to_char(((now() AT TIME ZONE 'UTC') + interval '9 hours')::date - 150, 'YYYY-MM-DD'))
                                                                   AS rows_older_than_150_days
FROM gateway.user_daily_identity_first_stats
UNION ALL
SELECT 'user_daily_identity_stats',
       count(*),
       count(*) FILTER (WHERE user_agent ?| array['Device','Resolution','Language','Env']),
       min(left(record_date, 10)),
       max(left(record_date, 10)),
       count(*) FILTER (WHERE left(record_date, 10) <
             to_char(((now() AT TIME ZONE 'UTC') + interval '9 hours')::date - 150, 'YYYY-MM-DD'))
FROM gateway.user_daily_identity_stats;


-- ---------------------------------------------------------------------
-- 2. Irreversible: reduce user_agent to the stored keys
--    (user_daily_identity_first_stats)
--    Runs in batches of 50,000 rows; repeat until it reports UPDATE 0.
--    The os / app_name / version columns are not changed, so the active
--    user counts computed from them stay the same.
-- ---------------------------------------------------------------------
WITH batch AS (
    SELECT id
    FROM gateway.user_daily_identity_first_stats
    WHERE user_agent IS NOT NULL
      AND jsonb_typeof(user_agent) = 'object'
      AND (
            EXISTS (SELECT 1 FROM jsonb_object_keys(user_agent) AS k
                    WHERE k NOT IN ('Version','Build','OS','OSVersion','AppName','TimeZoneID'))
         OR user_agent->>'OSVersion' LIKE '%.%'
      )
    ORDER BY id
    LIMIT 50000
)
UPDATE gateway.user_daily_identity_first_stats t
SET user_agent = (
    SELECT COALESCE(
               jsonb_object_agg(e.k,
                   CASE WHEN e.k = 'OSVersion' THEN to_jsonb(split_part(e.v, '.', 1))
                        ELSE to_jsonb(e.v) END),
               '{}'::jsonb)
    FROM jsonb_each_text(t.user_agent) AS e(k, v)
    WHERE e.k IN ('Version','Build','OS','OSVersion','AppName','TimeZoneID')
      AND e.v <> ''
)
FROM batch
WHERE t.id = batch.id;


-- ---------------------------------------------------------------------
-- 3. Irreversible: the older table user_daily_identity_stats
--    The current gateway does not write this table and no service reads
--    it. Either empty it (below), or keep it and run the section 2 UPDATE
--    against user_daily_identity_stats instead.
-- ---------------------------------------------------------------------
DELETE FROM gateway.user_daily_identity_stats;
-- (For a large table: TRUNCATE gateway.user_daily_identity_stats; needs the TRUNCATE privilege.)


-- ---------------------------------------------------------------------
-- 4. Irreversible: delete rows older than 150 days
--    (user_daily_identity_first_stats)
--    Mosavi-Api-Service does this every day when its [GatewayStats]
--    RetentionDays setting is above 0 (default 150). Use this section only
--    for a one-off cleanup without that job. Runs in batches of 50,000
--    rows; repeat until it reports DELETE 0.
-- ---------------------------------------------------------------------
WITH old AS (
    SELECT id
    FROM gateway.user_daily_identity_first_stats
    WHERE left(record_date, 10) <
          to_char(((now() AT TIME ZONE 'UTC') + interval '9 hours')::date - 150, 'YYYY-MM-DD')
    ORDER BY id
    LIMIT 50000
)
DELETE FROM gateway.user_daily_identity_first_stats t
USING old
WHERE t.id = old.id;
