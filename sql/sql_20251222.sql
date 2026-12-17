CREATE TABLE gateway.user_daily_identity_stats
(
    id          bigserial
        primary key,
    pubkey      varchar(128) not null,
    type        varchar(32)  not null,
    record_date varchar(10)  not null, -- format: YYYY-MM-DD
    user_agent  jsonb,
    created_at  bigint       not null
);

-- Regular index: optimizes queries by date
CREATE INDEX IF NOT EXISTS ix_user_daily_identity_stats_record_date
    ON gateway.user_daily_identity_stats (record_date);

ALTER TABLE gateway.user_daily_identity_stats
ALTER COLUMN record_date TYPE varchar(20);

ALTER TABLE gateway.user_daily_identity_stats
    ADD COLUMN path varchar(255);

CREATE INDEX CONCURRENTLY ix_udids_record_date_type_pubkey
    ON gateway.user_daily_identity_stats (record_date, type, pubkey);

ALTER TABLE gateway.user_daily_identity_stats
    ADD COLUMN os       varchar(32) default '',
  ADD COLUMN app_name varchar(64) default '',
  ADD COLUMN version  varchar(32) default '';

UPDATE gateway.user_daily_identity_stats
SET
    os       = user_agent->>'OS',
    app_name = user_agent->>'AppName',
    version  = user_agent->>'Version'
WHERE user_agent IS NOT NULL;

CREATE INDEX CONCURRENTLY ix_udids_record_date_os_pubkey
    ON gateway.user_daily_identity_stats (record_date, os, pubkey);


CREATE TABLE gateway.user_daily_identity_first_stats
(
    id          bigserial
        primary key,
    pubkey      varchar(128) not null,
    type        varchar(32)  not null,
    record_date varchar(20)  not null, -- format: YYYY-MM-DD
    user_agent  jsonb,
    os  varchar(32) default '',
    app_name varchar(64) default '',
    version  varchar(32) default '',
    path varchar(255) default '',
    created_at  bigint       not null
);

-- Unique index: ensures only one record per pubkey + type + record_date
CREATE UNIQUE INDEX IF NOT EXISTS ux_user_daily_identity_first_stats_pubkey_type_date
    ON gateway.user_daily_identity_first_stats (pubkey, type, record_date);

-- Regular index: optimizes queries by date
CREATE INDEX IF NOT EXISTS ix_user_daily_identity_first_stats_record_date
    ON gateway.user_daily_identity_first_stats (record_date, type, pubkey, os);

-- Optimization
CREATE UNIQUE INDEX CONCURRENTLY ux_udifs_record_date_type_pubkey
    ON gateway.user_daily_identity_first_stats (record_date, type, pubkey);

CREATE INDEX CONCURRENTLY ix_udifs_record_date_type_os
    ON gateway.user_daily_identity_first_stats (record_date, type, os);

DROP INDEX CONCURRENTLY gateway.ux_user_daily_identity_first_stats_pubkey_type_date;
DROP INDEX CONCURRENTLY gateway.ix_user_daily_identity_first_stats_record_date;
