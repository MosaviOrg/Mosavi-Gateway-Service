-- Run this file inside the database the gateway uses ([sql] Name in env.toml).
create schema if not exists gateway;
drop table if exists gateway.req_log;
create table gateway.req_log
(
    id          bigserial
        primary key,
    pubkey      varchar(255) not null,
    base_url    varchar(255) not null,
    method      varchar(50)  not null,
    path        text,
    data        text,
    exec_result text,
    user_agent  varchar(255),
    ip          varchar(255),
    timestamp   bigint default 0,
    created_at  bigint
);

ALTER TABLE gateway.req_log
    ADD COLUMN header text;

ALTER TABLE gateway.req_log
ALTER
COLUMN user_agent TYPE text;
