# Mosavi-Gateway-Service

The HTTP entry gateway. It is a [Caddy v2](https://caddyserver.com/) server built as a single Go binary with
custom HTTP handler modules compiled in. Clients reach every backend service through it; which backend a
request goes to is decided by the URL path in the Caddy JSON config.

## Handler modules

The modules are registered in `internal/handler` and are used by name in the `handle` list of a route.

| Handler | Options | What it does |
|---|---|---|
| `requestVerifyHandler` | `verify_sign`, `skip_verify_sign_path` | Sets the CORS headers, adds trace IDs, normalizes the client IP / country headers and, when `verify_sign` is true, verifies the request signature (`Pubkey`, `Timestamp`, `Sign` headers), the body size and that the signature was not used before. With `[auth]` enabled it also verifies the login JWT and checks the session and the API access rules. Per-user statistics are written only for requests that passed verification. |
| `timestampHandler` | - | Returns the server time as a Unix timestamp. |
| `deployEnvHandler` | `file_path`, `app_names`, `allowed_hosts` | Serves the environment payload JSON file to clients (see below). |

Besides these, the binary contains the standard Caddy modules and the `caddy-dns/cloudflare` DNS module
(see `main.go`).

### Request signature

For a signed request the gateway builds the string
`Data=<body>&Method=<METHOD>&Path=<path?query>&Pubkey=<pubkey>&Timestamp=<timestamp>&Token=<token>`
(keys sorted, token last), takes the hex MD5 of it, hashes that with SHA-256 and verifies the `Sign` header as
a Schnorr signature with the public key from the `Pubkey` header. `<body>` is the request body: a JSON object
is re-serialized with sorted keys, a body of any other `Content-Type` (or of none) is used as sent, and `{}` is
used when there is no body. The body is always covered (the stream of an HTTP/2 WebSocket, a `CONNECT` request,
is not a request body): a request whose body differs from what was signed is rejected. The `pubkey` / `timestamp` / `sign` query parameters are left out of `<path?query>`. `<token>` is
`Token` from `env.toml`, or the raw JWT when the JWT flow applies. The details are in `internal/process.go`.

- **Public key format.** `Pubkey` must be the 32-byte x-only key as exactly 64 lower-case hex characters; any other
  spelling (upper or mixed case, other lengths) is rejected with 401. The services compare public keys as strings,
  so this is the only form that reaches them. The verified key is forwarded as the only `Pubkey` header.
- **Timestamp window.** `Timestamp` (Unix seconds) may differ from the gateway's clock by at most `TimeOut`
  seconds (`[basic]` in `env.toml`, 60 in the sample).
- **One-time signatures.** The signature of a request that is not a plain `GET` / `HEAD` read (`POST`, `PUT`,
  `DELETE`, ...) and of a WebSocket handshake is accepted once: the same request sent again is rejected with 401.
  Sign every request anew, with fresh BIP-340 auxiliary randomness (the iOS app and `cmd/smoke` do); a client that
  signs deterministically and sends the same state-changing request twice within one second gets the second one
  rejected. A plain `GET` / `HEAD` stays repeatable within the timestamp window, because media players send several
  range requests with the same signed headers; such a repeat can only read the same resource again. A signature
  is recorded only after every other check of the request passed (signature, login credentials, session).
  - **With `[redis] Addr` set** used signatures are kept in Redis, so that every gateway instance sharing it sees
    them. A deployment with more than one gateway instance must set it. While that Redis does not answer, the
    check fails closed: state-changing requests and WebSocket handshakes are answered with 503 (plain reads keep
    working) and an error is logged at most every 5 seconds; nothing is kept in local memory instead, since another
    instance could not see it.
  - **Without Redis** (one gateway instance) they are kept in the gateway process's memory, at most 500,000
    entries (up to about 75 MB). One public key may hold at most `MaxSignaturesPerPubkey` (`[basic]`, default 1000) of
    them, which is one timestamp window (`TimeOut` + 5 s); beyond that its requests get 429 until its entries expire,
    other keys are not affected. Expired entries are removed every second. If the cache is still full (many keys
    sending at a high rate), the oldest entries are dropped so that the gateway keeps serving everyone, and a warning
    is logged; a dropped signature could be replayed until its timestamp expires. Use Redis if that trade-off is not
    acceptable.
- **Body size.** The gateway reads at most `MaxBodyBytes` (`[basic]`, default 8 MiB) of a body to verify it and
  answers a longer one with 413 before parsing it. `caddy-dev.json` also limits every request body to the same
  size with Caddy's `request_body` handler (except `CONNECT`, whose body is an HTTP/2 WebSocket stream); keep the
  two values equal when you change one. The largest body the app sends (a group member list with encrypted keys)
  is well under the default; uploaded files do not pass through the gateway (the app uploads them to S3 with
  presigned URLs).

The gateway verifies every request the same way, whatever client or client version sent it: it does not read the
version in the `User-Agent` (or any other version header) to skip or relax the signature, the body coverage or
the JWT check.

## Background task

- **Periodic environment payload update** (`internal/cron/update_env_task.go`): once at startup and then every
  5 minutes, fetches the URL in `SlackUrl` (with `GetEnvToken` as bearer token) and writes the JSON response to
  the file named by `ENVFilePath`. With `SlackUrl` empty the task does not run (one line at startup says so). A
  failed run is logged as a warning, from the third consecutive failure on as an error (then once an hour while it
  keeps failing).

## Build

Go 1.26.0 or later is required (see `go.mod`). Build with Go 1.26.12 or later: earlier releases have known
standard-library vulnerabilities. `go.mod` names `toolchain go1.26.12`, so an older Go (1.21 or later) downloads
that version by itself unless `GOTOOLCHAIN=local` is set.

```bash
go build
```

This produces the `Mosavi-Gateway-Service` binary, which is the Caddy command line with the modules above built in.

## Run locally

[docs/SELF_HOSTING.md](docs/SELF_HOSTING.md) is a step-by-step guide that brings up the gateway together with
the other backend services and verifies the result. For the gateway alone:

1. Create the PostgreSQL schema and tables with the scripts in `sql/` (apply them in file-name order, inside
   the database the gateway will use). Run them once, on a database without the `gateway` tables:
   `init_20240418.sql` drops and recreates `gateway.req_log` (the request log), and `sql_20251222.sql` fails
   when its tables already exist. The gateway connects to PostgreSQL at startup and exits if the
   connection cannot be opened. This applies to every subcommand, because the database is opened before the
   Caddy command line runs.
   [`docs/maintenance/stats_user_agent_minimize.sql`](docs/maintenance/stats_user_agent_minimize.sql) is not part of
   this setup: it is an optional, irreversible clean-up only for a database that an older gateway wrote to.
2. Copy `env.example.toml` to `env.toml` and fill in the placeholders.
3. Start the gateway from the repository root:

```bash
./Mosavi-Gateway-Service run --config ./caddy-dev.json
# or, without building first
go run . run --config ./caddy-dev.json
```

`caddy-dev.json` is a complete routing config for a local setup: it listens on `:8088` and routes to the
default local addresses of the other services (Mosavi-Api-Service `127.0.0.1:2445`, Mosavi-WsGateway-Service `127.0.0.1:9000`,
relay `127.0.0.1:7447`, Mosavi-Group-Service `127.0.0.1:9004`, Mosavi-Channel-Service `127.0.0.1:8200`,
Mosavi-Moments-Service `127.0.0.1:9001`, Mosavi-Call-Service `127.0.0.1:8400`, Mosavi-FileUpload-Service
`127.0.0.1:8300`). Change the `dial` addresses if your services run elsewhere. The services' internal routes
(`/internal/...`, `/api/v1/internal/...`, `/api/v1/ephemeral/internal/...`, `/api/v2/internal/...`) and the
relay paths `/v2/ws/query/config`, `/v2/ws/reload`, `/v2/ws/info` and `/v2/ws/internal/...` are answered with 403;
keep that when you write your own config. Its `logging` section keeps signatures, credentials and client addresses
out of Caddy's log (Caddy writes the request it failed to handle, and with an access log every request); keep it
as well:

- the request headers `Pubkey`, `Sign`, `Token-Id`, `Authorization`, `Proxy-Authorization`, `Cookie`, `Device-Id`,
  `Username` and `User-Agent`, and the headers that carry a client address (`X-Forwarded-For`, `X-Real-IP`,
  `Cf-Connecting-Ip`, `Cf-Connecting-Ipv6`, `True-Client-Ip`, `X-Client-Ip`, `Forwarded`) are removed, and so are
  the request fields `remote_ip`, `remote_port` and `client_ip`;
- the logged URI is cut after `/download` and after an `/org` path segment (`/api/v1/download/*`,
  `/api/v2/download/*`, `/v1/org/*`; the rest of a download path works as a download credential), in any letter
  case, also percent-encoded;
- the values of the `pubkey`, `sign`, `timestamp` and `token-id` (`token_id`, `tokenid`) query parameters of the
  logged URI are replaced with `REDACTED` (any letter case, also percent-encoded).

`cmd/smoke` is a small reference client. `go run ./cmd/smoke run -gateway http://127.0.0.1:8088 -token <Token>`
signs requests the way an app does and checks the main flows through the gateway.

Requests that match no route are answered with 403 by the last route of the sample (for example
`/.well-known/*` or `/favicon.ico` sent by a browser). When testing with a browser you can add routes like
these in front of it:

```json
[
  {
    "match": [
      {
        "path": [
          "/.well-known/*"
        ]
      }
    ],
    "handle": [
      {
        "handler": "static_response",
        "status_code": 204,
        "body": ""
      }
    ],
    "terminal": true
  },
  {
    "match": [
      {
        "host": [
          "localhost"
        ],
        "path": [
          "/favicon.ico"
        ]
      }
    ],
    "handle": [
      {
        "handler": "static_response",
        "status_code": 302,
        "headers": {
          "Location": [
            "https://example.com/favicon.ico"
          ]
        }
      }
    ],
    "terminal": true
  }
]
```

## Trace IDs

`requestVerifyHandler` reads the `Trace-Id` and `Root-Trace-Id` request headers. When `Trace-Id` is missing it
generates one (a random UUID); when `Root-Trace-Id` is missing it uses the `Trace-Id`. It then sets both headers
on the request it forwards, so the upstream service sees the same IDs. Clients do not have to send them. The
gateway's log lines for a request carry them in the fields `root_trace_id` and `trace_id`.

## Logs

The gateway's own lines are JSON objects on stderr (keys `ts`, `level`, `logger` = `gateway`, `caller`, `msg`, plus
fields), next to Caddy's own JSON lines. The level is `[basic] LogLevel` in `env.toml` (default `info`; the
environment variable `LOG_LEVEL` overrides it), the format `[basic] LogFormat` (`json`, or `console` for local
use). Caddy's own lines follow the `logging` section of the Caddy config.

- `info`: start-up and configuration, and one line per request the gateway refuses because of the request
  (`request refused` with status, code, reason, method, masked path and masked public key).
- `warn` / `error`: degraded operation and server-side faults. While Redis or the auth database is down, the
  failure is logged at most once per 5 or 30 seconds with the number of suppressed occurrences, not once per
  request. Errors carry a stack trace; panics are recovered and logged with their stack.
- `debug`: per-request details (the verification result and the final status of each request, a refusal whose
  cause is on the gateway's side) and every SQL statement (placeholders only, never the values).

Public keys and token ids appear only shortened (first 4 and last 4 characters); client addresses, signatures,
tokens, request bodies, query strings and download paths beyond their prefix never appear.

## Client IP and country

`requestVerifyHandler` determines the client IP and country of each request. The client IP is the address Caddy
determines for the connection (its `client_ip` variable): the address of the connecting peer, unless the peer is
listed in the server's `trusted_proxies`; then Caddy takes the address from the header the proxy writes it to (see
below). The gateway never reads `Cf-Connecting-Ip`, `X-Real-IP` or `X-Forwarded-For` itself, so a client cannot
choose the address the services see or the country is looked up for. On the forwarded request the gateway sets
`X-Real-IP` and `X-Forwarded-For` to that address alone and removes `Cf-Connecting-Ip` (the client's values are
removed, also when spelled with `_` instead of `-` or in other letter case); it also sets `X-Country-Code`. The
country also appears in the gateway's debug log.

Caddy's `reverse_proxy` handles `X-Forwarded-For` on its own: when the peer is a trusted proxy it appends the
peer's address to the header it received. So that the services see only the client IP, every `reverse_proxy` in
`caddy-dev.json` sets the two headers itself and removes `Cf-Connecting-Ip`. This also covers the routes without
`requestVerifyHandler` (file downloads, the call service's hook and health routes). Keep it on every
`reverse_proxy` of your own config:

```json
{
  "handler": "reverse_proxy",
  "upstreams": [{ "dial": "127.0.0.1:2445" }],
  "headers": {
    "request": {
      "set": { "X-Forwarded-For": ["{http.vars.client_ip}"], "X-Real-IP": ["{http.vars.client_ip}"] },
      "delete": ["Cf-Connecting-Ip"]
    }
  }
}
```

By default the country is the `Cf-Ipcountry` header, else the `X-Country-Code` header, else the GeoIP lookup of the
client IP (see `GeoLite2-Country.mmdb` below). Those headers are only trustworthy when Cloudflare is in front of the
gateway and sets them; otherwise they come from the client, which can send any value.

The environment variable `GW_STRICT_CLIENT_GEO` (read at startup; default off, `1`, `true`, `yes` or `on` turns it
on) makes the gateway ignore the country headers the client sent:

- The country comes only from the GeoIP lookup of the client IP described above (Caddy's `client_ip`: the
  connecting peer, or with a trusted proxy the address from `client_ip_headers`), so another host cannot choose
  the address the country is looked up for.
- The client's `X-Country-Code`, `Cf-Ipcountry` and `X-Appengine-Country` headers are removed (also when spelled
  with `_` instead of `-` or in other letter case), and `X-Country-Code` and `Cf-Ipcountry` are set to the
  gateway's value. When no country is found (private address, no GeoIP database, no match), none is set.

If the gateway is behind Cloudflare, a reverse proxy or a load balancer, list it as a trusted proxy in your Caddy
config. Otherwise every request gets the proxy's address as its client IP: the services see only the proxy, and
in strict mode there is no country (the address is usually private). Add these keys next to `listen` in the server
object (`apps` > `http` > `servers` > `gateway` in `caddy-dev.json`), with the address ranges of your proxies
instead of `10.0.0.0/8` (for Cloudflare, its published address ranges):

```json
"trusted_proxies": { "source": "static", "ranges": ["10.0.0.0/8"] },
"trusted_proxies_strict": 1,
"client_ip_headers": ["X-Forwarded-For"],
```

`client_ip_headers` names the header the proxy passes the client address in (Caddy's default is
`X-Forwarded-For`; a proxy that sets the address in another header, for example `Cf-Connecting-Ip`, is configured
with that header instead). Only requests whose peer is a trusted proxy are read this way. For `X-Forwarded-For` the
proxy must append the address it received the connection from; with `trusted_proxies_strict` Caddy reads the header
from the right and takes the first address that is not a trusted proxy, so an address the client put in front is
skipped. Without `trusted_proxies_strict` Caddy takes the leftmost entry, which the client can set.

The client IP is determined the same way in both modes. No open-source Mosavi service bases a decision on the
country; turn the switch on if a service of yours reads `X-Country-Code` and Cloudflare is not in front of the
gateway. Behind Cloudflare you can leave it off; if you turn it on there, list Cloudflare in `trusted_proxies` as
above, otherwise the client IP is a Cloudflare address.

## Tests

```bash
go test . ./internal/...
```

`go test .` checks the routing of `caddy-dev.json` (internal routes answered with 403, signature checks and
upstreams of the client routes) and its log filter, and runs it in Caddy with a test upstream to check the client
IP headers every proxied route forwards (no peer trusted, a trusted proxy, `client_ip_headers`) and the request
body limit (413 over the limit, WebSockets not cut).

The Redis tests in `internal/repo` (replay cache, activity keys) start a temporary `redis-server` on a free
loopback port and stop it afterwards; they are skipped when `redis-server` is not installed.

The tests under `test/` that touch `user_daily_identity_stats` need an `env.toml` and a reachable PostgreSQL
database, and they insert and delete rows there; run them only against a test database.
`internal/auth/db_integration_test.go` is built only with `-tags authdb` and needs `AUTH_TEST_DSN`.

## Configuration and data files

None of the files below are included in this repository; they are specific to a deployment.

| File | Expected at | Purpose |
|---|---|---|
| `env.toml` | The working directory, or one of its three parent directories | Gateway configuration. Required: the gateway does not start without it. `env.example.toml` lists every key that is read, with placeholder values. |
| Caddy config | Passed with `run --config <file>` | Routing. `caddy-dev.json` is a working sample for a local setup; supply your own upstream addresses and host names for a real deployment. |
| `GeoLite2-Country.mmdb` | `internal/data/GeoLite2-Country.mmdb`, relative to the working directory | Country lookup by client IP. Optional. |
| Environment payload JSON | The path given as `file_path` of `deployEnvHandler`, and `ENVFilePath` in `env.toml` | The environment configuration that `deployEnvHandler` delivers to clients. |
| TLS certificate and key | Wherever your Caddy config points | Only needed if Caddy terminates TLS with your own certificate. |

**GeoLite2-Country.mmdb.** The database is not redistributed here. Download GeoLite2 Country from
[MaxMind](https://www.maxmind.com/) under their license and place it at the path above. If the file is
missing, the gateway logs a warning at startup and skips the IP lookup; the country then comes only from the
`Cf-Ipcountry` / `X-Country-Code` request headers, and with `GW_STRICT_CLIENT_GEO` on there is no country at all
(see "Client IP and country").

**Environment payload files.** `deployEnvHandler` reads the file on every request and returns its content as
the JSON response; the only requirement in the code is that the file contains a JSON object. Access is limited
by the `AppName` field of the client `User-Agent` (`app_names`) or by the request host (`allowed_hosts`). The
periodic update task writes the same kind of file: it stores the response of `SlackUrl` with these fields:
`ok`, `oldest`, `messages` (each with `subtype`, `text`, `type`, `ts`, `bot_id`, `blocks`), `has_more`,
`pin_count`, `channel_actions_ts`, `channel_actions_count` and `response_metadata.next_cursor`. Clients read
`messages[0].text`; its format is described under "Connecting a client" in
[docs/SELF_HOSTING.md](docs/SELF_HOSTING.md), and `cmd/smoke env` writes such a file. The code does not link
`file_path` and `ENVFilePath`; to serve what the task fetches, point both at the same file and make sure its
directory exists. The sample `caddy-dev.json` serves the file at `/env` and `/devTest`.

**Auth tables.** With `[auth]` enabled the gateway reads (never writes) the tables `auth_session`,
`auth_session_event`, `auth_signing_key` and `auth_api_permission` through the `[authSql]` connection. They are
owned by the auth service and are not created by the scripts in `sql/`; the columns the gateway reads can be
seen in `internal/auth/db.go`.

## Documentation

- [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md) - run the whole backend on one machine and verify it

## Trademarks

"Mosavi" and the Mosavi logo are trademarks and are not licensed under the AGPL. If you distribute a
modified version or run it as a public service, use your own name and logo so that it cannot be confused with the
official Mosavi service.

## License

Copyright (C) 2026 Mosavi

Mosavi-Gateway-Service is licensed under the [GNU Affero General Public License v3.0](LICENSE).
