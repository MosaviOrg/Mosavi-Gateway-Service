# Running the Mosavi backend yourself

This guide brings up the whole open-source backend on one machine and proves that it works end to end. Every
command block can be pasted into a shell as it is; the blocks build on the variables set in step 0.

## What you get

| Component | Repository | Listens on | Role |
|---|---|---|---|
| Gateway | [Mosavi-Gateway-Service](https://github.com/MosaviOrg/Mosavi-Gateway-Service) | `:8088` | The only public entry point. Verifies request signatures and routes by path. |
| WebSocket gateway | [Mosavi-WsGateway-Service](https://github.com/MosaviOrg/Mosavi-WsGateway-Service) | `127.0.0.1:9000` | Client WebSocket: Nostr traffic to the relay, plus pushes from the services. |
| Switchboard | [Mosavi-Switchboard-Service](https://github.com/MosaviOrg/Mosavi-Switchboard-Service) | `127.0.0.1:8017` | Tells the services when a user comes online or goes offline. Reached only by the WebSocket gateway. |
| Relay | [Mosavi-Relay-Service](https://github.com/MosaviOrg/Mosavi-Relay-Service) | `127.0.0.1:7447` | Nostr relay that stores and serves events (uses [eventstore](https://github.com/MosaviOrg/Mosavi-Eventstore)). |
| API | [Mosavi-Api-Service](https://github.com/MosaviOrg/Mosavi-Api-Service) | `127.0.0.1:2445` | Profiles and general HTTP API. |
| Groups | [Mosavi-Group-Service](https://github.com/MosaviOrg/Mosavi-Group-Service) | `127.0.0.1:9004` | Group chat membership and group keys. |
| Channels | [Mosavi-Channel-Service](https://github.com/MosaviOrg/Mosavi-Channel-Service) | `127.0.0.1:8200` | Channels (community chat). |
| Moments | [Mosavi-Moments-Service](https://github.com/MosaviOrg/Mosavi-Moments-Service) | `127.0.0.1:9001` | Moments (posts, comments, likes, privacy settings). |

The services share one PostgreSQL database (one schema each) and one Redis. The shared Go packages are in
[Mosavi-Go-Common](https://github.com/MosaviOrg/Mosavi-Go-Common).

Two more services are open source but need an account with an outside provider, so they are not part of the
walk-through; see [Optional services](#optional-services):

| Component | Repository | Listens on | Needs |
|---|---|---|---|
| Calls | [Mosavi-Call-Service](https://github.com/MosaviOrg/Mosavi-Call-Service) | `127.0.0.1:8400` | A [Stream](https://getstream.io) application (voice / video). |
| File upload | [Mosavi-FileUpload-Service](https://github.com/MosaviOrg/Mosavi-FileUpload-Service) | `127.0.0.1:8300` | An AWS S3 bucket and a DynamoDB table (it also uses the shared PostgreSQL and Redis). |

Not part of the open-source set, and therefore not available in a self-hosted setup: mobile push notifications,
the wallet, the CMS (translations, version announcements) and the login-session (JWT) service. The backend
starts and the flows below work without them.

## Requirements

- Go 1.26.12 or later (earlier Go releases have known standard-library vulnerabilities that these services reach;
  an older Go downloads the version a repository needs by itself, unless `GOTOOLCHAIN=local` is set) and a C compiler (the relay uses cgo)
- PostgreSQL and a role that may create a database and schemas (this guide was tested with PostgreSQL 15)
- Redis (tested with Redis 8)
- `git`, `curl`, `openssl`, `psql` / `createdb`

## 0. Settings

```bash
export WORK="$HOME/mosavi-backend"          # where everything is cloned and run
export PGHOST=127.0.0.1 PGPORT=5432 PGUSER=postgres PGPASSWORD=postgres PGDATABASE=mosavi
export REDIS_HOST=127.0.0.1 REDIS_PORT=6379
export GATEWAY_TOKEN="$(openssl rand -hex 16)"   # shared signing token (clients need it, see "Connecting a client")
export EVENT_KEY="$(openssl rand -hex 32)"       # Nostr key the channel service signs its announcements with
```

## 1. Get and build the code

```bash
mkdir -p "$WORK" && cd "$WORK"
for r in Mosavi-Relay-Service Mosavi-Switchboard-Service Mosavi-WsGateway-Service Mosavi-Api-Service Mosavi-Group-Service Mosavi-Channel-Service Mosavi-Moments-Service Mosavi-Gateway-Service; do
  [ -d "$r" ] || git clone "https://github.com/MosaviOrg/$r.git"
done
(cd Mosavi-Relay-Service && go build -o nostr-relay .)
(cd Mosavi-Switchboard-Service && go build -o switchboard .)
(cd Mosavi-WsGateway-Service && go build -o ws-gateway .)
(cd Mosavi-Api-Service && go build -o api-service .)
(cd Mosavi-Group-Service && go build -o group-service .)
(cd Mosavi-Channel-Service && go build -o channel-service .)
(cd Mosavi-Moments-Service && go build -o moments-service .)
(cd Mosavi-Gateway-Service && go build -o gateway . && go build -o smoke ./cmd/smoke)
```

## 2. Create the database

Each service creates its own tables at startup, but not its schema. The gateway's tables come from SQL files.

```bash
cd "$WORK"
createdb "$PGDATABASE"
psql -v ON_ERROR_STOP=1 -q -c 'CREATE SCHEMA relay; CREATE SCHEMA moss_api; CREATE SCHEMA mosavi_user; CREATE SCHEMA mosavi_group; CREATE SCHEMA mosavi_channel; CREATE SCHEMA mosavi_moments;'
psql -v ON_ERROR_STOP=1 -q -f Mosavi-Gateway-Service/sql/init_20240418.sql -f Mosavi-Gateway-Service/sql/sql_20251222.sql
```

## 3. Start the services

Each block starts one process in the background, writes its log next to the binary and waits until it answers.
Start them in this order: the relay creates tables the other services read.

**Relay.** `search_path=relay` puts the event table into the `relay` schema, where Mosavi-Api-Service and the group service
expect it. Redis lets the relay forward events written by the group service to connected clients.
The `NOSTR_RELAY_CHANNEL_SEND_PERM_*` settings turn on the channel send-permission check: before the relay stores a
channel message (kind 4001), however it arrives, it asks the channel service (started below) whether the sender may
post in that channel, and refuses messages of muted, blacklisted and non-member users with `blocked: <reason>`.
While the channel service does not answer, channel messages are refused (`blocked: channel permission check
unavailable`). The channel service publishes its own notices as channel messages signed with `EVENT_KEY`, so its
public key is exempt.

> **Required.** `NOSTR_RELAY_CHANNEL_SEND_PERM_URL` must be set on every deployment that runs the channel service. The
> relay is the only place that checks every channel message: the WebSocket gateway checks single `["EVENT"` frames
> only, and clients also publish through `["EVENTS"` batch frames, which reach the relay unchecked by the gateway.
> With the URL set the check is on (`enforce`) even if `NOSTR_RELAY_CHANNEL_SEND_PERM_MODE` is not set; without it, or
> with `NOSTR_RELAY_CHANNEL_SEND_PERM_MODE=off`, the relay logs a warning at startup and any user can post in any
> channel. Keep `NOSTR_RELAY_CHANNEL_SEND_PERM_MODE=enforce` as below.

```bash
cd "$WORK/Mosavi-Relay-Service"
EVENT_PUBKEY="$("$WORK/Mosavi-Gateway-Service/smoke" pubkey "$EVENT_KEY")"
DRIVER=postgresql \
DATABASE_URL="postgres://$PGUSER:$PGPASSWORD@$PGHOST:$PGPORT/$PGDATABASE?sslmode=disable&search_path=relay" \
SERVICE_URL=ws://127.0.0.1:7447 \
NOSTR_RELAY_REDIS_ADDR="$REDIS_HOST:$REDIS_PORT" NOSTR_RELAY_FANOUT_MODE=dual \
NOSTR_RELAY_CHANNEL_SEND_PERM_MODE=enforce NOSTR_RELAY_CHANNEL_SEND_PERM_URL=http://127.0.0.1:8200 \
NOSTR_RELAY_CHANNEL_SEND_PERM_EXEMPT_PUBKEYS="$EVENT_PUBKEY" \
NOSTR_RELAY_ANON_QUERY_MODE=enforce \
NOSTR_RELAY_QUERY_POLICY_MODE=enforce NOSTR_RELAY_SCOPE_MODE=enforce NOSTR_RELAY_SCOPE_SYNC_WAIT=on \
nohup ./nostr-relay -addr 127.0.0.1:7447 > relay.log 2>&1 &
echo $! > relay.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 -H 'Accept: application/nostr+json' http://127.0.0.1:7447 >/dev/null && echo "relay is up"
```

**Switchboard.** The WebSocket gateway opens one Switchboard connection for every client connection. Switchboard turns
those into online / offline events for the services, which react by sending what the user may have missed while
offline: pending group ownership transfers, group notices, pending join requests, a pending channel ownership
transfer, unread moments interactions. The app clears its pending transfers whenever it reconnects and waits for this
re-send, so without Switchboard they disappear. Switchboard does not verify signatures and trusts the `Pubkey` header
it receives: keep it on `127.0.0.1` or a private network that only the WebSocket gateway can reach. `SwitchboardDB`
must be the database the services and the WebSocket gateway use for pushes (1 below), and `MomentsDB` the moments
service's database (3 below).

```bash
cd "$WORK/Mosavi-Switchboard-Service"
cat > env.toml <<EOF
[Basic]
Env = "release"
HttpAddress = "127.0.0.1:8017"

[Redis]
Host = "$REDIS_HOST"
Port = $REDIS_PORT
Password = ""
TLS = false
SwitchboardDB = 1
MomentsDB = 3
EOF
nohup ./switchboard > switchboard.log 2>&1 &
echo $! > switchboard.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:8017/health && echo " switchboard is up"
```

**WebSocket gateway.** Clients hold one WebSocket (`/ws`). Nostr frames go to the relay, and the pushes the services
write to Redis are delivered to the clients by this gateway: `GW_PUSH_REDIS_URL` must name the Redis database the
services push to (database 1 below). `GW_SB_URL` points it at Switchboard. `GW_CHANNEL_SERVICE_BASE_URL` (the
channel service started below) turns on the channel send-permission check: before a channel message (a single
`EVENT` of kind 4001) goes to the relay, the gateway asks the channel service whether the sender may post, so muted,
banned and non-member users cannot. When the channel service does not answer, the message is refused
(`blocked: channel permission check unavailable`) until the service is back; `GW_SEND_PERM_ON_ERROR=allow` lets it through
instead.
The relay checks every channel message again (see above), including those sent in `EVENTS` batches, which this
check does not see.

```bash
cd "$WORK/Mosavi-WsGateway-Service"
GW_LISTEN=127.0.0.1:9000 GW_RELAY_URL=ws://127.0.0.1:7447/ GW_SB_URL=ws://127.0.0.1:8017/chat-call/ws \
GW_PUSH_REDIS_URL="redis://$REDIS_HOST:$REDIS_PORT/1" GW_CHANNEL_SERVICE_BASE_URL=http://127.0.0.1:8200 \
nohup ./ws-gateway > ws-gateway.log 2>&1 &
echo $! > ws-gateway.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:9000/healthz && echo " ws-gateway is up"
```

**Mosavi-Api-Service.** It answers group member lookups only for members of the group and for trusted services:
`TrustedServicePubkeys` lists the public keys of services that look up groups for their users (the call service is
added in [Calls](#calls)). It also deletes the gateway's daily statistics rows older than 150 days, once after start-up
and then every day (`[GatewayStats] RetentionDays`; `0` keeps them).

```bash
cd "$WORK/Mosavi-Api-Service"
cat > env.toml <<EOF
[Basic]
Env = "debug"
HttpAddress = "127.0.0.1:2445"
FeedbackLimit = 10
TrustedServicePubkeys = []

[Sql]
Host = "$PGHOST"
Port = "$PGPORT"
User = "$PGUSER"
Password = "$PGPASSWORD"
Name = "$PGDATABASE"
Path = "moss_api"
SSLMode = "disable"
Timezone = "UTC"

[MosaviGroupDB]
Host = "$PGHOST"
Port = "$PGPORT"
User = "$PGUSER"
Password = "$PGPASSWORD"
Name = "$PGDATABASE"
Path = "mosavi_group"
SSLMode = "disable"
Timezone = "UTC"

[MosaviUserDB]
Host = "$PGHOST"
Port = "$PGPORT"
User = "$PGUSER"
Password = "$PGPASSWORD"
Name = "$PGDATABASE"
Path = "mosavi_user"
SSLMode = "disable"
Timezone = "UTC"

[Redis]
Host = "$REDIS_HOST"
Port = "$REDIS_PORT"
DB = 0
TLS = false

[Relays]
MossRelays = ["ws://127.0.0.1:7447"]

[ChannelService]
BaseUrl = "http://127.0.0.1:8200"
EOF
nohup ./api-service > api-service.log 2>&1 &
echo $! > api-service.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:2445/health && echo " api-service is up"
```

**Group service.** It writes its pushes to the Redis push streams (database 1) that the WebSocket gateway reads.

```bash
cd "$WORK/Mosavi-Group-Service"
cat > env.toml <<EOF
[basic]
Env = "debug"
HttpAddress = "127.0.0.1:9004"
LogLevel = "info"
OwnerTransferExpirationSec = 604800

[dbConfig]
Host = "$PGHOST"
Port = "$PGPORT"
User = "$PGUSER"
Password = "$PGPASSWORD"
Database = "$PGDATABASE"
Schema = "mosavi_group"
RelaySchema = "relay"
SSLMode = "disable"
TimeZone = "UTC"

[redisConfig]
Host = "$REDIS_HOST"
Port = $REDIS_PORT
DB = 0
SwitchboardDB = 1
Password = ""
TLS = false

[switchboard]
SwitchboardCategory = "group-chat"
EOF
nohup ./group-service > group-service.log 2>&1 &
echo $! > group-service.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:9004/health && echo " group-service is up"
```

**Channel service.**

```bash
cd "$WORK/Mosavi-Channel-Service"
cat > env.toml <<EOF
[basic]
Env = "debug"
HttpAddress = "127.0.0.1:8200"
LogLevel = "info"
MosaviEventNsec = "$EVENT_KEY"

[dbConfig]
Host = "$PGHOST"
Port = "$PGPORT"
User = "$PGUSER"
Password = "$PGPASSWORD"
Database = "$PGDATABASE"
Schema = "mosavi_channel"
UserSchema = "mosavi_user"
SSLMode = "disable"
TimeZone = "UTC"

[switchboard]
Category = "channel-chat"

[switchboard.redis]
Addr = "$REDIS_HOST:$REDIS_PORT"
DB = 1
TLS = false

[relay]
URLs = ["ws://127.0.0.1:7447"]

[internalConfig]
MossAPIBaseUrl = "http://127.0.0.1:2445"
EOF
nohup ./channel-service --mode=server > channel-service.log 2>&1 &
echo $! > channel-service.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:8200/health && echo " channel-service is up"
```

**Moments service.** It needs a key pair of its own (clients encrypt request bodies to the public key); `smoke
keypair` prints a fresh one.

```bash
cd "$WORK/Mosavi-Moments-Service"
read -r MOMENTS_SK MOMENTS_PK <<< "$("$WORK/Mosavi-Gateway-Service/smoke" keypair)"
cat > env.toml <<EOF
[Basic]
Env = "debug"
HttpAddress = "127.0.0.1:9001"
MosaviServiceNpub = "$MOMENTS_PK"
MosaviServiceNesc = "$MOMENTS_SK"
MaxForwardConcurrency = 10

[Sql]
Host = "$PGHOST"
Port = "$PGPORT"
User = "$PGUSER"
Password = "$PGPASSWORD"
Database = "$PGDATABASE"
Schema = "mosavi_moments"
SSLMode = "disable"
Timezone = "UTC"

[Redis]
Host = "$REDIS_HOST"
Port = "$REDIS_PORT"
Password = ""
MomentsDB = 3
SwitchboardDB = 1
TLS = false

[Switchboard]
SwitchboardCategories = ["moments"]

[TableSharding]
Strategy = "dynamic"
StartYear = 2025
StartMonth = 2
PeriodMonths = 6
EOF
nohup ./moments-service > moments-service.log 2>&1 &
echo $! > moments-service.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:9001/health && echo " moments-service is up"
```

**Gateway.** `caddy-dev.json` already routes to the addresses used above. The last-but-one command writes the
environment file that the gateway serves at `/env` (see "Connecting a client").

```bash
cd "$WORK/Mosavi-Gateway-Service"
cat > env.toml <<EOF
[basic]
Env = "dev"
Token = "$GATEWAY_TOKEN"
TimeOut = 60
DBMaxRetries = 3
DBRetryInterval = 1
ENVFilePath = "internal/data/dev-env.json"
SlackUrl = ""
GetEnvToken = ""

[sql]
Host = "$PGHOST"
Port = $PGPORT
User = "$PGUSER"
Password = "$PGPASSWORD"
Name = "$PGDATABASE"
Path = "gateway"
SSLMode = "disable"
Timezone = "UTC"

[redis]
Addr = "$REDIS_HOST:$REDIS_PORT"
Password = ""
DB = 2
TLS = false
PoolSize = 10

[auth]
Enabled = false
EOF
mkdir -p internal/data
./smoke env -token "$GATEWAY_TOKEN" -domain 127.0.0.1:8088 > internal/data/dev-env.json
nohup ./gateway run --config caddy-dev.json > gateway.log 2>&1 &
echo $! > gateway.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:8088/health && echo " gateway is up"
```

## 4. Check that it works

`smoke` is a small reference client (source: [`cmd/smoke`](../cmd/smoke/main.go)). It creates two random
accounts and talks to the gateway exactly like an app does.

```bash
cd "$WORK/Mosavi-Gateway-Service"
./smoke run -gateway http://127.0.0.1:8088 -token "$GATEWAY_TOKEN"
```

Expected: every line starts with `PASS` and the last line is `all checks passed`. The checks cover

- request signing: a signed request is accepted, an unsigned one and a wrongly signed one are rejected
- profile creation through Mosavi-Api-Service, and the profile event arriving on the relay
- the WebSocket path gateway -> ws-gateway -> relay: publish an event and read it back
- a push: when the second account joins the channel, the channel service's "member joined" push arrives on the
  owner's WebSocket, delivered by ws-gateway
- the online path: right after a WebSocket connects, the group service's online re-send (category `group-chat`)
  arrives on it, which needs Switchboard and the group service's stream consumer
- channels: create, join with a second account, list "my channels" (Mosavi-Api-Service calling the channel service), and
  the channel announcements arriving on the relay
- a group key sync call to the group service
- two read calls to the moments service (privacy settings, square feed)

To stop everything:

```bash
cd "$WORK" && for f in */*.pid; do kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; done
```

## Optional services

These two services are routed by `caddy-dev.json` as well, but each needs something this guide cannot create
for you. Their blocks use placeholders in angle brackets and are not part of the checks in step 4.

### Calls

[Mosavi-Call-Service](https://github.com/MosaviOrg/Mosavi-Call-Service) keeps the call state and signalling;
audio and video go through [Stream](https://getstream.io). You need a Stream Video application: its API key,
its API secret, a call type, and a webhook that points at `https://<your gateway>/chat-callsvc-stream/hooks/stream`
(see the service's README for the details). The service looks up group members, group keys and burn-after-reading
settings at Mosavi-Api-Service directly, not through the gateway, and stores its tables in a schema it creates
itself. `switchboardDB` must be the push database (1), as for the other services. It signs the call records it
publishes to the relay with the `[nostr]` key; the app needs its public key (see "Connecting a client"). The route
prefix `/chat-callsvc-stream` is the one the Mosavi clients call. Mosavi-Api-Service answers its group member
lookups only from a trusted service key, so the block adds the call service's public key to
`TrustedServicePubkeys` of Mosavi-Api-Service and restarts it; without that, group calls fail with code `4709`, and
the burn-after-read lookup for call records is refused, so call records are published without a timer.

```sh
cd "$WORK"
git clone https://github.com/MosaviOrg/Mosavi-Call-Service.git && cd Mosavi-Call-Service
go build -o call-service .
read -r CALL_SK CALL_PK <<< "$("$WORK/Mosavi-Gateway-Service/smoke" keypair)"
cd "$WORK/Mosavi-Api-Service"
sed "s/^TrustedServicePubkeys = .*/TrustedServicePubkeys = [\"$CALL_PK\"]/" env.toml > env.toml.new && mv env.toml.new env.toml
API_PID="$(cat api-service.pid)"; kill "$API_PID"
while kill -0 "$API_PID" 2>/dev/null; do sleep 0.2; done
nohup ./api-service >> api-service.log 2>&1 &
echo $! > api-service.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:2445/health && echo " api-service is up"
cd "$WORK/Mosavi-Call-Service"
cat > env.toml <<EOF
[basic]
env = "release"
httpAddress = "127.0.0.1:8400"
pathPrefix = "/chat-callsvc-stream"

[sql]
host = "$PGHOST"
port = $PGPORT
user = "$PGUSER"
password = "$PGPASSWORD"
database = "$PGDATABASE"
schema = "mosavi_call"
sslMode = "disable"
timezone = "UTC"

[redisconfig]
host = "$REDIS_HOST"
port = $REDIS_PORT
password = ""
switchboardDB = 1
tls = false

[stream]
apiKey = "<stream-api-key>"
apiSecret = "<stream-api-secret>"
callType = "<call-type>"
systemUserID = "callsvc"

[moss]
apiBaseUrl = "http://127.0.0.1:2445"
groupMembersPath = "/api/v1/group/members"
userGroupsPath = "/api/v1/group/user-groups"
userGroupsGenKey = "/api/v1/group/gen-pubkey"
ephemeralPath = "/api/v1/ephemeral"
apiRequestPubkey = "$CALL_PK"
apiRequestPrikey = "$CALL_SK"
apiRequestToken = "$GATEWAY_TOKEN"

[nostr]
requestPubkey = "$CALL_PK"
requestPrikey = "$CALL_SK"
relays = ["ws://127.0.0.1:7447"]
EOF
nohup ./call-service > call-service.log 2>&1 &
echo $! > call-service.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:8400/chat-callsvc-stream/health && echo " call-service is up"
cd "$WORK/Mosavi-Gateway-Service" && ./smoke run -gateway http://127.0.0.1:8088 -token "$GATEWAY_TOKEN" -calls
```

With `-calls`, `smoke` also asks the call service for the caller's active calls through the gateway. That
proves the routing and the lookup at Mosavi-Api-Service; it does not place a call. Offline wake-up of a callee
needs the push service, which is not open source: without `moss.pushServiceBaseUrl` only online devices ring.

### File upload

[Mosavi-FileUpload-Service](https://github.com/MosaviOrg/Mosavi-FileUpload-Service) hands out presigned upload
URLs for an AWS S3 bucket, records the uploads in a DynamoDB table and serves downloads. You need the bucket, the
table (partition key `file_id`, a string) and AWS credentials that may use both. The service also uses the shared
PostgreSQL and Redis: at start-up it creates its tables in the schema named by `[Sql] Path` (the schema itself
must exist; it exits when it cannot) and its health check pings Redis. The block generates `SigningKey` with
`openssl rand -hex 32`: the service refuses to start with a placeholder or with fewer than 32 characters. Legacy
download links are signed with it, so keep the same value across restarts. Its README lists every setting.

```sh
cd "$WORK"
git clone https://github.com/MosaviOrg/Mosavi-FileUpload-Service.git && cd Mosavi-FileUpload-Service
go build -o file-upload-service .
psql -v ON_ERROR_STOP=1 -q -c 'CREATE SCHEMA IF NOT EXISTS file_upload;'
SIGNING_KEY="${SIGNING_KEY:-$(openssl rand -hex 32)}"
cat > env.toml <<EOF
[Basic]
Env = "debug"
HttpAddress = "127.0.0.1:8300"
SigningKey = "$SIGNING_KEY"

[Sql]
Host = "$PGHOST"
Port = "$PGPORT"
User = "$PGUSER"
Password = "$PGPASSWORD"
Name = "$PGDATABASE"
Path = "file_upload"
SSLMode = "disable"
Timezone = "UTC"

[Redis]
Host = "$REDIS_HOST"
Port = "$REDIS_PORT"
Password = ""
DB = 4
TLS = false

[Aws]
AwsAccessKey = "<aws-access-key-id>"
AwsSecretAccessKey = "<aws-secret-access-key>"
AwsRegion = "<region>"

[PresignedUpload]
Bucket = "<bucket>"
Region = "<region>"
AwsAccessKey = "<aws-access-key-id>"
AwsSecretAccessKey = "<aws-secret-access-key>"
DynamoDBTable = "<dynamodb-table>"
MaxFileSize = 1073741824
MinPartSize = 5242880
MaxTotalParts = 10000
PresignExpiry = 3600

[Remote]
Mode = "db"
EOF
nohup ./file-upload-service > file-upload-service.log 2>&1 &
echo $! > file-upload-service.pid
curl -s --retry 30 --retry-connrefused --retry-delay 1 http://127.0.0.1:8300/health && echo " file-upload-service is up"
```

The gateway sends `/api/v2/upload/*`, `/api/v2/download/*` and `/api/v1/download/*` to it.

An upload that is never completed leaves its parts in the bucket and its record in the table. Add an S3 lifecycle
rule that aborts incomplete multipart uploads (`AbortIncompleteMultipartUpload`, for example after 1 day, prefix
`files/`) and enable DynamoDB TTL on the `ttl` attribute; the service README ("Upload size and clean-up") has the
commands. The service checks the total size of the uploaded parts when an upload is completed and aborts it when
it is larger than declared or than `MaxFileSize`. Uploads are deduplicated only within the same uploader by default;
`[PresignedUpload] CrossUserDedup = true` lets the first uploader of a file decide what everyone else gets (see the
service README), so leave it off unless every user is trusted.

## Connecting a client

Every client needs the gateway address and the signing token (`GATEWAY_TOKEN`). The request signature is
described in the [README](../README.md#request-signature); `sign()` in `cmd/smoke/main.go` is a complete
implementation. A client of your own must send `Pubkey` as 64 lower-case hex characters and sign every request
anew with fresh auxiliary randomness: the gateway accepts a state-changing request's signature only once. Upload
`file_id` values must be 64 lower-case hex characters, optionally followed by `_thumb`.

**The Mosavi iOS app** takes its server settings from `AppConfig.plist`, which is built into the app (the app's
README describes the file); it does not download `/env`. Set the keys as follows:

| `AppConfig.plist` key | Value |
|---|---|
| `baseDomain` | The host name of your gateway, without a scheme. The app builds every server URL from it (`https://<baseDomain>/...`, `wss://<baseDomain>/...`). |
| `apiKey` | The signing token, `GATEWAY_TOKEN` (`Token` in the gateway's `env.toml`). |
| `relayServiceServerPubkey` | The call service's Nostr public key, `CALL_PK` (`[nostr] requestPubkey` in its `env.toml`). The app accepts call records only from this key. |
| `clientKey` | A secp256k1 private key in hex that you generate once (for example the first value printed by `smoke keypair`) and put into every build of your app. No server setting refers to it. The app stores the key of each group without join review at the group service, encrypted to this key, so anyone who has a build of your app can read those groups; `NoReviewJoinDisabled = true` in the group service's `[basic]` section turns such groups off. |
| `encryptedFileSalt` | 32 random bytes in hex (`openssl rand -hex 32`), the same in every build of your app. No server setting refers to it; file uploads fail when it is empty. |
| `crowdinDistributionHash`, `messageVersionRulesDecryptKey`, `appStoreURL` | Not related to this backend; may stay empty. |

**The iOS app needs TLS.** It only uses `https://` and `wss://` URLs, and iOS App Transport Security blocks plain
HTTP, so the plain-HTTP gateway on `:8088` of this walk-through is not enough: serve the gateway over TLS at
`baseDomain`, with a certificate the device trusts (see "Before you expose it").

**The environment file.** The gateway can also hand client settings to clients that download them at start-up
instead of building them in. The file is served at `/env` and is a JSON document of the form
`{"messages":[{"text":"{\"hex\":\"<base64>\"}"}]}`. The base64 payload is AES-256-CBC (PKCS#7 padding) of a JSON
object with the client settings: `ENV`, `VERSION`, `BASE_DOMAIN` (the host the client should call) and `API_KEY`
(the signing token). The AES key and IV are compiled into such a client, so use the same pair when you generate
the file:

```bash
cd "$WORK/Mosavi-Gateway-Service"
./smoke env -token "$GATEWAY_TOKEN" -domain your.domain.example -key <64 hex chars> -iv <32 hex chars> > internal/data/dev-env.json
```

Who may download the file is decided by the `/env` route in `caddy-dev.json`: a request whose `User-Agent`
contains `AppName/<name>` is accepted when `<name>` is listed in `app_names` (when `app_names` is not set, only
`Mosavi` is accepted); any other request is accepted when its `Host` is listed in `allowed_hosts`. Add your app
name and host name there.

## Logs

Every service writes its log to stderr; the blocks above send it to a `.log` file next to the binary. With production
settings each line is one JSON object. The levels are `debug`, `info`, `warn` and `error`:

- `error`: server-side faults that need an operator, such as database or Redis failures and recovered panics. These
  lines carry a stack trace.
- `warn`: degraded but handled situations, such as a dependency that does not answer or a setting that falls back to
  its default.
- `info`: start-up, shutdown and the effective configuration, periodic counters and summaries, and events worth
  noticing (for example a refused request or a completed upload).
- `debug`: per-request and per-message detail. Use it only while investigating.

A request refused because of the client (bad input, no permission, a limit) is never logged at `error`. A failure
that repeats for every request during an outage is rate-limited. Public keys appear only shortened to their first
and last four characters. Client IP addresses, keys, signatures, tokens and other credentials, request bodies and
message content are not logged at any level.

Several services take their log defaults from `Env`. With `Env = "debug"`, as in the blocks above, the API and the
moments service log at `debug` in a human-readable console format, and the file upload service writes console lines
at `info`. Switchboard does the same with `Env = "debug"`; its block above uses `release`.

Every service accepts the environment variable `LOG_LEVEL` (`debug`, `info`, `warn` or `error`), which overrides its
configured level; for example, start a service with `LOG_LEVEL=debug` while investigating it.

| Service | Level | Format | Note |
|---|---|---|---|
| Gateway | `[basic] LogLevel` (default `info`); `LOG_LEVEL` overrides it | `[basic] LogFormat`: `json` (default) or `console` | `Env` does not change logging. Caddy writes its own JSON lines to the same stderr, as set in the `logging` section of the Caddy config. With `SlackUrl` empty the environment file update task is off; one `info` line at start-up says so. |
| WebSocket gateway | `LOG_LEVEL` (default `info`) | `LOG_FORMAT`: `json` (default) or `text` (key=value) | |
| Switchboard | `[Basic] LogLevel`; `LOG_LEVEL` overrides it | `[Basic] LogFormat`: `json` or `console`; `LOG_FORMAT` overrides it | Empty: `info` and `json`. With `Env = "debug"` the defaults are `debug` and `console`; with `"test"` the format is `console`. |
| Relay | `LOG_LEVEL` (default `info`) | always JSON | `NOSTR_RESOURCE_MONITOR_LOG=on`: resource metrics once a minute at `info`, connection and subscription traces at `debug`. `EVENTSTORE_SQL_LOG=on` (an eventstore setting): every SQL statement (placeholders only) at `debug`. The `debug` lines also need `LOG_LEVEL=debug`. |
| API | `[Basic] LogLevel`; `LOG_LEVEL` overrides it | `[Basic] LogFormat`: `json` or `console` | Empty: `info` and `json` with `Env = "release"`, `debug` and `console` otherwise. |
| Groups | `[basic] LogLevel` (default `info`); `LOG_LEVEL` overrides it | `[basic] LogFormat`: `json` (default) or `console` | `Env` does not change logging. |
| Channels | `[basic] LogLevel` (default `info`); `LOG_LEVEL` overrides it | always JSON | An unknown level logs a warning, and `info` is used. |
| Moments | `[Basic] LogLevel`; `LOG_LEVEL` overrides it | from `Env`: JSON with `release`, console with `debug` or `test` | Empty level: `info` with `Env = "release"`, `debug` with `debug` or `test`. |
| Calls | `[basic] logLevel` (default `info`); `CALLSVC_BASIC_LOGLEVEL` or `LOG_LEVEL` overrides it | always JSON | When both variables are set, `CALLSVC_BASIC_LOGLEVEL` wins. |
| File upload | `[Basic] LogLevel` (default `info`); `LOG_LEVEL` overrides it | from `Env`: console with `debug`, JSON otherwise | |

## Before you expose it

- **Only the gateway checks who is calling.** Mosavi-Api-Service, the group, channel, moments, call and file upload
  services, the relay, the WebSocket gateway and Switchboard trust the `Pubkey` header they receive. Keep them on `127.0.0.1` or a private network,
  and let clients reach nothing but the gateway. `caddy-dev.json` does not route `/chat-call/*` to Switchboard; only the
  WebSocket gateway connects to it. The WebSocket gateway (`GW_LISTEN`), Switchboard (`HttpAddress`) and the call
  service (`httpAddress`) listen on `127.0.0.1` when no address is set; any other address needs that isolation (see
  "Network exposure" in their READMEs).
- The internal routes of the services (`/internal/...` of Mosavi-Api-Service, the group and channel services;
  `/api/v1/internal/...` and `/api/v1/ephemeral/internal/...` of Mosavi-Api-Service; `/api/v2/internal/...` of the
  file upload service), and the relay's HTTP endpoints other than `/query` are for internal use. `caddy-dev.json` answers them with 403 or does not route them at all, and
  `go test .` in Mosavi-Gateway-Service checks this; keep it that way in your own config.
- `caddy-dev.json` also removes an `X-Mosavi-Via` header sent by clients from every request, and answers file
  downloads with `Content-Security-Policy: sandbox` and `X-Content-Type-Options: nosniff`; keep both in your own config.
- The gateway verifies every request the same way, whatever client version it claims: there is no setting that
  lets older clients skip the signature or sign without the body.
- The signature covers the request body whatever its `Content-Type`, and the signature of a state-changing request
  (anything but a plain `GET` / `HEAD`) or of a WebSocket handshake is accepted only once. The gateway remembers used
  signatures in Redis (`[redis] Addr` in its `env.toml`, set in step 3). **Running more than one gateway instance
  requires Redis.** While that Redis does not answer, the gateway refuses state-changing requests and WebSocket
  handshakes with 503 rather than risk a replay, so keep Redis available. Without `[redis] Addr` (one instance only)
  the gateway keeps used signatures in its own memory; see "One-time signatures" in its README for the per-key
  limit (429) and what happens when that memory is full. A captured signed `GET` can still be repeated unchanged
  until its timestamp is `TimeOut` seconds old.
- Request bodies are limited to 8 MiB: `MaxBodyBytes` in the gateway's `[basic]` section and the `request_body`
  route of `caddy-dev.json`; larger requests are answered with 413. Keep both in your own config.
- Put TLS in front of the gateway (the iOS app requires it). Caddy can terminate TLS itself; see the Caddy
  documentation.
- The gateway forwards the client IP (`X-Real-IP`, `X-Forwarded-For`) and a client country (`X-Country-Code`) to
  the services. The client IP is the address Caddy determines for the connection: the gateway replaces or removes
  the `X-Real-IP`, `X-Forwarded-For` and `Cf-Connecting-Ip` headers a client sends, and every `reverse_proxy` in
  `caddy-dev.json` sets the two headers from Caddy's `client_ip`; keep that in your own config. If Cloudflare, a
  reverse proxy or a load balancer sits in front of the gateway, list it in `trusted_proxies` of the server in
  your Caddy config, with `trusted_proxies_strict` (and `client_ip_headers` if it passes the client address in
  another header than `X-Forwarded-For`); otherwise the services see only the proxy's address. By default the
  country comes from the `Cf-Ipcountry` / `X-Country-Code` headers, which only Cloudflare can vouch for. No
  open-source service decides anything by it, but if one of yours does and Cloudflare is not in front of the
  gateway, start the gateway with `GW_STRICT_CLIENT_GEO=1` (needs `GeoLite2-Country.mmdb`): the country then
  comes only from the client IP. See "Client IP and country" in the gateway's README.
- Set real passwords for PostgreSQL and Redis, and keep `GATEWAY_TOKEN`, `EVENT_KEY` and the other keys out of
  version control.
- `Env = "debug"` is for local use. In production use `release` for Mosavi-Api-Service and the group, channel,
  moments and call services (the moments service accepts unencrypted request bodies only in `debug`; the call
  service requires its `[nostr]` keys in `release` and allows the test-only membership stub only in `debug` or
  `local`).
- Keep the `logging` section of `caddy-dev.json` in your own Caddy config: it removes client addresses, signatures,
  credentials, `User-Agent` and download paths from Caddy's log lines. In production, log at `info` in JSON: set
  `Env = "release"` for the API, Switchboard and the moments and file upload services (their log defaults follow
  `Env`), and do not set another level or format elsewhere. See [Logs](#logs).
