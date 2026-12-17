package repo

import (
	"context"
	"crypto/tls"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/logmask"
	"github.com/redis/go-redis/v9"
)

// Parameters for writing activity records:
//   - SET   gw:active:hour:<YYYY-MM-DD-HH>  set of pubkeys active in the hour (consumed by the downstream Parquet export)
//   - STREAM gw:hits:<pubkey>               access details of the pubkey within 12h (path/method/status)
//   - ZSET  gw:hits:z:<pubkey>              same as above, a string view that is easy to query by score range
const (
	hourTTL           = 6 * time.Hour
	hitsTTL           = 12*time.Hour + 5*time.Minute
	hitsWindow        = 12 * time.Hour
	hitsMaxLen        = 50000 // hard limit of the Stream / ZSET per pubkey, protects against blow-up under high QPS
	pipelineTimeout   = 200 * time.Millisecond
	clientPingTimeout = 2 * time.Second
	workerNum         = 8
	taskQueueSize     = 4096
	warnLogEveryN     = 1000 // log 1 Warn per N failures, to avoid flooding the log when Redis is unavailable for a long time
)

// redisLog receives go-redis's own diagnostics (pool dial failures and the like), which it otherwise writes with
// the standard library logger, unlevelled and with the Redis address. They go to the gateway log at DEBUG with
// addresses removed: an outage is reported by the gateway's own lines (replay cache, start-up ping, activity writes).
type redisLog struct{}

func (redisLog) Printf(_ context.Context, format string, v ...interface{}) {
	if log.Enabled(log.DebugLevel) {
		log.Debugf("go-redis: %s", log.Scrub(fmt.Sprintf(format, v...)))
	}
}

func init() {
	redis.SetLogger(redisLog{})
}

type activityTask struct {
	pubkey string
	method string
	path   string
	status int
	ts     time.Time
}

var (
	rdb         *redis.Client
	enabled     bool
	taskCh      chan activityTask
	dropCounter uint64
	failCounter uint64
)

// InitActivityRedis initializes the Redis client, the worker pool and the Redis side of the replay cache.
//
// A startup failure must not block the gateway: when Addr is empty or the ping fails it enters no-track mode
// (enabled = false), and RecordActivity is skipped entirely afterwards. The replay cache uses the configured Redis
// whatever the ping result; while Redis does not answer, requests that need the replay check are refused (replay.go).
func InitActivityRedis() {
	enabled = false
	replayRDB = nil
	cfg := internal.EnvConfig.Redis
	if cfg.Addr == "" {
		log.Infof("[activity-redis] Redis.Addr empty, activity tracking disabled; used signatures are kept in this process's memory (one gateway instance only)")
		return
	}

	opts := &redis.Options{
		Addr:     cfg.Addr,
		Password: cfg.Password,
		DB:       cfg.DB,
		PoolSize: cfg.PoolSize,
	}
	if cfg.TLS {
		opts.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	client := redis.NewClient(opts)
	replayRDB = client

	ctx, cancel := context.WithTimeout(context.Background(), clientPingTimeout)
	defer cancel()
	if err := client.Ping(ctx).Err(); err != nil {
		log.Errorf("[activity-redis] Redis did not answer at start-up: activity tracking disabled until the gateway is restarted; one-time requests are refused with 503 until Redis answers: %s", log.SafeErr(err))
		return
	}

	rdb = client
	taskCh = make(chan activityTask, taskQueueSize)
	for i := 0; i < workerNum; i++ {
		go worker(taskCh)
	}
	enabled = true
	log.Infof("[activity-redis] connected, %d workers started, activity tracking enabled", workerNum)
}

// RecordActivity records one request in Redis (fire-and-forget).
//
// pubkey must be the verified public key of the request; anything that is not a canonical public key (64 lower-case
// hex characters) is ignored, so that key names cannot be chosen freely by a client.
// It never blocks the caller: the task is queued through a buffered channel and dropped when the queue is full.
// A complete no-op when enabled = false.
func RecordActivity(pubkey, method, path string, status int) {
	if !enabled || !internal.IsCanonicalPubkey(pubkey) {
		return
	}
	task := activityTask{
		pubkey: pubkey,
		method: method,
		path:   path,
		status: status,
		ts:     time.Now().UTC(),
	}
	select {
	case taskCh <- task:
	default:
		// The queue is full; drop the task to avoid blocking the caller
		if n := atomic.AddUint64(&dropCounter, 1); n%warnLogEveryN == 1 {
			log.Warnf("[activity-redis] task queue full, dropped (total drops=%d)", n)
		}
	}
}

func worker(tasks <-chan activityTask) {
	for t := range tasks {
		writeActivityRecovered(t)
	}
}

// writeActivityRecovered writes one task; a panic is logged and the worker goes on with the next task.
func writeActivityRecovered(t activityTask) {
	defer log.Recover("activity record write")
	writeActivity(t)
}

func writeActivity(t activityTask) {
	ctx, cancel := context.WithTimeout(context.Background(), pipelineTimeout)
	defer cancel()

	nowMs := t.ts.UnixMilli()
	cutoffMs := nowMs - hitsWindow.Milliseconds()

	hourKey := "gw:active:hour:" + t.ts.Format("2006-01-02-15")
	streamKey := "gw:hits:" + t.pubkey
	zsetKey := "gw:hits:z:" + t.pubkey
	// member has no timestamp: repeated accesses with the same (method, path, status) are merged to the latest score by ZADD GT.
	zsetMember := fmt.Sprintf("%s:%s:%d", t.method, t.path, t.status)

	pipe := rdb.Pipeline()

	// 1. Hourly active SET
	pipe.SAdd(ctx, hourKey, t.pubkey)
	pipe.Expire(ctx, hourKey, hourTTL)

	// 2. per-pubkey Stream
	// The switch inside go-redis v9 XAdd is mutually exclusive: when MaxLen and MinID are both set, MinID is ignored,
	// so XADD only carries MAXLEN and the time window is trimmed separately with XTRIM MINID approx.
	pipe.XAdd(ctx, &redis.XAddArgs{
		Stream: streamKey,
		Approx: true,
		MaxLen: hitsMaxLen,
		ID:     "*",
		Values: map[string]any{
			"path":   t.path,
			"method": t.method,
			"status": t.status,
		},
	})
	pipe.XTrimMinIDApprox(ctx, streamKey, fmt.Sprintf("%d-0", cutoffMs), 0)
	pipe.Expire(ctx, streamKey, hitsTTL)

	// 3. per-pubkey ZSET (string view)
	// ZADD GT: when the same member (method:path:status) already exists it is updated only if the new score is greater than the old one,
	// which is equivalent to "keep only the latest timestamp per (method, path, status)" and also prevents going backwards on out-of-order arrival.
	pipe.ZAddGT(ctx, zsetKey, redis.Z{Score: float64(nowMs), Member: zsetMember})
	pipe.ZRemRangeByScore(ctx, zsetKey, "0", fmt.Sprintf("(%d", cutoffMs))
	// Keep the latest hitsMaxLen entries; delete the rank range [0, -hitsMaxLen-1]
	pipe.ZRemRangeByRank(ctx, zsetKey, 0, -int64(hitsMaxLen)-1)
	pipe.Expire(ctx, zsetKey, hitsTTL)

	if _, err := pipe.Exec(ctx); err != nil {
		if n := atomic.AddUint64(&failCounter, 1); n%warnLogEveryN == 1 {
			log.Warnf("[activity-redis] pipe exec failed pubkey=%s (total fails=%d): %s", logmask.Pubkey(t.pubkey), n, log.SafeErr(err))
		}
	}
}
