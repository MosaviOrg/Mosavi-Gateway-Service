package repo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash/maphash"
	"sync"
	"sync/atomic"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/redis/go-redis/v9"
)

// Replay cache: a verified signature is accepted once. A request carrying a signature that was already used within
// its timestamp window is a replay.
//
// With [redis] Addr set, used signatures are kept only in Redis (key gw:replay:<hash>, expiring with the window), so
// that every gateway instance sharing that Redis sees them. While that Redis does not answer, the check fails closed:
// MarkSignatureUsed returns ErrReplayStoreUnavailable and nothing is recorded elsewhere, because another instance could
// otherwise accept the same signature. Without [redis] Addr (a single gateway instance) they are kept in the memory
// of this process.
const (
	replayKeyPrefix      = "gw:replay:"
	replayRedisTimeout   = 200 * time.Millisecond
	replayWarnEvery      = 5 * time.Second // at most one log line of a kind per this period
	replayMemoryMax      = 500_000         // entries; at most about 75 MB (measured, one key per entry)
	replayMemorySweepGap = time.Second
)

var (
	// ErrReplayStoreUnavailable is returned when Redis is configured but does not answer.
	ErrReplayStoreUnavailable = errors.New("replay store unavailable")
	// ErrTooManySignatures is returned when one public key already holds [basic] MaxSignaturesPerPubkey unexpired
	// entries of the in-memory cache.
	ErrTooManySignatures = errors.New("too many one-time signatures for this public key")
)

var (
	replayRDB           *redis.Client // set by InitActivityRedis when [redis] Addr is configured
	replayRedisWarnedAt atomic.Int64  // unix nanoseconds of the last Redis error line
	replayRedisFails    atomic.Uint64
	replayMem           = newMemReplayCache(replayMemoryMax)
	replayOwnerSeed     = maphash.MakeSeed()
)

// MarkSignatureUsed records the (verified) signature sig of a request of pubkey as used until expiry and reports
// whether it had already been recorded, i.e. whether this request is a replay. expiry must be at or after the end of
// the timestamp window of the request. Errors: ErrReplayStoreUnavailable (Redis configured but not answering) and
// ErrTooManySignatures (in-memory cache only); the request must then be refused.
func MarkSignatureUsed(pubkey string, sig []byte, expiry time.Time) (replayed bool, err error) {
	sum := sha256.Sum256(sig)
	var key [16]byte
	copy(key[:], sum[:16])
	now := time.Now()
	ttl := expiry.Sub(now)
	if ttl < time.Second {
		ttl = time.Second
	}

	if c := replayRDB; c != nil {
		ctx, cancel := context.WithTimeout(context.Background(), replayRedisTimeout)
		fresh, err := c.SetNX(ctx, replayKeyPrefix+hex.EncodeToString(key[:]), 1, ttl).Result()
		cancel()
		if err != nil {
			n := replayRedisFails.Add(1)
			if warnDue(&replayRedisWarnedAt, now) {
				log.Errorf("[replay-cache] Redis did not answer, one-time requests are refused with 503 until it does (total fails=%d): %s", n, log.SafeErr(err))
			}
			return false, ErrReplayStoreUnavailable
		}
		return !fresh, nil
	}
	owner := maphash.String(replayOwnerSeed, pubkey)
	return replayMem.mark(key, owner, internal.EnvConfig.Basic.SignaturesPerPubkeyLimit(), now, now.Add(ttl))
}

// warnDue reports whether a line of the kind last logged at *last may be logged at now, and records it.
func warnDue(last *atomic.Int64, now time.Time) bool {
	prev := last.Load()
	return now.UnixNano()-prev >= int64(replayWarnEvery) && last.CompareAndSwap(prev, now.UnixNano())
}

// memReplayCache keeps used signatures (a 16-byte hash of each) in memory until they expire. Expired entries are
// removed at most replayMemorySweepGap late. One public key (owner) may hold at most a configured number of entries;
// when the cache is full the oldest entries are dropped (a dropped signature could be replayed until it expires),
// so that the gateway keeps serving.
type memReplayCache struct {
	mu        sync.Mutex
	entries   map[[16]byte]memEntry
	perOwner  map[uint64]int
	queue     []memQueued // insertion order, for dropping the oldest; may hold items already removed
	head      int
	max       int
	nextSweep int64
	warnedAt  atomic.Int64
}

type memEntry struct {
	expiry int64  // unix nanoseconds
	owner  uint64 // hash of the public key
}

type memQueued struct {
	key    [16]byte
	expiry int64
}

func newMemReplayCache(max int) *memReplayCache {
	return &memReplayCache{entries: map[[16]byte]memEntry{}, perOwner: map[uint64]int{}, max: max}
}

func (c *memReplayCache) mark(key [16]byte, owner uint64, perOwnerMax int, now, expiry time.Time) (bool, error) {
	n := now.UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[key]; ok {
		if e.expiry > n {
			return true, nil
		}
		c.remove(key, e)
	}
	if n >= c.nextSweep {
		c.sweep(n)
	}
	if c.perOwner[owner] >= perOwnerMax {
		return false, ErrTooManySignatures
	}
	dropped := 0
	for len(c.entries) >= c.max && c.head < len(c.queue) {
		q := c.queue[c.head]
		c.head++
		if e, ok := c.entries[q.key]; ok && e.expiry == q.expiry {
			c.remove(q.key, e)
			if e.expiry > n {
				dropped++
			}
		}
	}
	if dropped > 0 && warnDue(&c.warnedAt, now) {
		log.Warnf("[replay-cache] in-memory replay cache full (%d entries): dropped the oldest unexpired signatures", c.max)
	}
	if c.head > 1024 && c.head*2 > len(c.queue) {
		c.queue = append([]memQueued(nil), c.queue[c.head:]...)
		c.head = 0
	}
	c.entries[key] = memEntry{expiry: expiry.UnixNano(), owner: owner}
	c.perOwner[owner]++
	c.queue = append(c.queue, memQueued{key: key, expiry: expiry.UnixNano()})
	return false, nil
}

// sweep removes the expired entries and the queue items of removed entries.
func (c *memReplayCache) sweep(n int64) {
	for k, e := range c.entries {
		if e.expiry <= n {
			c.remove(k, e)
		}
	}
	live := c.queue[:0]
	for _, q := range c.queue[c.head:] {
		if e, ok := c.entries[q.key]; ok && e.expiry == q.expiry {
			live = append(live, q)
		}
	}
	clear(c.queue[len(live):])
	c.queue = live
	c.head = 0
	c.nextSweep = n + int64(replayMemorySweepGap)
}

func (c *memReplayCache) remove(key [16]byte, e memEntry) {
	delete(c.entries, key)
	if c.perOwner[e.owner] <= 1 {
		delete(c.perOwner, e.owner)
	} else {
		c.perOwner[e.owner]--
	}
}
