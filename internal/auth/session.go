package auth

import (
	"container/list"
	"context"
	"sync"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/logmask"
	"golang.org/x/sync/singleflight"
)

// staleSessionLog limits the warning for a session answered from the cache during a database failure (once per
// request otherwise).
var staleSessionLog = log.NewLimiter(authFailureLogEvery)

// sessionResult is the result of one query: when session is set the session exists; otherwise event is the most recent offline event (nil means it was cleaned up).
type sessionResult struct {
	session *sessionRow
	event   *eventRow
	// fromDB reports whether this result comes from a query that has just completed (used when re-reading before a rejection, to tell whether the re-read already happened)
	fromDB bool
}

type sessionEntry struct {
	result    sessionResult
	fetchedAt time.Time
}

// sessionCache is the in-process session cache (validity provisionally 5 seconds).
//   - concurrent misses for the same tokenId are merged into one query;
//   - when a query fails, a result read within staleOnError can still be used;
//   - when the capacity is exceeded, the earliest written entry is evicted.
type sessionCache struct {
	load         func(ctx context.Context, tokenID string) (sessionResult, error)
	ttl          time.Duration
	staleOnError time.Duration
	max          int

	mu    sync.Mutex
	items map[string]*sessionEntry
	order *list.List // in write order, Front is the earliest
	sf    singleflight.Group
}

func newSessionCache(load func(ctx context.Context, tokenID string) (sessionResult, error), ttl, staleOnError time.Duration, max int) *sessionCache {
	return &sessionCache{
		load:         load,
		ttl:          ttl,
		staleOnError: staleOnError,
		max:          max,
		items:        map[string]*sessionEntry{},
		order:        list.New(),
	}
}

// get returns the session. When bypass is true the cache is skipped and the DB is queried directly (re-read before a rejection).
func (c *sessionCache) get(ctx context.Context, tokenID string, bypass bool) (sessionResult, error) {
	if !bypass {
		if res, ok := c.fresh(tokenID); ok {
			return res, nil
		}
	}
	// Re-reads and ordinary misses are merged separately: a re-read must see data from after this call and cannot reuse a query that started earlier
	key := "c:" + tokenID
	if bypass {
		key = "r:" + tokenID
	}
	v, err, _ := c.sf.Do(key, func() (any, error) {
		res, err := c.load(context.WithoutCancel(ctx), tokenID)
		if err != nil {
			return nil, err
		}
		c.put(tokenID, res)
		return res, nil
	})
	if err != nil {
		if res, ok := c.stale(tokenID); ok {
			if ok, n := staleSessionLog.Allow(); ok {
				log.Warnf("[AUTH][SESSION] query failed, using cached result tokenId=%s (%d more since the last line): %s",
					logmask.Pubkey(tokenID), n, log.SafeErr(err))
			}
			return res, nil
		}
		return sessionResult{}, err
	}
	res := v.(sessionResult)
	res.fromDB = true
	return res, nil
}

func (c *sessionCache) fresh(tokenID string) (sessionResult, bool) {
	return c.within(tokenID, c.ttl)
}

func (c *sessionCache) stale(tokenID string) (sessionResult, bool) {
	return c.within(tokenID, c.staleOnError)
}

func (c *sessionCache) within(tokenID string, d time.Duration) (sessionResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.items[tokenID]
	if !ok || now().Sub(e.fetchedAt) >= d {
		return sessionResult{}, false
	}
	return e.result, true
}

func (c *sessionCache) put(tokenID string, res sessionResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.items[tokenID]; ok {
		e.result = res
		e.fetchedAt = now()
		return
	}
	for len(c.items) >= c.max {
		oldest := c.order.Front()
		if oldest == nil {
			break
		}
		delete(c.items, oldest.Value.(string))
		c.order.Remove(oldest)
	}
	c.order.PushBack(tokenID)
	c.items[tokenID] = &sessionEntry{result: res, fetchedAt: now()}
}
