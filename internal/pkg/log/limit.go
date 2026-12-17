package log

import (
	"sync"
	"time"
)

// Limiter keeps a line that can repeat (once per request while a dependency is down) from flooding the log: the
// first occurrence is let through at once, then at most one per interval. Each line that is let through reports how
// many occurrences were suppressed since the previous one, so the count is not lost.
type Limiter struct {
	interval time.Duration
	now      func() time.Time

	mu         sync.Mutex
	last       time.Time
	started    bool
	suppressed uint64
}

// NewLimiter returns a Limiter that lets one line through per interval.
func NewLimiter(interval time.Duration) *Limiter {
	return &Limiter{interval: interval, now: time.Now}
}

// Allow reports whether the line may be written now and, if so, how many occurrences were suppressed before it.
func (l *Limiter) Allow() (ok bool, suppressed uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	if l.started && t.Sub(l.last) < l.interval {
		l.suppressed++
		return false, 0
	}
	l.started = true
	l.last = t
	suppressed, l.suppressed = l.suppressed, 0
	return true, suppressed
}
