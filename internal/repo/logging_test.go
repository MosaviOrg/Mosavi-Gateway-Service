package repo

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// A configured Redis that does not answer: the start-up line is an ERROR (requests that need the replay check are
// refused), and while it stays down the replay cache writes one rate-limited ERROR, not one per request. Neither
// line carries the Redis address.
func TestRedisDownLogging(t *testing.T) {
	resetRedisState(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)

	core, logs := observer.New(zapcore.DebugLevel)
	t.Cleanup(log.SetCoreForTest(core, log.DebugLevel))
	replayRedisWarnedAt.Store(0)

	internal.EnvConfig.Redis = internal.RedisConfig{Addr: addr, PoolSize: 2}
	InitActivityRedis()
	for i := 0; i < 20; i++ {
		if _, err := MarkSignatureUsed("pk", []byte{byte(i)}, time.Now().Add(time.Minute)); err != ErrReplayStoreUnavailable {
			t.Fatalf("want ErrReplayStoreUnavailable, got %v", err)
		}
	}

	errs := logs.FilterLevelExact(zapcore.ErrorLevel).All()
	if len(errs) != 2 {
		t.Fatalf("want 2 ERROR lines (start-up, first replay failure), got %+v", logs.All())
	}
	if !strings.Contains(errs[0].Message, "at start-up") || !strings.Contains(errs[1].Message, "[replay-cache]") {
		t.Errorf("unexpected lines: %q / %q", errs[0].Message, errs[1].Message)
	}
	for _, e := range errs {
		if strings.Contains(e.Message, "127.0.0.1") || strings.Contains(e.Message, port) {
			t.Errorf("Redis address in the log: %q", e.Message)
		}
	}
}
