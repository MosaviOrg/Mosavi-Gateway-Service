package repo

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/redis/go-redis/v9"
)

// startRedis starts a throwaway redis-server on a free loopback port (skipped when redis-server is not installed) and
// returns its address and a client. The server is stopped when the test ends.
func startRedis(t *testing.T) (string, *redis.Client, func()) {
	t.Helper()
	path, err := exec.LookPath("redis-server")
	if err != nil {
		t.Skip("redis-server not found")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	cmd := exec.Command(path, "--port", fmt.Sprint(port), "--bind", "127.0.0.1", "--save", "", "--appendonly", "no")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() {
		if !stopped {
			stopped = true
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(stop)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	c := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = c.Close() })
	for deadline := time.Now().Add(5 * time.Second); c.Ping(context.Background()).Err() != nil; {
		if time.Now().After(deadline) {
			t.Fatal("redis-server did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return addr, c, stop
}

// resetRedisState restores the package's Redis state after a test.
func resetRedisState(t *testing.T) {
	t.Helper()
	origCfg := internal.EnvConfig
	t.Cleanup(func() {
		internal.EnvConfig = origCfg
		enabled = false
		rdb = nil
		replayRDB = nil
		replayMem = newMemReplayCache(replayMemoryMax)
	})
}

func randomSig(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 64)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

const testPubkey = "test-owner" // MarkSignatureUsed takes the verified key; its value only groups entries here

// With Redis a used signature is shared by every gateway instance (here: the memory cache is emptied between
// the two uses) and expires with its window.
func TestMarkSignatureUsed_Redis(t *testing.T) {
	resetRedisState(t)
	addr, c, _ := startRedis(t)
	internal.EnvConfig.Redis = internal.RedisConfig{Addr: addr, PoolSize: 2}
	InitActivityRedis()
	if replayRDB == nil {
		t.Fatal("the replay cache does not use the configured Redis")
	}

	sig := randomSig(t)
	if replayed, err := MarkSignatureUsed(testPubkey, sig, time.Now().Add(3*time.Second)); err != nil || replayed {
		t.Fatalf("first use: replayed=%v err=%v", replayed, err)
	}
	replayMem = newMemReplayCache(replayMemoryMax) // another gateway instance: nothing in its memory
	if replayed, err := MarkSignatureUsed(testPubkey, sig, time.Now().Add(3*time.Second)); err != nil || !replayed {
		t.Fatalf("second use: replayed=%v err=%v, want a replay", replayed, err)
	}
	keys, err := c.Keys(context.Background(), replayKeyPrefix+"*").Result()
	if err != nil || len(keys) != 1 {
		t.Fatalf("replay keys %v (%v), want one", keys, err)
	}
	if ttl := c.TTL(context.Background(), keys[0]).Val(); ttl <= 0 || ttl > 3*time.Second {
		t.Errorf("replay key TTL %s, want (0, 3s]", ttl)
	}
	if strings.Contains(keys[0], hex.EncodeToString(sig)) {
		t.Error("the replay key holds the raw signature, want a hash")
	}
	if len(replayMem.entries) != 0 {
		t.Errorf("%d entries in memory, want none while Redis is configured", len(replayMem.entries))
	}
}

// With Redis configured, a Redis that does not answer fails the check closed: an error (the request is refused) and
// nothing recorded in this process's memory, where another instance could not see it. Same when Redis was already
// unreachable at start-up.
func TestMarkSignatureUsed_RedisDownFailsClosed(t *testing.T) {
	resetRedisState(t)
	addr, _, stop := startRedis(t)
	internal.EnvConfig.Redis = internal.RedisConfig{Addr: addr, PoolSize: 2}
	InitActivityRedis()
	stop()
	for i := 0; i < 2; i++ { // the same signature twice: neither use may pass
		replayed, err := MarkSignatureUsed(testPubkey, randomSigFixed, time.Now().Add(time.Minute))
		if err == nil {
			t.Fatalf("use %d with Redis down: replayed=%v, err=nil; want the request refused", i+1, replayed)
		}
		if !errors.Is(err, ErrReplayStoreUnavailable) {
			t.Fatalf("use %d: err=%v, want ErrReplayStoreUnavailable", i+1, err)
		}
	}
	if len(replayMem.entries) != 0 {
		t.Errorf("%d entries recorded in memory, want none", len(replayMem.entries))
	}

	// Redis unreachable from the start.
	InitActivityRedis() // same address, nothing listens any more
	if _, err := MarkSignatureUsed(testPubkey, randomSig(t), time.Now().Add(time.Minute)); !errors.Is(err, ErrReplayStoreUnavailable) {
		t.Fatalf("Redis unreachable at start-up: err=%v, want ErrReplayStoreUnavailable", err)
	}
}

var randomSigFixed = func() []byte {
	b := make([]byte, 64)
	_, _ = rand.Read(b)
	return b
}()

// Without Redis configured, used signatures are kept in memory.
func TestMarkSignatureUsed_NoRedis(t *testing.T) {
	resetRedisState(t)
	internal.EnvConfig.Redis = internal.RedisConfig{}
	InitActivityRedis()
	sig := randomSig(t)
	if replayed, err := MarkSignatureUsed(testPubkey, sig, time.Now().Add(time.Minute)); err != nil || replayed {
		t.Fatalf("first use: replayed=%v err=%v", replayed, err)
	}
	if replayed, err := MarkSignatureUsed(testPubkey, sig, time.Now().Add(time.Minute)); err != nil || !replayed {
		t.Fatalf("second use: replayed=%v err=%v, want a replay", replayed, err)
	}
}

func memKey(b byte) [16]byte { return [16]byte{b} }

// The memory cache forgets a signature after its expiry.
func TestMemReplayCache_Expiry(t *testing.T) {
	c := newMemReplayCache(10)
	now := time.Now()
	if r, err := c.mark(memKey(1), 1, 10, now, now.Add(time.Second)); r || err != nil {
		t.Fatalf("first: %v %v", r, err)
	}
	if r, _ := c.mark(memKey(1), 1, 10, now.Add(500*time.Millisecond), now.Add(2*time.Second)); !r {
		t.Fatal("a signature within its expiry was not reported as a replay")
	}
	if r, err := c.mark(memKey(1), 1, 10, now.Add(2*time.Second), now.Add(3*time.Second)); r || err != nil {
		t.Fatalf("after expiry: %v %v, want accepted", r, err)
	}
}

// One public key may hold only its quota of unexpired entries; other keys are not affected, and the key gets room
// again once its entries expire.
func TestMemReplayCache_PerPubkeyLimit(t *testing.T) {
	c := newMemReplayCache(100)
	now := time.Now()
	const limit = 3
	for i := 0; i < limit; i++ {
		if _, err := c.mark(memKey(byte(i)), 7, limit, now, now.Add(time.Minute)); err != nil {
			t.Fatalf("entry %d of the key: %v", i+1, err)
		}
	}
	if _, err := c.mark(memKey(10), 7, limit, now, now.Add(time.Minute)); !errors.Is(err, ErrTooManySignatures) {
		t.Fatalf("entry over the quota: err=%v, want ErrTooManySignatures", err)
	}
	if _, err := c.mark(memKey(11), 8, limit, now, now.Add(time.Minute)); err != nil {
		t.Fatalf("another key: %v", err)
	}
	if _, err := c.mark(memKey(12), 7, limit, now.Add(2*time.Minute), now.Add(3*time.Minute)); err != nil {
		t.Fatalf("the key after its entries expired: %v", err)
	}
}

// A full cache first drops expired entries; when it is still full it drops the oldest entries and keeps accepting new
// signatures instead of refusing everyone.
func TestMemReplayCache_FullDropsOldest(t *testing.T) {
	c := newMemReplayCache(3)
	now := time.Now()
	for i := byte(1); i <= 3; i++ {
		if _, err := c.mark(memKey(i), uint64(i), 10, now, now.Add(time.Minute)); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	if r, err := c.mark(memKey(4), 4, 10, now.Add(time.Millisecond), now.Add(time.Minute)); r || err != nil {
		t.Fatalf("new signature on a full cache: replayed=%v err=%v, want accepted", r, err)
	}
	if len(c.entries) != 3 {
		t.Fatalf("%d entries, want 3", len(c.entries))
	}
	if r, _ := c.mark(memKey(4), 4, 10, now.Add(2*time.Millisecond), now.Add(time.Minute)); !r {
		t.Error("the newest signature is no longer known")
	}
	if _, ok := c.entries[memKey(1)]; ok {
		t.Error("the oldest entry was kept, want it dropped")
	}
	for _, k := range []byte{2, 3} {
		if r, _ := c.mark(memKey(k), uint64(k), 10, now.Add(3*time.Millisecond), now.Add(time.Minute)); !r {
			t.Errorf("entry %d was dropped, want only the oldest dropped", k)
		}
	}

	// Expired entries go first: after they expire, three new entries fit without dropping the new ones.
	later := now.Add(2 * time.Minute)
	for i := byte(20); i < 23; i++ {
		if _, err := c.mark(memKey(i), uint64(i), 10, later, later.Add(time.Minute)); err != nil {
			t.Fatalf("entry %d after expiry: %v", i, err)
		}
	}
	for i := byte(20); i < 23; i++ {
		if r, _ := c.mark(memKey(i), uint64(i), 10, later.Add(time.Millisecond), later.Add(time.Minute)); !r {
			t.Errorf("entry %d dropped although expired entries were available", i)
		}
	}
}

// Activity keys are written only for canonical public keys, so key names cannot be chosen by a client.
func TestRecordActivity_CanonicalPubkeysOnly(t *testing.T) {
	resetRedisState(t)
	addr, c, _ := startRedis(t)
	internal.EnvConfig.Redis = internal.RedisConfig{Addr: addr, PoolSize: 2}
	InitActivityRedis()
	if !enabled {
		t.Fatal("activity tracking not enabled")
	}

	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	good := hex.EncodeToString(b)
	for _, bad := range []string{strings.ToUpper(good), good + "00", good[:40], strings.Repeat("x", 4096), ""} {
		RecordActivity(bad, "POST", "/api/x", 200)
	}
	RecordActivity(good, "POST", "/api/x", 200)

	ctx := context.Background()
	deadline := time.Now().Add(5 * time.Second)
	for c.Exists(ctx, "gw:hits:"+good).Val() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the activity of the canonical key was not written")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // let the other workers finish
	keys := c.Keys(ctx, "gw:hits:*").Val()
	for _, k := range keys {
		if !strings.HasSuffix(k, good) {
			t.Errorf("unexpected activity key %.80q", k)
		}
	}
	hours := c.Keys(ctx, "gw:active:hour:*").Val()
	if len(hours) != 1 {
		t.Fatalf("hour sets %v, want one", hours)
	}
	if members := c.SMembers(ctx, hours[0]).Val(); len(members) != 1 || members[0] != good {
		t.Errorf("hour set members %d, want only the canonical key", len(members))
	}
}
