package handler

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/repo"
	"github.com/redis/go-redis/v9"
)

// startTestRedis starts a throwaway redis-server on a free loopback port (skipped when redis-server is not installed)
// and returns its address and a client. The server is stopped when the test ends.
func startTestRedis(t *testing.T) (string, *redis.Client) {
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
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	c := redis.NewClient(&redis.Options{Addr: addr})
	t.Cleanup(func() { _ = c.Close() })
	for deadline := time.Now().Add(5 * time.Second); c.Ping(context.Background()).Err() != nil; {
		if time.Now().After(deadline) {
			t.Fatal("redis-server did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return addr, c
}

// End to end with Redis: requests that fail verification (wrong signature, malformed Pubkey, no signature)
// write no activity keys, whatever Pubkey header they carry; a verified request does.
func TestRequestVerifyHandler_ActivityOnlyForVerifiedRequests(t *testing.T) {
	useClientsTestEnv(t)
	addr, c := startTestRedis(t)
	internal.EnvConfig.Redis = internal.RedisConfig{Addr: addr, PoolSize: 2}
	repo.InitActivityRedis()
	t.Cleanup(func() { // back to no Redis before the server stops
		internal.EnvConfig.Redis = internal.RedisConfig{}
		repo.InitActivityRedis()
	})

	badSign := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: "{}", body: clientsTestBody}.build(t, newKey(t))
	upper := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: clientsTestBody, body: clientsTestBody}.build(t, newKey(t))
	upper.Header.Set("Pubkey", strings.ToUpper(upper.Header.Get("Pubkey")))
	garbage := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: clientsTestBody, body: clientsTestBody}.build(t, newKey(t))
	garbage.Header.Set("Pubkey", strings.Repeat("q", 2048))
	noSign := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: clientsTestBody, body: clientsTestBody}.build(t, newKey(t))
	noSign.Header.Del("Sign")
	for _, r := range []*http.Request{badSign, upper, garbage, noSign} {
		if rec, next := serveClientsTest(t, r); next.r != nil {
			t.Fatalf("an unverified request was forwarded: HTTP %d", rec.Code)
		}
	}

	valid := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: clientsTestBody, body: clientsTestBody}.build(t, newKey(t))
	pubkey := valid.Header.Get("Pubkey")
	if rec, next := serveClientsTest(t, valid); next.r == nil {
		t.Fatalf("the verified request was not forwarded: HTTP %d %s", rec.Code, rec.Body.String())
	}

	ctx := context.Background()
	for deadline := time.Now().Add(5 * time.Second); c.Exists(ctx, "gw:hits:"+pubkey).Val() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("no activity record for the verified request")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // let the other queued records (if any) be written
	for _, k := range c.Keys(ctx, "gw:hits:*").Val() {
		if !strings.HasSuffix(k, pubkey) {
			t.Errorf("activity key for an unverified request: %.80q", k)
		}
	}
	for _, h := range c.Keys(ctx, "gw:active:hour:*").Val() {
		if m := c.SMembers(ctx, h).Val(); len(m) != 1 || m[0] != pubkey {
			t.Errorf("hour set %s has %d members, want only the verified key", h, len(m))
		}
	}
}
