package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

// caddyDevMaxBody is the request_body max_size of caddy-dev.json (the same as the gateway's default MaxBodyBytes).
const caddyDevMaxBody = 8 << 20

// TestCaddyDev_BodyLimitRoute: the second route of caddy-dev.json limits the request body of every request except
// CONNECT (the body of an HTTP/2 WebSocket is its stream).
func TestCaddyDev_BodyLimitRoute(t *testing.T) {
	routes := loadCaddyDevRoutes(t)
	if len(routes) < 2 || routes[1].Terminal || len(routes[1].Handle) != 1 || routes[1].Handle[0].Handler != "request_body" {
		t.Fatalf("the second route must be a non-terminal request_body route, got %+v", routes[1])
	}
	var h struct {
		MaxSize int64 `json:"max_size"`
	}
	if err := json.Unmarshal(routes[1].Handle[0].Raw, &h); err != nil || h.MaxSize != caddyDevMaxBody {
		t.Fatalf("request_body max_size = %d (%v), want %d", h.MaxSize, err, caddyDevMaxBody)
	}
}

// TestCaddyDev_BodyLimit runs caddy-dev.json and sends bodies to a proxied route: one over max_size is answered with
// 413 and does not reach the upstream (declared length and chunked); a large body under the limit gets through.
func TestCaddyDev_BodyLimit(t *testing.T) {
	useTestEnvFile(t)
	var reached atomic.Int64
	var gotLen atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		gotLen.Store(n)
		reached.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(up.Close)
	addr := runCaddyDev(t, strings.TrimPrefix(up.URL, "http://"), nil)
	client := &http.Client{}
	t.Cleanup(client.CloseIdleConnections)

	for _, c := range []struct {
		name    string
		size    int
		chunked bool
		want    int
	}{
		{"1 MiB", 1 << 20, false, http.StatusOK},
		{"over the limit", caddyDevMaxBody + 1, false, http.StatusRequestEntityTooLarge},
		{"over the limit, chunked", caddyDevMaxBody + 1, true, http.StatusRequestEntityTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			reached.Store(0)
			var body io.Reader = strings.NewReader(strings.Repeat("a", c.size))
			if c.chunked {
				body = io.MultiReader(body) // unknown length: sent chunked
			}
			req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/api/v1/me/profile", body)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/octet-stream")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != c.want {
				t.Fatalf("HTTP %d, want %d", resp.StatusCode, c.want)
			}
			if c.want == http.StatusOK && (reached.Load() != 1 || gotLen.Load() != int64(c.size)) {
				t.Errorf("upstream reached %d times with %d bytes, want once with %d", reached.Load(), gotLen.Load(), c.size)
			}
			if c.want != http.StatusOK && !c.chunked && reached.Load() != 0 {
				t.Error("an oversized request reached the upstream")
			}
		})
	}
}

// TestCaddyDev_BodyLimitKeepsWebSockets: the body limit does not cut a WebSocket: more than max_size bytes go through
// a /ws connection of caddy-dev.json in both directions.
func TestCaddyDev_BodyLimitKeepsWebSockets(t *testing.T) {
	useTestEnvFile(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, _, err := ws.UpgradeHTTP(r, w)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			msg, op, err := wsutil.ReadClientData(conn)
			if err != nil {
				return
			}
			if err := wsutil.WriteServerMessage(conn, op, msg); err != nil {
				return
			}
		}
	}))
	t.Cleanup(up.Close)
	addr := runCaddyDev(t, strings.TrimPrefix(up.URL, "http://"), nil)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, _, _, err := ws.Dial(ctx, "ws://"+addr+"/ws")
	if err != nil {
		t.Fatalf("WebSocket dial through the gateway: %v", err)
	}
	defer conn.Close()
	chunk := []byte(strings.Repeat("w", 1<<20))
	var echoed int
	for sent := 0; sent <= caddyDevMaxBody; sent += len(chunk) {
		if err := wsutil.WriteClientBinary(conn, chunk); err != nil {
			t.Fatalf("write after %d bytes: %v", sent, err)
		}
		msg, err := wsutil.ReadServerBinary(conn)
		if err != nil {
			t.Fatalf("read after %d bytes: %v", sent, err)
		}
		echoed += len(msg)
	}
	if echoed <= caddyDevMaxBody {
		t.Fatalf("echoed %d bytes, want more than %d", echoed, caddyDevMaxBody)
	}
}
