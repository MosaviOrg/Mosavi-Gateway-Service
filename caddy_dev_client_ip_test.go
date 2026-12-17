package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/spf13/viper"
)

// Addresses for the client IP tests, from the documentation ranges (RFC 5737). The test client connects from
// 127.0.0.1.
const (
	ipTestPeer   = "127.0.0.1"
	ipTestReal   = "203.0.113.45"  // the client address a trusted proxy in front of the gateway saw
	ipTestForged = "198.51.100.23" // an address the client claims for itself
)

// headerRecorder is a test upstream that records the request headers it receives.
type headerRecorder struct {
	mu     sync.Mutex
	header http.Header
}

func (u *headerRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.header = r.Header.Clone()
	u.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

// take returns the headers of the last request and forgets them.
func (u *headerRecorder) take() http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	h := u.header
	u.header = nil
	return h
}

// useTestEnvFile points the gateway's config loader at a temporary env.toml (requestVerifyHandler loads the config
// when Caddy provisions it) and restores the loaded config afterwards. The statistics write is off, so no database
// is used. viper cannot unset a config file once set: every test of this package that provisions
// requestVerifyHandler calls this helper first.
func useTestEnvFile(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "env.toml")
	content := "[basic]\nEnv = \"dev\"\nToken = \"" + randomHex(t, 16) + "\"\nTimeOut = 60\nSkipIdentityStats = true\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	orig := internal.EnvConfig
	viper.SetConfigFile(path)
	t.Cleanup(func() { internal.EnvConfig = orig })
}

// proxiedRoutes returns, for every route of caddy-dev.json with a reverse_proxy handler, its index and a request path
// that Caddy routes to it (its first path pattern, with a trailing "*" replaced).
func proxiedRoutes(t *testing.T) map[int]string {
	t.Helper()
	routes := loadCaddyDevRoutes(t)
	out := map[int]string{}
	for i, rt := range routes {
		for _, h := range rt.Handle {
			if h.Handler != "reverse_proxy" {
				continue
			}
			if len(rt.Match) == 0 || len(rt.Match[0].Path) == 0 {
				t.Fatalf("route %d: reverse_proxy without a path matcher", i)
			}
			p := strings.TrimSuffix(rt.Match[0].Path[0], "*")
			if strings.HasSuffix(p, "/") {
				p += "x"
			}
			if got := firstRouteIndex(t, routes, p); got != i {
				t.Fatalf("sample path %s of route %d is routed to route %d", p, i, got)
			}
			out[i] = p
		}
	}
	if len(out) < 10 {
		t.Fatalf("found %d proxied routes in caddy-dev.json, want the full sample (10 or more)", len(out))
	}
	return out
}

// runCaddyDev starts Caddy with caddy-dev.json, changed only where a test needs it: it listens on a free loopback
// port, every reverse_proxy goes to upstream, the server gets the extra keys in server (trusted_proxies, ...), and the
// signature check of requestVerifyHandler is off so that unsigned test requests reach the upstream (the client
// address headers are handled before that check). It returns the address to connect to.
func runCaddyDev(t *testing.T, upstream string, server map[string]any) string {
	t.Helper()
	return runCaddyDevVerify(t, upstream, server, false)
}

// runCaddyDevVerify is runCaddyDev; with verify true the signature checks of caddy-dev.json stay as configured.
func runCaddyDevVerify(t *testing.T, upstream string, server map[string]any, verify bool) string {
	t.Helper()
	raw, err := os.ReadFile("caddy-dev.json")
	if err != nil {
		t.Fatalf("read caddy-dev.json: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse caddy-dev.json: %v", err)
	}
	cfg["admin"] = map[string]any{"disabled": true, "config": map[string]any{"persist": false}}
	// Caddy's storage maintenance runs in the background and may still write after Caddy stops; t.TempDir() fails the
	// test when its removal races with such a write, so the directory is removed here, after Caddy stopped, best effort.
	storage, err := os.MkdirTemp("", "caddy-dev-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = caddy.Stop()
		for i := 0; i < 50 && os.RemoveAll(storage) != nil; i++ {
			time.Sleep(20 * time.Millisecond)
		}
	})
	cfg["storage"] = map[string]any{"module": "file_system", "root": storage}
	cfg["logging"].(map[string]any)["logs"].(map[string]any)["default"].(map[string]any)["level"] = "ERROR"

	srv := cfg["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["gateway"].(map[string]any)
	srv["listen"] = []any{"127.0.0.1:0"}
	for k, v := range server {
		srv[k] = v
	}
	for _, rt := range srv["routes"].([]any) {
		for _, h := range rt.(map[string]any)["handle"].([]any) {
			hm := h.(map[string]any)
			switch hm["handler"] {
			case "reverse_proxy":
				hm["upstreams"] = []any{map[string]any{"dial": upstream}}
			case "requestVerifyHandler":
				if !verify {
					hm["verify_sign"] = false
				}
			}
		}
	}

	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := caddy.Load(b, true); err != nil {
		t.Fatalf("load caddy config: %v", err)
	}
	app, err := caddy.ActiveContext().App("http")
	if err != nil {
		t.Fatalf("caddy http app: %v", err)
	}
	ls := app.(*caddyhttp.App).Servers["gateway"].Listeners()
	if len(ls) == 0 {
		t.Fatal("caddy server has no listener")
	}
	return ls[0].Addr().String()
}

// TestCaddyDev_ClientIPForwarded runs caddy-dev.json in Caddy with a test upstream and checks, for every proxied
// route, the client address headers the upstream receives: X-Real-IP and X-Forwarded-For hold exactly the address
// Caddy determined (the peer, or with a trusted proxy the address taken from the proxy's header) and the client's
// Cf-Connecting-Ip is gone, whatever the client sent.
func TestCaddyDev_ClientIPForwarded(t *testing.T) {
	useTestEnvFile(t)
	paths := proxiedRoutes(t)
	rec := &headerRecorder{}
	up := httptest.NewServer(rec)
	t.Cleanup(up.Close)
	upstream := strings.TrimPrefix(up.URL, "http://")
	client := &http.Client{}
	t.Cleanup(client.CloseIdleConnections)
	t.Cleanup(func() { _ = caddy.Stop() }) // runs first: Caddy stops before the upstream closes

	trustLoopback := map[string]any{"source": "static", "ranges": []string{ipTestPeer + "/32"}}
	for _, c := range []struct {
		name   string
		server map[string]any
		header map[string]string // headers the request arrives with
		want   string
	}{
		{
			name:   "no trusted_proxies",
			server: nil,
			header: map[string]string{
				"X-Forwarded-For":  ipTestForged + ", " + ipTestReal,
				"X-Real-IP":        ipTestForged,
				"Cf-Connecting-Ip": ipTestForged,
			},
			want: ipTestPeer,
		},
		{
			name: "peer not in trusted_proxies",
			server: map[string]any{
				"trusted_proxies":        map[string]any{"source": "static", "ranges": []string{"192.0.2.0/24"}},
				"trusted_proxies_strict": 1,
			},
			header: map[string]string{
				"X-Forwarded-For":  ipTestForged + ", " + ipTestReal,
				"X-Real-IP":        ipTestForged,
				"Cf-Connecting-Ip": ipTestForged,
			},
			want: ipTestPeer,
		},
		{
			// The client sent its own X-Forwarded-For; the trusted proxy appended the address it saw.
			name:   "trusted proxy, X-Forwarded-For",
			server: map[string]any{"trusted_proxies": trustLoopback, "trusted_proxies_strict": 1},
			header: map[string]string{
				"X-Forwarded-For":  ipTestForged + ", " + ipTestReal,
				"X-Real-IP":        ipTestForged,
				"Cf-Connecting-Ip": ipTestForged,
			},
			want: ipTestReal,
		},
		{
			// A proxy that passes the client address in Cf-Connecting-Ip, named in client_ip_headers.
			name: "trusted proxy, client_ip_headers Cf-Connecting-Ip",
			server: map[string]any{
				"trusted_proxies":        trustLoopback,
				"trusted_proxies_strict": 1,
				"client_ip_headers":      []string{"Cf-Connecting-Ip"},
			},
			header: map[string]string{
				"X-Forwarded-For":  ipTestForged,
				"X-Real-IP":        ipTestForged,
				"Cf-Connecting-Ip": ipTestReal,
			},
			want: ipTestReal,
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			addr := runCaddyDev(t, upstream, c.server)
			for i, p := range paths {
				req, err := http.NewRequest(http.MethodGet, "http://"+addr+p, nil)
				if err != nil {
					t.Fatal(err)
				}
				for k, v := range c.header {
					req.Header.Set(k, v)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("%s: %v", p, err)
				}
				resp.Body.Close()
				got := rec.take()
				if resp.StatusCode != http.StatusOK || got == nil {
					t.Errorf("route %d %s: HTTP %d, upstream reached: %v", i, p, resp.StatusCode, got != nil)
					continue
				}
				for _, h := range []string{"X-Forwarded-For", "X-Real-IP"} {
					if v := got.Values(h); len(v) != 1 || v[0] != c.want {
						t.Errorf("route %d %s: upstream %s = %q, want only %q", i, p, h, v, c.want)
					}
				}
				if v := got.Values("Cf-Connecting-Ip"); len(v) != 0 {
					t.Errorf("route %d %s: upstream Cf-Connecting-Ip = %q, want it removed", i, p, v)
				}
			}
		})
	}
}
