package request

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/filestorage"
)

// Test addresses are from the documentation ranges (RFC 5737) and private ranges.
const (
	trustedProxy   = "172.16.5.6"   // a reverse proxy listed in trusted_proxies
	untrustedPeer  = "10.20.30.40"  // another host on the private network, not a trusted proxy
	realSource     = "203.0.113.45" // the address the trusted proxy received the connection from
	spoofedIP      = "198.51.100.23"
	otherIP        = "192.0.2.77"
	trustedRange   = "172.16.0.0/12"
	testServerName = "gateway"
)

// withResolver installs a GeoIP stand-in that answers from m.
func withResolver(t *testing.T, m map[string]string) {
	t.Helper()
	prev := CountryResolver
	CountryResolver = func(ip string) (string, error) {
		if c, ok := m[ip]; ok {
			return c, nil
		}
		return "", fmt.Errorf("no record for %s", ip)
	}
	t.Cleanup(func() { CountryResolver = prev })
}

// trustedServer is a Caddy server loaded from a config with trusted_proxies (trustedRange, strict parsing), as
// described in the README; see TestMain.
var trustedServer *caddyhttp.Server

func TestMain(m *testing.M) {
	os.Exit(runWithCaddy(m))
}

func runWithCaddy(m *testing.M) int {
	dir, err := os.MkdirTemp("", "strict-geo-test")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer os.RemoveAll(dir)
	cfg, _ := json.Marshal(map[string]any{
		"admin":   map[string]any{"disabled": true, "config": map[string]any{"persist": false}},
		"storage": map[string]any{"module": "file_system", "root": dir},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{"level": "ERROR"}}},
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{testServerName: map[string]any{
			"listen":                 []string{"127.0.0.1:0"},
			"automatic_https":        map[string]any{"disable": true},
			"trusted_proxies":        map[string]any{"source": "static", "ranges": []string{trustedRange}},
			"trusted_proxies_strict": 1,
		}}}},
	})
	if err := caddy.Load(cfg, true); err != nil {
		fmt.Fprintln(os.Stderr, "load caddy config:", err)
		return 1
	}
	defer func() { _ = caddy.Stop() }()
	app, err := caddy.ActiveContext().App("http")
	if err != nil {
		fmt.Fprintln(os.Stderr, "caddy http app:", err)
		return 1
	}
	trustedServer = app.(*caddyhttp.App).Servers[testServerName]
	return m.Run()
}

// caddyServer returns the server with trusted_proxies, or, for trusted == false, a server without them.
func caddyServer(t *testing.T, trusted bool) *caddyhttp.Server {
	t.Helper()
	if trusted {
		return trustedServer
	}
	return &caddyhttp.Server{}
}

// viaCaddy prepares r the way a Caddy server does before its handlers run (this sets the client_ip variable).
func viaCaddy(r *http.Request, srv *caddyhttp.Server) *http.Request {
	return caddyhttp.PrepareRequest(r, caddy.NewReplacer(), httptest.NewRecorder(), srv)
}

func newRequest(peer, xff string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/v1/channels", nil)
	r.RemoteAddr = peer + ":40000"
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	return r
}

func claimCountry(r *http.Request, code string) {
	r.Header.Set("Cf-Ipcountry", code)
	r.Header.Set("X-Country-Code", code)
	r.Header.Set("X-Appengine-Country", code)
}

// Off (the default): the client's country headers are used and forwarded as before.
func TestStrictGeoOffKeepsHeaderCountry(t *testing.T) {
	defer SetStrictClientGeoForTest(false)()
	withResolver(t, map[string]string{realSource: "DE", spoofedIP: "FR"})

	r := viaCaddy(newRequest(trustedProxy, realSource), caddyServer(t, true))
	claimCountry(r, "JP")
	meta, r := EnsureClientMeta(r)
	if meta.CountryCode != "JP" {
		t.Fatalf("off: country = %q, want the Cf-Ipcountry value JP", meta.CountryCode)
	}
	for _, h := range clientGeoHeaders {
		if got := r.Header.Get(h); got != "JP" {
			t.Errorf("off: %s = %q, want it unchanged (JP)", h, got)
		}
	}
}

// On, behind a trusted proxy: the country comes from the address Caddy takes from X-Forwarded-For (right to left,
// the first address that is not a trusted proxy); the client's country headers are replaced.
func TestStrictGeoOnTrustedProxy(t *testing.T) {
	defer SetStrictClientGeoForTest(true)()
	withResolver(t, map[string]string{realSource: "DE", spoofedIP: "FR", otherIP: "BR"})
	srv := caddyServer(t, true)

	// The client sent its own X-Forwarded-For; the trusted proxy appended the address it saw.
	r := viaCaddy(newRequest(trustedProxy, spoofedIP+", "+realSource), srv)
	claimCountry(r, "JP")
	r.Header.Set("X-Real-IP", otherIP)
	meta, r := EnsureClientMeta(r)
	if meta.CountryCode != "DE" {
		t.Fatalf("country = %q, want DE (lookup of %s)", meta.CountryCode, realSource)
	}
	if got := r.Header.Get("X-Country-Code"); got != "DE" {
		t.Errorf("X-Country-Code = %q, want DE", got)
	}
	if got := r.Header.Get("Cf-Ipcountry"); got != "DE" {
		t.Errorf("Cf-Ipcountry = %q, want DE", got)
	}
	if got := r.Header.Get("X-Appengine-Country"); got != "" {
		t.Errorf("X-Appengine-Country = %q, want it removed", got)
	}
	// The client IP is the same address, not the X-Real-IP value the client sent.
	if meta.IP != realSource {
		t.Errorf("meta.IP = %q, want %q", meta.IP, realSource)
	}

	// The cached path, and a fresh extraction from the rewritten headers (as the request log does), agree.
	meta2, r2 := EnsureClientMeta(r)
	if meta2.CountryCode != "DE" || r2.Header.Get("X-Country-Code") != "DE" {
		t.Errorf("cached path: country = %q, header = %q, want DE", meta2.CountryCode, r2.Header.Get("X-Country-Code"))
	}
	if again := ExtractClientMeta(r2); again.CountryCode != "DE" {
		t.Errorf("extraction after the header rewrite: country = %q, want DE", again.CountryCode)
	}
}

// On, peer on the private network but not a trusted proxy: its X-Forwarded-For is ignored, so it cannot choose the
// country.
func TestStrictGeoOnUntrustedPrivatePeer(t *testing.T) {
	defer SetStrictClientGeoForTest(true)()
	withResolver(t, map[string]string{realSource: "DE", spoofedIP: "FR"})

	for name, srv := range map[string]*caddyhttp.Server{
		"peer not in trusted_proxies": caddyServer(t, true),
		"no trusted_proxies":          caddyServer(t, false),
	} {
		r := viaCaddy(newRequest(untrustedPeer, spoofedIP), srv)
		claimCountry(r, "JP")
		meta, r := EnsureClientMeta(r)
		if meta.CountryCode != "" {
			t.Errorf("%s: country = %q, want none (the peer's own address is private)", name, meta.CountryCode)
		}
		for _, h := range clientGeoHeaders {
			if v := r.Header.Get(h); v != "" {
				t.Errorf("%s: %s = %q, want it removed", name, h, v)
			}
		}
	}

	// A proxy that is not listed in trusted_proxies is treated the same way: list your proxy.
	r := viaCaddy(newRequest(trustedProxy, realSource), caddyServer(t, false))
	if meta := ExtractClientMeta(r); meta.CountryCode != "" {
		t.Errorf("unlisted proxy: country = %q, want none", meta.CountryCode)
	}
}

// On, public peer (no proxy): the peer address decides, the client's X-Forwarded-For is ignored.
func TestStrictGeoOnDirectPeer(t *testing.T) {
	defer SetStrictClientGeoForTest(true)()
	withResolver(t, map[string]string{realSource: "DE", spoofedIP: "FR"})

	for name, srv := range map[string]*caddyhttp.Server{
		"with trusted_proxies": caddyServer(t, true),
		"no trusted_proxies":   caddyServer(t, false),
	} {
		r := viaCaddy(newRequest(realSource, spoofedIP), srv)
		if meta, _ := EnsureClientMeta(r); meta.CountryCode != "DE" {
			t.Errorf("%s: country = %q, want DE (lookup of the peer)", name, meta.CountryCode)
		}
	}
}

// On, request that did not pass through a Caddy server (no client_ip variable): the peer address decides.
func TestStrictGeoOnWithoutCaddyVars(t *testing.T) {
	defer SetStrictClientGeoForTest(true)()
	withResolver(t, map[string]string{realSource: "DE", spoofedIP: "FR"})

	if meta, _ := EnsureClientMeta(newRequest(realSource, spoofedIP)); meta.CountryCode != "DE" {
		t.Errorf("public peer: country = %q, want DE", meta.CountryCode)
	}
	if meta, _ := EnsureClientMeta(newRequest(untrustedPeer, spoofedIP)); meta.CountryCode != "" {
		t.Errorf("private peer: country = %q, want none", meta.CountryCode)
	}
}

// On, and no country can be determined: no country header is forwarded, the client's value is not used.
func TestStrictGeoOnUnknownCountry(t *testing.T) {
	defer SetStrictClientGeoForTest(true)()
	withResolver(t, map[string]string{})

	r := viaCaddy(newRequest(realSource, ""), caddyServer(t, false))
	claimCountry(r, "JP")
	meta, r := EnsureClientMeta(r)
	if meta.CountryCode != "" {
		t.Errorf("country = %q, want none", meta.CountryCode)
	}
	for _, h := range clientGeoHeaders {
		if v := r.Header.Get(h); v != "" {
			t.Errorf("%s = %q, want it removed", h, v)
		}
	}
}

// On, without a GeoIP database: no country at all.
func TestStrictGeoOnWithoutResolver(t *testing.T) {
	defer SetStrictClientGeoForTest(true)()
	prev := CountryResolver
	CountryResolver = nil
	defer func() { CountryResolver = prev }()

	r := viaCaddy(newRequest(realSource, ""), caddyServer(t, false))
	claimCountry(r, "JP")
	meta, r := EnsureClientMeta(r)
	if meta.CountryCode != "" || r.Header.Get("X-Country-Code") != "" {
		t.Fatalf("country = %q, X-Country-Code = %q; want none", meta.CountryCode, r.Header.Get("X-Country-Code"))
	}
}

func TestParseBoolEnv(t *testing.T) {
	for _, v := range []string{"1", "true", "TRUE", " on ", "yes"} {
		if !parseBoolEnv(v) {
			t.Errorf("%q: want true", v)
		}
	}
	for _, v := range []string{"", "0", "false", "off", "no", "enabled"} {
		if parseBoolEnv(v) {
			t.Errorf("%q: want false", v)
		}
	}
}

// claimCountryVariants sends the country headers under underscore and case variants and with several values.
func claimCountryVariants(r *http.Request) {
	r.Header["X_Country_Code"] = []string{"JP"}
	r.Header["x_country_code"] = []string{"JP"}
	r.Header["cf_ipcountry"] = []string{"JP"}
	r.Header["CF_IPCOUNTRY"] = []string{"JP"}
	r.Header["X_APPENGINE_COUNTRY"] = []string{"JP"}
	r.Header.Add("x-country-code", "JP") // stored under the canonical name
	r.Header.Add("X-COUNTRY-CODE", "KR") // a second value
	r.Header.Add("Cf-Ipcountry", "JP")
}

// keysLike returns the header keys that name target after "_" -> "-" and case folding.
func keysLike(h http.Header, target string) []string {
	var ks []string
	for k := range h {
		if strings.EqualFold(strings.ReplaceAll(k, "_", "-"), target) {
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	return ks
}

func TestStrictGeoOffKeepsHeaderVariants(t *testing.T) {
	defer SetStrictClientGeoForTest(false)()
	withResolver(t, map[string]string{realSource: "DE"})
	r := viaCaddy(newRequest(realSource, ""), caddyServer(t, false))
	claimCountryVariants(r)
	_, r = EnsureClientMeta(r)
	if ks := keysLike(r.Header, "X-Country-Code"); len(ks) != 3 {
		t.Errorf("off: X-Country-Code variants = %v, want all 3 kept", ks)
	}
	if ks := keysLike(r.Header, "Cf-Ipcountry"); len(ks) != 3 {
		t.Errorf("off: Cf-Ipcountry variants = %v, want all 3 kept", ks)
	}
}

func TestStrictGeoOnRemovesHeaderVariants(t *testing.T) {
	defer SetStrictClientGeoForTest(true)()
	withResolver(t, map[string]string{realSource: "DE"})
	r := viaCaddy(newRequest(realSource, ""), caddyServer(t, false))
	claimCountryVariants(r)
	_, r = EnsureClientMeta(r)
	if ks := keysLike(r.Header, "X-Appengine-Country"); len(ks) != 0 {
		t.Errorf("X-Appengine-Country variants left: %v", ks)
	}
	for _, target := range []string{"X-Country-Code", "Cf-Ipcountry"} {
		ks := keysLike(r.Header, target)
		if len(ks) != 1 || ks[0] != http.CanonicalHeaderKey(target) {
			t.Errorf("%s: keys = %v, want only the canonical name", target, ks)
		}
		if v := r.Header.Values(target); len(v) != 1 || v[0] != "DE" {
			t.Errorf("%s: values = %v, want only the gateway's value DE", target, v)
		}
	}
}

func TestDeleteHeaderVariants(t *testing.T) {
	h := http.Header{}
	h["X_Country_Code"] = []string{"JP"}
	h["X-Country-Code"] = []string{"JP", "KR"}
	h["x-country_code"] = []string{"JP"}
	h["X-Country-Codes"] = []string{"keep"}
	h["X-Other"] = []string{"keep"}
	deleteHeaderVariants(h, "x-country-code")
	if len(h) != 2 || h.Get("X-Other") != "keep" || h.Get("X-Country-Codes") != "keep" {
		t.Errorf("want only X-Other and X-Country-Codes left, got %v", h)
	}
}
