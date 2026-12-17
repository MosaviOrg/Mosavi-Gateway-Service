package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/headers"
	"github.com/caddyserver/caddy/v2/modules/logging"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// caddyDevRoute is the part of a caddy-dev.json route that these tests read.
type caddyDevRoute struct {
	Match []struct {
		Path []string `json:"path"`
	} `json:"match"`
	Handle   []caddyDevHandler `json:"handle"`
	Terminal bool              `json:"terminal"`
}

// caddyDevHandler is the part of a handler that these tests read, plus its raw JSON.
type caddyDevHandler struct {
	Handler    string `json:"handler"`
	StatusCode int    `json:"status_code"`
	VerifySign bool   `json:"verify_sign"`
	Upstreams  []struct {
		Dial string `json:"dial"`
	} `json:"upstreams"`
	Raw json.RawMessage `json:"-"`
}

func (h *caddyDevHandler) UnmarshalJSON(b []byte) error {
	type plain caddyDevHandler
	var p plain
	if err := json.Unmarshal(b, &p); err != nil {
		return err
	}
	*h = caddyDevHandler(p)
	h.Raw = append(json.RawMessage(nil), b...)
	return nil
}

func loadCaddyDevRoutes(t *testing.T) []caddyDevRoute {
	t.Helper()
	raw, err := os.ReadFile("caddy-dev.json")
	if err != nil {
		t.Fatalf("read caddy-dev.json: %v", err)
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []caddyDevRoute `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse caddy-dev.json: %v", err)
	}
	routes := cfg.Apps.HTTP.Servers["gateway"].Routes
	if len(routes) == 0 {
		t.Fatal("caddy-dev.json: no routes in server \"gateway\"")
	}
	return routes
}

// firstRoute returns the first terminal route that Caddy's own path matcher selects for the request path.
// Non-terminal routes (header clean-up for every request) are skipped: they do not decide the response.
func firstRoute(t *testing.T, routes []caddyDevRoute, path string) caddyDevRoute {
	t.Helper()
	return routes[firstRouteIndex(t, routes, path)]
}

// firstRouteIndex is firstRoute, returning the index of the route in routes.
func firstRouteIndex(t *testing.T, routes []caddyDevRoute, path string) int {
	t.Helper()
	for i, rt := range routes {
		if !rt.Terminal {
			continue
		}
		if len(rt.Match) == 0 {
			return i
		}
		for _, m := range rt.Match {
			mp := caddyhttp.MatchPath(append([]string(nil), m.Path...))
			if err := mp.Provision(caddy.Context{}); err != nil {
				t.Fatalf("provision path matcher: %v", err)
			}
			req := httptest.NewRequest("GET", "http://gateway.local"+path, nil)
			req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
			ok, err := mp.MatchWithError(req)
			if err != nil {
				t.Fatalf("match %s: %v", path, err)
			}
			if ok {
				return i
			}
		}
	}
	t.Fatalf("no route matches %s", path)
	return -1
}

// TestCaddyDev_InternalRoutesForbidden: the services' internal routes must not be reachable through the gateway.
func TestCaddyDev_InternalRoutesForbidden(t *testing.T) {
	routes := loadCaddyDevRoutes(t)
	for _, p := range []string{
		"/api/v1/internal",
		"/api/v1/internal/lease/lookup",
		"/api/v1/internal/ephemeral/group/g1",
		"/API/v1/Internal/lease/lookup",
		"/api/v1//internal/lease/lookup",
		"/api/v1/%69nternal/lease/lookup",
		"/api/v1/ephemeral/internal/group/g1",
		"/api/v2/internal/download/a/b",
		"/internal/v1/users/profiles",
		"/v2/ws/internal/v1/events",
		"/v2/ws/reload",
		"/api/v1/group/user-groups",
	} {
		rt := firstRoute(t, routes, p)
		if len(rt.Handle) != 1 || rt.Handle[0].Handler != "static_response" || rt.Handle[0].StatusCode != 403 {
			t.Errorf("%s: want a 403 static_response, got %+v", p, rt.Handle)
		}
	}
}

// TestCaddyDev_SwaggerNotForwarded: the API documentation (/swagger) of the services is not routed; such requests
// reach the final catch-all route and are answered with 403.
func TestCaddyDev_SwaggerNotForwarded(t *testing.T) {
	routes := loadCaddyDevRoutes(t)
	for _, p := range []string{"/swagger", "/swagger/index.html", "/swagger/doc.json", "/Swagger/index.html"} {
		rt := firstRoute(t, routes, p)
		if len(rt.Match) != 0 {
			t.Errorf("%s: matched route %+v, want the catch-all route", p, rt.Match)
		}
		if len(rt.Handle) != 1 || rt.Handle[0].Handler != "static_response" || rt.Handle[0].StatusCode != 403 {
			t.Errorf("%s: want a 403 static_response, got %+v", p, rt.Handle)
		}
	}
}

// TestCaddyDev_SignedUpstreams checks the upstream and the signature check of a few client routes.
func TestCaddyDev_SignedUpstreams(t *testing.T) {
	routes := loadCaddyDevRoutes(t)
	for _, c := range []struct{ path, dial string }{
		{"/api/v1/download/info", "127.0.0.1:8300"},
		{"/api/v2/upload/init", "127.0.0.1:8300"},
		{"/api/v1/ephemeral/group/g1", "127.0.0.1:2445"},
		{"/api/v1/me/profile", "127.0.0.1:2445"},
		{"/ws", "127.0.0.1:9000"},
		{"/v1/groups/genkey/list", "127.0.0.1:9004"},
		{"/v1/channels", "127.0.0.1:8200"},
		{"/v1/moments/square/feed", "127.0.0.1:9001"},
		{"/chat-callsvc-stream/api/v1/calls/active", "127.0.0.1:8400"},
	} {
		rt := firstRoute(t, routes, c.path)
		var signed bool
		var dial string
		for _, h := range rt.Handle {
			switch h.Handler {
			case "requestVerifyHandler":
				signed = h.VerifySign
			case "reverse_proxy":
				if len(h.Upstreams) > 0 {
					dial = h.Upstreams[0].Dial
				}
			}
		}
		if !signed || dial != c.dial {
			t.Errorf("%s: want signed proxy to %s, got signed=%v dial=%q", c.path, c.dial, signed, dial)
		}
	}
}

// runHeadersHandler provisions a Caddy headers handler from its caddy-dev.json JSON and runs it on req. The next
// handler (the upstream) sets upstreamHeaders on its response. It returns the request seen by the next handler and
// the response.
func runHeadersHandler(t *testing.T, raw json.RawMessage, req *http.Request, upstreamHeaders http.Header) (*http.Request, *httptest.ResponseRecorder) {
	t.Helper()
	var h headers.Handler
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatalf("parse headers handler: %v", err)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	if err := h.Provision(ctx); err != nil {
		t.Fatalf("provision headers handler: %v", err)
	}
	req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
	var seen *http.Request
	rec := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		seen = r
		for k, v := range upstreamHeaders {
			w.Header()[k] = v
		}
		w.WriteHeader(http.StatusOK)
		return nil
	})
	if err := h.ServeHTTP(rec, req, next); err != nil {
		t.Fatalf("serve: %v", err)
	}
	return seen, rec
}

// TestCaddyDev_StripsClientViaHeader: X-Mosavi-Via marks a connection that comes from the WebSocket gateway, and
// Switchboard trusts it. Only the WebSocket gateway may set it, so the gateway drops a client-supplied one before any
// route runs.
func TestCaddyDev_StripsClientViaHeader(t *testing.T) {
	routes := loadCaddyDevRoutes(t)
	first := routes[0]
	if first.Terminal || len(first.Match) != 0 || len(first.Handle) != 1 || first.Handle[0].Handler != "headers" {
		t.Fatalf("the first route must be a non-terminal headers route without a matcher, got %+v", first)
	}
	pubkey := randomHex(t, 32)
	req := httptest.NewRequest("GET", "http://gateway.local/ws", nil)
	req.Header.Add("X-Mosavi-Via", "ws-gateway")
	req.Header.Add("X-Mosavi-Via", "other")
	req.Header.Set("Pubkey", pubkey)
	seen, _ := runHeadersHandler(t, first.Handle[0].Raw, req, nil)
	if v, ok := seen.Header["X-Mosavi-Via"]; ok {
		t.Errorf("X-Mosavi-Via still forwarded: %q", v)
	}
	if seen.Header.Get("Pubkey") != pubkey {
		t.Error("the other request headers must be kept")
	}
}

// TestCaddyDev_FileRoutesSandboxed: responses of the file service routes get Content-Security-Policy: sandbox and
// X-Content-Type-Options: nosniff, replacing what the upstream sent, so that an uploaded HTML file opened in a browser
// cannot run scripts under the gateway's origin. Other routes are not changed.
func TestCaddyDev_FileRoutesSandboxed(t *testing.T) {
	routes := loadCaddyDevRoutes(t)
	pubkey, secret := randomHex(t, 32), randomHex(t, 16)
	for _, p := range []string{
		"/api/v1/download/" + pubkey + "/" + secret + "/f.html",
		"/api/v1/download/info",
		"/api/v1/download/info/" + secret,
		"/api/v2/download/" + secret,
	} {
		rt := firstRoute(t, routes, p)
		if len(rt.Handle) == 0 || rt.Handle[0].Handler != "headers" {
			t.Errorf("%s: the first handler must be the response headers handler, got %+v", p, rt.Handle)
			continue
		}
		_, rec := runHeadersHandler(t, rt.Handle[0].Raw, httptest.NewRequest("GET", "http://gateway.local"+p, nil),
			http.Header{"Content-Security-Policy": {"default-src *"}, "Content-Type": {"text/html"}})
		if got := rec.Header().Values("Content-Security-Policy"); len(got) != 1 || got[0] != "sandbox" {
			t.Errorf("%s: Content-Security-Policy = %q, want only sandbox", p, got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options = %q, want nosniff", p, got)
		}
	}
	for _, p := range []string{"/api/v1/me/profile", "/ws", "/v1/channels", "/v1/timestamp"} {
		for _, h := range firstRoute(t, routes, p).Handle {
			if h.Handler == "headers" {
				t.Errorf("%s: unexpected headers handler %s", p, h.Raw)
			}
		}
	}
}

// caddyDevLogEncoder returns the encoder of the default log of caddy-dev.json.
func caddyDevLogEncoder(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile("caddy-dev.json")
	if err != nil {
		t.Fatalf("read caddy-dev.json: %v", err)
	}
	var cfg struct {
		Logging struct {
			Logs map[string]struct {
				Encoder json.RawMessage `json:"encoder"`
			} `json:"logs"`
		} `json:"logging"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("parse caddy-dev.json: %v", err)
	}
	enc := cfg.Logging.Logs["default"].Encoder
	if len(enc) == 0 {
		t.Fatal("caddy-dev.json: no encoder for logging.logs.default")
	}
	return enc
}

// logFilterDeletedHeaders are the request headers the default log of caddy-dev.json must drop: signatures and
// credentials, device and user identifiers, the raw User-Agent and every header that carries a client address.
var logFilterDeletedHeaders = []string{"Pubkey", "Sign", "Token-Id", "Authorization", "Proxy-Authorization", "Cookie",
	"Device-Id", "Username", "User-Agent", "X-Forwarded-For", "X-Real-Ip", "Cf-Connecting-Ip", "Cf-Connecting-Ipv6",
	"True-Client-Ip", "X-Client-Ip", "Forwarded"}

// TestCaddyDev_LogFilterFields: the default log must drop the signature / credential / identifier / client address
// headers and the client address fields, and filter the request URI.
func TestCaddyDev_LogFilterFields(t *testing.T) {
	var enc struct {
		Format string `json:"format"`
		Wrap   struct {
			Format string `json:"format"`
		} `json:"wrap"`
		Fields map[string]struct {
			Filter     string `json:"filter"`
			Operations []struct {
				Regexp string `json:"regexp"`
				Value  string `json:"value"`
			} `json:"operations"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(caddyDevLogEncoder(t), &enc); err != nil {
		t.Fatalf("parse encoder: %v", err)
	}
	if enc.Format != "filter" || enc.Wrap.Format != "json" {
		t.Fatalf("encoder format = %q wrapping %q, want filter wrapping json", enc.Format, enc.Wrap.Format)
	}
	for _, h := range logFilterDeletedHeaders {
		if f := enc.Fields["request>headers>"+h]; f.Filter != "delete" {
			t.Errorf("request>headers>%s: filter = %q, want delete", h, f.Filter)
		}
	}
	for _, k := range []string{"request>remote_ip", "request>remote_port", "request>client_ip"} {
		if f := enc.Fields[k]; f.Filter != "delete" {
			t.Errorf("%s: filter = %q, want delete", k, f.Filter)
		}
	}
	if f := enc.Fields["request>uri"]; f.Filter != "multi_regexp" || len(f.Operations) != 3 {
		t.Errorf("request>uri: got %+v, want a multi_regexp filter with 3 operations", f)
	}
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// provisionLogFilter provisions Caddy's own filter encoder with the caddy-dev.json settings.
func provisionLogFilter(t *testing.T) *logging.FilterEncoder {
	t.Helper()
	var fe logging.FilterEncoder
	if err := json.Unmarshal(caddyDevLogEncoder(t), &fe); err != nil {
		t.Fatalf("parse encoder: %v", err)
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	if err := fe.Provision(ctx); err != nil {
		t.Fatalf("provision filter encoder: %v", err)
	}
	return &fe
}

// encodeLoggedRequest encodes req the way Caddy's error and access logs do (field "request"), with clientIP as the
// client_ip variable.
func encodeLoggedRequest(t *testing.T, fe *logging.FilterEncoder, req *http.Request, clientIP string) string {
	t.Helper()
	req = req.WithContext(context.WithValue(req.Context(), caddyhttp.VarsCtxKey,
		map[string]any{caddyhttp.ClientIPVarKey: clientIP}))
	buf, err := fe.EncodeEntry(zapcore.Entry{Message: "handled request"},
		[]zapcore.Field{zap.Object("request", caddyhttp.LoggableHTTPRequest{Request: req})})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	defer buf.Free()
	return buf.String()
}

// TestCaddyDev_LogFilterOutput runs Caddy's own filter encoder with the caddy-dev.json settings on a logged request.
func TestCaddyDev_LogFilterOutput(t *testing.T) {
	fe := provisionLogFilter(t)

	pubkey, sign, tokenID, bearer, cookie := randomHex(t, 32), randomHex(t, 64), randomHex(t, 8), randomHex(t, 16), randomHex(t, 12)
	deviceID, userAgent := randomHex(t, 10), "Version/1.2.3 Build/45 OS/ios Device/"+randomHex(t, 6)
	const peerIP, clientIP, forwardedIP = "192.0.2.77", "198.51.100.23", "203.0.113.45"
	secrets := []string{pubkey, sign, tokenID, bearer, cookie, deviceID, userAgent, peerIP, clientIP, forwardedIP, "45678"}
	for _, c := range []struct{ uri, keep string }{
		{"/v2/ws?pubkey=" + pubkey + "&timestamp=1765000000&sign=" + sign + "&room=r1", "room=r1"},
		{"/v2/ws?room=r2&PubKey=" + pubkey + "&SIGN=" + sign + "&Token_Id=" + tokenID, "room=r2"},
		{"/v2/ws?%70ubkey=" + pubkey + "&token-id=" + tokenID + "&tokenid=" + tokenID + "&s%69gn=" + sign, "/v2/ws?"},
	} {
		req := httptest.NewRequest("GET", "http://gateway.local"+c.uri, nil)
		req.RemoteAddr = peerIP + ":45678"
		req.Header.Set("Pubkey", pubkey)
		req.Header.Set("Sign", sign)
		req.Header.Set("Token-Id", tokenID)
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Proxy-Authorization", "Basic "+bearer)
		req.Header.Set("Cookie", "session="+cookie)
		req.Header.Set("Device-Id", deviceID)
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("X-Forwarded-For", forwardedIP+", "+peerIP)
		req.Header.Set("X-Real-IP", forwardedIP)
		req.Header.Set("CF-Connecting-IP", forwardedIP)
		req.Header.Set("True-Client-IP", forwardedIP)
		req.Header.Set("Forwarded", "for="+forwardedIP)
		req.Header.Set("Content-Type", "application/json")

		out := encodeLoggedRequest(t, fe, req, clientIP)
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("%s: log line contains %q: %s", c.uri, s, out)
			}
		}
		for _, h := range logFilterDeletedHeaders {
			if strings.Contains(out, `"`+h+`"`) {
				t.Errorf("%s: header %s still logged: %s", c.uri, h, out)
			}
		}
		for _, k := range []string{`"remote_ip"`, `"remote_port"`, `"client_ip"`} {
			if strings.Contains(out, k) {
				t.Errorf("%s: field %s still logged: %s", c.uri, k, out)
			}
		}
		if !strings.Contains(out, "REDACTED") || !strings.Contains(out, c.keep) || !strings.Contains(out, "application/json") {
			t.Errorf("%s: want the redacted URI (keeping %q) and the other headers in the log line: %s", c.uri, c.keep, out)
		}
	}
}

// TestCaddyDev_LogFilterCredentialPaths: download paths (the rest of the path names the file and works as a download
// credential) and /v1/org paths are cut after their prefix in the logged URI, like log.MaskPath does for the
// gateway's own lines, also in other letter case, percent-encoded, with repeated slashes or with dot segments.
func TestCaddyDev_LogFilterCredentialPaths(t *testing.T) {
	fe := provisionLogFilter(t)
	pubkey, secret := randomHex(t, 32), randomHex(t, 16)
	for _, c := range []struct{ uri, want string }{
		{"/api/v1/download/" + pubkey + "/" + secret + "/f.jpg", "/api/v1/download/*"},
		{"/api/v2/download/" + secret + "?sign=" + secret, "/api/v2/download/*"},
		{"/API/V1/Download/" + secret, "/API/V1/Download/*"},
		{"/api/v1/%64ownload/" + secret, "/api/v1/%64ownload/*"},
		{"/api/v1/download%2F" + secret, "/api/v1/download/*"},
		{"//api//v1//download//" + secret, "//api//v1//download/*"},
		{"/api/v1/x/../download/" + secret, "/api/v1/x/../download/*"},
		{"/api/v1/download/info?file_id=" + secret, "/api/v1/download/*"},
		{"/v1/org/" + secret + "/members?pubkey=" + pubkey, "/v1/org/*"},
		{"/v1/org", "/v1/org/*"},
		{"/v1/ORG?x=" + secret, "/v1/ORG/*"},
		{"/v1/%6frg/" + secret, "/v1/%6frg/*"},
	} {
		// the path form a server receives, and the absolute form (proxy requests; httptest.NewRequest keeps it)
		for _, prefix := range []string{"", "http://gateway.local"} {
			req := httptest.NewRequest("GET", "http://gateway.local"+c.uri, nil)
			req.RequestURI = prefix + c.uri
			out := encodeLoggedRequest(t, fe, req, "198.51.100.1")
			if want := `"uri":"` + prefix + c.want + `"`; !strings.Contains(out, want) {
				t.Errorf("%s: want %s in %s", req.RequestURI, want, out)
			}
			if strings.Contains(out, secret) || strings.Contains(out, pubkey) {
				t.Errorf("%s: credential part still logged: %s", req.RequestURI, out)
			}
		}
	}
	for _, uri := range []string{"/v1/organizations/a", "/api/v1/downloads/x", "/api/v1/download", "/v1/channels/c1"} {
		out := encodeLoggedRequest(t, fe, httptest.NewRequest("GET", "http://gateway.local"+uri, nil), "198.51.100.1")
		if !strings.Contains(out, `"uri":"http://gateway.local`+uri+`"`) {
			t.Errorf("%s must be logged unchanged: %s", uri, out)
		}
	}
}
