package handler

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/auth"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model"
	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/btcsuite/btcd/btcec/v2"
)

const securityTestUA = "Version/9.9.9 Build/1 OS/ios OSVersion/17.0 Device/iPhone"

// signedTestRequest describes a request signed the way a client signs it.
type signedTestRequest struct {
	method, path, contentType string
	signed                    string // the Data of the signing string
	body                      string // the body actually sent; "" sends none
	pubkey                    string // the Pubkey header and the Pubkey of the signing string; "" = the key's canonical form
	header                    map[string]string
}

func newKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func (c signedTestRequest) build(t *testing.T, priv *btcec.PrivateKey) *http.Request {
	t.Helper()
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	pubkey, sign := clientSign(t, priv, c.method, c.path, c.signed, ts)
	if c.pubkey != "" {
		pubkey = c.pubkey
		sign = clientSignAs(t, priv, pubkey, c.method, c.path, c.signed, ts)
	}
	var body io.Reader
	if c.body != "" {
		body = strings.NewReader(c.body)
	}
	r := httptest.NewRequest(c.method, c.path, body)
	if c.contentType != "" {
		r.Header.Set("Content-Type", c.contentType)
	}
	r.Header.Set("Pubkey", pubkey)
	r.Header.Set("Timestamp", ts)
	r.Header.Set("Sign", sign)
	r.Header.Set("User-Agent", securityTestUA)
	for k, v := range c.header {
		r.Header.Set(k, v)
	}
	return r
}

// cloneRequest returns a copy of r with the same headers and body, as a replaying attacker would send it.
func cloneRequest(t *testing.T, r *http.Request, body string) *http.Request {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	c := httptest.NewRequest(r.Method, r.URL.String(), rd)
	c.Header = r.Header.Clone()
	return c
}

// For a Content-Type other than JSON / plain text the raw body is signed too. A signature over {} (no body)
// or over another body does not let a request through with a body.
func TestRequestVerifyHandler_BodySignedForEveryContentType(t *testing.T) {
	useClientsTestEnv(t)
	const body = "name=tester&about=a+b"
	for _, ct := range []string{"application/x-www-form-urlencoded", "multipart/form-data; boundary=xyz",
		"application/octet-stream", ""} {
		t.Run("content type "+ct, func(t *testing.T) {
			priv := newKey(t)
			for _, c := range []struct {
				name, signed string
				pass         bool
			}{
				{"signature over the body", body, true},
				{"signature over {}", "{}", false},
				{"signature over another body", "name=someone+else", false},
			} {
				req := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: ct,
					signed: c.signed, body: body}.build(t, priv)
				rec, next := serveClientsTest(t, req)
				if !c.pass {
					if next.r != nil || rec.Code != http.StatusUnauthorized {
						t.Errorf("%s: HTTP %d, forwarded=%v, want 401 and not forwarded", c.name, rec.Code, next.r != nil)
					}
					continue
				}
				if next.r == nil {
					t.Fatalf("%s: not forwarded: HTTP %d %s", c.name, rec.Code, rec.Body.String())
				}
				if next.body != body {
					t.Errorf("%s: forwarded body %q, want %q", c.name, next.body, body)
				}
			}
		})
	}
}

// A request without a body and without a JSON / text Content-Type is still signed over {} (GET requests, WebSocket
// handshakes of the app).
func TestRequestVerifyHandler_NoBodySignedAsEmptyObject(t *testing.T) {
	useClientsTestEnv(t)
	priv := newKey(t)
	req := signedTestRequest{method: http.MethodGet, path: "/v1/channels/c1", signed: "{}"}.build(t, priv)
	rec, next := serveClientsTest(t, req)
	if next.r == nil {
		t.Fatalf("not forwarded: HTTP %d %s", rec.Code, rec.Body.String())
	}
}

// A body over [basic] MaxBodyBytes is answered with 413 and not forwarded, by declared Content-Length and by
// what is read (chunked); a body of exactly the limit is accepted.
func TestRequestVerifyHandler_BodyLimit(t *testing.T) {
	useClientsTestEnv(t)
	const limit = 4096
	internal.EnvConfig.Basic.MaxBodyBytes = limit
	jsonBody := func(n int) string { // a JSON object of exactly n bytes
		return `{"a":"` + strings.Repeat("x", n-8) + `"}`
	}
	for _, c := range []struct {
		name, contentType, body string
		chunked                 bool
		want                    int
	}{
		{"JSON at the limit", "application/json", jsonBody(limit), false, http.StatusOK},
		{"JSON over the limit", "application/json", jsonBody(limit + 1), false, http.StatusRequestEntityTooLarge},
		{"JSON over the limit, chunked", "application/json", jsonBody(limit + 1), true, http.StatusRequestEntityTooLarge},
		{"text over the limit", "text/plain", strings.Repeat("t", limit+1), false, http.StatusRequestEntityTooLarge},
		{"other type over the limit", "application/octet-stream", strings.Repeat("o", limit+1), true, http.StatusRequestEntityTooLarge},
	} {
		t.Run(c.name, func(t *testing.T) {
			req := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: c.contentType,
				signed: c.body, body: c.body}.build(t, newKey(t))
			if c.chunked {
				req.ContentLength = -1
			}
			rec, next := serveClientsTest(t, req)
			if rec.Code != c.want {
				t.Fatalf("HTTP %d %s, want %d", rec.Code, rec.Body.String(), c.want)
			}
			if forwarded := next.r != nil; forwarded != (c.want == http.StatusOK) {
				t.Errorf("forwarded = %v", forwarded)
			}
		})
	}
}

// The default limit is generous: 8 MiB.
func TestBodyLimitDefault(t *testing.T) {
	if got := (&internal.Basic{}).BodyLimit(); got != 8<<20 {
		t.Errorf("default body limit %d, want %d", got, 8<<20)
	}
	if got := (&internal.Basic{MaxBodyBytes: 1234}).BodyLimit(); got != 1234 {
		t.Errorf("configured body limit %d, want 1234", got)
	}
}

// A signature is accepted once for every request that changes something (POST, PUT, DELETE, ...) and for a
// WebSocket handshake; resending the captured request is rejected. A plain GET can be repeated (media range requests).
func TestRequestVerifyHandler_ReplayRejected(t *testing.T) {
	useClientsTestEnv(t)
	for _, c := range []struct {
		name, method, path, contentType, body string
		header                                map[string]string
		repeatable                            bool
	}{
		{name: "POST JSON", method: http.MethodPost, path: clientsTestPath, contentType: "application/json", body: clientsTestBody},
		{name: "PUT text", method: http.MethodPut, path: clientsTestPath, contentType: "text/plain", body: "ciphertext"},
		{name: "DELETE", method: http.MethodDelete, path: "/v1/channels/c1/members/m1"},
		{name: "WebSocket handshake", method: http.MethodGet, path: "/ws",
			header: map[string]string{"Upgrade": "websocket", "Connection": "Upgrade"}},
		{name: "GET read", method: http.MethodGet, path: "/api/v2/download/f1", contentType: "application/json",
			header: map[string]string{"Range": "bytes=0-1"}, repeatable: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			signed := c.body
			if signed == "" {
				signed = "{}"
			}
			first := signedTestRequest{method: c.method, path: c.path, contentType: c.contentType, signed: signed,
				body: c.body, header: c.header}.build(t, newKey(t))
			replay := cloneRequest(t, first, c.body)

			rec, next := serveClientsTest(t, first)
			if next.r == nil {
				t.Fatalf("first request not forwarded: HTTP %d %s", rec.Code, rec.Body.String())
			}
			rec, next = serveClientsTest(t, replay)
			if c.repeatable {
				if next.r == nil {
					t.Fatalf("repeated read not forwarded: HTTP %d %s", rec.Code, rec.Body.String())
				}
				return
			}
			if next.r != nil || rec.Code != http.StatusUnauthorized {
				t.Fatalf("replay: HTTP %d, forwarded=%v, want 401 and not forwarded", rec.Code, next.r != nil)
			}
		})
	}
}

// Two requests with the same content signed separately (fresh signatures, as the app makes them) both pass.
func TestRequestVerifyHandler_SameContentSignedTwiceAccepted(t *testing.T) {
	useClientsTestEnv(t)
	priv := newKey(t)
	for i := 0; i < 2; i++ {
		req := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
			signed: clientsTestBody, body: clientsTestBody}.build(t, priv)
		if rec, next := serveClientsTest(t, req); next.r == nil {
			t.Fatalf("request %d not forwarded: HTTP %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
}

// Only the canonical form of a public key (64 lower-case hex characters) is accepted, even with a valid
// signature made over another spelling of the same key; other lengths are rejected too.
func TestRequestVerifyHandler_NonCanonicalPubkeyRejected(t *testing.T) {
	useClientsTestEnv(t)
	priv := newKey(t)
	canonical, _ := clientSign(t, priv, "GET", "/", "{}", "0")
	for name, pk := range map[string]string{
		"upper case": strings.ToUpper(canonical),
		"mixed case": upperFirstHexLetter(canonical),
		"33 bytes":   "02" + canonical,
		"31 bytes":   canonical[2:],
		"20 bytes":   canonical[:40],
	} {
		t.Run(name, func(t *testing.T) {
			req := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
				signed: clientsTestBody, body: clientsTestBody, pubkey: pk}.build(t, priv)
			rec, next := serveClientsTest(t, req)
			if next.r != nil || rec.Code != http.StatusUnauthorized {
				t.Fatalf("HTTP %d, forwarded=%v, want 401 and not forwarded", rec.Code, next.r != nil)
			}
		})
	}
}

// The request is forwarded with exactly one Pubkey header, the verified one.
func TestRequestVerifyHandler_ForwardsOnlyVerifiedPubkey(t *testing.T) {
	useClientsTestEnv(t)
	priv := newKey(t)
	req := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: clientsTestBody, body: clientsTestBody}.build(t, priv)
	verified := req.Header.Get("Pubkey")
	req.Header.Add("Pubkey", strings.Repeat("ab", 32))
	rec, next := serveClientsTest(t, req)
	if next.r == nil {
		t.Fatalf("not forwarded: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if got := next.r.Header.Values("Pubkey"); len(got) != 1 || got[0] != verified {
		t.Errorf("forwarded Pubkey headers %q, want only the verified key", got)
	}
}

// The per-user statistics get a public key only when the request passed verification; failed, replayed
// and unsigned requests give none, whatever Pubkey header they carry.
func TestRequestVerifyHandler_StatsOnlyForVerifiedPubkey(t *testing.T) {
	useClientsTestEnv(t)
	var got []string
	orig := saveRequestData
	saveRequestData = func(_ *http.Request, _ *model.ResponseWriterWrapper, _ *apicontext.ApiContext, verifiedPubkey string) {
		got = append(got, verifiedPubkey)
	}
	t.Cleanup(func() { saveRequestData = orig })

	priv := newKey(t)
	valid := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: clientsTestBody, body: clientsTestBody}.build(t, priv)
	pubkey := valid.Header.Get("Pubkey")
	replay := cloneRequest(t, valid, clientsTestBody)
	badSign := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: "{}", body: clientsTestBody}.build(t, newKey(t))
	noSign := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: clientsTestBody, body: clientsTestBody}.build(t, newKey(t))
	noSign.Header.Del("Sign")
	garbageKey := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: clientsTestBody, body: clientsTestBody}.build(t, newKey(t))
	garbageKey.Header.Set("Pubkey", strings.Repeat("Z", 4096))

	for _, r := range []*http.Request{badSign, noSign, garbageKey, valid, replay} {
		serveClientsTest(t, r)
	}
	want := []string{"", "", "", pubkey, ""}
	if len(got) != len(want) {
		t.Fatalf("statistics called %d times, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("request %d: verified pubkey %q, want %q", i+1, got[i], want[i])
		}
	}

	// A route without signature verification gives no public key either.
	got = nil
	r := httptest.NewRequest(http.MethodGet, "/api/v1/links/preview", nil)
	r.Header.Set("Pubkey", pubkey)
	if err := (&RequestVerifyHandler{VerifySign: false}).ServeHTTP(httptest.NewRecorder(), r, &nextRecorder{}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "" {
		t.Errorf("unverified route: verified pubkey %q, want none", got)
	}
}

// upperFirstHexLetter upper-cases the first hex letter (a-f) of s.
func upperFirstHexLetter(s string) string {
	if i := strings.IndexAny(s, "abcdef"); i >= 0 {
		return s[:i] + strings.ToUpper(s[i:i+1]) + s[i+1:]
	}
	return s
}

// With the default limit (8 MiB): a correctly signed body one byte over it is refused with 413.
func TestRequestVerifyHandler_DefaultBodyLimit(t *testing.T) {
	useClientsTestEnv(t)
	body := `{"a":"` + strings.Repeat("x", 8<<20-7) + `"}` // 8 MiB + 1 byte
	req := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: body, body: body}.build(t, newKey(t))
	rec, next := serveClientsTest(t, req)
	if rec.Code != http.StatusRequestEntityTooLarge || next.r != nil {
		t.Fatalf("HTTP %d, forwarded=%v, want 413 and not forwarded", rec.Code, next.r != nil)
	}
}

// Without Redis, one public key may hold only [basic] MaxSignaturesPerPubkey one-time signatures within a window:
// beyond that it gets 429, and other keys are not affected.
func TestRequestVerifyHandler_PerPubkeyLimit(t *testing.T) {
	useClientsTestEnv(t)
	internal.EnvConfig.Basic.MaxSignaturesPerPubkey = 3
	busy := newKey(t)
	post := func(priv *btcec.PrivateKey) *httptest.ResponseRecorder {
		req := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
			signed: clientsTestBody, body: clientsTestBody}.build(t, priv)
		rec, _ := serveClientsTest(t, req)
		return rec
	}
	for i := 0; i < 3; i++ {
		if rec := post(busy); rec.Code != http.StatusOK {
			t.Fatalf("request %d: HTTP %d %s", i+1, rec.Code, rec.Body.String())
		}
	}
	if rec := post(busy); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("request over the limit: HTTP %d, want 429", rec.Code)
	}
	if rec := post(newKey(t)); rec.Code != http.StatusOK {
		t.Fatalf("another key: HTTP %d, want 200", rec.Code)
	}
}

// With login credentials (JWT) on, a request refused by the session check does not use up its signature: the
// signature is recorded only after every other check passed.
func TestRequestVerifyHandler_SignatureRecordedAfterSessionCheck(t *testing.T) {
	useClientsTestEnv(t)
	const jwt = "test.jwt.value"
	sessionOK := false
	var marked int
	origEnabled, origExempt, origVerify, origSession, origMark := authEnabled, exemptFromJWT, verifyToken, checkSession, markSignatureUsed
	authEnabled = func() bool { return true }
	exemptFromJWT = func(string, string, string) (bool, *auth.Failure) { return false, nil }
	verifyToken = func(auth.TokenInput) (string, *auth.Failure) { return jwt, nil }
	checkSession = func(context.Context, auth.SessionInput) *auth.Failure {
		if sessionOK {
			return nil
		}
		return &auth.Failure{HTTPStatus: http.StatusUnauthorized, Code: 7400, Msg: "session ended"}
	}
	markSignatureUsed = func(pubkey string, sig []byte, expiry time.Time) (bool, error) {
		marked++
		return origMark(pubkey, sig, expiry)
	}
	t.Cleanup(func() {
		authEnabled, exemptFromJWT, verifyToken, checkSession, markSignatureUsed = origEnabled, origExempt, origVerify, origSession, origMark
	})

	priv := newKey(t)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	pubkey, _ := clientSign(t, priv, http.MethodPost, clientsTestPath, clientsTestBody, ts)
	str := "Data=" + clientsTestBody + "&Method=POST&Path=" + clientsTestPath + "&Pubkey=" + pubkey + "&Timestamp=" + ts + "&Token=" + jwt
	sign := signDigest(t, priv, str)
	build := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, clientsTestPath, strings.NewReader(clientsTestBody))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Pubkey", pubkey)
		r.Header.Set("Timestamp", ts)
		r.Header.Set("Sign", sign)
		r.Header.Set("User-Agent", securityTestUA)
		r.Header.Set("Authorization", "Bearer "+jwt)
		return r
	}

	if rec, next := serveClientsTest(t, build()); next.r != nil || rec.Code != http.StatusUnauthorized {
		t.Fatalf("session refused: HTTP %d, forwarded=%v, want 401", rec.Code, next.r != nil)
	}
	if marked != 0 {
		t.Fatalf("the signature was recorded %d times for a refused request, want 0", marked)
	}
	sessionOK = true
	if rec, next := serveClientsTest(t, build()); next.r == nil {
		t.Fatalf("the same signature after the session check passed: HTTP %d %s, want forwarded", rec.Code, rec.Body.String())
	}
	if rec, next := serveClientsTest(t, build()); next.r != nil || rec.Code != http.StatusUnauthorized {
		t.Fatalf("replay: HTTP %d, forwarded=%v, want 401", rec.Code, next.r != nil)
	}
}
