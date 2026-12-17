package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testPubkey   = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
	testDeviceID = "device-1"
	testTokenID  = "00000000-0000-4000-8000-000000000001"
)

var baseTime = time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)

// setClock fixes the current time and restores it when the test ends.
func setClock(t *testing.T, at *time.Time) {
	t.Helper()
	old := now
	now = func() time.Time { return *at }
	t.Cleanup(func() { now = old })
}

func ptr[T any](v T) *T { return &v }

// ---- access rules ----

func newTestRules(t *testing.T, rows []ruleRow) *ruleStore {
	t.Helper()
	s := newRuleStore(func(context.Context) ([]ruleRow, error) { return rows, nil })
	if err := s.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRuleMatch(t *testing.T) {
	s := newTestRules(t, []ruleRow{
		{Method: "DELETE", PathPattern: "/api/v1/me/devices/{deviceId}", Platforms: `["mobile"]`, AllowPending: true},
		{Method: "POST", PathPattern: "/api/v1/auth/qrcodes/{qrId}/scan", Platforms: `["mobile"]`},
		{Method: "POST", PathPattern: "/api/v1/x/{a}/{b}", Platforms: `[]`, AllowPending: true},
		{Method: "POST", PathPattern: "/api/v1/x/fixed/{b}", Platforms: `["pc"]`, AllowPending: true},
	})
	cases := []struct {
		method, path string
		want         string // the matched pattern, empty = no match
	}{
		{"DELETE", "/api/v1/me/devices/abc", "/api/v1/me/devices/{deviceId}"},
		{"delete", "/api/v1/me/devices/abc", "/api/v1/me/devices/{deviceId}"}, // method is case-insensitive
		{"GET", "/api/v1/me/devices/abc", ""},                                 // different method
		{"DELETE", "/api/v1/me/devices", ""},                                  // different number of segments
		{"DELETE", "/api/v1/me/devices/abc/extra", ""},                        // different number of segments
		{"DELETE", "/api/v1/me/devices/", ""},                                 // empty parameter segment
		{"POST", "/api/v1/auth/qrcodes/q1/scan", "/api/v1/auth/qrcodes/{qrId}/scan"},
		{"POST", "/api/v1/auth/qrcodes/q1/confirm", ""},
		{"POST", "/api/v1/x/fixed/1", "/api/v1/x/fixed/{b}"}, // the rule with more literal segments wins
		{"POST", "/api/v1/x/other/1", "/api/v1/x/{a}/{b}"},
	}
	for _, c := range cases {
		r, err := s.match(c.method, c.path)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if r != nil {
			got = r.pattern
		}
		if got != c.want {
			t.Errorf("match(%s %s) = %q, want %q", c.method, c.path, got, c.want)
		}
	}
}

func TestRuleMatchWildcard(t *testing.T) {
	s := newTestRules(t, []ruleRow{
		{Method: "*", PathPattern: "/ws", Platforms: `[]`},
		{Method: "*", PathPattern: "/v2/ws/*", Platforms: `[]`},
		{Method: "*", PathPattern: "/chat-call/*", Platforms: `[]`},
		{Method: "*", PathPattern: "/chat-call/debug/*", Platforms: `[]`, AllowPending: true},
		{Method: "GET", PathPattern: "/chat-call/{id}/x", Platforms: `["mobile"]`, AllowPending: true},
		{Method: "POST", PathPattern: "/v2/ws/query", Platforms: `["pc"]`, AllowPending: true},
		{Method: "GET", PathPattern: "/a/*/b", Platforms: `[]`},
	})
	cases := []struct {
		method, path string
		want         string // pattern of the matched rule, empty = no match
	}{
		{"GET", "/ws", "/ws"},
		{"POST", "/ws", "/ws"},
		{"GET", "/ws/x", ""},
		{"GET", "/v2/ws/query", "/v2/ws/*"},
		{"POST", "/v2/ws/query", "/v2/ws/query"}, // an exact rule takes precedence over a prefix rule
		{"GET", "/v2/ws/a/b/c", "/v2/ws/*"},
		{"GET", "/v2/ws", ""}, // at least one more segment is required below the prefix
		{"GET", "/chat-call/ws", "/chat-call/*"},
		{"GET", "/chat-call/debug/x/y", "/chat-call/debug/*"}, // the rule with more prefix segments wins
		{"GET", "/chat-call/debug/x", "/chat-call/{id}/x"},    // an exact rule takes precedence over a prefix rule
		{"GET", "/chat-call/1/x", "/chat-call/{id}/x"},
		{"GET", "/a/x/b", ""}, // * is not in the last segment: the rule is skipped
	}
	for _, c := range cases {
		r, err := s.match(c.method, c.path)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if r != nil {
			got = r.pattern
		}
		if got != c.want {
			t.Errorf("%s %s matched %q, want %q", c.method, c.path, got, c.want)
		}
	}
}

func TestRuleStoreKeepsRulesOnError(t *testing.T) {
	var fail atomic.Bool
	s := newRuleStore(func(context.Context) ([]ruleRow, error) {
		if fail.Load() {
			return nil, errors.New("db down")
		}
		return []ruleRow{{Method: "GET", PathPattern: "/api/v1/me/devices", Platforms: `["mobile"]`, AllowPending: true}}, nil
	})
	if err := s.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if err := s.refresh(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
	if r, _ := s.match("GET", "/api/v1/me/devices"); r == nil {
		t.Fatal("the existing rules should be kept when loading fails")
	}
}

func TestRuleStoreNotLoaded(t *testing.T) {
	s := newRuleStore(func(context.Context) ([]ruleRow, error) { return nil, errors.New("db down") })
	if _, err := s.match("GET", "/x"); !errors.Is(err, errRulesNotLoaded) {
		t.Fatalf("should return errRulesNotLoaded when rules were never loaded, got %v", err)
	}
}

func TestExemptFromJWT(t *testing.T) {
	useSessions(t, &fakeSessions{}, []ruleRow{
		{Method: "GET", PathPattern: "/api/v1/version_update/{language}", Platforms: `[]`, AllowPending: true, RequireJWT: false},
		{Method: "GET", PathPattern: "/api/v1/me/devices", Platforms: `["mobile"]`, AllowPending: true, RequireJWT: true},
	})
	cases := []struct {
		name          string
		method, path  string
		authorization string
		want          bool
	}{
		{"exempt API without JWT", "GET", "/api/v1/version_update/zh-Hans", "", true},
		{"exempt API with JWT is checked as usual", "GET", "/api/v1/version_update/zh-Hans", "Bearer x", false},
		{"different method is not exempt", "POST", "/api/v1/version_update/zh-Hans", "", false},
		{"rule with require_jwt=true is not exempt", "GET", "/api/v1/me/devices", "", false},
		{"no matching rule is not exempt", "GET", "/api/v1/group/bot", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, f := ExemptFromJWT(c.method, c.path, c.authorization)
			if f != nil || got != c.want {
				t.Fatalf("ExemptFromJWT = %v, %v; want %v", got, f, c.want)
			}
		})
	}
}

func TestExemptFromJWTRulesNotLoaded(t *testing.T) {
	old := rules
	rules = newRuleStore(func(context.Context) ([]ruleRow, error) { return nil, errors.New("db down") })
	t.Cleanup(func() { rules = old })
	if got, f := ExemptFromJWT("GET", "/api/v1/version_update/zh-Hans", ""); got || f == nil || f.Code != 7502 {
		t.Fatalf("should return 7502 when rules were never loaded, got %v, %v", got, f)
	}
	// With a JWT the rules are not read
	if got, f := ExemptFromJWT("GET", "/api/v1/version_update/zh-Hans", "Bearer x"); got || f != nil {
		t.Fatalf("with a JWT the request should be checked as usual, got %v, %v", got, f)
	}
}

// ---- verification public keys and JWT ----

type testKey struct {
	kid  string
	priv *ecdsa.PrivateKey
}

func newTestKey(t *testing.T, kid string) testKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{kid: kid, priv: priv}
}

func (k testKey) jwk(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": k.kid,
		"x": base64.RawURLEncoding.EncodeToString(k.priv.X.FillBytes(make([]byte, 32))),
		"y": base64.RawURLEncoding.EncodeToString(k.priv.Y.FillBytes(make([]byte, 32))),
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (k testKey) sign(t *testing.T, sub, did, tid string, exp time.Time) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, accessTokenClaims{
		DeviceID: did,
		TokenID:  tid,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			IssuedAt:  jwt.NewNumericDate(exp.Add(-time.Hour)),
			ExpiresAt: jwt.NewNumericDate(exp),
		},
	})
	tok.Header["kid"] = k.kid
	s, err := tok.SignedString(k.priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// useKeys replaces the global verification public key cache with the given rows; it returns a counter of load calls.
func useKeys(t *testing.T, rows func() []keyRow) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	old := keys
	keys = newKeyStore(func(context.Context) ([]keyRow, error) {
		calls.Add(1)
		return rows(), nil
	})
	t.Cleanup(func() { keys = old })
	return &calls
}

func tokenInput(raw string) TokenInput {
	return TokenInput{Authorization: "Bearer " + raw, TokenID: testTokenID, Pubkey: testPubkey, DeviceID: testDeviceID}
}

func TestVerifyToken(t *testing.T) {
	at := baseTime
	setClock(t, &at)
	k1 := newTestKey(t, "k1")
	other := newTestKey(t, "k1") // same kid, different private key: invalid signature
	useKeys(t, func() []keyRow { return []keyRow{{Kid: "k1", PublicJwk: k1.jwk(t), Status: "active"}} })
	if err := keys.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	valid := k1.sign(t, testPubkey, testDeviceID, testTokenID, at.Add(time.Hour))
	expired := k1.sign(t, testPubkey, testDeviceID, testTokenID, at)

	cases := []struct {
		name string
		in   TokenInput
		want int // 0 = pass
	}{
		{"valid", tokenInput(valid), 0},
		{"no Authorization", TokenInput{TokenID: testTokenID, Pubkey: testPubkey, DeviceID: testDeviceID}, 7408},
		{"not Bearer", TokenInput{Authorization: valid, TokenID: testTokenID, Pubkey: testPubkey, DeviceID: testDeviceID}, 7408},
		{"no Token-Id", TokenInput{Authorization: "Bearer " + valid, Pubkey: testPubkey, DeviceID: testDeviceID}, 7408},
		{"invalid signature", tokenInput(other.sign(t, testPubkey, testDeviceID, testTokenID, at.Add(time.Hour))), 7407},
		{"malformed", tokenInput("abc.def.ghi"), 7407},
		{"expired (exp equals the current time)", tokenInput(expired), 7406},
		{"token refresh does not check exp", func() TokenInput { in := tokenInput(expired); in.SkipExp = true; return in }(), 0},
		{"Pubkey mismatch", func() TokenInput { in := tokenInput(valid); in.Pubkey = "x"; return in }(), 7407},
		{"Device-Id mismatch", func() TokenInput { in := tokenInput(valid); in.DeviceID = "x"; return in }(), 7407},
		{"Token-Id mismatch", func() TokenInput {
			in := tokenInput(valid)
			in.TokenID = "00000000-0000-4000-8000-000000000002"
			return in
		}(), 7407},
		{"tid is not a UUID", tokenInput(k1.sign(t, testPubkey, testDeviceID, "not-uuid", at.Add(time.Hour))), 7407},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// Case "tid is not a UUID": the request header matches the payload
			in := c.in
			if c.name == "tid is not a UUID" {
				in.TokenID = "not-uuid"
			}
			raw, f := VerifyToken(in)
			got := 0
			if f != nil {
				got = f.Code
			}
			if got != c.want {
				t.Fatalf("code = %d, want %d", got, c.want)
			}
			if c.want == 0 && raw == "" {
				t.Fatal("the raw JWT should be returned on success")
			}
			if f != nil && f.HTTPStatus != 401 {
				t.Fatalf("7406-7408 should be HTTP 401, got %d", f.HTTPStatus)
			}
		})
	}
}

func TestVerifyTokenRejectsNonES256(t *testing.T) {
	at := baseTime
	setClock(t, &at)
	useKeys(t, func() []keyRow { return nil })
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, accessTokenClaims{TokenID: testTokenID, DeviceID: testDeviceID,
		RegisteredClaims: jwt.RegisteredClaims{Subject: testPubkey, ExpiresAt: jwt.NewNumericDate(at.Add(time.Hour))}})
	raw, err := tok.SignedString([]byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, f := VerifyToken(tokenInput(raw)); f == nil || f.Code != 7407 {
		t.Fatalf("non-ES256 should return 7407, got %+v", f)
	}
}

func TestKeyStoreRevokedAndUnknown(t *testing.T) {
	at := baseTime
	setClock(t, &at)
	k1 := newTestKey(t, "k1")
	k2 := newTestKey(t, "k2")
	var withK2 atomic.Bool
	calls := useKeys(t, func() []keyRow {
		rows := []keyRow{
			{Kid: "k1", PublicJwk: k1.jwk(t), Status: "retired"},
			{Kid: "k0", PublicJwk: `{}`, Status: "revoked"},
		}
		if withK2.Load() {
			rows = append(rows, keyRow{Kid: "k2", PublicJwk: k2.jwk(t), Status: "active"})
		}
		return rows
	})
	if err := keys.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls.Store(0)

	// retired keys can still verify
	if _, err := keys.publicKey("k1"); err != nil {
		t.Fatalf("retired key should verify: %v", err)
	}
	// revoked keys are rejected directly, without triggering a reload
	if _, err := keys.publicKey("k0"); !errors.Is(err, errRevokedKid) {
		t.Fatalf("revoked should return errRevokedKid, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("a revoked kid should not trigger a reload, got %d reloads", calls.Load())
	}
	// unknown kid: usable after one immediate reload (first key / new key)
	withK2.Store(true)
	if _, err := keys.publicKey("k2"); err != nil {
		t.Fatalf("should verify after the immediate reload: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("should reload once, got %d", calls.Load())
	}
	// another unknown kid within 10 seconds does not trigger a reload
	if _, err := keys.publicKey("k9"); !errors.Is(err, errUnknownKid) {
		t.Fatalf("should return errUnknownKid, got %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("should not reload within the rate limit, got %d", calls.Load())
	}
	at = at.Add(forceRefreshMinInterval)
	_, _ = keys.publicKey("k9")
	if calls.Load() != 2 {
		t.Fatalf("should reload after the rate-limit interval, got %d", calls.Load())
	}
}

// When the auth database is not connected and the public keys were never loaded: return 7502 instead of "invalid signature", which would make the client log in again.
func TestVerifyTokenKeysUnavailable(t *testing.T) {
	at := baseTime
	setClock(t, &at)
	k1 := newTestKey(t, "k1")
	old := keys
	keys = newKeyStore(func(context.Context) ([]keyRow, error) { return nil, errNoConnection })
	t.Cleanup(func() { keys = old })
	raw := k1.sign(t, testPubkey, testDeviceID, testTokenID, at.Add(time.Hour))
	if _, f := VerifyToken(tokenInput(raw)); f == nil || f.Code != 7502 {
		t.Fatalf("should return 7502, got %+v", f)
	}
}

func TestKeyStoreKeepsKeysOnEmpty(t *testing.T) {
	k1 := newTestKey(t, "k1")
	var empty atomic.Bool
	useKeys(t, func() []keyRow {
		if empty.Load() {
			return nil
		}
		return []keyRow{{Kid: "k1", PublicJwk: k1.jwk(t), Status: "active"}}
	})
	if err := keys.refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	empty.Store(true)
	if err := keys.refresh(context.Background()); !errors.Is(err, errNoKeys) {
		t.Fatalf("an empty result should return errNoKeys, got %v", err)
	}
	if _, err := keys.lookup("k1"); err != nil {
		t.Fatal("an empty result should not overwrite the cache")
	}
}

func TestParseJWKRejectsInvalid(t *testing.T) {
	for _, raw := range []string{
		`not json`,
		`{"kty":"RSA","crv":"P-256","x":"","y":""}`,
		`{"kty":"EC","crv":"P-256","x":"AAAA","y":"AAAA"}`, // too short
		`{"kty":"EC","crv":"P-256","x":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) +
			`","y":"` + base64.RawURLEncoding.EncodeToString(make([]byte, 32)) + `"}`, // not on the curve
	} {
		if _, err := parseJWK(raw); err == nil {
			t.Errorf("parseJWK(%s) should fail", raw)
		}
	}
}

// ---- session check ----

type fakeSessions struct {
	calls  atomic.Int32
	result func() (sessionResult, error)
}

func (f *fakeSessions) load(context.Context, string) (sessionResult, error) {
	f.calls.Add(1)
	return f.result()
}

// useSessions replaces the global session cache and the access rules with fakes.
func useSessions(t *testing.T, fake *fakeSessions, ruleRows []ruleRow) {
	t.Helper()
	oldS, oldR := sessions, rules
	sessions = newSessionCache(fake.load, 5*time.Second, 60*time.Second, 100)
	rules = newTestRules(t, ruleRows)
	t.Cleanup(func() { sessions, rules = oldS, oldR })
}

func activeSession(idle time.Time) *sessionRow {
	return &sessionRow{Pubkey: testPubkey, DeviceID: testDeviceID, Platform: "mobile", Status: "active", IdleExpiresAt: &idle}
}

func sessionInput(path string) SessionInput {
	return SessionInput{TokenID: testTokenID, Pubkey: testPubkey, DeviceID: testDeviceID, Method: "GET", Path: path}
}

func TestCheckSessionStates(t *testing.T) {
	at := baseTime
	setClock(t, &at)
	srcName := "iPhone 15"
	ev := func(reason string) *eventRow {
		return &eventRow{Reason: ptr(reason), CreatedAt: at.Add(-time.Minute), SourceDeviceName: &srcName}
	}
	cases := []struct {
		name       string
		res        sessionResult
		want       int
		wantReason string
		wantSource bool
	}{
		{"valid", sessionResult{session: activeSession(at.Add(time.Hour))}, 0, "", false},
		{"idle expiry (equals the expiry time)", sessionResult{session: activeSession(at)}, 7653, "expired", false},
		{"pending within the deadline: not allowed by default without a matching rule", sessionResult{session: &sessionRow{Pubkey: testPubkey, DeviceID: testDeviceID, Platform: "pc", Status: "pending", PendingExpiresAt: ptr(at.Add(time.Minute))}}, 7658, "", false},
		{"pending past the deadline", sessionResult{session: &sessionRow{Pubkey: testPubkey, DeviceID: testDeviceID, Platform: "pc", Status: "pending", PendingExpiresAt: ptr(at)}}, 7658, "login_incomplete", false},
		{"request header mismatch", sessionResult{session: &sessionRow{Pubkey: "other", DeviceID: testDeviceID, Platform: "mobile", Status: "active", IdleExpiresAt: ptr(at.Add(time.Hour))}}, 7407, "", false},
		{"not found: no event", sessionResult{}, 7656, "", false},
		{"not found: logout", sessionResult{event: ev("logout")}, 7650, "logout", false},
		{"not found: evicted (with the name of the operating device)", sessionResult{event: ev("evicted")}, 7651, "evicted", true},
		{"not found: cascaded from the primary device", sessionResult{event: ev("cascaded")}, 7652, "cascaded", false},
		{"not found: idle expiry", sessionResult{event: ev("expired")}, 7653, "expired", false},
		{"not found: removed (with the name of the operating device)", sessionResult{event: ev("removed")}, 7654, "removed", true},
		{"not found: revoked by the admin console", sessionResult{event: ev("revoked")}, 7655, "revoked", false},
		{"not found: remote logout", sessionResult{event: ev("remote_logout")}, 7657, "remote_logout", false},
		{"not found: pending login expired", sessionResult{event: ev("login_incomplete")}, 7658, "login_incomplete", false},
		{"not found: unknown reason", sessionResult{event: ev("unknown")}, 7656, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := c.res
			useSessions(t, &fakeSessions{result: func() (sessionResult, error) { return res, nil }}, nil)
			in := sessionInput("/api/v1/x")
			f := CheckSession(context.Background(), in)
			got := 0
			if f != nil {
				got = f.Code
			}
			if got != c.want {
				t.Fatalf("code = %d, want %d", got, c.want)
			}
			if f == nil {
				return
			}
			data, _ := f.Data.(*LoginInvalidData)
			if c.wantReason == "" {
				if data != nil {
					t.Fatalf("should not carry LoginInvalidData: %+v", data)
				}
				return
			}
			if data == nil || data.Reason != c.wantReason {
				t.Fatalf("data = %+v, want reason %s", data, c.wantReason)
			}
			if (data.SourceDeviceName != nil) != c.wantSource {
				t.Fatalf("sourceDeviceName = %v, want a value: %v", data.SourceDeviceName, c.wantSource)
			}
			if f.HTTPStatus != 200 {
				t.Fatalf("BE codes should be HTTP 200, got %d", f.HTTPStatus)
			}
		})
	}
}

func TestCheckSessionRules(t *testing.T) {
	at := baseTime
	setClock(t, &at)
	ruleRows := []ruleRow{
		{Method: "GET", PathPattern: "/api/v1/me/devices", Platforms: `["mobile"]`, AllowPending: true},
		{Method: "POST", PathPattern: "/api/v1/auth/qrcodes/{qrId}/scan", Platforms: `["mobile"]`, AllowPending: false},
		{Method: "*", PathPattern: "/v2/ws/*", Platforms: `[]`, AllowPending: false},
	}
	pending := func(platform string) *sessionRow {
		return &sessionRow{Pubkey: testPubkey, DeviceID: testDeviceID, Platform: platform, Status: "pending", PendingExpiresAt: ptr(at.Add(time.Minute))}
	}
	cases := []struct {
		name   string
		sess   *sessionRow
		method string
		path   string
		want   int
	}{
		{"mobile calls a mobile-only API", activeSession(at.Add(time.Hour)), "GET", "/api/v1/me/devices", 0},
		{"pc calls a mobile-only API", &sessionRow{Pubkey: testPubkey, DeviceID: testDeviceID, Platform: "pc", Status: "active", IdleExpiresAt: ptr(at.Add(time.Hour))}, "GET", "/api/v1/me/devices", 7660},
		{"pending mobile scans the QR code", pending("mobile"), "POST", "/api/v1/auth/qrcodes/q1/scan", 7658},
		{"pending pc scans the QR code: violating both returns 7660", pending("pc"), "POST", "/api/v1/auth/qrcodes/q1/scan", 7660},
		{"pending session calls an API that allows pending", pending("mobile"), "GET", "/api/v1/me/devices", 0},
		{"pending session opens a long-lived connection (* /v2/ws/*, allow_pending=false)", pending("mobile"), "GET", "/v2/ws/query", 7658},
		{"completed session opens a long-lived connection", activeSession(at.Add(time.Hour)), "GET", "/v2/ws/query", 0},
		{"pending session calls an API with no matching rule", pending("mobile"), "GET", "/v1/groups/1", 7658},
		{"pending session calls login/complete (always allowed)", pending("mobile"), "POST", "/api/v1/auth/login/complete", 0},
		{"pending session calls the login/complete path with another method", pending("mobile"), "GET", "/api/v1/auth/login/complete", 7658},
		{"no matching rule is allowed", &sessionRow{Pubkey: testPubkey, DeviceID: testDeviceID, Platform: "pc", Status: "active", IdleExpiresAt: ptr(at.Add(time.Hour))}, "GET", "/v1/groups/1", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sess := c.sess
			useSessions(t, &fakeSessions{result: func() (sessionResult, error) { return sessionResult{session: sess}, nil }}, ruleRows)
			in := sessionInput(c.path)
			in.Method = c.method
			f := CheckSession(context.Background(), in)
			got := 0
			if f != nil {
				got = f.Code
			}
			if got != c.want {
				t.Fatalf("code = %d, want %d", got, c.want)
			}
		})
	}
}

// The cache holds the row from before the expiry, while the DB row was already extended by a token refresh: judging by the cache would wrongly reject, re-reading the DB allows it.
func TestCheckSessionRevalidatesBeforeReject(t *testing.T) {
	at := baseTime
	setClock(t, &at)
	var extended atomic.Bool
	fake := &fakeSessions{result: func() (sessionResult, error) {
		if extended.Load() {
			return sessionResult{session: activeSession(at.Add(time.Hour))}, nil
		}
		return sessionResult{session: activeSession(at.Add(2 * time.Second))}, nil
	}}
	useSessions(t, fake, nil)
	if f := CheckSession(context.Background(), sessionInput("/x")); f != nil {
		t.Fatalf("the first call should be allowed: %+v", f)
	}
	extended.Store(true)
	at = at.Add(3 * time.Second) // the cache is still valid (5 seconds), the cached row has expired
	if f := CheckSession(context.Background(), sessionInput("/x")); f != nil {
		t.Fatalf("should be allowed after re-reading the DB: %+v", f)
	}
	if fake.calls.Load() != 2 {
		t.Fatalf("should query twice (first call + re-read), got %d", fake.calls.Load())
	}
	// The re-read result was written back to the cache: later calls hit the cache and are allowed without another query
	if f := CheckSession(context.Background(), sessionInput("/x")); f != nil {
		t.Fatalf("should be allowed: %+v", f)
	}
	if fake.calls.Load() != 2 {
		t.Fatalf("should hit the cache, got %d queries", fake.calls.Load())
	}
}

// After going offline the request is still allowed while the cache is valid (a known, provisional delay) and rejected after it expires.
func TestCheckSessionCacheDelaysLogout(t *testing.T) {
	at := baseTime
	setClock(t, &at)
	var gone atomic.Bool
	fake := &fakeSessions{result: func() (sessionResult, error) {
		if gone.Load() {
			return sessionResult{event: &eventRow{Reason: ptr("logout"), CreatedAt: at}}, nil
		}
		return sessionResult{session: activeSession(at.Add(time.Hour))}, nil
	}}
	useSessions(t, fake, nil)
	if f := CheckSession(context.Background(), sessionInput("/x")); f != nil {
		t.Fatal("the first call should be allowed")
	}
	gone.Store(true)
	at = at.Add(4 * time.Second)
	if f := CheckSession(context.Background(), sessionInput("/x")); f != nil {
		t.Fatal("should still be allowed while the cache is valid")
	}
	at = at.Add(time.Second)
	if f := CheckSession(context.Background(), sessionInput("/x")); f == nil || f.Code != 7650 {
		t.Fatalf("should return 7650 after the cache expires, got %+v", f)
	}
}

func TestCheckSessionDBError(t *testing.T) {
	at := baseTime
	setClock(t, &at)
	var down atomic.Bool
	fake := &fakeSessions{result: func() (sessionResult, error) {
		if down.Load() {
			return sessionResult{}, errors.New("db down")
		}
		return sessionResult{session: activeSession(at.Add(time.Hour))}, nil
	}}
	useSessions(t, fake, nil)
	if f := CheckSession(context.Background(), sessionInput("/x")); f != nil {
		t.Fatal("the first call should be allowed")
	}
	down.Store(true)
	at = at.Add(30 * time.Second) // the cache has expired, but within 60 seconds
	if f := CheckSession(context.Background(), sessionInput("/x")); f != nil {
		t.Fatalf("a cache entry within 60 seconds should be usable on a DB failure: %+v", f)
	}
	at = at.Add(31 * time.Second)
	if f := CheckSession(context.Background(), sessionInput("/x")); f == nil || f.Code != 7502 {
		t.Fatalf("should return 7502 after 60 seconds, got %+v", f)
	}

	// A tokenId that was never found: 7502 directly
	useSessions(t, fake, nil)
	if f := CheckSession(context.Background(), sessionInput("/x")); f == nil || f.Code != 7502 {
		t.Fatalf("should return 7502, got %+v", f)
	}
}

func TestSessionCacheEviction(t *testing.T) {
	at := baseTime
	setClock(t, &at)
	var calls atomic.Int32
	c := newSessionCache(func(context.Context, string) (sessionResult, error) {
		calls.Add(1)
		return sessionResult{}, nil
	}, 5*time.Second, 60*time.Second, 2)
	ctx := context.Background()
	for _, id := range []string{"a", "b", "c"} {
		if _, err := c.get(ctx, id, false); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.items) != 2 {
		t.Fatalf("capacity should be 2, got %d", len(c.items))
	}
	if _, ok := c.items["a"]; ok {
		t.Fatal("the earliest written entry a should be evicted")
	}
}
