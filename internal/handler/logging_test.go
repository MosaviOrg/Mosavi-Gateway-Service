package handler

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/repo"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func observeLog(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	t.Cleanup(log.SetCoreForTest(core, log.DebugLevel))
	return logs
}

func TestRefusalLevel(t *testing.T) {
	for _, c := range []struct {
		status     int
		serverSide bool
		want       log.Level
	}{
		{http.StatusUnauthorized, false, log.InfoLevel},
		{http.StatusRequestTimeout, false, log.InfoLevel},
		{http.StatusRequestEntityTooLarge, false, log.InfoLevel},
		{http.StatusTooManyRequests, false, log.InfoLevel},
		{http.StatusOK, false, log.InfoLevel},           // login-state codes 7650-7660 answered with 200
		{http.StatusOK, true, log.DebugLevel},           // 7502: the auth database logs its own ERROR
		{http.StatusUnauthorized, true, log.DebugLevel}, // body could not be re-encoded
		{http.StatusServiceUnavailable, false, log.DebugLevel},
	} {
		if got := refusalLevel(c.status, c.serverSide); got != c.want {
			t.Errorf("refusalLevel(%d, %v) = %s, want %s", c.status, c.serverSide, got, c.want)
		}
	}
}

// A refused request gives exactly one line, at INFO for a client error, without the public key in full, the
// signature or the query string.
func TestRequestVerifyHandler_OneLinePerRefusedRequest(t *testing.T) {
	useClientsTestEnv(t)
	priv := newKey(t)
	for name, mutate := range map[string]func(r *http.Request){
		"bad signature hex":     func(r *http.Request) { r.Header.Set("Sign", "zz"+r.Header.Get("Sign")[2:]) },
		"signature mismatch":    func(r *http.Request) { r.Header.Set("Sign", strings.Repeat("ab", 64)) },
		"invalid JSON body":     func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("{not json")) },
		"missing sign":          func(r *http.Request) { r.Header.Del("Sign") },
		"timestamp out of date": func(r *http.Request) { r.Header.Set("Timestamp", strconv.FormatInt(time.Now().Unix()-3600, 10)) },
	} {
		t.Run(name, func(t *testing.T) {
			logs := observeLog(t)
			r := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
				signed: clientsTestBody, body: clientsTestBody}.build(t, priv)
			pubkey, sign := r.Header.Get("Pubkey"), r.Header.Get("Sign")
			mutate(r)
			rec, next := serveClientsTest(t, r)
			if next.r != nil || rec.Code == http.StatusOK {
				t.Fatalf("request was not refused: HTTP %d", rec.Code)
			}
			entries := logs.FilterMessage("request refused").All()
			if len(entries) != 1 || logs.Filter(func(e observer.LoggedEntry) bool { return e.Level >= zapcore.InfoLevel }).Len() != 1 {
				t.Fatalf("want exactly one line at INFO or above, got %+v", logs.All())
			}
			e := entries[0]
			if e.Level != zapcore.InfoLevel {
				t.Errorf("level = %s, want info", e.Level)
			}
			if e.Stack != "" {
				t.Error("a client error must not carry a stack trace")
			}
			fields := e.ContextMap()
			if fields["status"] != int64(rec.Code) || fields["reason"] == "" || fields["trace_id"] == "" {
				t.Errorf("unexpected fields: %v", fields)
			}
			all := e.Message
			for k, v := range fields {
				all += " " + k + "=" + toString(v)
			}
			for _, secret := range []string{pubkey, sign, clientsTestBody} {
				if strings.Contains(all, secret) {
					t.Errorf("log line contains a request value: %s", all)
				}
			}
		})
	}
}

func toString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	default:
		return ""
	}
}

// A verified request gives one DEBUG line; nothing at INFO or above.
func TestRequestVerifyHandler_VerifiedRequestLoggedAtDebug(t *testing.T) {
	useClientsTestEnv(t)
	logs := observeLog(t)
	r := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: clientsTestBody, body: clientsTestBody}.build(t, newKey(t))
	if rec, next := serveClientsTest(t, r); next.r == nil {
		t.Fatalf("not forwarded: HTTP %d %s", rec.Code, rec.Body.String())
	}
	if n := logs.FilterMessage("request verified").Len(); n != 1 {
		t.Errorf("want one \"request verified\" line, got %d", n)
	}
	for _, e := range logs.All() {
		if e.Level > zapcore.DebugLevel {
			t.Errorf("a verified request logged %s %q", e.Level, e.Message)
		}
	}
}

// While the replay store is down, the per-request line is DEBUG (the store logs a rate-limited ERROR itself).
func TestRequestVerifyHandler_ReplayStoreDownLoggedAtDebug(t *testing.T) {
	useClientsTestEnv(t)
	orig := markSignatureUsed
	markSignatureUsed = func(string, []byte, time.Time) (bool, error) { return false, repo.ErrReplayStoreUnavailable }
	t.Cleanup(func() { markSignatureUsed = orig })
	logs := observeLog(t)

	r := signedTestRequest{method: http.MethodPost, path: clientsTestPath, contentType: "application/json",
		signed: clientsTestBody, body: clientsTestBody}.build(t, newKey(t))
	if rec, _ := serveClientsTest(t, r); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("HTTP %d, want 503", rec.Code)
	}
	for _, e := range logs.All() {
		if e.Level > zapcore.DebugLevel {
			t.Errorf("logged %s %q, want DEBUG only", e.Level, e.Message)
		}
	}
	if logs.FilterMessage("request refused").Len() != 1 {
		t.Error("want one \"request refused\" line")
	}
}

type panickingNext struct{ v any }

func (p panickingNext) ServeHTTP(http.ResponseWriter, *http.Request) error { panic(p.v) }

// A panic after the checks (here in the next handler) is logged at ERROR with the stack and the trace id, and the
// response is aborted with http.ErrAbortHandler; http.ErrAbortHandler itself is passed on without a log line.
func TestRequestVerifyHandler_PanicRecovered(t *testing.T) {
	useClientsTestEnv(t)
	for _, c := range []struct {
		name    string
		v       any
		wantLog bool
	}{
		{"runtime panic", errors.New("boom"), true},
		{"abort", http.ErrAbortHandler, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			logs := observeLog(t)
			r := httptest.NewRequest(http.MethodGet, "/v2/ws", nil)
			r.RemoteAddr = "203.0.113.9:5555"
			var got any
			func() {
				defer func() { got = recover() }()
				_ = (&RequestVerifyHandler{VerifySign: false}).ServeHTTP(httptest.NewRecorder(), r, panickingNext{c.v})
			}()
			if got != http.ErrAbortHandler {
				t.Fatalf("re-panicked with %v, want http.ErrAbortHandler", got)
			}
			panics := logs.FilterMessage("panic recovered").All()
			if !c.wantLog {
				if len(panics) != 0 {
					t.Errorf("http.ErrAbortHandler must not be logged: %+v", panics)
				}
				return
			}
			if len(panics) != 1 || panics[0].Level != zapcore.ErrorLevel || panics[0].Stack == "" {
				t.Fatalf("want one ERROR line with a stack, got %+v", panics)
			}
			fields := panics[0].ContextMap()
			if fields["trace_id"] == "" || fields["in"] != "requestVerifyHandler" || !strings.Contains(toString(fields["panic"]), "boom") {
				t.Errorf("unexpected fields: %v", fields)
			}
			if strings.Contains(panics[0].Stack+toString(fields["panic"]), "203.0.113.9") {
				t.Error("the client address must not be logged")
			}
		})
	}
}

// A refused /env request is returned as a 400 HandlerError, so Caddy logs it at DEBUG and not as a server error.
func TestDeployEnvHandler_RefusalIsClientError(t *testing.T) {
	h := &DeployEnvHandler{AllowedHosts: []string{"allowed.example"}}
	r := httptest.NewRequest(http.MethodGet, "/env", nil)
	r.Host = "other.example"
	rec := httptest.NewRecorder()
	err := h.ServeHTTP(rec, r, nil)
	var he caddyhttp.HandlerError
	if !errors.As(err, &he) || he.StatusCode != http.StatusBadRequest {
		t.Fatalf("err = %#v, want a caddyhttp.HandlerError with status 400", err)
	}
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Validation failed") {
		t.Errorf("response changed: HTTP %d %q", rec.Code, rec.Body.String())
	}
}
