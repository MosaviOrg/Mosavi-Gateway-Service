package internal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"gorm.io/gorm/logger"
)

func observeLog(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	t.Cleanup(log.SetCoreForTest(core, log.DebugLevel))
	return logs
}

// allText joins the message and every field of every entry, for "never in the log" checks.
func allText(logs *observer.ObservedLogs) string {
	var b strings.Builder
	for _, e := range logs.All() {
		b.WriteString(e.Message)
		for k, v := range e.ContextMap() {
			fmt.Fprintf(&b, " %s=%v", k, v)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// The errors VerifyRequestWithToken returns are classified with a fixed reason; the texts are kept and the errors
// still encode as before in the 401 response body.
func TestRejectReason(t *testing.T) {
	apiCtx := apicontext.New()
	_, badPubkeyHex := verifyMessageSignature(apiCtx, "zz", "m", "00")
	_, offCurve := verifyMessageSignature(apiCtx, strings.Repeat("ff", 32), "m", "00")
	const generatorX = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" // a valid x-only key
	_, badSignHex := verifyMessageSignature(apiCtx, generatorX, "m", "zz")
	_, badSign := verifyMessageSignature(apiCtx, generatorX, "m", "00")
	_, invalidJSON := sortJSON(apiCtx, []byte("{not json"))
	_, scalarJSON := sortJSON(apiCtx, []byte(`"text"`))

	for _, c := range []struct {
		name        string
		err         error
		reason      string
		serverFault bool
	}{
		{"mismatch", nil, "signature mismatch", false},
		{"too large", ErrBodyTooLarge, "request body too large", false},
		{"pubkey hex", badPubkeyHex, "public key is not hex", false},
		{"pubkey point", offCurve, "public key is not a valid curve point", false},
		{"sign hex", badSignHex, "signature is not hex", false},
		{"sign parse", badSign, "signature cannot be parsed", false},
		{"invalid JSON", invalidJSON, "invalid JSON body", false},
		{"scalar JSON", scalarJSON, "JSON body is neither an object nor an array", false},
		{"encode", &json.UnsupportedValueError{Str: "NaN"}, "cannot re-encode the JSON body", true},
		{"read", errors.New("unexpected EOF reading body"), "request body could not be read", false},
	} {
		reason, fault := RejectReason(c.err)
		if reason != c.reason || fault != c.serverFault {
			t.Errorf("%s: RejectReason = %q, %v; want %q, %v", c.name, reason, fault, c.reason, c.serverFault)
		}
	}

	// Error texts and the JSON encoding in the response are unchanged ({} for these error types, as for fmt errors).
	if !strings.HasPrefix(badPubkeyHex.Error(), "event pubkey '****' is invalid hex: ") {
		t.Errorf("text changed: %q", badPubkeyHex.Error())
	}
	if scalarJSON.Error() != "unexpected data type: string" {
		t.Errorf("text changed: %q", scalarJSON.Error())
	}
	for _, err := range []error{badPubkeyHex, offCurve, badSignHex, badSign, scalarJSON} {
		if b, _ := json.Marshal(struct{ Data any }{err}); string(b) != `{"Data":{}}` {
			t.Errorf("%v encodes as %s, want {}", err, b)
		}
	}
}

// Signature verification does not log: the handler writes the one line for the request.
func TestVerifyRequestDoesNotLog(t *testing.T) {
	logs := observeLog(t)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/x", strings.NewReader("{bad"))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Pubkey", strings.Repeat("ab", 32))
	r.Header.Set("Sign", "zz")
	if ok, err := VerifyRequest(apicontext.New(), r); ok || err == nil {
		t.Fatal("expected a refusal")
	}
	if logs.Len() != 0 {
		t.Errorf("VerifyRequest logged: %+v", logs.All())
	}
}

func TestGormLoggerLevels(t *testing.T) {
	logs := observeLog(t)
	l := newRedactLogger(newGormLogger(logger.Info), "pw-secret")
	ctx := context.Background()
	stmt := func() (string, int64) { return "SELECT * FROM t WHERE a = $1", 1 }

	l.Trace(ctx, time.Now(), stmt, nil)                                          // statement: DEBUG
	l.Trace(ctx, time.Now().Add(-time.Second), stmt, nil)                        // slow: WARN
	l.Trace(ctx, time.Now(), stmt, errors.New("password=pw-secret rejected"))    // failed: DEBUG, sanitised
	l.Trace(ctx, time.Now(), stmt, logger.ErrRecordNotFound)                     // not logged
	l.Trace(ctx, time.Now(), stmt, context.Canceled)                             // not logged
	l.Error(ctx, "failed to initialize database, got error %v", errors.New("x")) // returned to the caller: DEBUG
	l.Error(ctx, "Got error when compile callbacks, got %v", errors.New("y"))    // ERROR

	got := logs.All()
	want := []struct {
		level zapcore.Level
		msg   string
	}{
		{zapcore.DebugLevel, "sql statement"},
		{zapcore.WarnLevel, "slow sql statement"},
		{zapcore.DebugLevel, "sql statement failed"},
		{zapcore.DebugLevel, "gorm: failed to initialize database, got error x"},
		{zapcore.ErrorLevel, "gorm: Got error when compile callbacks, got y"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		if got[i].Level != w.level || got[i].Message != w.msg {
			t.Errorf("entry %d = %s %q, want %s %q", i, got[i].Level, got[i].Message, w.level, w.msg)
		}
	}
	if text := allText(logs); strings.Contains(text, "pw-secret") {
		t.Errorf("password in the log: %s", text)
	}
	if src, _ := got[0].ContextMap()["source"].(string); !strings.HasPrefix(src, "internal/logging_test.go:") {
		t.Errorf("source = %q, want the caller in this file", src)
	}

	// The auth connection (logger.Warn) never traces statements, even at DEBUG.
	logs.TakeAll()
	newRedactLogger(newGormLogger(logger.Warn), "").Trace(ctx, time.Now(), stmt, nil)
	if logs.Len() != 0 {
		t.Errorf("a Warn-level gorm logger traced a statement: %+v", logs.All())
	}
}

// A password with URL special characters round-trips through the DSN and never appears in a logged connection
// error; neither do the user, the database name, the host or its address.
func TestDBConnectErrorIsSanitised(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close() // nothing listens there any more: the connection is refused

	// built from parts so that secret scanners do not take the test value for a real one
	password := strings.Join([]string{"p@ss", "/w?rd", "%:x"}, "")
	cfg := DB{Host: "127.0.0.1", User: "gw_user_x", Password: password, Name: "gw_db_x", Port: uint(port),
		SSLMode: "disable", Timezone: "UTC", Path: "gateway"}

	u, err := url.Parse(buildDSN(cfg))
	if err != nil {
		t.Fatal(err)
	}
	if pw, _ := u.User.Password(); pw != password {
		t.Fatalf("password did not round-trip: %q", pw)
	}

	logs := observeLog(t)
	// The write connection (no prepared statements) pings at open; this is the path of InitDB. (With prepared
	// statements, as for the auth connection, gorm does not ping: failures then show up on the first query.)
	db, err := openDB(cfg, "write", logger.Info, false)
	if err == nil || db != nil {
		t.Fatal("expected a connection error")
	}
	err = redactPasswordErr(err, password)
	msg := log.SafeErr(err)
	log.Errorf("write database connection failed: %s", msg) // what InitDB logs before it exits
	text := allText(logs) + msg + err.Error()
	escaped := strings.TrimPrefix(url.UserPassword("", password).String(), ":")
	for _, secret := range []string{password, escaped, "gw_user_x", "gw_db_x", "127.0.0.1"} {
		if strings.Contains(allText(logs)+msg, secret) {
			t.Errorf("logged text contains %q: %s", secret, text)
		}
	}
	if strings.Contains(err.Error(), password) || strings.Contains(err.Error(), escaped) {
		t.Errorf("returned error contains the password: %s", err.Error())
	}
	if !strings.Contains(msg, "failed to connect to the database") {
		t.Errorf("unexpected text: %q", msg)
	}
}
