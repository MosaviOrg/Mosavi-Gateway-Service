package log

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// restoreDefaults puts the package back to its start-up settings after a test.
func restoreDefaults(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		if _, err := Configure("", ""); err != nil {
			t.Errorf("reset: %v", err)
		}
	})
}

// TestDefaults: the level and the format come only from Configure (not from the environment code); the default is info / json.
func TestDefaults(t *testing.T) {
	restoreDefaults(t)
	if _, err := Configure("", ""); err != nil {
		t.Fatal(err)
	}
	lvl, format := Settings()
	if lvl != "info" || format != FormatJSON {
		t.Fatalf("defaults = %s/%s, want info/json", lvl, format)
	}
	if Enabled(DebugLevel) || !Enabled(InfoLevel) {
		t.Error("the default level must be info")
	}
}

func TestConfigure(t *testing.T) {
	restoreDefaults(t)
	for _, c := range []struct {
		level, format       string
		wantLevel, wantForm string
		wantErr             bool
	}{
		{"debug", "", "debug", FormatJSON, false},
		{"WARN", "console", "warn", FormatConsole, false},
		{"warning", "json", "warn", FormatJSON, false},
		{"error", "JSON", "error", FormatJSON, false},
		{"verbose", "", "info", FormatJSON, true},
		{"debug", "xml", "debug", FormatJSON, true},
	} {
		_, err := Configure(c.level, c.format)
		if (err != nil) != c.wantErr {
			t.Errorf("Configure(%q, %q) err = %v, wantErr %v", c.level, c.format, err, c.wantErr)
		}
		lvl, format := Settings()
		if lvl != c.wantLevel || format != c.wantForm {
			t.Errorf("Configure(%q, %q) = %s/%s, want %s/%s", c.level, c.format, lvl, format, c.wantLevel, c.wantForm)
		}
	}
	if _, err := Configure("info", "json"); err != nil {
		t.Fatal(err)
	}
	if changed, _ := Configure("info", "json"); changed {
		t.Error("the same settings again must not report a change")
	}
	if changed, _ := Configure("debug", "json"); !changed {
		t.Error("a new level must report a change")
	}
}

// TestJSONOutput: lines are JSON objects with the documented keys; stack traces only on ERROR.
func TestJSONOutput(t *testing.T) {
	restoreDefaults(t)
	var buf bytes.Buffer
	enc := zapcore.NewJSONEncoder(encoderConfig(FormatJSON))
	restore := SetCoreForTest(zapcore.NewCore(enc, zapcore.AddSync(&buf), level), DebugLevel)
	defer restore()

	WithTraceIds("t-1", "r-1").Warnf("warned %d", 1)
	Errorf("failed %s", "x")
	WithTraceId("t-2").Logw(InfoLevel, "request refused", "status", 401, "dangling")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines: %s", len(lines), buf.String())
	}
	var warn, errLine, info map[string]any
	for i, dst := range []*map[string]any{&warn, &errLine, &info} {
		if err := json.Unmarshal([]byte(lines[i]), dst); err != nil {
			t.Fatalf("line %d is not JSON: %v: %s", i, err, lines[i])
		}
	}
	if warn["level"] != "warn" || warn["msg"] != "warned 1" || warn["trace_id"] != "t-1" || warn["root_trace_id"] != "r-1" ||
		warn["logger"] != "gateway" || warn["ts"] == nil {
		t.Errorf("unexpected WARN line: %v", warn)
	}
	if c, _ := warn["caller"].(string); !strings.HasPrefix(c, "log/logger_test.go:") {
		t.Errorf("caller = %q, want this test file", warn["caller"])
	}
	if _, ok := warn["stacktrace"]; ok {
		t.Error("a WARN line must not carry a stack trace")
	}
	if errLine["level"] != "error" || errLine["stacktrace"] == nil {
		t.Errorf("an ERROR line must carry a stack trace: %v", errLine)
	}
	if c, _ := errLine["caller"].(string); !strings.HasPrefix(c, "log/logger_test.go:") {
		t.Errorf("caller = %q, want this test file", errLine["caller"])
	}
	if info["status"] != float64(401) || info["dangling"] != "<missing>" || info["trace_id"] != "t-2" {
		t.Errorf("unexpected structured line: %v", info)
	}
}

func TestDisabledLevelIsNotFormatted(t *testing.T) {
	core, logs := observer.New(InfoLevel)
	restore := SetCoreForTest(core, InfoLevel)
	defer restore()
	called := false
	WithTraceId("t").Debugf("%v", stringerFunc(func() string { called = true; return "x" }))
	if called || logs.Len() != 0 {
		t.Error("a disabled DEBUG line must not be formatted or written")
	}
}

type stringerFunc func() string

func (f stringerFunc) String() string { return f() }

// TestRecover: a panic in a job is logged at ERROR with the stack and does not end the caller.
func TestRecover(t *testing.T) {
	core, logs := observer.New(DebugLevel)
	restore := SetCoreForTest(core, DebugLevel)
	defer restore()

	func() {
		defer Recover("test job")
		var m map[string]int
		m["x"] = 1 // nil map write panics
	}()
	func() {
		defer func() {
			if v := recover(); v != nil {
				Recovered("handler", v)
			}
		}()
		panic("boom at 203.0.113.7:4567 via postgres://u:" + "pw@db/x")
	}()

	entries := logs.All()
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}
	for i, e := range entries {
		if e.Level != zapcore.ErrorLevel || e.Message != "panic recovered" {
			t.Errorf("entry %d: %s %q", i, e.Level, e.Message)
		}
		if !strings.Contains(e.Stack, "TestRecover") {
			t.Errorf("entry %d: the stack must reach the panicking function: %s", i, e.Stack)
		}
	}
	if got := entries[0].ContextMap()["in"]; got != "test job" {
		t.Errorf("in = %v", got)
	}
	p, _ := entries[1].ContextMap()["panic"].(string)
	if strings.Contains(p, "203.0.113.7") || strings.Contains(p, "pw") || !strings.Contains(p, "boom") {
		t.Errorf("panic value not sanitised: %q", p)
	}
}

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewLimiter(30 * time.Second)
	l.now = func() time.Time { return now }

	if ok, n := l.Allow(); !ok || n != 0 {
		t.Fatalf("first occurrence: ok=%v suppressed=%d", ok, n)
	}
	for i := 0; i < 5; i++ {
		now = now.Add(time.Second)
		if ok, _ := l.Allow(); ok {
			t.Fatalf("occurrence %d within the interval was let through", i)
		}
	}
	now = now.Add(30 * time.Second)
	if ok, n := l.Allow(); !ok || n != 5 {
		t.Fatalf("after the interval: ok=%v suppressed=%d, want true 5", ok, n)
	}
	now = now.Add(31 * time.Second)
	if ok, n := l.Allow(); !ok || n != 0 {
		t.Fatalf("next interval: ok=%v suppressed=%d, want true 0", ok, n)
	}
}

func TestScrub(t *testing.T) {
	for _, c := range []struct{ in, must, mustNot string }{
		{`dial tcp 10.1.2.3:6379: connect: connection refused`, "dial tcp <addr>: connect", "10.1.2.3"},
		{`dial tcp [2001:db8::1]:5432: i/o timeout`, "<addr>", "2001:db8"},
		{`Get "https://user:pw` + `@hooks.example.com/services/T0/B0/xyz?token=abc": EOF`, "https://hooks.example.com/services/T0/B0/xyz", "pw@"},
		{`host=db.internal user=gw password=s3cret dbname=gateway sslmode=disable`, "sslmode=disable", "s3cret"},
		{"failed to connect to `user=gw database=gateway`", "user=<masked>", "database=gateway"},
	} {
		got := Scrub(c.in)
		if !strings.Contains(got, c.must) || strings.Contains(got, c.mustNot) {
			t.Errorf("Scrub(%q) = %q (want %q, not %q)", c.in, got, c.must, c.mustNot)
		}
	}
	if got := Scrub(`query=abc`); !strings.Contains(got, "abc") {
		t.Errorf("unrelated text changed: %q", got)
	}
}

func TestSafeErr(t *testing.T) {
	if SafeErr(nil) != "<nil>" {
		t.Error("nil error")
	}
	if got := SafeErr(errors.New("redis: dial tcp 192.0.2.10:6379: connection refused")); strings.Contains(got, "192.0.2.10") {
		t.Errorf("IP kept: %q", got)
	}
	if got := SafeErr(&net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}); got == "" {
		t.Error("empty text")
	}
	// A pgconn parse error is reduced to a fixed text (its connection string is never shown).
	_, err := pgconn.ParseConfig("postgres://gw:" + "p%ZZass" + "@db.internal:5432/gateway") // invalid escape in the password
	if err == nil {
		t.Fatal("expected a parse error")
	}
	if got := SafeErr(fmt.Errorf("open: %w", err)); strings.Contains(got, "db.internal") || strings.Contains(got, "gw") ||
		!strings.Contains(got, "cannot parse the database connection settings") {
		t.Errorf("parse error text: %q", got)
	}
}
