package internal

import (
	"bytes"
	"context"
	"errors"
	stdlog "log"
	"net/url"
	"strings"
	"testing"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestBuildDSN_EscapesSpecialChars(t *testing.T) {
	config := DB{
		Host:     "db.example.com",
		User:     "other_admin",
		Password: testSpecialPassword,
		Name:     "otherdb",
		Path:     "other_gateway",
		Port:     5432,
		SSLMode:  "require",
		Timezone: "Asia/Tokyo",
	}

	u, err := url.Parse(buildDSN(config))
	if err != nil {
		t.Fatalf("failed to parse DSN: %v", err)
	}
	if got := u.User.Username(); got != config.User {
		t.Errorf("user = %q, want %q", got, config.User)
	}
	if got, _ := u.User.Password(); got != config.Password {
		t.Errorf("password was not restored as is")
	}
	if got := u.Host; got != "db.example.com:5432" {
		t.Errorf("host = %q", got)
	}
	if got := u.Path; got != "/otherdb" {
		t.Errorf("path = %q", got)
	}
	q := u.Query()
	if q.Get("sslmode") != "require" || q.Get("timezone") != "Asia/Tokyo" || q.Get("search_path") != "other_gateway" {
		t.Errorf("query = %v", q)
	}
}

func TestBuildDSN_NoSearchPath(t *testing.T) {
	u, err := url.Parse(buildDSN(DB{Host: "h", User: "u", Password: "p", Name: "n", Port: 5432}))
	if err != nil {
		t.Fatalf("failed to parse DSN: %v", err)
	}
	if u.Query().Has("search_path") {
		t.Errorf("search_path should not be set when Path is empty")
	}
}

const testSpecialPassword = "a<b>c^d@e/f?g#h%i:j k"

func TestRedactPassword(t *testing.T) {
	escaped := strings.TrimPrefix(url.UserPassword("", testSpecialPassword).String(), ":")
	in := "raw=" + testSpecialPassword + " escaped=" + escaped
	got := redactPassword(in, testSpecialPassword)
	if strings.Contains(got, testSpecialPassword) || strings.Contains(got, escaped) {
		t.Errorf("password was not redacted: %s", got)
	}
	if want := "raw=xxxxxx escaped=xxxxxx"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := redactPassword(in, ""); got != in {
		t.Errorf("should be returned as is when the password is empty")
	}
}

func TestRedactLogger(t *testing.T) {
	var buf bytes.Buffer
	inner := logger.New(stdlog.New(&buf, "", 0), logger.Config{LogLevel: logger.Info})
	l := newRedactLogger(inner, testSpecialPassword).LogMode(logger.Warn)

	driverErr := errors.New("cannot parse `postgres://u:" + testSpecialPassword + "@h:5432/db`")
	l.Error(context.Background(), "failed to initialize database, got error %v", driverErr)
	l.Trace(context.Background(), time.Now(), func() (string, int64) { return "SELECT 1", 0 }, driverErr)

	out := buf.String()
	if strings.Contains(out, testSpecialPassword) {
		t.Errorf("log contains the plaintext password: %s", out)
	}
	if !strings.Contains(out, "failed to initialize database") || !strings.Contains(out, "xxxxxx") {
		t.Errorf("log is missing the expected content: %s", out)
	}
}

func TestRedactLogger_KeepsErrorType(t *testing.T) {
	var got error
	l := newRedactLogger(traceCapture{fn: func(err error) { got = err }}, testSpecialPassword)
	l.Trace(context.Background(), time.Now(), func() (string, int64) { return "", 0 }, gorm.ErrRecordNotFound)
	if !errors.Is(got, gorm.ErrRecordNotFound) {
		t.Errorf("an error without the password should be passed through as is, got %v", got)
	}
}

type traceCapture struct {
	logger.Interface
	fn func(error)
}

func (c traceCapture) Trace(_ context.Context, _ time.Time, _ func() (string, int64), err error) {
	c.fn(err)
}
