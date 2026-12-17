package auth

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func observeLog(t *testing.T) *observer.ObservedLogs {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	t.Cleanup(log.SetCoreForTest(core, log.DebugLevel))
	return logs
}

func atLeast(logs *observer.ObservedLogs, lvl zapcore.Level) []observer.LoggedEntry {
	return logs.Filter(func(e observer.LoggedEntry) bool { return e.Level >= lvl }).All()
}

func TestConnectFailureLogged(t *testing.T) {
	var logged []int
	for attempt := 1; attempt <= 100; attempt++ {
		if connectFailureLogged(attempt) {
			logged = append(logged, attempt)
		}
	}
	if want := []int{1, 30, 60, 90}; len(logged) != len(want) || logged[0] != 1 || logged[1] != 30 || logged[3] != 90 {
		t.Errorf("logged attempts %v, want %v", logged, want)
	}
}

// While the auth database is down, every JWT request fails with 7502, but the ERROR is written once per period,
// with the count of the suppressed ones, and the database error text is sanitised.
func TestSessionQueryFailureRateLimited(t *testing.T) {
	old := sessionQueryLog
	sessionQueryLog = log.NewLimiter(authFailureLogEvery)
	t.Cleanup(func() { sessionQueryLog = old })
	setClock(t, &baseTime)
	useSessions(t, &fakeSessions{result: func() (sessionResult, error) {
		return sessionResult{}, errors.New("dial tcp 10.9.8.7:5432: connect: connection refused")
	}}, nil)
	logs := observeLog(t)

	for i := 0; i < 50; i++ {
		if f := CheckSession(context.Background(), sessionInput("/x")); f == nil || f.Code != 7502 {
			t.Fatalf("want 7502, got %+v", f)
		}
	}
	errs := atLeast(logs, zapcore.WarnLevel)
	if len(errs) != 1 || errs[0].Level != zapcore.ErrorLevel {
		t.Fatalf("want one ERROR for 50 failed requests, got %+v", errs)
	}
	if strings.Contains(errs[0].Message, "10.9.8.7") || strings.Contains(errs[0].Message, testTokenID) {
		t.Errorf("address or full token id in the log: %q", errs[0].Message)
	}
}

// A client sending a bad JWT is not logged above DEBUG here: the handler writes the one INFO line for the request.
func TestInvalidTokenNotLoggedAboveDebug(t *testing.T) {
	logs := observeLog(t)
	useKeys(t, func() []keyRow { return nil })
	if _, f := VerifyToken(tokenInput("not.a.jwt")); f == nil || f.Code != 7407 {
		t.Fatalf("want 7407, got %+v", f)
	}
	if e := atLeast(logs, zapcore.InfoLevel); len(e) != 0 {
		t.Errorf("logged above DEBUG: %+v", e)
	}
}

// An unusable rule row is a misconfiguration that still runs: WARN once, not again on every refresh.
func TestSkippedRuleLoggedOnce(t *testing.T) {
	logs := observeLog(t)
	rows := []ruleRow{{Method: "GET", PathPattern: "/api/*/x"}, {Method: "GET", PathPattern: "/api/y", Platforms: "{bad"}}
	s := newRuleStore(func(context.Context) ([]ruleRow, error) { return rows, nil })
	for i := 0; i < 3; i++ {
		if err := s.refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	warns := atLeast(logs, zapcore.WarnLevel)
	if len(warns) != 2 {
		t.Fatalf("want one WARN per bad row, got %+v", warns)
	}
	for _, w := range warns {
		if w.Level != zapcore.WarnLevel {
			t.Errorf("level %s, want warn", w.Level)
		}
	}
}
