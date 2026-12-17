package web

import (
	"net/http"
	"net/http/httptest"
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

type result struct {
	Ok bool `json:"ok"`
}

// Failures are returned, not logged (the caller logs once), and a non-200 answer does not panic.
func TestGetAPIErrorsReturnedNotLogged(t *testing.T) {
	logs := observeLog(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("upstream body"))
			return
		}
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	if _, err := GetAPI[result](srv.URL+"/fail?token=s3cret", nil); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("want the non-OK status error, got %v", err)
	}
	if _, err := GetAPI[result]("http://127.0.0.1:1/x?token=s3cret", nil); err == nil || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("transport error must be returned without the URL: %v", err)
	}
	if logs.Len() != 0 {
		t.Errorf("failures were logged: %+v", logs.All())
	}

	// A 200 answer that is not JSON: unchanged behaviour (zero value, no error), one WARN.
	if res, err := GetAPI[result](srv.URL+"/plain", nil); err != nil || res.Ok {
		t.Fatalf("got %+v, %v", res, err)
	}
	if w := logs.FilterLevelExact(zapcore.WarnLevel).Len(); w != 1 || logs.Len() != 1 {
		t.Errorf("want one WARN, got %+v", logs.All())
	}
}
