package cron

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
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

func TestFailureLevel(t *testing.T) {
	logged := map[int]log.Level{}
	for n := 1; n <= 40; n++ {
		if lvl, ok := failureLevel(n); ok {
			logged[n] = lvl
		}
	}
	want := map[int]log.Level{1: log.WarnLevel, 2: log.WarnLevel, 3: log.ErrorLevel, 15: log.ErrorLevel, 27: log.ErrorLevel, 39: log.ErrorLevel}
	if len(logged) != len(want) {
		t.Fatalf("logged failures %v, want %v", logged, want)
	}
	for n, lvl := range want {
		if logged[n] != lvl {
			t.Errorf("failure %d: %v, want %s", n, logged[n], lvl)
		}
	}
}

// One line per failed run (no lower-layer duplicates), the URL never in it, no panic on a non-200 answer, and one
// INFO when the task recovers.
func TestRunOnceLogging(t *testing.T) {
	status := http.StatusInternalServerError
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	file := filepath.Join(t.TempDir(), "env.json")
	task := &UpdateEnvTask{FilePath: file, SlackURL: srv.URL + "/history?token=url-secret"}
	logs := observeLog(t)

	for i := 0; i < 3; i++ {
		task.runOnce()
	}
	entries := logs.All()
	if len(entries) != 3 || entries[0].Level != zapcore.WarnLevel || entries[2].Level != zapcore.ErrorLevel {
		t.Fatalf("want WARN, WARN, ERROR, got %+v", entries)
	}
	for _, e := range entries {
		if e.Message != "environment payload update failed" || strings.Contains(e.ContextMap()["error"].(string), "url-secret") {
			t.Errorf("unexpected line: %q %v", e.Message, e.ContextMap())
		}
	}

	logs.TakeAll()
	status = http.StatusOK
	task.runOnce()
	task.runOnce()
	infos := logs.FilterLevelExact(zapcore.InfoLevel).All()
	if len(infos) != 2 || !strings.Contains(infos[0].Message, "environment payload updated") ||
		!strings.Contains(infos[1].Message, "recovered after 3 failed runs") {
		t.Errorf("unexpected INFO lines: %+v", infos)
	}
	if logs.FilterMessageSnippet("unchanged").Len() != 1 {
		t.Errorf("the second, unchanged write must be DEBUG: %+v", logs.All())
	}
	if _, err := os.Stat(file); err != nil {
		t.Errorf("file not written: %v", err)
	}
}

// A panic in a run is logged at ERROR with the stack and does not end the task.
func TestRunOnceRecoversPanic(t *testing.T) {
	logs := observeLog(t)
	var task *UpdateEnvTask // nil receiver: runOnce panics on the first field access
	func() {
		defer func() {
			if v := recover(); v != nil {
				t.Fatalf("panic escaped runOnce: %v", v)
			}
		}()
		task.runOnce()
	}()
	panics := logs.FilterMessage("panic recovered").All()
	if len(panics) != 1 || panics[0].Level != zapcore.ErrorLevel || panics[0].Stack == "" {
		t.Fatalf("want one ERROR with a stack, got %+v", logs.All())
	}
}

// With SlackUrl empty (the documented self-hosting setup) the task is off: one INFO line, nothing every 5 minutes.
func TestDisabledWithoutSlackURL(t *testing.T) {
	logs := observeLog(t)
	updateEnvTask = nil
	startUpdateEnvTask(internal.Basic{ENVFilePath: "internal/data/dev-env.json"})
	if updateEnvTask != nil {
		t.Fatal("the task was started without a URL")
	}
	if logs.Len() != 1 || logs.All()[0].Level != zapcore.InfoLevel || !strings.Contains(logs.All()[0].Message, "disabled") {
		t.Errorf("want one INFO line, got %+v", logs.All())
	}
}
