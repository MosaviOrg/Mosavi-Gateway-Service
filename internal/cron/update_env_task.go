package cron

import (
	"bytes"
	"encoding/json"
	"os"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/web"
)

const (
	// updateEnvInterval is the period of the task.
	updateEnvInterval = 5 * time.Minute
	// updateEnvErrorAfter: the first consecutive failures are logged at WARN; from this one on at ERROR.
	updateEnvErrorAfter = 3
	// updateEnvErrorEvery: after that, one ERROR per this many consecutive failures (with updateEnvInterval: hourly).
	updateEnvErrorEvery = 12
)

type UpdateEnvTask struct {
	FilePath string
	SlackURL string

	failures int // consecutive failed runs
}

var updateEnvTask *UpdateEnvTask

// InitUpdateEnvTask starts the periodic environment payload update: once now, then every updateEnvInterval.
// With SlackUrl empty the task is off (the payload file is maintained by hand) and only that is logged.
func InitUpdateEnvTask() {
	startUpdateEnvTask(internal.NewEnv().Basic)
}

func startUpdateEnvTask(basic internal.Basic) {
	if basic.SlackUrl == "" {
		log.Infof("environment payload update task disabled: [basic] SlackUrl is empty, the gateway does not write %s",
			basic.ENVFilePath)
		return
	}

	updateEnvTask = &UpdateEnvTask{
		FilePath: basic.ENVFilePath,
		SlackURL: basic.SlackUrl,
	}
	log.Infof("environment payload update task started: every %s into %s", updateEnvInterval, updateEnvTask.FilePath)

	// Execute the task once immediately
	updateEnvTask.runOnce()

	// Start periodic execution in a separate goroutine
	go updateEnvTask.Start()
}

func (t *UpdateEnvTask) Start() {
	ticker := time.NewTicker(updateEnvInterval)
	defer ticker.Stop()

	for range ticker.C {
		t.runOnce()
	}
}

// runOnce fetches the payload and writes the file. A failure is logged once, here; a panic is recovered and logged
// with its stack, and the task runs again at the next tick.
func (t *UpdateEnvTask) runOnce() {
	defer log.Recover("environment payload update task")

	respData, err := t.requestSlack()
	if err == nil {
		err = t.updateJSON(respData)
	}
	if err != nil {
		t.failures++
		if lvl, ok := failureLevel(t.failures); ok {
			log.Logw(lvl, "environment payload update failed", "consecutive_failures", t.failures, "error", log.SafeErr(err))
		}
		return
	}
	if t.failures > 0 {
		log.Infof("environment payload update recovered after %d failed runs", t.failures)
		t.failures = 0
	}
}

// failureLevel returns whether and at which level the n-th consecutive failure is logged: WARN for the first
// updateEnvErrorAfter-1, ERROR for the next one, then ERROR once per updateEnvErrorEvery failures.
func failureLevel(n int) (log.Level, bool) {
	switch {
	case n < updateEnvErrorAfter:
		return log.WarnLevel, true
	case (n-updateEnvErrorAfter)%updateEnvErrorEvery == 0:
		return log.ErrorLevel, true
	default:
		return log.ErrorLevel, false
	}
}

func (t *UpdateEnvTask) requestSlack() (model.GetSlackHistoryResponse, error) {
	headers := map[string]string{
		"Authorization": "Bearer " + internal.EnvConfig.Basic.GetEnvToken,
	}
	return web.GetAPI[model.GetSlackHistoryResponse](t.SlackURL, headers)
}

func (t *UpdateEnvTask) updateJSON(data model.GetSlackHistoryResponse) error {
	jsonData, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}

	old, readErr := os.ReadFile(t.FilePath)
	err = os.WriteFile(t.FilePath, jsonData, 0644)
	if err != nil {
		return err
	}

	if readErr == nil && bytes.Equal(old, jsonData) {
		log.Debugf("environment payload unchanged: %s", t.FilePath)
	} else {
		log.Infof("environment payload updated: %s", t.FilePath)
	}
	return nil
}
