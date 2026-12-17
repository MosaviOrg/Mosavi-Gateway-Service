package internal

import (
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/viper"
)

// When an old config (e.g. an old env.toml) still contains the WebhookUrl key, Unmarshal must not fail and the other fields are read as usual.
func TestUnmarshalIgnoresLegacyWebhookUrl(t *testing.T) {
	for name, toml := range map[string]string{
		"with legacy key":    "[basic]\nEnv = \"stage\"\nWebhookUrl = \"legacy\"\nTimeOut = 5\n",
		"without legacy key": "[basic]\nEnv = \"stage\"\nTimeOut = 5\n",
	} {
		t.Run(name, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("toml")
			if err := v.ReadConfig(strings.NewReader(toml)); err != nil {
				t.Fatal(err)
			}
			var e Env
			if err := v.Unmarshal(&e); err != nil {
				t.Fatalf("Unmarshal failed: %v", err)
			}
			if e.Basic.Env != "stage" || e.Basic.TimeOut != 5 {
				t.Errorf("unexpected field values: %+v", e.Basic)
			}
		})
	}
}

// The client version thresholds were removed: the gateway verifies every client the same way. An env.toml that still
// sets them must load as before, and the values have no field to land in.
func TestUnmarshalIgnoresRemovedVersionKeys(t *testing.T) {
	const toml = "[basic]\nEnv = \"dev\"\nTimeOut = 60\nOldAndroidVersion = \"9.9.9\"\n" +
		"MinChatCallSignVersion = \"9.9.9\"\nMinGroupManageVersion = \"9.9.9\"\n" +
		"[auth]\nEnabled = false\nMinJwtVersion = \"9.9.9\"\n"
	v := viper.New()
	v.SetConfigType("toml")
	if err := v.ReadConfig(strings.NewReader(toml)); err != nil {
		t.Fatal(err)
	}
	var e Env
	if err := v.Unmarshal(&e); err != nil {
		t.Fatalf("Unmarshal failed: %v", err)
	}
	if e.Basic.Env != "dev" || e.Basic.TimeOut != 60 {
		t.Errorf("unexpected field values: %+v", e.Basic)
	}
	if got := fmt.Sprintf("%+v", e); strings.Contains(got, "9.9.9") {
		t.Errorf("a removed version key was read into the config: %s", got)
	}
}
