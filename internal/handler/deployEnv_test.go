package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// newDevTestRequest builds a /devTest request. When ua is empty the User-Agent is not set,
// and check falls back to the Host check branch.
func newDevTestRequest(ua, xForwardedHost, host string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/devTest", nil)
	if ua != "" {
		r.Header.Set("User-Agent", ua)
	}
	if xForwardedHost != "" {
		r.Header.Set("X-Forwarded-Host", xForwardedHost)
	}
	if host != "" {
		r.Host = host
	}
	return r
}

// TestCheckLegacyFallback pins the legacy behaviour when the new fields are not configured; the existing new-* environments depend on it.
func TestCheckLegacyFallback(t *testing.T) {
	h := &DeployEnvHandler{}

	cases := []struct {
		name    string
		ua      string
		host    string
		wantErr bool
	}{
		{"AppName contains Mosavi", "OS/android AppName/Mosavi Build/38", "", false},
		{"AppName substring match (legacy behaviour)", "AppName/MosaviTest", "", false},
		{"AppName does not contain Mosavi", "AppName/otherapp", "", true},
		{"no AppName, Host in the allow-list", "", "stage.example.net", false},
		{"no AppName, Host not in the allow-list", "", "example.com", true},
		// The legacy Contains match is case-sensitive. This case pins "hostOnly() must not be applied to the legacy branch":
		// if lowercasing were added by mistake, this would change from rejected to allowed.
		{"no AppName, uppercase Host", "", "STAGE.EXAMPLE.NET", true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := h.check(newDevTestRequest(c.ua, "", c.host), nil)
			if (err != nil) != c.wantErr {
				t.Errorf("check() err = %v, wantErr = %v", err, c.wantErr)
			}
		})
	}
}

// TestCheckAppNames verifies brand isolation once app_names is configured.
func TestCheckAppNames(t *testing.T) {
	h := &DeployEnvHandler{AppNames: []string{"otherapp"}}

	cases := []struct {
		name    string
		ua      string
		wantErr bool
	}{
		{"exact match", "OS/ios AppName/otherapp Build/1", false},
		{"case-insensitive", "AppName/OtherApp", false},
		{"all uppercase", "AppName/OTHERAPP", false},
		{"old brand rejected (the key to isolation)", "AppName/Mosavi", true},
		{"same prefix but not equal", "AppName/otherapptest", true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := h.check(newDevTestRequest(c.ua, "", ""), nil)
			if (err != nil) != c.wantErr {
				t.Errorf("check() err = %v, wantErr = %v", err, c.wantErr)
			}
		})
	}
}

// TestCheckAppNamesWithoutAllowedHosts pins a configuration pitfall:
// AppNames and AllowedHosts are two independent branches; when only the former is configured,
// requests without an AppName still fall back to constant.AllowedHostnames (which includes the old brand domains) and brand isolation is bypassed.
func TestCheckAppNamesWithoutAllowedHosts(t *testing.T) {
	h := &DeployEnvHandler{AppNames: []string{"otherapp"}}

	// With an AppName the isolation is effective
	if err := h.check(newDevTestRequest("AppName/Mosavi", "", ""), nil); err == nil {
		t.Error("with app_names configured, the old brand's AppName should be rejected")
	}
	// Without an AppName the Host branch is used; leaving out allowed_hosts allows the old brand domains
	if err := h.check(newDevTestRequest("", "", "stage.example.net"), nil); err != nil {
		t.Errorf("without allowed_hosts it should fall back to the legacy list (current behaviour), got err = %v", err)
	}
}

// TestCheckAllowedHostsEmptyEntry verifies that a blank entry does not degrade the suffix match to HasSuffix(host, ".").
func TestCheckAllowedHostsEmptyEntry(t *testing.T) {
	h := &DeployEnvHandler{AllowedHosts: []string{"", "  ", "example.org"}}

	if err := h.check(newDevTestRequest("", "", "attacker.com."), nil); err == nil {
		t.Error("an arbitrary FQDN with a trailing dot should not be allowed by an empty entry")
	}
	if err := h.check(newDevTestRequest("", "", "example.org"), nil); err != nil {
		t.Errorf("a normal domain should be allowed, got err = %v", err)
	}
}

// TestCheckAllowedHosts verifies Host matching once allowed_hosts is configured;
// the point is that it must not reproduce what the legacy substring match allowed.
func TestCheckAllowedHosts(t *testing.T) {
	h := &DeployEnvHandler{AllowedHosts: []string{"example.org", "localhost"}}

	cases := []struct {
		name           string
		xForwardedHost string
		host           string
		wantErr        bool
	}{
		{"exact match", "", "example.org", false},
		{"subdomain suffix match", "", "stage.example.org", false},
		{"with port", "", "stage.example.org:443", false},
		{"case-insensitive", "", "STAGE.EXAMPLE.ORG", false},
		{"localhost", "", "localhost:8080", false},
		{"X-Forwarded-Host takes precedence", "pre.example.org", "internal-alb.example.com", false},
		{"disguised as a substring (the legacy behaviour would wrongly allow it)", "", "example.org.attacker.com", true},
		{"disguised prefix", "", "evil-example.org", true},
		{"old brand domain rejected", "", "stage.example.net", true},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := h.check(newDevTestRequest("", c.xForwardedHost, c.host), nil)
			if (err != nil) != c.wantErr {
				t.Errorf("check() err = %v, wantErr = %v", err, c.wantErr)
			}
		})
	}
}
