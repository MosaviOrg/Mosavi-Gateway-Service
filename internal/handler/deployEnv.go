package handler

import (
	"encoding/json"
	"fmt"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/util/constant"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/util/request"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"net"
	"net/http"
	"os"
	"strings"
)

func init() {
	caddy.RegisterModule(&DeployEnvHandler{})
}

type DeployEnvHandler struct {
	FilePath string `json:"file_path"` // Path to the JSON file

	// AppNames lists the UA AppName values that are allowed access; exact match, case-insensitive.
	// When empty it falls back to the legacy substring match against constant.AppName, so existing environment configs need no change.
	//
	// /devTest delivers the client's environment config; delivering another brand's config would connect the whole client to the wrong backend,
	// so the allow-list of a new brand lives in the config file and not in global constants.
	AppNames []string `json:"app_names,omitempty"`

	// AllowedHosts lists the Hosts that are allowed access; exact match or ".<domain>" suffix match.
	//
	// When empty it falls back to the legacy substring match against constant.AllowedHostnames (a placeholder list in this repository).
	// Note that it is a branch independent of AppNames: when only AppNames is configured and this field is left out,
	// requests without an AppName are still allowed by the old list and brand isolation is bypassed. A new brand's config must set both.
	AllowedHosts []string `json:"allowed_hosts,omitempty"`
}

func (h *DeployEnvHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.deployEnvHandler",
		New: func() caddy.Module { return new(DeployEnvHandler) },
	}
}

// ServeHTTP serves the environment payload file.
//
// Logging: a refused request (client error, answered with 400) is returned as a caddyhttp.Error with status 400, so
// Caddy logs it at DEBUG; a file that cannot be read or parsed (server fault, 500) is returned as a plain error,
// which Caddy logs at ERROR (its log filter removes the client address and headers); a failed write of the response
// (the client went away) is logged at DEBUG only.
func (h *DeployEnvHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	defer recoverRequestPanic(log.WithTraceIds(r.Header.Get("Trace-Id"), r.Header.Get("Root-Trace-Id")), "deployEnvHandler")

	// Validate the handler configuration
	if err := h.check(r, next); err != nil {
		http.Error(w, fmt.Sprintf("Validation failed: %v", err), http.StatusBadRequest)
		return caddyhttp.Error(http.StatusBadRequest, err)
	}
	// Read the JSON file
	data, err := os.ReadFile(h.FilePath)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to read file: %v", err), http.StatusInternalServerError)
		return err
	}

	// Parse the JSON content
	var jsonContent map[string]interface{}
	err = json.Unmarshal(data, &jsonContent)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to parse JSON: %v", err), http.StatusInternalServerError)
		return err
	}

	// Respond with the JSON content
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	err = json.NewEncoder(w).Encode(jsonContent)
	if err != nil {
		// The status line is already sent, so nothing else can be written; the client went away.
		http.Error(w, fmt.Sprintf("Failed to write response: %v", err), http.StatusInternalServerError)
		log.Debugf("environment payload response not written: %s", log.SafeErr(err))
		return nil
	}

	return nil
}

func (h *DeployEnvHandler) Validate() error {
	return nil
}

func (h *DeployEnvHandler) check(r *http.Request, next caddyhttp.Handler) error {
	//Version/1.3.1 Build/38 OS/android OSVersion/33 Device/23124RN87C Resolution/720*1454 Env/98 Language/zh-Hans AppName/Mosavi BuildConfig/Release
	appName := request.ParseCustomUA(r.Header.Get(constant.HeaderKeyUserAgent))[constant.UAKeyAppName]

	if appName != "" {
		return h.checkAppName(appName)
	}

	// When the UA has no AppName (browsers, scripts, etc.), fall back to checking the Host
	host := r.Header.Get(constant.HeaderKeyXForwardedHost)
	if host == "" {
		host = r.Host // if there is no X-Forwarded-Host, use the current Host field
	}

	return h.checkHost(host)
}

func (h *DeployEnvHandler) checkAppName(appName string) error {
	if len(h.AppNames) == 0 {
		// Legacy behaviour: substring match, case-sensitive. Existing environment configs do not set app_names; kept as is to avoid regressions for existing clients.
		if !strings.Contains(appName, constant.AppName) {
			return fmt.Errorf("app name not allowed")
		}
		return nil
	}

	// ParseCustomUA splits tokens on spaces and the AppName value is a whole token without spaces, so an exact match is enough.
	// Case differences are absorbed with EqualFold; client implementations may send the name in any case.
	for _, want := range h.AppNames {
		if strings.EqualFold(appName, strings.TrimSpace(want)) {
			return nil
		}
	}

	return fmt.Errorf("app name not allowed")
}

func (h *DeployEnvHandler) checkHost(host string) error {
	if len(h.AllowedHosts) == 0 {
		// Legacy behaviour: substring match. Note that it allows Hosts such as example.net.attacker.test;
		// it is not hardened here, to keep the existing behaviour; set allowed_hosts for an exact match.
		for _, allowed := range constant.AllowedHostnames {
			if strings.Contains(host, allowed) {
				return nil
			}
		}
		return fmt.Errorf("host '%s' is not allowed", host)
	}

	normalized := hostOnly(host)
	for _, allowed := range h.AllowedHosts {
		a := strings.ToLower(strings.TrimSpace(allowed))
		if a == "" {
			// An empty entry would degrade the suffix match to HasSuffix(host, ".") and allow any FQDN with a trailing dot
			continue
		}
		if normalized == a || strings.HasSuffix(normalized, "."+a) {
			return nil
		}
	}

	return fmt.Errorf("host '%s' is not allowed", host)
}

// hostOnly strips the port and lowercases. With direct IP access or a non-standard port the Host carries ":port",
// and the HTTP Host is case-insensitive; both would make an exact match fail.
func hostOnly(host string) string {
	h := strings.TrimSpace(host)
	if stripped, _, err := net.SplitHostPort(h); err == nil {
		h = stripped
	}
	return strings.ToLower(h)
}

func (h *DeployEnvHandler) Provision(ctx caddy.Context) error { return nil }

var (
	_ caddy.Provisioner           = (*DeployEnvHandler)(nil)
	_ caddy.Validator             = (*DeployEnvHandler)(nil)
	_ caddyhttp.MiddlewareHandler = (*DeployEnvHandler)(nil)
)
