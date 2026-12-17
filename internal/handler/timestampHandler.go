package handler

import (
	"net/http"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model"
	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(&TimestampHandler{})
}

// TimestampHandler is the custom module.
type TimestampHandler struct {
}

// CaddyModule returns information about this module.
func (m *TimestampHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.timestampHandler",
		New: func() caddy.Module { return new(TimestampHandler) },
	}
}

// Provision sets up the module's configuration.
func (m *TimestampHandler) Provision(ctx caddy.Context) error {
	// Load the environment config
	return nil
}

// Validate ensures the module's configuration is valid.
func (m *TimestampHandler) Validate() error {
	return nil
}

// ServeHTTP handles the HTTP request.
func (m *TimestampHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	apiCtx := apicontext.NewApiContext(r)
	defer recoverRequestPanic(log.WithTraceIds(apiCtx.GetTraceId(), apiCtx.GetRootTraceId()), "timestampHandler")

	wrapper := model.NewResponseWriterWrapper(w)

	// Write TraceId and RootTraceId into the request headers so that downstream servers can read these IDs
	apiCtx.WriteTraceIdsToRequest(r)

	// The endpoint is not signed, so it writes no per-user statistics (see common.ToSaveRequestData).
	// Build a map containing the timestamp
	timestampMap := map[string]int64{
		"timestamp": time.Now().Unix(),
	}
	res := model.Response{
		Data: timestampMap,
		Msg:  http.StatusText(http.StatusOK),
		Code: http.StatusOK,
	}
	return model.WriteResponse(wrapper, res)
}

// Interface guards: make sure the middleware implements the required interfaces
var (
	_ caddy.Provisioner           = (*TimestampHandler)(nil)
	_ caddy.Validator             = (*TimestampHandler)(nil)
	_ caddyhttp.MiddlewareHandler = (*TimestampHandler)(nil)
)
