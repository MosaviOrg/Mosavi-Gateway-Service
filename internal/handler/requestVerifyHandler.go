package handler

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/auth"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/common"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model"
	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/logmask"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/repo"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/util/constant"
	requtil "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/util/request"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/samber/lo"
)

// Unified definition of the CORS headers (the gateway is the single source)
const (
	corsAllowOrigin  = "*"
	corsAllowHeaders = "Pubkey, Timestamp, Sign, User-Agent, Content-Type, Username, X-App-Version, Authorization, Token-Id, Device-Id"
	corsAllowMethods = "GET, POST, PUT, DELETE, OPTIONS"
	corsMaxAge       = "86400"
)

// replayClockMargin keeps a used signature recorded a little longer than its timestamp window, for gateway instances
// whose clocks differ slightly.
const replayClockMargin = 5 * time.Second

// Hooks replaced in tests.
var (
	saveRequestData   = common.ToSaveRequestData
	markSignatureUsed = repo.MarkSignatureUsed
	authEnabled       = auth.Enabled
	exemptFromJWT     = auth.ExemptFromJWT
	verifyToken       = auth.VerifyToken
	checkSession      = auth.CheckSession
)

func init() {
	caddy.RegisterModule(&RequestVerifyHandler{})
}

// RequestVerifyHandler is the custom module.
//
// Every request on a route with verify_sign is verified the same way, whatever client or client version sent it:
// the gateway does not read the client version for any verification decision.
type RequestVerifyHandler struct {
	VerifySign         bool     `json:"verify_sign"`
	SkipVerifySignPath []string `json:"skip_verify_sign_path"`
	EnvConfig          internal.Env
}

// CaddyModule returns information about this module.
func (m *RequestVerifyHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.requestVerifyHandler",
		New: func() caddy.Module { return new(RequestVerifyHandler) },
	}
}

// Provision sets up the module's configuration.
func (m *RequestVerifyHandler) Provision(ctx caddy.Context) error {
	// Load the environment config
	m.EnvConfig = internal.NewEnv()
	return nil
}

// Validate ensures the module's configuration is valid.
func (m *RequestVerifyHandler) Validate() error {
	return nil
}

// ServeHTTP handles the HTTP request.
//
// Logging: one line per request. A request the gateway refuses itself gets "request refused" (logRefused: INFO for
// client errors, DEBUG when the cause is on the gateway's side, which the failing dependency logs at ERROR); a
// verified request gets "request verified" at DEBUG.
func (m *RequestVerifyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	apiCtx := apicontext.NewApiContext(r)
	// Create a logger with the TraceId
	ctxLog := log.WithTraceIds(apiCtx.GetTraceId(), apiCtx.GetRootTraceId())
	defer recoverRequestPanic(ctxLog, "requestVerifyHandler")

	// CORS: browser web clients need these headers. No effect on mobile/CLI.
	w.Header().Set("Access-Control-Allow-Origin", corsAllowOrigin)
	w.Header().Set("Access-Control-Allow-Headers", corsAllowHeaders)
	if r.Method == http.MethodOptions {
		w.Header().Set("Access-Control-Allow-Methods", corsAllowMethods)
		w.Header().Set("Access-Control-Max-Age", corsMaxAge)
		w.WriteHeader(http.StatusNoContent)
		return nil
	}

	// WebSocket fallback: a browser WebSocket cannot set custom headers, so the version is backfilled from the query parameter.
	// This must run before the UA rewrite, because the UA rewrite reads the X-App-Version header.
	backfillHeaderFromQuery(r, "X-App-Version", "app_version")

	// Web client: the browser overrides the User-Agent set by JS, and downstream services (e.g. Group Service)
	// validate the User-Agent format. Rewrite the browser UA to the web client format.
	// The version value is copied from the X-App-Version header for the downstream services; the gateway itself
	// does not compare or otherwise act on it.
	if ua := r.Header.Get("User-Agent"); strings.Contains(ua, "Mozilla/") {
		appVer := r.Header.Get("X-App-Version")
		if appVer == "" {
			appVer = "1.0.0"
		}
		r.Header.Set("User-Agent", fmt.Sprintf("Version/%s Build/1 OS/web OSVersion/1.0 Device/browser", appVer))
	}

	// The upstream service may return its own CORS headers; corsStripWriter forcibly overwrites them at WriteHeader
	// with the values set by the gateway, so that the browser does not fail on duplicate headers.
	corsW := &corsStripWriter{ResponseWriter: w}

	wrapper := model.NewResponseWriterWrapper(corsW)
	// Set only once the request has passed every check: the statistics are written for verified public keys only.
	var verifiedPubkey string
	defer func() { saveRequestData(r, wrapper, apiCtx, verifiedPubkey) }()

	// Write TraceId and RootTraceId into the request headers so that downstream servers can read these IDs
	apiCtx.WriteTraceIdsToRequest(r)

	_, r = requtil.EnsureClientMeta(r)

	// WebSocket fallback: a browser WebSocket cannot set custom headers, so backfill from the query params
	backfillHeaderFromQuery(r, "Pubkey", "pubkey")
	backfillHeaderFromQuery(r, "Timestamp", "timestamp")
	backfillHeaderFromQuery(r, "sign", "sign")

	if !m.VerifySign {
		if r.RequestURI == constant.PathRegisterUser {
			return model.WriteResponse(wrapper, model.Response{
				Msg:  "",
				Data: map[string]interface{}{},
				Code: 0,
			})
		}
		return next.ServeHTTP(corsW, r)
	}

	// Whether to skip
	if lo.Contains(m.SkipVerifySignPath, r.RequestURI) {
		ctxLog.Debugf("signature check skipped for path %s", log.MaskPath(r.URL.Path))
		return next.ServeHTTP(corsW, r)
	}

	if isValid, res := internal.CheckPubkey(r.Header.Get("Pubkey"), "Pubkey"); !isValid {
		logRefused(ctxLog, r, res.Code, res.Code, responseReason(res), false)
		return model.WriteResponse(wrapper, res)
	}
	if isValid, res := internal.CheckTimeStamp(r.Header.Get("Timestamp"), "Timestamp"); !isValid {
		logRefused(ctxLog, r, res.Code, res.Code, responseReason(res), false)
		return model.WriteResponse(wrapper, res)
	}

	// When auth is enabled, every request uses the JWT flow (the login request has no JWT yet and is verified with the fixed key)
	jwtMode := authEnabled() && !isLoginRequest(r)
	jwtState := "off"
	if jwtMode {
		// APIs called before login (auth_api_permission.require_jwt=false) are verified as before when they carry no JWT
		exempt, f := exemptFromJWT(r.Method, r.URL.Path, r.Header.Get("Authorization"))
		if f != nil {
			logAuthRefused(ctxLog, r, f, "access rules check failed")
			return writeAuthFailure(wrapper, f)
		}
		if exempt {
			jwtState = "exempt"
			jwtMode = false
		}
	}
	var jwtRaw string
	if jwtMode {
		raw, f := verifyToken(auth.TokenInput{
			Authorization: r.Header.Get("Authorization"),
			TokenID:       r.Header.Get("Token-Id"),
			Pubkey:        r.Header.Get("Pubkey"),
			DeviceID:      r.Header.Get("Device-Id"),
			SkipExp:       isRefreshRequest(r),
		})
		if f != nil {
			// The JWT expiring once per hour (7406) is part of the normal flow
			logAuthRefused(ctxLog, r, f, "token check failed")
			return writeAuthFailure(wrapper, f)
		}
		jwtRaw = raw
		jwtState = "verified"
	}

	if isMissing, res := internal.CheckHeaderPresence(r.Header.Get("sign"), "sign"); isMissing {
		logRefused(ctxLog, r, res.Code, res.Code, responseReason(res), false)
		return model.WriteResponse(wrapper, res)
	}
	if isMissing, res := internal.CheckHeaderPresence(r.Header.Get("User-Agent"), "userAgent"); isMissing {
		logRefused(ctxLog, r, res.Code, res.Code, responseReason(res), false)
		return model.WriteResponse(wrapper, res)
	}
	// Clients send no OPTIONS requests
	if isMissing, res := internal.CheckHeaderPresence(r.Method, "request method"); isMissing {
		logRefused(ctxLog, r, res.Code, res.Code, responseReason(res), false)
		return model.WriteResponse(wrapper, res)
	}

	// Signature verification
	verifyResult, err := internal.VerifyRequestWithToken(apiCtx, r, jwtRaw)

	if errors.Is(err, internal.ErrBodyTooLarge) {
		limit := internal.EnvConfig.Basic.BodyLimit()
		logRefused(ctxLog, r, http.StatusRequestEntityTooLarge, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("request body larger than %d bytes", limit), false)
		return model.WriteResponse(wrapper, model.Response{
			Msg:  http.StatusText(http.StatusRequestEntityTooLarge),
			Data: fmt.Sprintf("request body too large (limit %d bytes)", limit),
			Code: http.StatusRequestEntityTooLarge,
		})
	}
	if err != nil || !verifyResult {
		reason, serverFault := internal.RejectReason(err)
		if jwtMode {
			f := auth.SignatureInvalid()
			logRefused(ctxLog, r, f.HTTPStatus, f.Code, reason, serverFault)
			return writeAuthFailure(wrapper, f)
		}
		logRefused(ctxLog, r, http.StatusUnauthorized, http.StatusUnauthorized, reason, serverFault)
		return model.WriteResponse(wrapper, model.Response{
			Msg:  http.StatusText(http.StatusUnauthorized),
			Data: err,
			Code: http.StatusUnauthorized,
		})
	}

	// Session and API access rules (the token refresh request is judged by the auth service itself)
	if jwtMode && !isRefreshRequest(r) {
		if f := checkSession(r.Context(), auth.SessionInput{
			TokenID:  r.Header.Get("Token-Id"),
			Pubkey:   r.Header.Get("Pubkey"),
			DeviceID: r.Header.Get("Device-Id"),
			Method:   r.Method,
			Path:     r.URL.Path,
		}); f != nil {
			logAuthRefused(ctxLog, r, f, "session check failed")
			return writeAuthFailure(wrapper, f)
		}
	}

	// A signature is accepted once (see oneTimeSignature). It is recorded only now, after every other check passed,
	// so that refused requests take no room in the replay cache.
	if oneTimeSignature(r) {
		sig, _ := hex.DecodeString(r.Header.Get("sign")) // valid hex: the signature was just verified
		replayed, err := markSignatureUsed(r.Header.Get("Pubkey"), sig, signatureExpiry(r.Header.Get("Timestamp")))
		switch {
		case errors.Is(err, repo.ErrTooManySignatures):
			logRefused(ctxLog, r, http.StatusTooManyRequests, http.StatusTooManyRequests,
				"too many one-time signatures for this public key", false)
			return model.WriteResponse(wrapper, model.Response{
				Msg:  http.StatusText(http.StatusTooManyRequests),
				Data: "too many requests, try again later",
				Code: http.StatusTooManyRequests,
			})
		case err != nil:
			// The replay store logs its outage itself (rate-limited ERROR); one DEBUG line per refused request here.
			logRefused(ctxLog, r, http.StatusServiceUnavailable, http.StatusServiceUnavailable, "replay check unavailable", true)
			return model.WriteResponse(wrapper, model.Response{
				Msg:  http.StatusText(http.StatusServiceUnavailable),
				Data: "try again later",
				Code: http.StatusServiceUnavailable,
			})
		case replayed:
			if jwtMode {
				f := auth.SignatureInvalid()
				logRefused(ctxLog, r, f.HTTPStatus, f.Code, "signature already used", false)
				return writeAuthFailure(wrapper, f)
			}
			logRefused(ctxLog, r, http.StatusUnauthorized, http.StatusUnauthorized, "signature already used", false)
			return model.WriteResponse(wrapper, model.Response{
				Msg:  http.StatusText(http.StatusUnauthorized),
				Data: "signature already used",
				Code: http.StatusUnauthorized,
			})
		}
	}

	// Forward exactly one Pubkey header, the verified one (a second Pubkey header sent by the client is dropped).
	verifiedPubkey = r.Header.Get("Pubkey")
	r.Header.Set("Pubkey", verifiedPubkey)
	ctxLog.Logw(log.DebugLevel, "request verified", "method", r.Method, "path", log.MaskPath(r.URL.Path),
		"pubkey", logmask.Pubkey(verifiedPubkey), "jwt", jwtState)

	// For the /register_user path, return a success response directly; no need to forward to the downstream service
	if r.RequestURI == constant.PathRegisterUser {
		return model.WriteResponse(wrapper, model.Response{
			Msg:  "",
			Data: map[string]interface{}{},
			Code: 0,
		})
	}

	return next.ServeHTTP(corsW, r)
}

// refusalLevel is the level of the line for a request the gateway refuses itself. A client error (4xx, and the
// login-state codes the auth checks answer with HTTP 200) is INFO. A refusal caused on the gateway's side (5xx, the
// auth database error 7502, a body that could not be re-encoded) is DEBUG: the failing dependency logs its own
// rate-limited ERROR, and one line per refused request would flood the log during an outage.
func refusalLevel(httpStatus int, serverSide bool) log.Level {
	if serverSide || httpStatus >= http.StatusInternalServerError {
		return log.DebugLevel
	}
	return log.InfoLevel
}

// logRefused writes the one line for a request the gateway answers itself without forwarding it. code is the code in
// the response body (equal to the HTTP status except for the auth checks). The public key is masked, the path goes
// through MaskPath; nothing else of the request is logged.
func logRefused(ctxLog *log.ContextLogger, r *http.Request, httpStatus, code int, reason string, serverSide bool) {
	ctxLog.Logw(refusalLevel(httpStatus, serverSide), "request refused",
		"status", httpStatus, "code", code, "reason", reason, "method", r.Method,
		"path", log.MaskPath(r.URL.Path), "pubkey", logmask.Pubkey(r.Header.Get("Pubkey")))
}

// logAuthRefused is logRefused for a failed login credential, session or access rule check.
func logAuthRefused(ctxLog *log.ContextLogger, r *http.Request, f *auth.Failure, check string) {
	logRefused(ctxLog, r, f.HTTPStatus, f.Code, check+": "+f.Msg, f.ServerFault())
}

// responseReason returns the fixed text of a validation response (validates.go) for the log.
func responseReason(res model.Response) string {
	if s, ok := res.Data.(string); ok && s != "" {
		return s
	}
	return http.StatusText(res.Code)
}

// recoverRequestPanic is deferred by the gateway's handlers. A panic while handling the request (in the handler or
// in a handler after it, such as reverse_proxy) is logged at ERROR with the stack and the trace ids, and the
// response is then aborted with http.ErrAbortHandler, as net/http does for any panic. net/http would also write the
// panic to the log, with the client's address; http.ErrAbortHandler is not logged by it. A panic that already is
// http.ErrAbortHandler (reverse_proxy aborting a broken upstream response) is passed on unchanged and not logged.
func recoverRequestPanic(ctxLog *log.ContextLogger, handler string) {
	v := recover()
	if v == nil {
		return
	}
	if v == http.ErrAbortHandler {
		panic(v)
	}
	ctxLog.Recovered(handler, v)
	panic(http.ErrAbortHandler)
}

// oneTimeSignature reports whether the signature of r may be used only once. That is every request except plain
// GET / HEAD reads: media players (AVPlayer, the app's download cache) send several range requests with the same
// signed headers, so a signed read can be repeated unchanged within its timestamp window. A WebSocket handshake
// (GET with Upgrade, or extended CONNECT) opens a session and is one-time; the app signs each connection anew.
func oneTimeSignature(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return true
	}
	return r.Header.Get("Upgrade") != ""
}

// signatureExpiry returns until when a signature with the given (already checked) Timestamp header is accepted:
// the end of its window ([basic] TimeOut seconds after the timestamp) plus replayClockMargin.
func signatureExpiry(timestamp string) time.Time {
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		ts = time.Now().Unix() // not reached: the Timestamp header was checked before
	}
	return time.Unix(ts+internal.EnvConfig.Basic.TimeOut, 0).Add(replayClockMargin)
}

func isLoginRequest(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == auth.PathLogin
}

func isRefreshRequest(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == auth.PathRefresh
}

// writeAuthFailure writes the response for a failed login credential check: the HTTP status and the body code are written separately.
func writeAuthFailure(wrapper *model.ResponseWriterWrapper, f *auth.Failure) error {
	return model.WriteResponseWithStatus(wrapper, f.HTTPStatus, model.Response{Code: f.Code, Msg: f.Msg, Data: f.Data})
}

// backfillHeaderFromQuery fills the header from the query param when the header is empty.
// Used for WebSocket: browsers cannot set custom headers.
// The query param is matched case-insensitively.
func backfillHeaderFromQuery(r *http.Request, header, query string) {
	if r.Header.Get(header) != "" {
		return
	}
	for k, vals := range r.URL.Query() {
		if strings.EqualFold(k, query) && len(vals) > 0 && vals[0] != "" {
			r.Header.Set(header, vals[0])
			return
		}
	}
}

// corsStripWriter sets the CORS headers again at WriteHeader,
// overwriting duplicate CORS headers returned by the upstream service.
type corsStripWriter struct {
	http.ResponseWriter
	headerWritten bool
}

func (w *corsStripWriter) setCORSHeaders() {
	w.Header().Set("Access-Control-Allow-Origin", corsAllowOrigin)
	w.Header().Set("Access-Control-Allow-Headers", corsAllowHeaders)
	w.Header().Set("Access-Control-Allow-Methods", corsAllowMethods)
}

func (w *corsStripWriter) WriteHeader(code int) {
	w.setCORSHeaders()
	w.headerWritten = true
	w.ResponseWriter.WriteHeader(code)
}

// Write makes sure the implicit WriteHeader(200) also goes through the CORS handling.
// On the first Write the Go standard library implicitly calls the underlying WriteHeader(200),
// bypassing our override, so the upstream CORS headers would not be cleaned up.
func (w *corsStripWriter) Write(b []byte) (int, error) {
	if !w.headerWritten {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets Caddy access the other interfaces of the underlying ResponseWriter (Flusher, Hijacker, etc.)
func (w *corsStripWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// Interface guards: make sure the middleware implements the required interfaces
var (
	_ caddy.Provisioner           = (*RequestVerifyHandler)(nil)
	_ caddy.Validator             = (*RequestVerifyHandler)(nil)
	_ caddyhttp.MiddlewareHandler = (*RequestVerifyHandler)(nil)
)
