// Package auth implements login credential verification and session checks at the gateway.
//
// When enabled, for every client request (whatever the client version): verify the JWT, verify the request signature with the JWT as the last element of the signing string (the handler calls internal.VerifyRequestWithToken),
// then read the auth tables (mosavi_user / other_user schema, read-only) to check the session and the API access rules. The gateway never writes to the auth tables.
package auth

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
)

// Paths of the auth service's APIs.
const (
	PathLogin   = "/api/v1/auth/login"         // login: signature verified with the fixed key as the last element, no JWT required
	PathRefresh = "/api/v1/auth/token/refresh" // token refresh: exp is not checked, no session check

	// PathLoginComplete: always allowed for a pending session (it completes the login itself), independent of the API access rules
	PathLoginComplete = "/api/v1/auth/login/complete"
)

// Failure is the response when a check fails: the HTTP status and the body code are written separately (7406-7408 are HTTP 401, the rest are HTTP 200).
type Failure struct {
	HTTPStatus int
	Code       int
	Msg        string
	Data       any
}

// Response codes; the messages are the same as the auth service's error messages.
var (
	errTokenExpired      = Failure{HTTPStatus: http.StatusUnauthorized, Code: 7406, Msg: "credential expired"}
	errSignatureInvalid  = Failure{HTTPStatus: http.StatusUnauthorized, Code: 7407, Msg: "invalid signature"}
	errMissingCredential = Failure{HTTPStatus: http.StatusUnauthorized, Code: 7408, Msg: "missing credential"}
	errDatabase          = Failure{HTTPStatus: http.StatusOK, Code: 7502, Msg: "database error"}
	errMobileOnly        = Failure{HTTPStatus: http.StatusOK, Code: 7660, Msg: "mobile only"}
	errLoginIncomplete   = Failure{HTTPStatus: http.StatusOK, Code: 7658, Msg: "login not completed"}
)

// ServerFault reports whether the check failed because of the gateway's side (code 7502: the auth database could not
// be read) rather than because of the request. The cause is logged where it happened.
func (f *Failure) ServerFault() bool {
	return f.Code == errDatabase.Code
}

// SignatureInvalid is the response when the request signature fails in the JWT flow (code 7407; JWT signature and request signature are not distinguished).
func SignatureInvalid() *Failure {
	f := errSignatureInvalid
	return &f
}

const (
	// queryTimeout is the time limit for a single auth table query.
	queryTimeout = 300 * time.Millisecond
	// refreshInterval is the background reload interval for the verification public keys and the access rules.
	refreshInterval = 60 * time.Second
	// reconnectInterval is the retry interval after a failed connection to the auth database.
	reconnectInterval = 10 * time.Second
	// sessionCacheMax is the maximum number of session cache entries.
	sessionCacheMax = 100000
)

var (
	initOnce sync.Once
	enabled  bool

	store    *dbStore
	keys     *keyStore
	rules    *ruleStore
	sessions *sessionCache

	now = time.Now
)

// Init reads [auth] / [authSql]; when enabled it connects to the auth database and starts the background refresh. Must be called after env is loaded (after InitDB in main).
// A connection failure does not abort startup: it reconnects in the background, JWT requests return 7502 in the meantime; the login request (signed with the fixed key) is not affected.
func Init() {
	initOnce.Do(func() {
		cfg := internal.EnvConfig.Auth
		if !cfg.Enabled {
			log.Infof("[AUTH] disabled")
			return
		}
		store = newDBStore(internal.EnvConfig.AuthSql)
		keys = newKeyStore(store.loadKeys)
		rules = newRuleStore(store.loadRules)
		sessions = newSessionCache(store.loadSession, cfg.SessionCacheTTL(), cfg.StaleOnError(), sessionCacheMax)
		enabled = true

		go func() {
			defer log.Recover("auth database connect")
			store.connectLoop(func() {
				// Load once right after connecting, then reload periodically
				refreshAll()
				go refreshLoop()
			})
		}()
		log.Infof("[AUTH] enabled sessionCacheTTL=%s staleOnError=%s",
			cfg.SessionCacheTTL(), cfg.StaleOnError())
	})
}

// Enabled reports whether login credential verification is enabled. When it is, the JWT flow applies to every client.
func Enabled() bool {
	return enabled
}

func refreshAll() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := keys.refresh(ctx); err != nil {
		log.Errorf("[AUTH][KEYS] refresh failed: %s", log.SafeErr(err))
	}
	if err := rules.refresh(ctx); err != nil {
		log.Errorf("[AUTH][RULES] refresh failed: %s", log.SafeErr(err))
	}
}

// refreshLoop reloads the keys and the rules every refreshInterval. A panic in one round is logged and the loop
// goes on.
func refreshLoop() {
	ticker := time.NewTicker(refreshInterval)
	defer ticker.Stop()
	for range ticker.C {
		func() {
			defer log.Recover("auth keys and rules refresh")
			refreshAll()
		}()
	}
}
