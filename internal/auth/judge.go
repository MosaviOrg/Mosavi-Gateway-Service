package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/logmask"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

// authFailureLogEvery: a failure of the auth database is logged per request at most once per this period, with the
// number of requests that failed the same way in between.
const authFailureLogEvery = 30 * time.Second

var (
	keysUnavailableLog  = log.NewLimiter(authFailureLogEvery)
	rulesUnavailableLog = log.NewLimiter(authFailureLogEvery)
	sessionQueryLog     = log.NewLimiter(authFailureLogEvery)
	unknownStatusLog    = log.NewLimiter(authFailureLogEvery)
)

func logRulesUnavailable(err error) {
	if ok, n := rulesUnavailableLog.Allow(); ok {
		log.Errorf("[AUTH][RULES] access rules unavailable, JWT requests get 7502 (%d more since the last line): %v", n, err)
	}
}

func logSessionQueryFailed(step, tokenID string, err error) {
	if ok, n := sessionQueryLog.Allow(); ok {
		log.Errorf("[AUTH][SESSION] %s failed tokenId=%s, JWT requests get 7502 (%d more since the last line): %s",
			step, logmask.Pubkey(tokenID), n, log.SafeErr(err))
	}
}

// accessTokenClaims is the payload of the JWT issued by the auth service: sub account public key, did device identifier, tid login identifier, iat, exp.
type accessTokenClaims struct {
	DeviceID string `json:"did"`
	TokenID  string `json:"tid"`
	jwt.RegisteredClaims
}

// TokenInput is the input of the JWT check (all taken from request headers).
type TokenInput struct {
	Authorization string
	TokenID       string
	Pubkey        string
	DeviceID      string
	SkipExp       bool // token refresh
}

// VerifyToken implements steps 1-5 of section 1 of the design: take the JWT, verify its signature, check exp, compare with the request headers. On success it returns the raw JWT (used as the last element of the signing string).
func VerifyToken(in TokenInput) (string, *Failure) {
	raw, ok := strings.CutPrefix(in.Authorization, "Bearer ")
	raw = strings.TrimSpace(raw)
	if !ok || raw == "" {
		return "", fail(errMissingCredential)
	}
	if in.TokenID == "" {
		return "", fail(errMissingCredential)
	}

	claims := &accessTokenClaims{}
	_, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		return keys.publicKey(kid)
	}, jwt.WithValidMethods([]string{jwt.SigningMethodES256.Alg()}), jwt.WithoutClaimsValidation())
	if err != nil {
		if errors.Is(err, errKeysUnavailable) {
			if ok, n := keysUnavailableLog.Allow(); ok {
				log.Errorf("[AUTH][JWT] signing keys not loaded, JWT requests get 7502 (%d more since the last line)", n)
			}
			return "", fail(errDatabase)
		}
		// client error; the handler logs the refusal
		log.Debugf("[AUTH][JWT] invalid: %v", err)
		return "", fail(errSignatureInvalid)
	}

	if !in.SkipExp {
		if claims.ExpiresAt == nil {
			log.Debugf("[AUTH][JWT] missing exp")
			return "", fail(errSignatureInvalid)
		}
		if !now().Before(claims.ExpiresAt.Time) {
			return "", fail(errTokenExpired)
		}
	}

	if claims.Subject != in.Pubkey || claims.DeviceID != in.DeviceID || claims.TokenID != in.TokenID {
		log.Debugf("[AUTH][JWT] claims mismatch tokenId=%s", logmask.Pubkey(in.TokenID))
		return "", fail(errSignatureInvalid)
	}
	// tid is issued by the auth service and is a UUID; a non-UUID value is not queried (so that a DB type error is not treated as 7502)
	if _, err := uuid.Parse(in.TokenID); err != nil {
		return "", fail(errSignatureInvalid)
	}
	return raw, nil
}

// ExemptFromJWT reports whether the request is handled as exempt: no Authorization header, and it matches an API access rule with require_jwt=false.
// When exempt, the signature is verified with the fixed key and no session check is done; with an Authorization header the JWT flow runs as usual. Returns 7502 when the rules were never loaded.
func ExemptFromJWT(method, path, authorization string) (bool, *Failure) {
	if strings.TrimSpace(authorization) != "" {
		return false, nil
	}
	r, err := rules.match(method, path)
	if err != nil {
		logRulesUnavailable(err)
		return false, fail(errDatabase)
	}
	return r != nil && !r.requireJWT, nil
}

// SessionInput is the input of the session and access rule check.
type SessionInput struct {
	TokenID  string
	Pubkey   string
	DeviceID string
	Method   string
	Path     string // r.URL.Path as received by the gateway (before rewrite)
}

// CheckSession implements sections 2 and 4 of the design: session check and API access rules. Returns nil on success.
func CheckSession(ctx context.Context, in SessionInput) *Failure {
	res, err := sessions.get(ctx, in.TokenID, false)
	if err != nil {
		logSessionQueryFailed("query", in.TokenID, err)
		return fail(errDatabase)
	}
	f := judgeSession(res, in, now())
	if f != nil && f.Code != errSignatureInvalid.Code && !res.fromDB {
		// The cache may only allow a request too late, never reject it wrongly: when the cache says missing or expired, re-read the DB and judge again
		res, err = sessions.get(ctx, in.TokenID, true)
		if err != nil {
			logSessionQueryFailed("revalidate", in.TokenID, err)
			return fail(errDatabase)
		}
		f = judgeSession(res, in, now())
	}
	if f != nil {
		return f
	}

	r, err := rules.match(in.Method, in.Path)
	if err != nil {
		logRulesUnavailable(err)
		return fail(errDatabase)
	}
	// A pending session is not allowed by default: only APIs with allow_pending=true and login/complete are allowed
	pendingDenied := res.session.Status == "pending" &&
		!(in.Method == http.MethodPost && in.Path == PathLoginComplete) &&
		(r == nil || !r.allowPending)
	if r != nil && !r.allowsPlatform(res.session.Platform) {
		return fail(errMobileOnly)
	}
	if pendingDenied {
		return fail(errLoginIncomplete)
	}
	return nil
}

// judgeSession checks session existence, request header consistency, expiry and long-lived connections (access rules excluded).
func judgeSession(res sessionResult, in SessionInput, at time.Time) *Failure {
	s := res.session
	if s == nil {
		return loginInvalid(res.event)
	}
	if s.Pubkey != in.Pubkey || s.DeviceID != in.DeviceID {
		log.Debugf("[AUTH][SESSION] header mismatch tokenId=%s", logmask.Pubkey(in.TokenID))
		return fail(errSignatureInvalid)
	}
	switch s.Status {
	case "pending":
		if s.PendingExpiresAt != nil && !at.Before(*s.PendingExpiresAt) {
			return expiredBy("login_incomplete", at)
		}
	case "active":
		if s.IdleExpiresAt != nil && !at.Before(*s.IdleExpiresAt) {
			return expiredBy("expired", at)
		}
	default:
		if ok, n := unknownStatusLog.Allow(); ok {
			log.Errorf("[AUTH][SESSION] unknown status %q tokenId=%s (%d more since the last line)", s.Status, logmask.Pubkey(in.TokenID), n)
		}
		return loginInvalid(nil)
	}
	return nil
}

// LoginInvalidData is the data of the "login invalid" responses (codes 7650-7658, same shape as the auth service's).
type LoginInvalidData struct {
	Reason           string  `json:"reason"`
	TerminatedAt     int64   `json:"terminatedAt"` // 13-digit milliseconds
	SourceDeviceName *string `json:"sourceDeviceName"`
}

// reasonCodes maps the offline reason to the response code (the same mapping as in the auth service).
var reasonCodes = map[string]Failure{
	"logout":           {Code: 7650, Msg: "login invalid: logged out on this device"},
	"evicted":          {Code: 7651, Msg: "login invalid: evicted"},
	"cascaded":         {Code: 7652, Msg: "login invalid: logged out with the primary device"},
	"expired":          {Code: 7653, Msg: "login invalid: idle expiry"},
	"removed":          {Code: 7654, Msg: "login invalid: removed"},
	"revoked":          {Code: 7655, Msg: "login invalid: revoked by the admin console"},
	"remote_logout":    {Code: 7657, Msg: "login invalid: logged out remotely from the phone"},
	"login_incomplete": {Code: 7658, Msg: "login not completed"},
}

var errLoginGone = Failure{Code: 7656, Msg: "login invalid"} // the offline record has been cleaned up

// loginInvalid returns the response for a missing session based on the most recent offline event; no event or an unknown reason gives errLoginGone.
func loginInvalid(ev *eventRow) *Failure {
	if ev == nil || ev.Reason == nil {
		return withHTTP200(errLoginGone, nil)
	}
	base, ok := reasonCodes[*ev.Reason]
	if !ok {
		return withHTTP200(errLoginGone, nil)
	}
	data := &LoginInvalidData{Reason: *ev.Reason, TerminatedAt: ev.CreatedAt.UnixMilli()}
	if *ev.Reason == "evicted" || *ev.Reason == "removed" {
		data.SourceDeviceName = ev.SourceDeviceName
	}
	return withHTTP200(base, data)
}

// expiredBy is the expiry result (the session still exists, waiting for cron to delete it): terminatedAt is the time of the check.
func expiredBy(reason string, at time.Time) *Failure {
	return withHTTP200(reasonCodes[reason], &LoginInvalidData{Reason: reason, TerminatedAt: at.UnixMilli()})
}

func withHTTP200(f Failure, data *LoginInvalidData) *Failure {
	f.HTTPStatus = http.StatusOK
	if data != nil {
		f.Data = data
	}
	return &f
}

func fail(f Failure) *Failure {
	return &f
}
