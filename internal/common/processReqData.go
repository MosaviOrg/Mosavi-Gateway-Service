package common

import (
	"net/http"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/model/schema/gateway"
	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/logmask"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/repo"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/util/constant"
	requtil "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/util/request"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/util/useragent"
)

// Hooks for the statistics writes, replaced in tests.
var (
	recordActivity = repo.RecordActivity
	saveFirstStats = repo.SaveUserDailyIdentityFirstStats
)

// ToSaveRequestData runs after a request was handled. verifiedPubkey is the public key whose signature the gateway
// verified for this request, or "" when the request was not verified (verification failed, or the route does not
// verify signatures): the per-user statistics (identity stats table, Redis activity) are written only for a verified
// public key, so that a client cannot create records for public keys it does not hold. The request body is not read.
func ToSaveRequestData(r *http.Request, wrapper *model.ResponseWriterWrapper, apiCtx *apicontext.ApiContext, verifiedPubkey string) {
	// Create a logger with the TraceId
	ctxLog := log.WithTraceIds(apiCtx.GetTraceId(), apiCtx.GetRootTraceId())

	// path has no query string and is used for ExcludedPaths matching / stats aggregation / Redis activity records.
	path := r.URL.Path

	// Check whether the path should be excluded
	if constant.ExcludedPaths[path] {
		return
	}

	if log.Enabled(log.DebugLevel) {
		meta, ok := requtil.ClientMetaFromContext(r.Context())
		if !ok {
			meta = requtil.ExtractClientMeta(r)
		}
		// Security: never output the full Pubkey / IP / query string / request headers / request body
		ctxLog.Logw(log.DebugLevel, "request done", "method", r.Method, "path", log.MaskPath(path),
			"status", wrapper.StatusCode, "pubkey", logmask.Pubkey(r.Header.Get("Pubkey")), "country", meta.CountryCode)
	}

	if internal.IsCanonicalPubkey(verifiedPubkey) {
		// Deployments that do not need the daily identity statistics turn the write off with [basic] SkipIdentityStats.
		if !internal.EnvConfig.Basic.SkipIdentityStats {
			// Get the User-Agent, or use the default value if it is missing
			userAgent := r.Header.Get("User-Agent")
			if userAgent == "" {
				userAgent = "Unknown-Client"
			}
			// Store only the allowed keys (version / OS / AppName / TimeZoneID); nothing that identifies a device
			// (model, resolution, language) is kept per account.
			userAgentJson := useragent.StatsUserAgent(userAgent)
			ProcessStats(apiCtx,
				gateway.UserDailyIdentityStats{
					Pubkey:    verifiedPubkey,
					UserAgent: userAgentJson,
					Path:      path,
					Os:        getStringFromMap(userAgentJson, "OS"),
					AppName:   getStringFromMap(userAgentJson, "AppName"),
					Version:   getStringFromMap(userAgentJson, "Version"),
				},
				path)
		}

		// Write the Redis activity record asynchronously; fire-and-forget internally.
		recordActivity(verifiedPubkey, r.Method, path, wrapper.StatusCode)
	}
}

// ProcessStats writes the first access of the day of a verified public key (user_daily_identity_first_stats).
// Failures are logged by the repository.
func ProcessStats(apiCtx *apicontext.ApiContext, userDailyIdentityStats gateway.UserDailyIdentityStats, path string) {
	if path == constant.PathRegisterUser {
		userDailyIdentityStats.Type = constant.StatsTypeRegister
	} else {
		userDailyIdentityStats.Type = constant.StatsTypeLaunch
	}

	// Also save to the user_daily_identity_first_stats table (first access record)
	firstStats := gateway.UserDailyIdentityFirstStats{
		Pubkey:    userDailyIdentityStats.Pubkey,
		Type:      userDailyIdentityStats.Type,
		UserAgent: userDailyIdentityStats.UserAgent,
		Os:        userDailyIdentityStats.Os,
		AppName:   userDailyIdentityStats.AppName,
		Version:   userDailyIdentityStats.Version,
		Path:      userDailyIdentityStats.Path,
	}
	saveFirstStats(apiCtx, firstStats)
}

// getStringFromMap safely gets a string value from a map[string]interface{}
// If the key does not exist or the value is not a string, it returns an empty string
func getStringFromMap(m map[string]interface{}, key string) string {
	if m == nil {
		return ""
	}

	value, exists := m[key]
	if !exists {
		return ""
	}

	// Try a type assertion
	if strValue, ok := value.(string); ok {
		return strValue
	}

	// If it is not a string, return an empty string
	return ""
}
