package useragent

import "strings"

// statsKeys are the User-Agent keys that the daily identity statistics table (user_daily_identity_first_stats) may
// store. The gateway does not keep, per account, anything that identifies a device (model Device, screen Resolution,
// system Language, Env and so on).
//
// Why each key is kept:
//   - Version / Build / OS: version distribution (forced-upgrade decisions) and daily / weekly / monthly active users
//     per platform.
//   - OSVersion: major version only (for example "18" or "34"), to decide which system versions can be dropped.
//   - AppName: tells apart builds distributed through different channels.
//   - TimeZoneID: splits active users by region.
//
// Before adding a key, make sure something actually reads it and that it cannot identify a device.
var statsKeys = []string{"Version", "Build", "OS", "OSVersion", "AppName", "TimeZoneID"}

// StatsUserAgent parses a User-Agent and returns only the allowed keys, for the daily identity statistics.
// An empty ua gives nil (as ParseUserAgent does); otherwise the map is non-nil and may be empty.
func StatsUserAgent(ua string) map[string]interface{} {
	parsed := ParseUserAgent(ua)
	if parsed == nil {
		return nil
	}

	out := make(map[string]interface{}, len(statsKeys))
	for _, key := range statsKeys {
		v, ok := parsed[key].(string)
		if !ok || v == "" {
			continue
		}
		if key == "OSVersion" {
			v = majorVersion(v)
		}
		out[key] = v
	}
	return out
}

// majorVersion returns the major part of a version number: "18.4.1" -> "18", "34" -> "34".
func majorVersion(v string) string {
	if i := strings.IndexByte(v, '.'); i >= 0 {
		return v[:i]
	}
	return v
}
