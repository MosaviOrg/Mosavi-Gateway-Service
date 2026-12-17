package request

import "strings"

// authQueryParams are the auth-related query param keys (lowercase)
var authQueryParams = []string{"pubkey", "timestamp", "sign"}

// IsAuthQueryParam reports whether key is an auth-related query param (case-insensitive)
func IsAuthQueryParam(key string) bool {
	for _, p := range authQueryParams {
		if strings.EqualFold(key, p) {
			return true
		}
	}
	return false
}

// StripAuthQueryParams removes the auth parameters from RawQuery, keeping the original order and encoding of the other parameters.
func StripAuthQueryParams(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	var kept []string
	for _, param := range strings.Split(rawQuery, "&") {
		key := param
		if i := strings.IndexByte(param, '='); i >= 0 {
			key = param[:i]
		}
		if IsAuthQueryParam(key) {
			continue
		}
		kept = append(kept, param)
	}
	return strings.Join(kept, "&")
}
