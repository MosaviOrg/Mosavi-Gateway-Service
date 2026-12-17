package log

import (
	"net/url"
	"path"
	"strings"
)

// Security: logs never contain a query string, nothing under /v1/org/ beyond the prefix, and no download path beyond
// its prefix (the rest of a download path names the file and works as a download credential).
// Public keys are logged only through logmask.Pubkey; signatures, tokens, IP addresses, request bodies
// and raw User-Agent strings are not logged at all. There is no configuration switch for this.

// collapsedPrefixes are path prefixes whose remainder is never logged: a path under one is logged as prefix + "*".
var collapsedPrefixes = []string{"/v1/org/", "/api/v1/download/", "/api/v2/download/"}

// keptPaths are fixed routes under a collapsed prefix that carry nothing secret; they are logged as they are.
var keptPaths = map[string]bool{"/api/v1/download/info": true}

// MaskPath masks the request path: the query and fragment are removed; /v1/org and everything under /v1/org/ is
// collapsed to /v1/org/*, download paths to /api/v1/download/* and /api/v2/download/* (/api/v1/download/info is
// kept). The prefixes are also recognized in another letter case, percent-encoded, with repeated slashes or with
// dot segments, because a router may accept those forms.
func MaskPath(s string) string {
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	low := s
	if u, err := url.PathUnescape(low); err == nil {
		low = u
	}
	low = "/" + strings.ToLower(low)
	for strings.Contains(low, "//") {
		low = strings.ReplaceAll(low, "//", "/")
	}
	for _, c := range []string{low, path.Clean(low)} {
		if c == "/v1/org" {
			return "/v1/org/*"
		}
		if keptPaths[c] {
			continue
		}
		for _, p := range collapsedPrefixes {
			if strings.HasPrefix(c, p) {
				return p + "*"
			}
		}
	}
	return s
}
