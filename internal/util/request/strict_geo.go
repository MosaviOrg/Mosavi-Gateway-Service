package request

import (
	"net"
	"net/http"
	"os"
	"strings"
)

// Strict client geo (GW_STRICT_CLIENT_GEO).
//
// By default the country of a request is taken from the Cf-Ipcountry / X-Country-Code request headers and only looked
// up by IP (GeoIP) when neither is set. That is right when Cloudflare sits in front of the gateway and sets those
// headers; without Cloudflare they come from the client unchanged, so a client can claim any country, both in the
// request log and in the X-Country-Code header forwarded to the services.
//
// With GW_STRICT_CLIENT_GEO=1 (default off; off keeps the behaviour above unchanged):
//   - The country comes only from the GeoIP lookup of the client address as Caddy determines it (see clientAddr):
//     the direct peer, unless the peer is listed in the server's trusted_proxies, in which case Caddy reads the
//     address from X-Forwarded-For (client_ip_headers; with trusted_proxies_strict from the right, see README). The
//     client's Cf-Ipcountry / X-Country-Code values are not read, and X-Forwarded-For is never read here directly,
//     so a host that is not a trusted proxy cannot choose the address.
//   - Before the request is forwarded, the client's X-Country-Code, Cf-Ipcountry and X-Appengine-Country headers are
//     removed and X-Country-Code / Cf-Ipcountry are set to the country the gateway determined (none when it cannot
//     determine one: private address, no GeoIP database, no match).
//
// Only requests that go through EnsureClientMeta are affected (requestVerifyHandler). The client IP (ClientMeta.IP)
// is the same in both modes: always the address Caddy determined (see clientAddr in meta.go).

const envStrictClientGeo = "GW_STRICT_CLIENT_GEO"

var strictClientGeo = parseBoolEnv(os.Getenv(envStrictClientGeo))

// SetStrictClientGeoForTest switches the strict mode for a test and returns a function that restores the previous value.
func SetStrictClientGeoForTest(enabled bool) func() {
	prev := strictClientGeo
	strictClientGeo = enabled
	return func() { strictClientGeo = prev }
}

// StrictClientGeoEnabled reports whether GW_STRICT_CLIENT_GEO is on.
func StrictClientGeoEnabled() bool { return strictClientGeo }

// clientGeoHeaders are the headers a client can send that downstream services may read as the client's country.
var clientGeoHeaders = []string{"X-Country-Code", "Cf-Ipcountry", "X-Appengine-Country"}

// strictCountry looks up the country of addr; it returns "" for a private, loopback or unparsable address, when no
// GeoIP database is loaded and when the lookup fails.
func strictCountry(addr string) string {
	ip := net.ParseIP(addr)
	if ip == nil || ip.IsPrivate() || ip.IsLoopback() || CountryResolver == nil {
		return ""
	}
	code, err := CountryResolver(addr)
	if err != nil {
		return ""
	}
	return strings.ToUpper(cleanedCountry(code))
}

// applyStrictGeoHeaders replaces the client's country headers with the gateway's value (see the comment at the top).
//
// Not only the canonical names are removed: every key that equals the target name case-insensitively after "_" is
// replaced with "-" (X_Country_Code, cf_ipcountry, ...) is removed too, with all its values. Caddy forwards header
// names with underscores unchanged, and a downstream framework or proxy that treats "_" like "-" would otherwise read
// a leftover variant as the same header. The headers are removed rather than the request rejected: clients that do
// not send them (all regular clients) see no difference, while rejecting would also block third-party clients or
// proxies that add such headers by mistake.
func applyStrictGeoHeaders(r *http.Request, meta ClientMeta) {
	for _, h := range clientGeoHeaders {
		deleteHeaderVariants(r.Header, h)
	}
	if meta.CountryCode != "" {
		r.Header.Set("X-Country-Code", meta.CountryCode)
		r.Header.Set("Cf-Ipcountry", meta.CountryCode)
	}
}

// deleteHeaderVariants deletes every key k of h with strings.EqualFold(strings.ReplaceAll(k, "_", "-"), target).
func deleteHeaderVariants(h http.Header, target string) {
	for k := range h {
		if strings.EqualFold(strings.ReplaceAll(k, "_", "-"), target) {
			delete(h, k)
		}
	}
}

func parseBoolEnv(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
