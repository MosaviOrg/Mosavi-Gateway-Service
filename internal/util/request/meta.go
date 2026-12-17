package request

import (
	"context"
	"net"
	"net/http"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// ClientMeta holds the client address and country of a request.
type ClientMeta struct {
	IP          string
	CountryCode string
}

// CountryResolver, when set, can derive country from IP (e.g., MaxMind GeoIP).
// Leave nil to skip geo lookup.
var CountryResolver func(ip string) (string, error)

type clientMetaContextKey struct{}

// clientIPHeaders are the request headers that carry a client address to the services. A client can send any of
// them with any value, so the gateway never reads them: ApplyClientMetaHeaders removes them (every spelling) and
// sets X-Real-IP and X-Forwarded-For to the address the gateway determined. Cf-Connecting-Ip is not set again.
var clientIPHeaders = []string{"X-Real-IP", "X-Forwarded-For", "Cf-Connecting-Ip"}

// ExtractClientMeta returns the client address and country of r.
//
// The address is always the one Caddy determined for the connection (see clientAddr). The Cf-Connecting-Ip,
// X-Real-IP and X-Forwarded-For request headers are not read: a client can set them. A deployment behind Cloudflare
// or a load balancer lists it in trusted_proxies of the Caddy server (with trusted_proxies_strict, and
// client_ip_headers when the proxy uses another header than X-Forwarded-For); Caddy then takes the address from the
// proxy's header (see "Client IP and country" in README.md).
func ExtractClientMeta(r *http.Request) ClientMeta {
	meta := ClientMeta{
		IP:          clientAddr(r),
		CountryCode: cleanedCountry(trim(r.Header.Get("Cf-Ipcountry"))),
	}

	if meta.CountryCode == "" {
		meta.CountryCode = cleanedCountry(trim(r.Header.Get("X-Country-Code")))
	}

	// Optional GeoIP lookup if nothing usable in headers.
	if meta.CountryCode == "" && meta.IP != "" && CountryResolver != nil {
		if code, err := CountryResolver(meta.IP); err == nil {
			meta.CountryCode = cleanedCountry(code)
		}
	}

	meta.CountryCode = strings.ToUpper(meta.CountryCode)

	// GW_STRICT_CLIENT_GEO: the country comes only from the client address Caddy determined, never from client headers
	// (see strict_geo.go).
	if strictClientGeo {
		meta.CountryCode = strictCountry(meta.IP)
	}

	return meta
}

// EnsureClientMeta caches extracted meta on the request context and normalizes headers.
func EnsureClientMeta(r *http.Request) (ClientMeta, *http.Request) {
	if cached, ok := ClientMetaFromContext(r.Context()); ok {
		ApplyClientMetaHeaders(r, cached)
		return cached, r
	}

	meta := ExtractClientMeta(r)
	ApplyClientMetaHeaders(r, meta)
	return meta, r.WithContext(context.WithValue(r.Context(), clientMetaContextKey{}, meta))
}

// ClientMetaFromContext retrieves cached meta if available.
func ClientMetaFromContext(ctx context.Context) (ClientMeta, bool) {
	meta, ok := ctx.Value(clientMetaContextKey{}).(ClientMeta)
	return meta, ok
}

// ApplyClientMetaHeaders normalizes headers so downstream services see a consistent view.
//
// The client's X-Real-IP, X-Forwarded-For and Cf-Connecting-Ip headers are removed under every spelling (see
// deleteHeaderVariants), and X-Real-IP and X-Forwarded-For are set to meta.IP alone: no address sent by the client
// is passed on. Without an address (meta.IP empty) neither is set.
//
// Caddy's reverse_proxy adds to X-Forwarded-For on its own (it appends the peer address when the peer is a trusted
// proxy), so each reverse_proxy of the Caddy config sets the final X-Forwarded-For / X-Real-IP from Caddy's
// client_ip as well (see caddy-dev.json and README.md).
func ApplyClientMetaHeaders(r *http.Request, meta ClientMeta) {
	for _, h := range clientIPHeaders {
		deleteHeaderVariants(r.Header, h)
	}
	if meta.IP != "" {
		r.Header.Set("X-Real-IP", meta.IP)
		r.Header.Set("X-Forwarded-For", meta.IP)
	}
	if strictClientGeo {
		applyStrictGeoHeaders(r, meta)
		return
	}
	if meta.CountryCode != "" {
		r.Header.Set("X-Country-Code", meta.CountryCode)
	}
}

// clientAddr returns the client address of r: Caddy's client_ip variable, which the Caddy server sets for every
// request from its trusted_proxies, client_ip_headers and trusted_proxies_strict settings (the direct peer when
// trusted_proxies is not set or does not include the peer), or the host part of the direct peer address
// (RemoteAddr) when the variable is not set (a request that did not come through a Caddy server). It returns ""
// when neither is available.
func clientAddr(r *http.Request) string {
	if ip, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok && ip != "" {
		return ip
	}
	return hostFromRemoteAddr(r.RemoteAddr)
}

func hostFromRemoteAddr(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return ""
}

func trim(val string) string {
	return strings.TrimSpace(val)
}

func cleanedCountry(val string) string {
	if val == "" {
		return ""
	}
	lower := strings.ToLower(val)
	if lower == "{geoip2.country_code}" {
		return ""
	}
	return val
}
