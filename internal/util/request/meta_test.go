package request

import (
	"net/http"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// forgeClientIP sends ip in every client address header, under the canonical names and as "_" / letter case
// variants, the way a client that wants to choose its address would.
func forgeClientIP(r *http.Request, ip string) {
	r.Header.Set("X-Real-IP", ip)
	r.Header.Set("Cf-Connecting-Ip", ip)
	r.Header["X_Real_Ip"] = []string{ip}
	r.Header["x_forwarded_for"] = []string{ip}
	r.Header["CF_CONNECTING_IP"] = []string{ip}
	r.Header["x-real-ip"] = []string{ip}
}

// checkForwardedIP checks the client address headers of a request that is about to be forwarded: X-Real-IP and
// X-Forwarded-For hold exactly want, under the canonical name only, and no Cf-Connecting-Ip of any spelling is left.
// For want == "" neither header may be present.
func checkForwardedIP(t *testing.T, name string, h http.Header, want string) {
	t.Helper()
	for _, target := range []string{"X-Real-IP", "X-Forwarded-For"} {
		ks := keysLike(h, target)
		if want == "" {
			if len(ks) != 0 {
				t.Errorf("%s: %s keys = %v, want none", name, target, ks)
			}
			continue
		}
		if len(ks) != 1 || ks[0] != http.CanonicalHeaderKey(target) {
			t.Errorf("%s: %s keys = %v, want only the canonical name", name, target, ks)
		}
		if v := h.Values(target); len(v) != 1 || v[0] != want {
			t.Errorf("%s: %s = %q, want only %q", name, target, v, want)
		}
	}
	if ks := keysLike(h, "Cf-Connecting-Ip"); len(ks) != 0 {
		t.Errorf("%s: Cf-Connecting-Ip keys left: %v", name, ks)
	}
}

// A peer that is not a trusted proxy cannot choose its address: the client IP is the peer address, whatever the
// client sends in Cf-Connecting-Ip, X-Real-IP or X-Forwarded-For, and those headers are replaced before forwarding.
func TestClientIPUntrustedPeer(t *testing.T) {
	for _, geo := range []bool{false, true} {
		restore := SetStrictClientGeoForTest(geo)
		for _, c := range []struct {
			name string
			peer string
			srv  *caddyhttp.Server
		}{
			{"private peer, not in trusted_proxies", untrustedPeer, caddyServer(t, true)},
			{"public peer, server with trusted_proxies", realSource, caddyServer(t, true)},
			{"private peer, no trusted_proxies", untrustedPeer, caddyServer(t, false)},
			{"public peer, no trusted_proxies", realSource, caddyServer(t, false)},
			{"proxy not listed in trusted_proxies", trustedProxy, caddyServer(t, false)},
		} {
			r := viaCaddy(newRequest(c.peer, spoofedIP+", "+otherIP), c.srv)
			forgeClientIP(r, spoofedIP)
			meta, r := EnsureClientMeta(r)
			if meta.IP != c.peer {
				t.Errorf("strict geo %v, %s: IP = %q, want the peer %q", geo, c.name, meta.IP, c.peer)
			}
			checkForwardedIP(t, c.name, r.Header, c.peer)
			// The request log extracts the address again from the rewritten request.
			if again := ExtractClientMeta(r); again.IP != c.peer {
				t.Errorf("strict geo %v, %s: IP extracted again = %q, want %q", geo, c.name, again.IP, c.peer)
			}
		}
		restore()
	}
}

// Behind a trusted proxy (trusted_proxies with trusted_proxies_strict): the client IP is the address Caddy takes from
// X-Forwarded-For, read from the right, so an address the client put in front of the proxy's entry is skipped.
func TestClientIPTrustedProxy(t *testing.T) {
	srv := caddyServer(t, true)
	for _, c := range []struct{ name, xff string }{
		{"proxy appended the peer it saw", spoofedIP + ", " + realSource},
		{"two trusted proxies", spoofedIP + ", " + realSource + ", 172.16.9.9"},
		{"no client entry", realSource},
	} {
		r := viaCaddy(newRequest(trustedProxy, c.xff), srv)
		r.Header.Set("X-Real-IP", otherIP)
		r.Header.Set("Cf-Connecting-Ip", otherIP)
		r.Header["X_Forwarded_For"] = []string{otherIP}
		meta, r := EnsureClientMeta(r)
		if meta.IP != realSource {
			t.Errorf("%s: IP = %q, want %q", c.name, meta.IP, realSource)
		}
		checkForwardedIP(t, c.name, r.Header, realSource)

		// The cached path gives the same result and leaves the headers as they are.
		meta2, r2 := EnsureClientMeta(r)
		if meta2.IP != realSource {
			t.Errorf("%s: cached IP = %q, want %q", c.name, meta2.IP, realSource)
		}
		checkForwardedIP(t, c.name+" (cached)", r2.Header, realSource)
	}
}

// A proxy listed in trusted_proxies that sends no X-Forwarded-For: the client IP is the proxy's address.
func TestClientIPTrustedProxyWithoutHeader(t *testing.T) {
	r := viaCaddy(newRequest(trustedProxy, ""), caddyServer(t, true))
	forgeClientIP(r, spoofedIP)
	meta, r := EnsureClientMeta(r)
	if meta.IP != trustedProxy {
		t.Errorf("IP = %q, want the proxy %q", meta.IP, trustedProxy)
	}
	checkForwardedIP(t, "trusted proxy without X-Forwarded-For", r.Header, trustedProxy)
}

// A request that did not pass through a Caddy server (no client_ip variable): the peer address, never the headers.
func TestClientIPWithoutCaddyVars(t *testing.T) {
	r := newRequest(realSource, spoofedIP)
	forgeClientIP(r, spoofedIP)
	meta, r := EnsureClientMeta(r)
	if meta.IP != realSource {
		t.Errorf("IP = %q, want the peer %q", meta.IP, realSource)
	}
	checkForwardedIP(t, "no Caddy vars", r.Header, realSource)
}

// No usable peer address (not host:port) and no Caddy variable: no client IP; the client's address headers are
// removed and none are set.
func TestClientIPWithoutAddress(t *testing.T) {
	for _, remote := range []string{"", "@"} {
		r := newRequest(realSource, spoofedIP)
		r.RemoteAddr = remote
		forgeClientIP(r, spoofedIP)
		meta, r := EnsureClientMeta(r)
		if meta.IP != "" {
			t.Errorf("RemoteAddr %q: IP = %q, want none", remote, meta.IP)
		}
		checkForwardedIP(t, "RemoteAddr "+remote, r.Header, "")
	}
}
