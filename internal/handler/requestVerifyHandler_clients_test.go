package handler

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/repo"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/caddyserver/caddy/v2"
)

const (
	clientsTestToken = "clients-test-token"
	clientsTestPath  = "/api/v1/profile"
	clientsTestBody  = `{"about":"a & b","name":"tester"}` // keys already sorted, as the gateway re-serializes them
)

// clientsTestUserAgents covers client versions that once changed how a request was checked: at or below a route
// version threshold, old Android (body not signed), no or unparsable version, a browser without X-App-Version.
var clientsTestUserAgents = map[string]string{
	"old Android version":                "Version/1.0.0 Build/1 OS/android OSVersion/14 Device/Pixel",
	"Android without a version":          "okhttp/4.12.0 android",
	"Android with an unparsable version": "Version/not-a-version Build/1 OS/android OSVersion/14 Device/Pixel",
	"version 0.0.0":                      "Version/0.0.0 Build/1 OS/ios OSVersion/17.0 Device/iPhone",
	"browser without X-App-Version":      "Mozilla/5.0 (Linux; android 14)",
	"current client":                     "Version/9.9.9 Build/1 OS/ios OSVersion/17.0 Device/iPhone",
}

// nextRecorder is a caddyhttp.Handler that records the request it receives and its body.
type nextRecorder struct {
	r    *http.Request
	body string
}

func (n *nextRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) error {
	n.r = r
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		n.body = string(b)
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

// useClientsTestEnv sets the gateway config the handler reads and restores it afterwards. The statistics write
// is turned off so that the test needs no database, and no Redis is configured (used signatures in memory).
func useClientsTestEnv(t *testing.T) {
	t.Helper()
	orig := internal.EnvConfig
	internal.EnvConfig.Basic.Token = clientsTestToken
	internal.EnvConfig.Basic.TimeOut = 60
	internal.EnvConfig.Basic.SkipIdentityStats = true
	internal.EnvConfig.Redis = internal.RedisConfig{}
	repo.InitActivityRedis()
	t.Cleanup(func() { internal.EnvConfig = orig })
}

// clientSign signs the request the way a client does: md5 hex of the sorted key=value string, then SHA-256, then Schnorr
// with fresh BIP-340 auxiliary randomness (as the app does), so that two requests never share a signature.
func clientSign(t *testing.T, priv *btcec.PrivateKey, method, path, data, timestamp string) (pubkey, sign string) {
	t.Helper()
	pubkey = hex.EncodeToString(schnorr.SerializePubKey(priv.PubKey()))
	return pubkey, clientSignAs(t, priv, pubkey, method, path, data, timestamp)
}

// clientSignAs is clientSign with the Pubkey string of the signing string given by the caller.
func clientSignAs(t *testing.T, priv *btcec.PrivateKey, pubkey, method, path, data, timestamp string) string {
	t.Helper()
	return signDigest(t, priv, "Data="+data+"&Method="+method+"&Path="+path+"&Pubkey="+pubkey+
		"&Timestamp="+timestamp+"&Token="+clientsTestToken)
}

// signDigest signs the signing string str: md5 hex, SHA-256, Schnorr with fresh auxiliary randomness.
func signDigest(t *testing.T, priv *btcec.PrivateKey, str string) string {
	t.Helper()
	sum := md5.Sum([]byte(str))
	hash := sha256.Sum256([]byte(hex.EncodeToString(sum[:])))
	var aux [32]byte
	if _, err := rand.Read(aux[:]); err != nil {
		t.Fatal(err)
	}
	sig, err := schnorr.Sign(priv, hash[:], schnorr.CustomNonce(aux))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return hex.EncodeToString(sig.Serialize())
}

// newClientsTestRequest builds a POST with a JSON body. signedData is what the signature covers; "" sends no Sign header.
func newClientsTestRequest(t *testing.T, priv *btcec.PrivateKey, ua, signedData string) *http.Request {
	t.Helper()
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	pubkey, sign := clientSign(t, priv, http.MethodPost, clientsTestPath, signedData, ts)
	r := httptest.NewRequest(http.MethodPost, clientsTestPath, strings.NewReader(clientsTestBody))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Pubkey", pubkey)
	r.Header.Set("Timestamp", ts)
	if signedData != "" {
		r.Header.Set("Sign", sign)
	}
	if ua != "" {
		r.Header.Set("User-Agent", ua)
	}
	return r
}

func serveClientsTest(t *testing.T, r *http.Request) (*httptest.ResponseRecorder, *nextRecorder) {
	t.Helper()
	next := &nextRecorder{}
	rec := httptest.NewRecorder()
	if err := (&RequestVerifyHandler{VerifySign: true}).ServeHTTP(rec, r, next); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	return rec, next
}

// A request without a signature, or with a wrong one, is rejected whatever client version the User-Agent claims.
func TestRequestVerifyHandler_RejectsUnsignedForEveryClientVersion(t *testing.T) {
	useClientsTestEnv(t)
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	uas := map[string]string{"no User-Agent": ""}
	for k, v := range clientsTestUserAgents {
		uas[k] = v
	}
	for name, ua := range uas {
		for _, c := range []struct{ name, signed string }{
			{"no signature", ""},
			{"signature over {} instead of the body", "{}"},
			{"signature over another body", `{"name":"someone else"}`},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				rec, next := serveClientsTest(t, newClientsTestRequest(t, priv, ua, c.signed))
				if next.r != nil {
					t.Fatal("the request was forwarded upstream")
				}
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("HTTP %d, want 401", rec.Code)
				}
			})
		}
	}
}

// A correctly signed request is accepted whatever client version the User-Agent claims, and the signed body is forwarded.
func TestRequestVerifyHandler_AcceptsSignedForEveryClientVersion(t *testing.T) {
	useClientsTestEnv(t)
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, ua := range clientsTestUserAgents {
		t.Run(name, func(t *testing.T) {
			rec, next := serveClientsTest(t, newClientsTestRequest(t, priv, ua, clientsTestBody))
			if next.r == nil {
				t.Fatalf("a correctly signed request was not forwarded: HTTP %d %s", rec.Code, rec.Body.String())
			}
			if next.body != clientsTestBody {
				t.Fatalf("forwarded body %q, want %q", next.body, clientsTestBody)
			}
		})
	}
}

// The version option of requestVerifyHandler was removed. Caddy decodes module config strictly, so a config that
// still sets it fails to load instead of silently verifying every client.
func TestRequestVerifyHandler_VersionOptionRejected(t *testing.T) {
	var ok RequestVerifyHandler
	if err := caddy.StrictUnmarshalJSON([]byte(`{"verify_sign":true,"skip_verify_sign_path":["/x"]}`), &ok); err != nil {
		t.Fatalf("a config without version must load: %v", err)
	}

	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	defer cancel()
	_, err := ctx.LoadModuleByID("http.handlers.requestVerifyHandler",
		json.RawMessage(`{"verify_sign":true,"version":"1.9.2"}`))
	if err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("a config with version must be rejected, got %v", err)
	}
}

// The modules that switched verification by client version are not part of the gateway.
func TestVersionGateModulesNotRegistered(t *testing.T) {
	if _, err := caddy.GetModule("http.handlers.requestVerifyHandler"); err != nil {
		t.Fatalf("requestVerifyHandler must be registered: %v", err)
	}
	for _, id := range []string{"http.handlers.chatCallVersionGate", "http.handlers.versionCheckHandlerGroupManage"} {
		if _, err := caddy.GetModule(id); err == nil {
			t.Errorf("%s must not be registered", id)
		}
	}
}
