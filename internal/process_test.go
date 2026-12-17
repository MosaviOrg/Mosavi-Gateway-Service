package internal

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// Regression tests
//
// Background: sortJSON re-serialized the body with json.Marshal to compute the signing string, and json.Marshal
// escapes HTML by default, rewriting & < > as Unicode escape sequences. The client signs the unescaped
// raw body, so the signing strings differ -> verification fails -> 401.
// Fix: use json.Encoder + SetEscapeHTML(false). The tests below pin this behaviour so it is not reverted.

// TestSortJSON_KeepsHTMLCharsUnescaped verifies that sortJSON no longer HTML-escapes & < >.
func TestSortJSON_KeepsHTMLCharsUnescaped(t *testing.T) {
	apiCtx := apicontext.NewApiContext(nil)

	cases := map[string]string{
		"ampersand &":    "&",
		"less-than <":    "<",
		"greater-than >": ">",
	}

	for name, ch := range cases {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"nickname":"pump` + ch + `dump"}`)

			got, err := sortJSON(apiCtx, body)
			if err != nil {
				t.Fatalf("sortJSON returned an error: %v", err)
			}

			// A single-key object must be byte-identical to the input after sorting
			if !bytes.Equal(got, body) {
				t.Errorf("special characters were escaped\ninput: %s\noutput: %s", body, got)
			}
		})
	}
}

// TestSortJSON_LineSeparatorsStillEscaped pins a known remaining behaviour:
// U+2028 / U+2029 are escaped by Go unconditionally, not controlled by SetEscapeHTML,
// so when a nickname contains these two characters the signing string still differs from the client's raw text (still 401).
// This test records the current state; if Go or this project changes the behaviour later, the test prompts a review.
func TestSortJSON_LineSeparatorsStillEscaped(t *testing.T) {
	apiCtx := apicontext.NewApiContext(nil)

	cases := map[string]struct {
		ch   string
		mark string
	}{
		"line separator U+2028":      {string(rune(0x2028)), "u2028"},
		"paragraph separator U+2029": {string(rune(0x2029)), "u2029"},
	}

	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"nickname":"pump` + c.ch + `dump"}`)

			got, err := sortJSON(apiCtx, body)
			if err != nil {
				t.Fatalf("sortJSON returned an error: %v", err)
			}

			if !bytes.Contains(got, []byte(c.mark)) {
				t.Errorf("expected %s to still be escaped, got output: %s", name, got)
			}
		})
	}
}

// TestSortJSON_NoTrailingNewline verifies that the newline appended by Encode has been removed.
// If the newline remained, the signing string would have an extra newline, which also makes verification fail.
func TestSortJSON_NoTrailingNewline(t *testing.T) {
	apiCtx := apicontext.NewApiContext(nil)

	got, err := sortJSON(apiCtx, []byte(`{"a":1}`))
	if err != nil {
		t.Fatalf("sortJSON returned an error: %v", err)
	}
	if bytes.HasSuffix(got, []byte("\n")) {
		t.Errorf("a newline remains at the end of the output: %q", got)
	}
}

// TestSortJSON_SortsKeys verifies that key sorting is not broken.
func TestSortJSON_SortsKeys(t *testing.T) {
	apiCtx := apicontext.NewApiContext(nil)

	got, err := sortJSON(apiCtx, []byte(`{"b":2,"a":1}`))
	if err != nil {
		t.Fatalf("sortJSON returned an error: %v", err)
	}
	if want := `{"a":1,"b":2}`; string(got) != want {
		t.Errorf("unexpected key sorting result\nwant: %s\ngot: %s", want, got)
	}
}

// TestSortJSON_ArrayBodyUnchanged verifies that a body whose top level is an array is returned as is.
func TestSortJSON_ArrayBodyUnchanged(t *testing.T) {
	apiCtx := apicontext.NewApiContext(nil)

	body := []byte(`[{"nickname":"a&b"}]`)
	got, err := sortJSON(apiCtx, body)
	if err != nil {
		t.Fatalf("sortJSON returned an error: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Errorf("array body was rewritten\ninput: %s\noutput: %s", body, got)
	}
}

// signAsClient signs "the raw body actually sent" the way the client does;
// the algorithm is the same as genSignParamsMD5 + verifyMessageSignature:
// md5(Data=..&Method=..&Path=..&Pubkey=..&Timestamp=..&Token=..) -> sha256 -> schnorr.
func signAsClient(t *testing.T, priv *btcec.PrivateKey, method, path, body, timestamp, token string) (pubHex, signHex string) {
	t.Helper()

	pubHex = hex.EncodeToString(schnorr.SerializePubKey(priv.PubKey()))

	signStr := "Data=" + body +
		"&Method=" + method +
		"&Path=" + path +
		"&Pubkey=" + pubHex +
		"&Timestamp=" + timestamp +
		"&Token=" + token

	sum := md5.Sum([]byte(signStr))
	msgHash := sha256.Sum256([]byte(hex.EncodeToString(sum[:])))

	sig, err := schnorr.Sign(priv, msgHash[:])
	if err != nil {
		t.Fatalf("signing failed: %v", err)
	}
	return pubHex, hex.EncodeToString(sig.Serialize())
}

const (
	testToken  = "test-token"
	testMethod = "POST"
	testPath   = "/api/v1/friend/nickname/sort"
	testUA     = "Version/9.9.9 Build/1 OS/ios OSVersion/17.0 Device/iPhone"
)

// newSignedRequest builds a request signed the way the client does.
func newSignedRequest(t *testing.T, priv *btcec.PrivateKey, signedBody, sentBody string) *http.Request {
	t.Helper()

	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	pubHex, signHex := signAsClient(t, priv, testMethod, testPath, signedBody, timestamp, testToken)

	req, err := http.NewRequest(testMethod, "http://gateway.local"+testPath, strings.NewReader(sentBody))
	if err != nil {
		t.Fatalf("failed to build the request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Pubkey", pubHex)
	req.Header.Set("Timestamp", timestamp)
	req.Header.Set("Sign", signHex)
	req.Header.Set("User-Agent", testUA)
	return req
}

// TestVerifyRequest_BodyWithSpecialChars is an end-to-end check: after the client signs a raw body
// containing & < >, the gateway must accept the signature. This is the direct reproduction path of the production 401.
func TestVerifyRequest_BodyWithSpecialChars(t *testing.T) {
	origToken := EnvConfig.Basic.Token // genSignParamsMD5 reads the package-level variable EnvConfig
	EnvConfig.Basic.Token = testToken
	t.Cleanup(func() { EnvConfig.Basic.Token = origToken })

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate the key: %v", err)
	}

	bodies := map[string]string{
		"no special characters": `{"nickname":"pump dump"}`,
		"with &":                `{"nickname":"pump & dump"}`,
		"with < >":              `{"nickname":"a<b>c"}`,
		"with = + %":            `{"nickname":"a=b+c%d"}`,
	}

	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			req := newSignedRequest(t, priv, body, body)

			ok, err := VerifyRequest(apicontext.NewApiContext(req), req)
			if err != nil {
				t.Fatalf("VerifyRequest returned an error: %v", err)
			}
			if !ok {
				t.Errorf("signature verification failed (expected to pass)\nbody: %s", body)
			}
		})
	}
}

// TestVerifyRequest_TamperedBodyRejected makes sure the fix did not weaken signature verification:
// a request must be rejected when the body sent differs from the signed content.
func TestVerifyRequest_TamperedBodyRejected(t *testing.T) {
	origToken := EnvConfig.Basic.Token
	EnvConfig.Basic.Token = testToken
	t.Cleanup(func() { EnvConfig.Basic.Token = origToken })

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate the key: %v", err)
	}

	req := newSignedRequest(t, priv,
		`{"nickname":"pump & dump"}`,   // signed content
		`{"nickname":"attacker & co"}`, // body actually sent (tampered)
	)

	ok, err := VerifyRequest(apicontext.NewApiContext(req), req)
	if err != nil {
		t.Fatalf("VerifyRequest returned an error: %v", err)
	}
	if ok {
		t.Error("a tampered body passed signature verification")
	}
}

// clientUserAgents covers client versions that once changed how the signature was checked (old Android clients,
// a missing or unparsable version). The gateway must build the signing string the same way for all of them.
var clientUserAgents = map[string]string{
	"old Android version":                "Version/1.0.0 Build/1 OS/android OSVersion/14 Device/Pixel",
	"Android without a version":          "okhttp/4.12.0 android",
	"Android with an unparsable version": "Version/not-a-version Build/1 OS/android OSVersion/14 Device/Pixel",
	"version 0.0.0":                      "Version/0.0.0 Build/1 OS/ios OSVersion/17.0 Device/iPhone",
	"no User-Agent":                      "",
	"current client":                     testUA,
}

// newClientRequest builds a request with the given User-Agent and Content-Type, signed over signedBody, that
// sends sentBody.
func newClientRequest(t *testing.T, priv *btcec.PrivateKey, ua, contentType, signedBody, sentBody string) *http.Request {
	t.Helper()
	req := newSignedRequest(t, priv, signedBody, sentBody)
	req.Header.Set("Content-Type", contentType)
	if ua == "" {
		req.Header.Del("User-Agent")
	} else {
		req.Header.Set("User-Agent", ua)
	}
	return req
}

// TestVerifyRequest_BodyCoveredForEveryClientVersion: whatever the User-Agent says, a correct signature over the
// body passes, and a signature over {} (the old-client form) or over another body does not.
func TestVerifyRequest_BodyCoveredForEveryClientVersion(t *testing.T) {
	origToken := EnvConfig.Basic.Token
	EnvConfig.Basic.Token = testToken
	t.Cleanup(func() { EnvConfig.Basic.Token = origToken })

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate the key: %v", err)
	}

	type bodyCase struct {
		contentType, body, other string
	}
	bodies := map[string]bodyCase{
		"JSON":       {"application/json", `{"nickname":"pump & dump"}`, `{"nickname":"attacker"}`},
		"plain text": {"text/plain", "hello", "attacker"},
	}

	for uaName, ua := range clientUserAgents {
		for bodyName, b := range bodies {
			t.Run(uaName+"/"+bodyName, func(t *testing.T) {
				verify := func(signed, sent string) bool {
					req := newClientRequest(t, priv, ua, b.contentType, signed, sent)
					ok, err := VerifyRequest(apicontext.NewApiContext(req), req)
					if err != nil {
						t.Fatalf("VerifyRequest returned an error: %v", err)
					}
					return ok
				}
				if !verify(b.body, b.body) {
					t.Error("a correctly signed request was rejected")
				}
				if verify("{}", b.body) {
					t.Error("a signature over {} was accepted for a request with a body")
				}
				if verify(b.body, b.other) {
					t.Error("a request whose body differs from the signed one was accepted")
				}
			})
		}
	}
}
