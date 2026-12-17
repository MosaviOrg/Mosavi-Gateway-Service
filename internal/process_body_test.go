package internal

import (
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// useBodyTestEnv sets the signing token (and the body limit when limit > 0) and restores the config afterwards.
func useBodyTestEnv(t *testing.T, limit int64) {
	t.Helper()
	orig := EnvConfig
	EnvConfig.Basic.Token = testToken
	EnvConfig.Basic.MaxBodyBytes = limit
	t.Cleanup(func() { EnvConfig = orig })
}

func bodyTestKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate the key: %v", err)
	}
	return priv
}

// For a Content-Type other than JSON / plain text (or none) the raw body is part of the signing string and
// is forwarded unchanged; a signature over {} or over another body does not cover a request with this body.
func TestVerifyRequest_BodyCoveredForEveryContentType(t *testing.T) {
	useBodyTestEnv(t, 0)
	priv := bodyTestKey(t)
	const body = "a=1&b=two"
	for _, ct := range []string{"application/x-www-form-urlencoded", "multipart/form-data; boundary=b", "application/octet-stream", ""} {
		t.Run("content type "+ct, func(t *testing.T) {
			verify := func(signed, sent string) (bool, *http.Request) {
				req := newClientRequest(t, priv, testUA, ct, signed, sent)
				if ct == "" {
					req.Header.Del("Content-Type")
				}
				ok, err := VerifyRequest(apicontext.NewApiContext(req), req)
				if err != nil {
					t.Fatalf("VerifyRequest returned an error: %v", err)
				}
				return ok, req
			}
			ok, req := verify(body, body)
			if !ok {
				t.Fatal("a correctly signed request was rejected")
			}
			if got, _ := io.ReadAll(req.Body); string(got) != body {
				t.Errorf("body after verification %q, want %q", got, body)
			}
			if ok, _ := verify("{}", body); ok {
				t.Error("a signature over {} was accepted for a request with a body")
			}
			if ok, _ := verify("x=other", body); ok {
				t.Error("a request whose body differs from the signed one was accepted")
			}
			if ok, _ := verify("{}", ""); !ok {
				t.Error("a request without a body, signed over {}, was rejected")
			}
		})
	}
}

// The body is read at most up to [basic] MaxBodyBytes; a longer one gives ErrBodyTooLarge, whether its length
// is declared (Content-Length), unknown (chunked) or cut by Caddy's request_body handler first.
func TestVerifyRequest_BodyLimit(t *testing.T) {
	const limit = 1024
	useBodyTestEnv(t, limit)
	priv := bodyTestKey(t)
	atLimit := `{"k":"` + strings.Repeat("v", limit-8) + `"}`
	over := `{"k":"` + strings.Repeat("v", limit-7) + `"}`

	for _, ct := range []string{"application/json", "text/plain", "application/octet-stream"} {
		t.Run(ct+" at the limit", func(t *testing.T) {
			req := newClientRequest(t, priv, testUA, ct, atLimit, atLimit)
			if ok, err := VerifyRequest(apicontext.NewApiContext(req), req); err != nil || !ok {
				t.Fatalf("VerifyRequest = %v, %v; want accepted", ok, err)
			}
		})
		for name, prep := range map[string]func(r *http.Request){
			"declared length": func(r *http.Request) {},
			"chunked":         func(r *http.Request) { r.ContentLength = -1 },
			"cut by caddy request_body": func(r *http.Request) {
				r.ContentLength = -1
				r.Body = http.MaxBytesReader(httptest.NewRecorder(), r.Body, limit/2)
			},
		} {
			t.Run(ct+" over the limit, "+name, func(t *testing.T) {
				req := newClientRequest(t, priv, testUA, ct, over, over)
				prep(req)
				ok, err := VerifyRequest(apicontext.NewApiContext(req), req)
				if ok || !errors.Is(err, ErrBodyTooLarge) {
					t.Fatalf("VerifyRequest = %v, %v; want ErrBodyTooLarge", ok, err)
				}
			})
		}
	}
}

// A declared Content-Length over the limit is refused without reading the body.
func TestVerifyRequest_DeclaredLengthOverLimitNotRead(t *testing.T) {
	useBodyTestEnv(t, 1024)
	req := newClientRequest(t, bodyTestKey(t), testUA, "application/json", "{}", "{}")
	req.ContentLength = 1 << 30
	req.Body = failingReader{t}
	if ok, err := VerifyRequest(apicontext.NewApiContext(req), req); ok || !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("VerifyRequest = %v, %v; want ErrBodyTooLarge", ok, err)
	}
}

// The body of a CONNECT request (HTTP/2 WebSocket) is the tunnel stream: it is not read, and the request is signed
// over {} like an HTTP/1.1 WebSocket handshake.
func TestVerifyRequest_ConnectBodyNotRead(t *testing.T) {
	useBodyTestEnv(t, 0)
	priv := bodyTestKey(t)
	req := newClientRequest(t, priv, testUA, "", "{}", "")
	req.Method = http.MethodConnect
	req.Header.Del("Content-Type")
	pub, sign := signAsClient(t, priv, http.MethodConnect, testPath, "{}", req.Header.Get("Timestamp"), testToken)
	req.Header.Set("Pubkey", pub)
	req.Header.Set("Sign", sign)
	req.Body = failingReader{t}
	if ok, err := VerifyRequest(apicontext.NewApiContext(req), req); err != nil || !ok {
		t.Fatalf("VerifyRequest = %v, %v; want accepted", ok, err)
	}
}

// failingReader fails the test when the body is read.
type failingReader struct{ t *testing.T }

func (f failingReader) Read([]byte) (int, error) {
	f.t.Error("the body was read")
	return 0, io.EOF
}

func (f failingReader) Close() error { return nil }

// Only 64 lower-case hex characters are a valid Pubkey.
func TestCheckPubkey_CanonicalOnly(t *testing.T) {
	lower := hex.EncodeToString(schnorr.SerializePubKey(bodyTestKey(t).PubKey()))
	if ok, _ := CheckPubkey(lower, "Pubkey"); !ok {
		t.Fatal("a lower-case 64-character key was rejected")
	}
	for name, pk := range map[string]string{
		"upper case":   strings.ToUpper(lower),
		"mixed case":   upperFirstLetter(lower),
		"33 bytes":     "02" + lower,
		"31 bytes":     lower[2:],
		"16 bytes":     lower[:32],
		"40 bytes":     lower + lower[:16],
		"not hex":      "g" + lower[1:],
		"with a space": " " + lower[1:],
		"empty":        "",
	} {
		if ok, res := CheckPubkey(pk, "Pubkey"); ok || res.Code != http.StatusUnauthorized {
			t.Errorf("%s: accepted=%v code=%d, want rejected with 401", name, ok, res.Code)
		}
	}
}

// upperFirstLetter upper-cases the first hex letter (a-f) of s.
func upperFirstLetter(s string) string {
	if i := strings.IndexAny(s, "abcdef"); i >= 0 {
		return s[:i] + strings.ToUpper(s[i:i+1]) + s[i+1:]
	}
	return s
}
