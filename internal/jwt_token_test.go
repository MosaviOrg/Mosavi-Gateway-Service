package internal

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	apicontext "github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/context"
	"github.com/btcsuite/btcd/btcec/v2"
)

// with a JWT, the Token at the end of the signing string is the raw JWT; the fixed key is not accepted any more.
func TestVerifyRequestWithToken_JWT(t *testing.T) {
	orig := EnvConfig.Basic
	t.Cleanup(func() { EnvConfig.Basic = orig })
	EnvConfig.Basic.Token = testToken

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	const jwtRaw = "header.payload.signature"
	verify := func(path, signToken, verifyToken string) bool {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		pub, sign := signAsClient(t, priv, "GET", path, "{}", ts, signToken)
		req, _ := http.NewRequest("GET", "http://gateway.local"+path, nil)
		req.Header.Set("Pubkey", pub)
		req.Header.Set("Timestamp", ts)
		req.Header.Set("Sign", sign)
		req.Header.Set("User-Agent", testUA)
		ok, err := VerifyRequestWithToken(apicontext.NewApiContext(req), req, verifyToken)
		if err != nil {
			t.Fatalf("VerifyRequestWithToken %s: %v", path, err)
		}
		return ok
	}
	const path = "/api/v1/me/preferences"

	if !verify(path, jwtRaw, jwtRaw) {
		t.Error("a signature with the JWT as the last element should pass")
	}
	if verify(path, testToken, jwtRaw) {
		t.Error("with a JWT, a signature made with the fixed key should not pass")
	}
	if !verify(path, testToken, "") {
		t.Error("with an empty token the signature should be verified with the fixed key")
	}
}
