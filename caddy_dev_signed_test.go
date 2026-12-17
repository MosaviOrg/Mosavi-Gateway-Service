package main

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
)

// signedHeaders signs a request the way the app does (fresh auxiliary randomness for every signature).
func signedHeaders(t *testing.T, priv *btcec.PrivateKey, token, method, path, data string) http.Header {
	t.Helper()
	pubkey := hex.EncodeToString(schnorr.SerializePubKey(priv.PubKey()))
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sum := md5.Sum([]byte("Data=" + data + "&Method=" + method + "&Path=" + path + "&Pubkey=" + pubkey +
		"&Timestamp=" + ts + "&Token=" + token))
	digest := sha256.Sum256([]byte(hex.EncodeToString(sum[:])))
	var aux [32]byte
	if _, err := rand.Read(aux[:]); err != nil {
		t.Fatal(err)
	}
	sig, err := schnorr.Sign(priv, digest[:], schnorr.CustomNonce(aux))
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	h.Set("Pubkey", pubkey)
	h.Set("Timestamp", ts)
	h.Set("Sign", hex.EncodeToString(sig.Serialize()))
	h.Set("User-Agent", "Version/9.9.9 Build/1 OS/ios OSVersion/17.0 Device/iPhone")
	return h
}

// TestCaddyDev_SignedFlows runs caddy-dev.json with its signature checks against a test upstream and signs requests
// the way the app does: a JSON POST reaches the upstream with its body and cannot be sent again, a WebSocket
// handshake works once and its replay is refused, and a signed GET can be repeated (media range requests).
func TestCaddyDev_SignedFlows(t *testing.T) {
	useTestEnvFile(t)
	var mu sync.Mutex
	var lastBody string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			conn, _, _, err := ws.UpgradeHTTP(r, w)
			if err != nil {
				return
			}
			defer conn.Close()
			msg, op, err := wsutil.ReadClientData(conn)
			if err == nil {
				_ = wsutil.WriteServerMessage(conn, op, msg)
			}
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		lastBody = string(b)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(up.Close)
	addr := runCaddyDevVerify(t, strings.TrimPrefix(up.URL, "http://"), nil, true)
	token := internal.EnvConfig.Basic.Token // loaded from the test env.toml when Caddy provisioned the handler
	client := &http.Client{}
	t.Cleanup(client.CloseIdleConnections)
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	send := func(method, path, contentType, body string, h http.Header) int {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, "http://"+addr+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = h.Clone()
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	// JSON POST: forwarded with its body, once.
	const body = `{"about":"a & b","name":"tester"}`
	h := signedHeaders(t, priv, token, http.MethodPost, "/api/v1/me/profile", body)
	if code := send(http.MethodPost, "/api/v1/me/profile", "application/json", body, h); code != http.StatusOK {
		t.Fatalf("signed POST: HTTP %d", code)
	}
	mu.Lock()
	got := lastBody
	mu.Unlock()
	if got != body {
		t.Errorf("upstream body %q, want %q", got, body)
	}
	if code := send(http.MethodPost, "/api/v1/me/profile", "application/json", body, h); code != http.StatusUnauthorized {
		t.Errorf("replayed POST: HTTP %d, want 401", code)
	}
	// The same headers with a form body: the signature does not cover it.
	h2 := signedHeaders(t, priv, token, http.MethodPost, "/api/v1/me/profile", "{}")
	if code := send(http.MethodPost, "/api/v1/me/profile", "application/x-www-form-urlencoded", "name=x", h2); code != http.StatusUnauthorized {
		t.Errorf("form body not covered by the signature: HTTP %d, want 401", code)
	}

	// WebSocket: the handshake works once.
	wh := signedHeaders(t, priv, token, http.MethodGet, "/ws", "{}")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, _, _, err := ws.Dialer{Header: ws.HandshakeHeaderHTTP(wh)}.Dial(ctx, "ws://"+addr+"/ws")
	if err != nil {
		t.Fatalf("signed WebSocket handshake: %v", err)
	}
	if err := wsutil.WriteClientText(conn, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	if msg, err := wsutil.ReadServerText(conn); err != nil || string(msg) != "ping" {
		t.Fatalf("WebSocket echo %q, %v", msg, err)
	}
	conn.Close()
	if c2, _, _, err := (ws.Dialer{Header: ws.HandshakeHeaderHTTP(wh)}).Dial(ctx, "ws://"+addr+"/ws"); err == nil {
		c2.Close()
		t.Error("a replayed WebSocket handshake was accepted")
	}

	// A signed GET can be sent again with the same headers.
	gh := signedHeaders(t, priv, token, http.MethodGet, "/api/v2/download/f1", "{}")
	gh.Set("Range", "bytes=0-1")
	for i := 0; i < 2; i++ {
		if code := send(http.MethodGet, "/api/v2/download/f1", "", "", gh); code != http.StatusOK {
			t.Fatalf("signed GET %d: HTTP %d", i+1, code)
		}
	}
}
