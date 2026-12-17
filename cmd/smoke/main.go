// Command smoke is a minimal reference client for a self-hosted Mosavi backend.
//
// It does what a real client does, against the gateway only:
//
//	smoke env  -token T -domain HOST[:PORT] [-key HEX64 -iv HEX32]   print the client environment file served at /env
//	smoke run  -gateway http://127.0.0.1:8088 -token T               run the end-to-end checks with fresh random accounts
//	smoke keypair                                                    print a new random key pair: "<private hex> <public hex>"
//	smoke pubkey PRIVATE_HEX                                         print the public key (hex) of a private key
//
// `run` exercises: request signing (accepted and rejected), profile creation (Mosavi-Api-Service), the WebSocket path
// (gateway -> ws-gateway -> relay: publish an event and read it back), the online path (a new WebSocket makes
// Mosavi-Switchboard-Service announce the user, and Group-Service's online re-send arrives), channel create / join / list
// (Channel-Service, and Mosavi-Api-Service as the proxy for "my channels"), a push from Channel-Service that must
// arrive on the channel owner's WebSocket (delivered by ws-gateway), a group sync call (Group-Service),
// two read calls to Mosavi-Moments-Service and, with -calls, one to Mosavi-Call-Service.
// Every check prints PASS or FAIL; the exit status is non-zero when a check fails.
//
// The request signature is documented in the README ("Request signature"); sign() below is a complete implementation.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"github.com/nbd-wtf/go-nostr"
)

const userAgent = "smoke Version/2.0.0 Language/en"

type client struct {
	gateway string // e.g. http://127.0.0.1:8088
	token   string // [basic] Token of the gateway
	sk, pk  string // hex secp256k1 key pair of the simulated user
	device  string // Device-Id header: a UUID, like the apps send (Switchboard and the call service require one)
}

func newClient(gateway, token string) *client {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	return &client{gateway: strings.TrimRight(gateway, "/"), token: token, sk: sk, pk: pk, device: newDeviceID()}
}

// canonical returns the body exactly as the gateway re-serialises it before verifying the signature:
// a JSON object with sorted keys, no HTML escaping, no trailing newline. An empty body is signed as "{}".
func canonical(body any) (string, error) {
	if body == nil {
		return "{}", nil
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", err
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return "", err
	}
	return strings.TrimRight(buf.String(), "\n"), nil
}

// sign builds the Sign header: BIP-340 Schnorr over SHA-256 of the hex MD5 of
// "Data=<body>&Method=<METHOD>&Path=<path?query>&Pubkey=<hex>&Timestamp=<unix seconds>&Token=<token>".
// It signs with fresh auxiliary randomness, so every request gets its own signature: the gateway accepts a signature
// of a state-changing request or a WebSocket handshake only once.
func (c *client) sign(method, pathAndQuery, data, ts string) (string, error) {
	s := "Data=" + data + "&Method=" + strings.ToUpper(method) + "&Path=" + pathAndQuery +
		"&Pubkey=" + c.pk + "&Timestamp=" + ts + "&Token=" + c.token
	sum := md5.Sum([]byte(s))
	digest := sha256.Sum256([]byte(hex.EncodeToString(sum[:])))
	skBytes, err := hex.DecodeString(c.sk)
	if err != nil {
		return "", err
	}
	priv, _ := btcec.PrivKeyFromBytes(skBytes)
	var aux [32]byte
	copy(aux[:], randBytes(len(aux)))
	sig, err := schnorr.Sign(priv, digest[:], schnorr.CustomNonce(aux))
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sig.Serialize()), nil
}

func (c *client) headers(method, pathAndQuery, data string) (http.Header, error) {
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig, err := c.sign(method, pathAndQuery, data, ts)
	if err != nil {
		return nil, err
	}
	h := http.Header{}
	h.Set("Pubkey", c.pk)
	h.Set("Timestamp", ts)
	h.Set("Sign", sig)
	h.Set("User-Agent", userAgent)
	h.Set("Device-Id", c.device)
	return h, nil
}

type reply struct {
	Status int
	Code   float64
	Msg    string
	Data   json.RawMessage
	Raw    string
}

// call sends a signed request through the gateway. tamper breaks the signature on purpose.
func (c *client) call(method, pathAndQuery string, body any, signed, tamper bool) (*reply, error) {
	data, err := canonical(body)
	if err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		rd = strings.NewReader(data)
	}
	req, err := http.NewRequest(method, c.gateway+pathAndQuery, rd)
	if err != nil {
		return nil, err
	}
	if signed {
		h, err := c.headers(method, pathAndQuery, data)
		if err != nil {
			return nil, err
		}
		if tamper {
			h.Set("Timestamp", strconv.FormatInt(time.Now().Unix()-1, 10))
		}
		req.Header = h
	} else {
		req.Header.Set("User-Agent", userAgent)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	r := &reply{Status: resp.StatusCode, Raw: string(raw), Code: -1}
	var env struct {
		Code *float64        `json:"code"`
		Msg  string          `json:"msg"`
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(raw, &env) == nil && env.Code != nil {
		r.Code, r.Msg, r.Data = *env.Code, env.Msg, env.Data
	}
	return r, nil
}

var failed int

func check(name string, ok bool, detail string) {
	state := "PASS"
	if !ok {
		state = "FAIL"
		failed++
	}
	if len(detail) > 200 {
		detail = detail[:200] + "..."
	}
	fmt.Printf("%s  %-46s %s\n", state, name, detail)
}

func brief(r *reply, err error) string {
	if err != nil {
		return "error: " + err.Error()
	}
	return fmt.Sprintf("http=%d code=%v msg=%q %s", r.Status, r.Code, r.Msg, strings.TrimSpace(string(r.Data)))
}

func okCode(r *reply, err error) bool { return err == nil && r.Status == 200 && r.Code == 0 }

// wsConnect opens the client WebSocket through the gateway with a signed handshake.
func (c *client) wsConnect(ctx context.Context) (*nostr.Relay, error) {
	u, err := url.Parse(c.gateway)
	if err != nil {
		return nil, err
	}
	scheme := "ws"
	if u.Scheme == "https" {
		scheme = "wss"
	}
	h, err := c.headers("GET", "/ws", "{}")
	if err != nil {
		return nil, err
	}
	relay := nostr.NewRelay(ctx, scheme+"://"+u.Host+"/ws")
	relay.RequestHeader = h
	return relay, relay.Connect(ctx)
}

// pushListen opens one more client WebSocket for the account and returns the categories of the business pushes
// (JSON object frames, as opposed to the Nostr array frames) that arrive on it, in order.
func (c *client) pushListen(ctx context.Context) (<-chan string, func(), error) {
	u, err := url.Parse(c.gateway)
	if err != nil {
		return nil, nil, err
	}
	scheme := "ws"
	if u.Scheme == "https" {
		scheme = "wss"
	}
	h, err := c.headers("GET", "/ws", "{}")
	if err != nil {
		return nil, nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, br, _, err := ws.Dialer{Header: ws.HandshakeHeaderHTTP(h)}.Dial(dctx, scheme+"://"+u.Host+"/ws")
	if err != nil {
		return nil, nil, err
	}
	var rd io.Reader = conn
	if br != nil {
		rd = br // frames the server sent right after the handshake
	}
	rw := struct {
		io.Reader
		io.Writer
	}{rd, conn}
	out := make(chan string, 32)
	go func() {
		for {
			msg, _, err := wsutil.ReadServerData(rw)
			if err != nil {
				return
			}
			if len(msg) == 0 || msg[0] != '{' {
				continue
			}
			var frame struct {
				Category string `json:"category"`
			}
			_ = json.Unmarshal(msg, &frame)
			select {
			case out <- frame.Category:
			default:
			}
		}
	}()
	return out, func() { conn.Close() }, nil
}

// waitCategory waits until a push of the given category arrives on ch; it returns the categories seen meanwhile.
func waitCategory(ch <-chan string, want string, timeout time.Duration) (bool, []string) {
	var seen []string
	deadline := time.After(timeout)
	for {
		select {
		case c := <-ch:
			seen = append(seen, c)
			if c == want {
				return true, seen
			}
		case <-deadline:
			return false, seen
		}
	}
}

func run(gateway, token string, calls bool) {
	alice, bob := newClient(gateway, token), newClient(gateway, token)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. gateway itself
	r, err := alice.call("GET", "/v1/timestamp", nil, false, false)
	check("gateway /v1/timestamp", err == nil && r.Status == 200, brief(r, err))
	r, err = alice.call("GET", "/api/v1/health", nil, false, false)
	check("unsigned request is rejected", err == nil && r.Code == 401, brief(r, err))
	r, err = alice.call("GET", "/api/v1/health", nil, true, true)
	check("request with a wrong signature is rejected", err == nil && r.Code != 0 && r.Code != -1, brief(r, err))
	r, err = alice.call("GET", "/api/v1/health", nil, true, false)
	check("signed request reaches Mosavi-Api-Service", okCode(r, err), brief(r, err))

	// 2. profile (Mosavi-Api-Service stores it and publishes the kind-0 event to the relay)
	for name, c := range map[string]*client{"alice": alice, "bob": bob} {
		content, _ := json.Marshal(map[string]string{"name": "smoke-" + name})
		ev := nostr.Event{PubKey: c.pk, CreatedAt: nostr.Now(), Kind: 0, Tags: nostr.Tags{}, Content: string(content)}
		if err := ev.Sign(c.sk); err != nil {
			check("sign profile event", false, err.Error())
			continue
		}
		r, err = c.call("POST", "/api/v1/me/profile", map[string]any{"metadata": ev}, true, false)
		check("create profile ("+name+")", okCode(r, err), brief(r, err))
	}

	// 3. WebSocket: gateway -> ws-gateway -> relay
	relay, err := alice.wsConnect(ctx)
	check("WebSocket connect through the gateway", err == nil, fmt.Sprint(err))
	if err == nil {
		defer relay.Close()
		note := nostr.Event{PubKey: alice.pk, CreatedAt: nostr.Now(), Kind: 1, Tags: nostr.Tags{}, Content: "hello from smoke"}
		_ = note.Sign(alice.sk)
		err = relay.Publish(ctx, note)
		check("publish an event", err == nil, fmt.Sprint(err))
		qctx, qcancel := context.WithTimeout(ctx, 10*time.Second)
		// The relay treats a filter that has only "ids" and no limit as empty, so ask by kind and author.
		got, err := relay.QuerySync(qctx, nostr.Filter{Kinds: []int{1}, Authors: []string{alice.pk}})
		qcancel()
		check("read the event back", err == nil && len(got) == 1 && got[0].ID == note.ID, fmt.Sprintf("events=%d err=%v", len(got), err))
		pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
		prof, err := relay.QuerySync(pctx, nostr.Filter{Kinds: []int{0}, Authors: []string{alice.pk}})
		pcancel()
		check("profile event is on the relay", err == nil && len(prof) >= 1, fmt.Sprintf("events=%d err=%v", len(prof), err))
		// A new WebSocket makes Switchboard announce the user as online; the group service answers with its
		// online re-send (pending group ownership transfers and the group notices snapshot). The connection comes from
		// a second device of the same user: Switchboard passes on only the first online event of a device within 3 s,
		// and this device's first connection was opened a moment ago.
		other := *alice
		other.device = newDeviceID()
		if online, closeOnline, oerr := other.pushListen(ctx); oerr != nil {
			check("online re-send arrives on a new WebSocket (Switchboard)", false, oerr.Error())
		} else {
			ok, seen := waitCategory(online, "group-chat", 15*time.Second)
			closeOnline()
			check("online re-send arrives on a new WebSocket (Switchboard)", ok, fmt.Sprintf("categories=%v", seen))
		}
	}

	// 4. channels (Channel-Service; "my channels" goes through Mosavi-Api-Service)
	r, err = alice.call("POST", "/v1/channels", map[string]any{"metadata": map[string]any{"name": "smoke channel"}}, true, false)
	var created struct {
		Metadata struct {
			ChannelID string `json:"channelId"`
		} `json:"metadata"`
	}
	if okCode(r, err) {
		_ = json.Unmarshal(r.Data, &created)
	}
	check("create a channel", okCode(r, err) && created.Metadata.ChannelID != "", brief(r, err))
	if id := created.Metadata.ChannelID; id != "" {
		// The owner keeps a WebSocket open: Channel-Service pushes "member joined" to the channel's online members,
		// and ws-gateway delivers it (GW_PUSH_REDIS_URL).
		pushes, closePushes, perr := alice.pushListen(ctx)
		if perr == nil {
			defer closePushes()
			time.Sleep(2 * time.Second) // let ws-gateway register the connection
		}
		r, err = bob.call("POST", "/v1/channels/"+id+"/join", map[string]any{"isHidden": false}, true, false)
		check("second account joins the channel", okCode(r, err), brief(r, err))
		if perr != nil {
			check("a push reaches the channel owner over the WebSocket", false, perr.Error())
		} else {
			ok, seen := waitCategory(pushes, "channel-chat", 15*time.Second)
			check("a push reaches the channel owner over the WebSocket", ok, fmt.Sprintf("categories=%v", seen))
		}
		r, err = bob.call("GET", "/api/v1/me/channels", nil, true, false)
		check("my channels lists the channel", okCode(r, err) && strings.Contains(string(r.Data), id), brief(r, err))
		// Channel-Service announces "created" / "joined" as kind 4001 events on the relay; a member reads them over the WebSocket.
		if brelay, err := bob.wsConnect(ctx); err != nil {
			check("channel events reach the relay", false, err.Error())
		} else {
			cctx, ccancel := context.WithTimeout(ctx, 10*time.Second)
			evs, err := brelay.QuerySync(cctx, nostr.Filter{Kinds: []int{4001}, Tags: nostr.TagMap{"p": []string{id}}})
			ccancel()
			brelay.Close()
			check("channel events reach the relay", err == nil && len(evs) >= 1, fmt.Sprintf("events=%d err=%v", len(evs), err))
		}
	}

	// 5. groups (Group-Service)
	r, err = alice.call("POST", "/v1/groups/genkey/list?requestId="+hex.EncodeToString(randBytes(8)), map[string]any{}, true, false)
	check("group key sync", okCode(r, err), brief(r, err))

	// 6. moments (Mosavi-Moments-Service)
	r, err = alice.call("GET", "/v1/moments/privacy/settings?targetPubkey="+alice.pk, nil, true, false)
	check("moments privacy settings", okCode(r, err), brief(r, err))
	r, err = alice.call("GET", "/v1/moments/square/feed?limit=5", nil, true, false)
	check("moments square feed", okCode(r, err), brief(r, err))

	// 7. calls (Mosavi-Call-Service; only with -calls, because the service needs a Stream application to start)
	if calls {
		r, err = alice.call("GET", "/chat-callsvc-stream/health", nil, false, false)
		check("call service health through the gateway", err == nil && r.Status == 200, brief(r, err))
		r, err = alice.call("GET", "/chat-callsvc-stream/api/v1/calls/active", nil, true, false)
		check("active calls", okCode(r, err), brief(r, err))
	}

	if failed > 0 {
		fmt.Printf("\n%d check(s) failed\n", failed)
		os.Exit(1)
	}
	fmt.Println("\nall checks passed")
}

// newDeviceID returns a random version 4 UUID.
func newDeviceID() string {
	b := randBytes(16)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// envFile prints the file the gateway serves at /env: {"messages":[{"text":"{\"hex\":\"<base64>\"}"}]}, where the
// base64 payload is AES-256-CBC (PKCS#7) of the client settings JSON. Key and IV are the ones compiled into the client.
func envFile(token, domain, keyHex, ivHex string) error {
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != 32 {
		return fmt.Errorf("-key must be 64 hex characters")
	}
	iv, err := hex.DecodeString(ivHex)
	if err != nil || len(iv) != 16 {
		return fmt.Errorf("-iv must be 32 hex characters")
	}
	plain, _ := json.Marshal(map[string]any{
		"ENV":         "dev",
		"VERSION":     1,
		"BASE_DOMAIN": domain,
		"API_KEY":     token,
	})
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	plain = append(plain, bytes.Repeat([]byte{byte(pad)}, pad)...)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, plain)
	text, _ := json.Marshal(map[string]string{"hex": base64.StdEncoding.EncodeToString(out)})
	file, _ := json.Marshal(map[string]any{"messages": []map[string]string{{"text": string(text)}}})
	fmt.Println(string(file))
	return nil
}

// publicKeyOf returns the public key (hex) of a private key given as 64 hex characters.
func publicKeyOf(sk string) (string, error) {
	if b, err := hex.DecodeString(sk); err != nil || len(b) != 32 {
		return "", fmt.Errorf("pubkey: want the private key as 64 hex characters")
	}
	return nostr.GetPublicKey(sk)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: smoke run|env|keypair|pubkey [flags]   (see the package comment)")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	gateway := fs.String("gateway", "http://127.0.0.1:8088", "base URL of the gateway")
	token := fs.String("token", "", "[basic] Token from the gateway env.toml")
	domain := fs.String("domain", "127.0.0.1:8088", "host[:port] clients use to reach the gateway")
	key := fs.String("key", strings.Repeat("00", 32), "AES-256 key of the client build (hex)")
	iv := fs.String("iv", strings.Repeat("00", 16), "AES IV of the client build (hex)")
	calls := fs.Bool("calls", false, "also check Mosavi-Call-Service (it must be running)")
	_ = fs.Parse(os.Args[2:])
	switch os.Args[1] {
	case "run":
		run(*gateway, *token, *calls)
	case "env":
		if err := envFile(*token, *domain, *key, *iv); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	case "keypair":
		sk := nostr.GeneratePrivateKey()
		pk, _ := nostr.GetPublicKey(sk)
		fmt.Println(sk, pk)
	case "pubkey":
		pk, err := publicKeyOf(fs.Arg(0))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Println(pk)
	default:
		fmt.Fprintln(os.Stderr, "unknown command", os.Args[1])
		os.Exit(2)
	}
}
