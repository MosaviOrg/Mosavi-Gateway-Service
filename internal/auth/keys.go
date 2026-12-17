package auth

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"

	"github.com/MosaviOrg/Mosavi-Gateway-Service/internal/pkg/log"
	"golang.org/x/sync/singleflight"
)

// forceRefreshMinInterval is the minimum interval between immediate reloads triggered by an unknown kid (process-wide).
const forceRefreshMinInterval = 10 * time.Second

var (
	errUnknownKid = errors.New("unknown kid")
	errRevokedKid = errors.New("revoked kid")
	errNoKeys     = errors.New("no usable signing key")
	// errKeysUnavailable: never loaded successfully (auth database not connected, etc.): return 7502 as a DB failure instead of "invalid signature", which would make the client log in again
	errKeysUnavailable = errors.New("signing keys not loaded")
)

// keyStore is the cache of JWT verification public keys: pending / active / retired keys can verify, for revoked keys only the kid is recorded.
type keyStore struct {
	load func(ctx context.Context) ([]keyRow, error)

	mu        sync.RWMutex
	pubs      map[string]*ecdsa.PublicKey
	revoked   map[string]struct{}
	loaded    bool
	lastForce time.Time
	sf        singleflight.Group

	// skipped holds the kids already reported as unusable, so that each is logged once and not on every refresh.
	skippedMu sync.Mutex
	skipped   map[string]bool
}

// warnSkipped logs an unusable key row once (the auth service wrote a key the gateway cannot read; the other keys
// are still used).
func (k *keyStore) warnSkipped(kid string, err error) {
	k.skippedMu.Lock()
	if k.skipped == nil {
		k.skipped = map[string]bool{}
	}
	seen := k.skipped[kid]
	k.skipped[kid] = true
	k.skippedMu.Unlock()
	if !seen {
		log.Warnf("[AUTH][KEYS] skip kid=%s: %v", kid, err)
	}
}

func newKeyStore(load func(ctx context.Context) ([]keyRow, error)) *keyStore {
	return &keyStore{load: load, pubs: map[string]*ecdsa.PublicKey{}, revoked: map[string]struct{}{}}
}

// refresh reloads everything. When loading fails or there is no usable public key, the existing cache is kept.
func (k *keyStore) refresh(ctx context.Context) error {
	rows, err := k.load(ctx)
	if err != nil {
		return err
	}
	pubs := make(map[string]*ecdsa.PublicKey, len(rows))
	revoked := map[string]struct{}{}
	for _, row := range rows {
		switch row.Status {
		case "revoked":
			revoked[row.Kid] = struct{}{}
		case "pending", "active", "retired":
			pub, err := parseJWK(row.PublicJwk)
			if err != nil {
				k.warnSkipped(row.Kid, err)
				continue
			}
			pubs[row.Kid] = pub
		}
	}
	if len(pubs) == 0 {
		return errNoKeys
	}
	k.mu.Lock()
	k.pubs = pubs
	k.revoked = revoked
	k.loaded = true
	k.mu.Unlock()
	return nil
}

// publicKey returns the verification public key of kid. A revoked key returns errRevokedKid; when it is not in the cache, one immediate reload is done (rate-limited, concurrent calls merged),
// and errUnknownKid is returned if it is still missing; errKeysUnavailable is returned when keys were never loaded.
func (k *keyStore) publicKey(kid string) (*ecdsa.PublicKey, error) {
	if pub, err := k.lookup(kid); !errors.Is(err, errUnknownKid) && !errors.Is(err, errKeysUnavailable) {
		return pub, err
	}
	_, _, _ = k.sf.Do("force", func() (any, error) {
		k.mu.Lock()
		if now().Sub(k.lastForce) < forceRefreshMinInterval {
			k.mu.Unlock()
			return nil, nil
		}
		k.lastForce = now()
		k.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
		defer cancel()
		if err := k.refresh(ctx); err != nil {
			log.Errorf("[AUTH][KEYS] refresh for unknown kid failed: %s", log.SafeErr(err))
		}
		return nil, nil
	})
	return k.lookup(kid)
}

func (k *keyStore) lookup(kid string) (*ecdsa.PublicKey, error) {
	k.mu.RLock()
	defer k.mu.RUnlock()
	if pub := k.pubs[kid]; pub != nil {
		return pub, nil
	}
	if _, ok := k.revoked[kid]; ok {
		return nil, errRevokedKid
	}
	if !k.loaded {
		return nil, errKeysUnavailable
	}
	return nil, errUnknownKid
}

// parseJWK parses the public_jwk written by the auth service ({kty:EC, crv:P-256, alg:ES256, use:sig, kid, x, y}).
func parseJWK(raw string) (*ecdsa.PublicKey, error) {
	var jwk struct {
		Kty string `json:"kty"`
		Crv string `json:"crv"`
		X   string `json:"x"`
		Y   string `json:"y"`
	}
	if err := json.Unmarshal([]byte(raw), &jwk); err != nil {
		return nil, fmt.Errorf("invalid jwk json: %w", err)
	}
	if jwk.Kty != "EC" || jwk.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported jwk kty=%q crv=%q", jwk.Kty, jwk.Crv)
	}
	x, err := base64.RawURLEncoding.DecodeString(jwk.X)
	if err != nil || len(x) != 32 {
		return nil, errors.New("invalid jwk x")
	}
	y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
	if err != nil || len(y) != 32 {
		return nil, errors.New("invalid jwk y")
	}
	// Use crypto/ecdh to check that the point is on the curve
	if _, err := ecdh.P256().NewPublicKey(append(append([]byte{0x04}, x...), y...)); err != nil {
		return nil, fmt.Errorf("invalid jwk point: %w", err)
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}, nil
}
