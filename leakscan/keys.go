package leakscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// KeysURL is where GitHub publishes the public keys that sign its
// secret-scanning alerts. It's a constant, not an option, so a
// configuration mistake or an attacker can't point the handler at another
// host.
const KeysURL = "https://api.github.com/meta/public_keys/secret_scanning"

// Limits on the key document, so a broken or hostile response can't use
// much memory.
const (
	maxKeysBody  = 64 << 10
	maxKeys      = 100
	maxKeyIDLen  = 128
	fetchTimeout = 10 * time.Second
)

// PublicKey is one of the provider's signing keys.
type PublicKey struct {
	// ID is the key identifier that requests name in the
	// Github-Public-Key-Identifier header.
	ID string
	// Key is an ECDSA public key on the P-256 curve.
	Key *ecdsa.PublicKey
}

// KeySource returns the provider's current signing keys. The handler
// caches them; see [Limits].
type KeySource func(ctx context.Context) ([]PublicKey, error)

// GitHubKeys returns a [KeySource] that fetches GitHub's keys from
// [KeysURL] with client. A nil client means a client with a 10-second
// timeout. The source never follows redirects, so it only ever reads
// KeysURL. Pass a client with a custom transport to test it.
func GitHubKeys(client *http.Client) KeySource {
	var c http.Client
	if client != nil {
		c = *client
	} else {
		c.Timeout = fetchTimeout
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return func(ctx context.Context) ([]PublicKey, error) { return fetchKeys(ctx, &c) }
}

// keysDocument is the body that KeysURL returns.
type keysDocument struct {
	PublicKeys []struct {
		KeyIdentifier string `json:"key_identifier"`
		Key           string `json:"key"`
	} `json:"public_keys"`
}

func fetchKeys(ctx context.Context, c *http.Client) ([]PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, KeysURL, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("leakscan: building key request: %w", err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("leakscan: fetching keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("leakscan: fetching keys: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeysBody+1))
	if err != nil {
		return nil, fmt.Errorf("leakscan: reading keys: %w", err)
	}
	if len(body) > maxKeysBody {
		return nil, fmt.Errorf("leakscan: key document exceeds %d bytes", maxKeysBody)
	}
	return parseKeys(body)
}

// parseKeys reads a key document. Every key must be a valid P-256 key
// with an identifier, or the whole document is rejected.
func parseKeys(body []byte) ([]PublicKey, error) {
	var doc keysDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("leakscan: decoding keys: %w", err)
	}
	if len(doc.PublicKeys) == 0 || len(doc.PublicKeys) > maxKeys {
		return nil, fmt.Errorf("leakscan: key document has %d keys, want 1 to %d", len(doc.PublicKeys), maxKeys)
	}
	out := make([]PublicKey, 0, len(doc.PublicKeys))
	for _, k := range doc.PublicKeys {
		if k.KeyIdentifier == "" || len(k.KeyIdentifier) > maxKeyIDLen {
			return nil, errors.New("leakscan: key identifier is empty or too long")
		}
		pub, err := parseKey(k.Key)
		if err != nil {
			return nil, fmt.Errorf("leakscan: key %q: %w", k.KeyIdentifier, err)
		}
		out = append(out, PublicKey{ID: k.KeyIdentifier, Key: pub})
	}
	return out, nil
}

// parseKey decodes a PEM "PUBLIC KEY" block holding an ECDSA P-256 key.
func parseKey(s string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(s))
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("not a PEM public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := key.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("not an ECDSA P-256 key")
	}
	return pub, nil
}

// Errors from keyCache.key.
var (
	// errUnknownKey means no current key has the requested identifier.
	errUnknownKey = errors.New("leakscan: unknown key identifier")
	// errKeysUnavailable means a recent fetch failed.
	errKeysUnavailable = errors.New("leakscan: keys unavailable; waiting to fetch again")
)

// keyFetchTimeout bounds one fetch of the provider's keys.
const keyFetchTimeout = 10 * time.Second

// keyCache holds the provider's keys for ttl. A request that names an
// unknown key triggers a fetch, at most once per refetch, so requests
// with made-up identifiers can't turn into a flood of fetches.
type keyCache struct {
	src          KeySource
	ttl, refetch time.Duration
	now          func() time.Time

	fetchMu sync.Mutex // one fetch at a time

	mu      sync.Mutex
	keys    map[string]*ecdsa.PublicKey
	fetched time.Time // when keys were fetched
	tried   time.Time // when the last fetch started, recorded once it ends
}

// key returns the key with the given identifier. It returns errUnknownKey
// when no key has it, or an error when the keys couldn't be fetched.
func (c *keyCache) key(ctx context.Context, id string) (*ecdsa.PublicKey, error) {
	if k, ok := c.cached(id); ok {
		return k, nil
	}
	c.fetchMu.Lock()
	defer c.fetchMu.Unlock()
	// Another request may have fetched while this one waited.
	if k, ok := c.cached(id); ok {
		return k, nil
	}
	now := c.now()
	c.mu.Lock()
	fresh := c.keys != nil && now.Sub(c.fetched) < c.ttl
	recent := !c.tried.IsZero() && now.Sub(c.tried) < c.refetch
	c.mu.Unlock()
	switch {
	case recent && fresh:
		return nil, errUnknownKey
	case recent:
		// The last fetch failed, or the keys expired since: wait for the
		// refetch interval instead of fetching on every request.
		return nil, errKeysUnavailable
	}
	// The fetch ignores the request's cancellation and has its own
	// timeout. Otherwise a client that sent an alert and hung up would
	// turn the fetch into a failure, and every genuine alert would be
	// refused until the refetch interval passed.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), keyFetchTimeout)
	defer cancel()
	keys, err := c.src(fctx)
	c.mu.Lock()
	c.tried = now
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	m := make(map[string]*ecdsa.PublicKey, len(keys))
	for _, k := range keys {
		if k.ID != "" && k.Key != nil {
			m[k.ID] = k.Key
		}
	}
	c.mu.Lock()
	c.keys, c.fetched = m, now
	c.mu.Unlock()
	if k, ok := m[id]; ok {
		return k, nil
	}
	return nil, errUnknownKey
}

// cached returns the key with the given identifier if the keys are fresh.
func (c *keyCache) cached(id string) (*ecdsa.PublicKey, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keys == nil || c.now().Sub(c.fetched) >= c.ttl {
		return nil, false
	}
	k, ok := c.keys[id]
	return k, ok
}
