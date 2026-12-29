package oidc

import (
	"container/list"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc/internal/cache"
	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

const (
	// MaxJWKSKeys is the maximum number of keys accepted in a JWKS.
	MaxJWKSKeys = jose.MaxKeys
	// DefaultJWKSCacheTTL is the refresh interval for a successful JWKS fetch.
	DefaultJWKSCacheTTL = time.Hour
	// DefaultJWKSRefreshCooldown limits fetches triggered by unknown key IDs.
	DefaultJWKSRefreshCooldown = 30 * time.Second
)

// JwkSet is a set of eligible asymmetric verification keys.
type JwkSet struct {
	keys []VerificationKey
}

// ParseJWKS reads a JSON Web Key Set (PHP Provider::getJwks()).
// Unusable entries are skipped individually.
func ParseJWKS(data []byte) (JwkSet, error) {
	keys, err := jose.ParseKeys(data, false)
	return JwkSet{keys: keys}, err
}

// VerificationKeys returns a copy of the parsed verification keys.
func (s JwkSet) VerificationKeys() []VerificationKey { return slices.Clone(s.keys) }

// JwksCache stores the JWKS for one provider and coordinates key rotation.
type JwksCache struct {
	mu       sync.Mutex
	byURI    map[string]*uriEntry
	idle     list.List // Oldest last use first. Active callers never appear here.
	ttl      time.Duration
	cooldown time.Duration
}

// NewJwksCache creates a provider cache. A zero TTL selects the one-hour
// default. Cooldown is the minimum time between rotation attempts.
func NewJwksCache(ttl, cooldown time.Duration) *JwksCache {
	if ttl <= 0 {
		ttl = DefaultJWKSCacheTTL
	}
	return &JwksCache{ttl: ttl, cooldown: cooldown}
}

type uriEntry struct {
	uri          string
	keys         cache.Cache[JwkSet]
	users        int
	idle         *list.Element
	discardAfter time.Time
}

func (c *JwksCache) acquire(uri string) *uriEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for c.idle.Len() > 0 {
		oldest := c.idle.Front().Value.(*uriEntry)
		if now.Before(oldest.discardAfter) {
			break
		}
		c.idle.Remove(oldest.idle)
		delete(c.byURI, oldest.uri)
	}
	if c.byURI == nil {
		c.byURI = make(map[string]*uriEntry)
	}
	entry := c.byURI[uri]
	if entry == nil {
		entry = &uriEntry{uri: uri, keys: cache.Cache[JwkSet]{TTL: c.ttl, Cooldown: c.cooldown}}
		c.byURI[uri] = entry
	} else if entry.idle != nil {
		c.idle.Remove(entry.idle)
		entry.idle = nil
	}
	entry.users++
	return entry
}

func (c *JwksCache) release(entry *uriEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry.users--
	if entry.users == 0 {
		// Neither a successful fetch nor a failed rotation can still have
		// useful state after this much time since the last caller returned.
		entry.discardAfter = time.Now().Add(max(c.ttl, c.cooldown))
		entry.idle = c.idle.PushBack(entry)
	}
}

// keysFor checks a key ID before refreshing. A known key with a bad signature
// never triggers a network request on a fresh cache.
func (c *JwksCache) keysFor(ctx context.Context, kid, endpoint string, transport Transport) ([]VerificationKey, error) {
	if endpoint == "" {
		return nil, failure(ErrJwksFailed, "no verification keys or JWKS URI configured", nil)
	}
	entry := c.acquire(endpoint)
	defer c.release(entry)
	set, err := entry.keys.Get(ctx, func(set JwkSet) bool {
		return kid == "" || jose.HasKeyID(set.keys, kid)
	}, func(ctx context.Context) (JwkSet, error) {
		resp, err := transport.Send(ctx, getRequest(endpoint, "application/json"))
		if err != nil {
			return JwkSet{}, failure(ErrJwksFailed, "request failed", err)
		}
		if !successful(resp) {
			return JwkSet{}, failure(ErrJwksFailed, fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode), nil)
		}
		set, err := ParseJWKS(resp.Body)
		if err != nil || len(set.keys) == 0 {
			return JwkSet{}, failure(ErrJwksFailed, "no usable keys in JWKS", err)
		}
		return set, nil
	})
	return set.keys, err
}
