package oidc

import (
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
	byURI    map[string]*cache.Cache[JwkSet]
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

func (c *JwksCache) forURI(uri string) *cache.Cache[JwkSet] {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byURI == nil {
		c.byURI = make(map[string]*cache.Cache[JwkSet])
	}
	entry := c.byURI[uri]
	if entry == nil {
		entry = &cache.Cache[JwkSet]{TTL: c.ttl, Cooldown: c.cooldown}
		c.byURI[uri] = entry
	}
	return entry
}

// keysFor checks a key ID before refreshing. A known key with a bad signature
// never triggers a network request on a fresh cache.
func (c *JwksCache) keysFor(ctx context.Context, kid, endpoint string, transport Transport) ([]VerificationKey, error) {
	if endpoint == "" {
		return nil, failure(ErrJwksFailed, "no verification keys or JWKS URI configured", nil)
	}
	set, err := c.forURI(endpoint).Get(ctx, func(set JwkSet) bool {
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
