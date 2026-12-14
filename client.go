package oidc

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc/internal/cache"
	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

// DefaultDiscoveryCacheTTL is the lifetime of a discovery document.
const DefaultDiscoveryCacheTTL = 15 * time.Minute

// Config defines the provider, relying party and verification policy.
// Use NewConfig to initialize the default-on booleans. BaseURL is the exact
// issuer identifier published by the provider (PHP configuration key base_url).
type Config struct {
	BaseURL                       string
	ClientID                      string
	ClientSecret                  string
	RedirectURI                   string
	Scopes                        []string
	AllowedAlgorithms             []Algorithm
	StaticKeys                    []VerificationKey
	AuthorizationEndpoint         string
	TokenEndpoint                 string
	UserInfoEndpoint              string
	JWKSURI                       string
	EndSessionEndpoint            string
	Discover                      bool
	UsesNonce                     bool
	UsesPKCE                      bool
	RequireEmail                  bool
	FetchUserInfoWhenEmailMissing bool
	AlwaysFetchUserInfo           bool
	RequireSingleAudience         bool
	TrustedAudiences              []string
	ClockSkew                     time.Duration
	MaxTokenBytes                 int
	DiscoveryCacheTTL             time.Duration
	JWKSCacheTTL                  time.Duration
	JWKSRefreshCooldown           time.Duration
	TokenAuthMethod               TokenEndpointAuthMethod
	AllowInsecureHTTPForTesting   bool
}

func (Config) String() string         { return "oidc.Config{[REDACTED]}" }
func (c Config) GoString() string     { return c.String() }
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// DefaultScopes returns the default scope set used by PHP's Provider::redirect().
func DefaultScopes() []string { return []string{"openid", "email", "profile"} }

// NewConfig initializes a relying party with RS256, discovery, PKCE, nonce,
// required email and single-audience verification enabled.
func NewConfig(baseURL, clientID, clientSecret, redirectURI string) Config {
	return Config{
		BaseURL: baseURL, ClientID: clientID, ClientSecret: clientSecret, RedirectURI: redirectURI,
		Scopes: DefaultScopes(), AllowedAlgorithms: []Algorithm{RS256}, Discover: true, UsesNonce: true,
		UsesPKCE: true, RequireEmail: true, FetchUserInfoWhenEmailMissing: true, RequireSingleAudience: true,
		ClockSkew: DefaultClockSkew, MaxTokenBytes: DefaultMaxTokenBytes, DiscoveryCacheTTL: DefaultDiscoveryCacheTTL,
		JWKSCacheTTL: DefaultJWKSCacheTTL, JWKSRefreshCooldown: DefaultJWKSRefreshCooldown,
	}
}

// Validate checks security bounds and provider endpoint requirements.
func (c Config) Validate() error {
	if _, err := DiscoveryURL(c.BaseURL, c.AllowInsecureHTTPForTesting); err != nil {
		return failure(ErrInvalidConfig, "invalid issuer URL", err)
	}
	if strings.TrimSpace(c.ClientID) == "" || !slices.Contains(c.Scopes, "openid") || len(c.AllowedAlgorithms) == 0 ||
		c.ClockSkew < 0 || c.ClockSkew > MaxClockSkew || c.MaxTokenBytes <= 0 || c.MaxTokenBytes > DefaultMaxTokenBytes ||
		c.DiscoveryCacheTTL < 0 || c.JWKSCacheTTL < 0 || c.JWKSRefreshCooldown < 0 ||
		(c.TokenAuthMethod != ClientSecretBasic && c.TokenAuthMethod != ClientSecretPost) {
		return ErrInvalidConfig
	}
	if strings.TrimSpace(c.ClientSecret) == "" {
		return failure(ErrInvalidConfig, "client secret is required for token endpoint authentication", nil)
	}
	for _, alg := range c.AllowedAlgorithms {
		if alg.Hash() == 0 {
			return failure(ErrInvalidConfig, "invalid algorithm pin", ErrDisallowedAlgorithm)
		}
	}
	for _, endpoint := range []string{c.RedirectURI, c.AuthorizationEndpoint, c.TokenEndpoint, c.UserInfoEndpoint, c.JWKSURI, c.EndSessionEndpoint} {
		if endpoint != "" {
			if _, err := validateURL(endpoint, c.AllowInsecureHTTPForTesting); err != nil {
				return failure(ErrInvalidConfig, "invalid endpoint URL", err)
			}
		}
	}
	if c.RedirectURI == "" || (!c.Discover && (c.AuthorizationEndpoint == "" || c.TokenEndpoint == "" ||
		(c.JWKSURI == "" && len(c.StaticKeys) == 0))) {
		return ErrInvalidConfig
	}
	return nil
}

// Client implements the relying party operations of PHP's OIDC Provider.
// A Client can be shared by concurrent requests.
type Client struct {
	config    Config
	transport Transport
	discovery cache.Cache[Discovery]
	jwks      *JwksCache
}

func (*Client) String() string         { return "oidc.Client{[REDACTED]}" }
func (c *Client) GoString() string     { return c.String() }
func (c *Client) LogValue() slog.Value { return slog.StringValue(c.String()) }

// NewClient creates a relying party with the hardened HTTP transport.
func NewClient(config Config) (*Client, error) {
	return NewClientWithTransport(config, HTTPTransport{AllowInsecureHTTPForTesting: config.AllowInsecureHTTPForTesting})
}

// NewClientWithTransport creates a relying party with an explicit transport.
func NewClientWithTransport(config Config, transport Transport) (*Client, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if transport == nil {
		return nil, ErrInvalidConfig
	}
	config.Scopes = slices.Clone(config.Scopes)
	config.StaticKeys = slices.Clone(config.StaticKeys)
	config.TrustedAudiences = slices.Clone(config.TrustedAudiences)
	config.AllowedAlgorithms = slices.Clone(config.AllowedAlgorithms)
	return &Client{
		config: config, transport: transport,
		discovery: cache.Cache[Discovery]{TTL: config.DiscoveryCacheTTL},
		jwks:      NewJwksCache(config.JWKSCacheTTL, config.JWKSRefreshCooldown),
	}, nil
}

// Discover loads and validates the provider's metadata, like PHP's
// Provider::getOpenIdConfig(). Concurrent calls share the in-flight response.
func (c *Client) Discover(ctx context.Context) (Discovery, error) {
	if !c.config.Discover {
		return Discovery{}, failure(ErrInvalidConfig, "discovery is disabled", nil)
	}
	doc, err := c.discovery.Get(ctx, func(Discovery) bool { return true }, func(ctx context.Context) (Discovery, error) {
		endpoint, _ := DiscoveryURL(c.config.BaseURL, c.config.AllowInsecureHTTPForTesting)
		resp, err := c.transport.Send(ctx, getRequest(endpoint, "application/json"))
		if err != nil {
			return Discovery{}, failure(ErrDiscoveryFailed, "request failed", err)
		}
		if !successful(resp) {
			return Discovery{}, failure(ErrDiscoveryFailed, fmt.Sprintf("unexpected HTTP status %d", resp.StatusCode), nil)
		}
		return ParseDiscovery(resp.Body, c.config.BaseURL, c.config.AllowInsecureHTTPForTesting)
	})
	doc.IDTokenSigningAlgValuesSupported = slices.Clone(doc.IDTokenSigningAlgValuesSupported)
	doc.ScopesSupported = slices.Clone(doc.ScopesSupported)
	doc.ResponseTypesSupported = slices.Clone(doc.ResponseTypesSupported)
	doc.CodeChallengeMethodsSupported = slices.Clone(doc.CodeChallengeMethodsSupported)
	doc.TokenEndpointAuthMethodsSupported = slices.Clone(doc.TokenEndpointAuthMethodsSupported)
	return doc, err
}

type endpoint struct {
	configured string
	discovered func(Discovery) string
}

func (c *Client) resolve(ctx context.Context, e endpoint) (string, error) {
	if e.configured != "" || !c.config.Discover {
		return e.configured, nil
	}
	doc, err := c.Discover(ctx)
	if err != nil {
		return "", err
	}
	return e.discovered(doc), nil
}

func (c *Client) validationOptions(nonce, accessToken *string) ValidationOptions {
	return ValidationOptions{
		Issuer: c.config.BaseURL, ClientID: c.config.ClientID, AllowedAlgorithms: c.config.AllowedAlgorithms,
		ExpectedNonce: nonce, AccessToken: accessToken, ClockSkew: c.config.ClockSkew,
		RequireSingleAudience: c.config.RequireSingleAudience, TrustedAudiences: c.config.TrustedAudiences,
		MaxTokenBytes: c.config.MaxTokenBytes,
	}
}

func (c *Client) verify(ctx context.Context, jws jose.JWS) (map[string]any, error) {
	keys := c.config.StaticKeys
	if len(keys) == 0 {
		uri, err := c.resolve(ctx, endpoint{c.config.JWKSURI, func(d Discovery) string { return d.JWKSURI }})
		if err != nil {
			return nil, err
		}
		keys, err = c.jwks.keysFor(ctx, jws.Header.KeyID, uri, c.transport)
		if err != nil {
			return nil, err
		}
	}
	return jws.Verify(keys)
}

// VerifyIDToken verifies the token with the configured static keys or provider
// JWKS. Supply expectedNonce and accessToken when available from the flow.
func (c *Client) VerifyIDToken(ctx context.Context, token string, expectedNonce, accessToken *string) (VerifiedIDToken, error) {
	return c.VerifyIDTokenAt(ctx, token, expectedNonce, accessToken, time.Now())
}

// VerifyIDTokenAt verifies the token using an explicit claim validation time.
func (c *Client) VerifyIDTokenAt(ctx context.Context, token string, expectedNonce, accessToken *string, now time.Time) (VerifiedIDToken, error) {
	options := c.validationOptions(expectedNonce, accessToken)
	jws, err := parseIDToken(token, options)
	if err != nil {
		return VerifiedIDToken{}, err
	}
	claims, err := c.verify(ctx, jws)
	if err != nil {
		return VerifiedIDToken{}, err
	}
	return validateIDToken(jws.Header, claims, options, now)
}
