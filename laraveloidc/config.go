package laraveloidc

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc"
	"go.laravel.com/config"
)

// Config holds the application's OIDC settings. It mirrors the PHP provider's
// services.oidc settings and accepts BookStack's aliases. [New] loads the
// environment before applying configure callbacks to the embedded client config.
type Config struct {
	oidc.Config

	// JWTPublicKey is an optional PEM or JWK public key
	// (OIDC_JWT_PUBLIC_KEY or OIDC_PUBLIC_KEY). PHP uses jwt_public_key.
	JWTPublicKey string
	// Transport overrides HTTP request dispatch. Its zero value uses HTTPS
	// with system trust. For tests, set its RoundTripper to a fixture transport.
	Transport oidc.HTTPTransport
	// Now overrides the claim validation clock used by [ExchangeCode] and
	// [VerifyIDToken]. When nil, those helpers use the system clock.
	Now func() time.Time
}

// String returns a redacted representation of c.
func (Config) String() string { return "laraveloidc.Config{[REDACTED]}" }

// GoString returns a redacted representation of c for %#v.
func (c Config) GoString() string { return c.String() }

// Format writes the redacted representation for every fmt verb.
func (c Config) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }

// LogValue returns the redacted representation for log/slog.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

func (c Config) clone() Config {
	c.Scopes = slices.Clone(c.Scopes)
	c.AllowedAlgorithms = slices.Clone(c.AllowedAlgorithms)
	c.StaticKeys = slices.Clone(c.StaticKeys)
	c.TrustedAudiences = slices.Clone(c.TrustedAudiences)
	return c
}

func (c *Config) readFrom(env *config.Env) {
	c.BaseURL = envString(env, "OIDC_BASE_URL", "OIDC_ISSUER")
	c.ClientID = env.String("OIDC_CLIENT_ID", "")
	c.ClientSecret = env.String("OIDC_CLIENT_SECRET", "")
	c.RedirectURI = envString(env, "OIDC_REDIRECT_URI", "OIDC_REDIRECT")
	c.JWTPublicKey = envString(env, "OIDC_JWT_PUBLIC_KEY", "OIDC_PUBLIC_KEY")
	c.AuthorizationEndpoint = env.String("OIDC_AUTH_ENDPOINT", "")
	c.TokenEndpoint = env.String("OIDC_TOKEN_ENDPOINT", "")
	c.UserInfoEndpoint = env.String("OIDC_USERINFO_ENDPOINT", "")
	c.JWKSURI = env.String("OIDC_JWKS_URI", "")
	c.EndSessionEndpoint = env.String("OIDC_END_SESSION_ENDPOINT", "")

	discover := env.Bool("OIDC_ISSUER_DISCOVER", c.Discover)
	c.Discover = env.Bool("OIDC_DISCOVER", discover)
	c.UsesNonce = env.Bool("OIDC_USES_NONCE", c.UsesNonce)
	c.UsesPKCE = env.Bool("OIDC_USES_PKCE", c.UsesPKCE)
	c.RequireEmail = env.Bool("OIDC_REQUIRE_EMAIL", c.RequireEmail)
	c.RequireSingleAudience = env.Bool("OIDC_REQUIRE_SINGLE_AUDIENCE", c.RequireSingleAudience)
	c.ClockSkew = env.Value("OIDC_CLOCK_SKEW_SECONDS", c.ClockSkew, secondsUpTo(oidc.MaxClockSkew))
	const maxDuration = time.Duration(1<<63 - 1)
	c.JWKSCacheTTL = env.Value("OIDC_JWKS_CACHE_TTL_SECONDS", c.JWKSCacheTTL, secondsUpTo(maxDuration))
	c.TokenAuthMethod = env.Value("OIDC_TOKEN_AUTH_METHOD", c.TokenAuthMethod, parseTokenAuthMethod)
	c.AllowedAlgorithms = env.Value("OIDC_ALLOWED_ALGORITHMS", c.AllowedAlgorithms, parseAlgorithms)
	c.TrustedAudiences = env.Value("OIDC_TRUSTED_AUDIENCES", c.TrustedAudiences, parseCommaList)
	if raw, ok := env.Lookup("OIDC_SCOPES"); ok {
		c.Scopes = splitWords(raw)
	}
}

func envString(env *config.Env, primary, alias string) string {
	if value, ok := env.Lookup(primary); ok {
		return value
	}
	return env.String(alias, "")
}

func secondsUpTo(max time.Duration) func(string) (time.Duration, error) {
	return func(raw string) (time.Duration, error) {
		seconds, err := strconv.ParseUint(raw, 10, 64)
		if err != nil || seconds > uint64(max/time.Second) {
			return 0, fmt.Errorf("isn't a whole number of seconds between 0 and %d", max/time.Second)
		}
		return time.Duration(seconds) * time.Second, nil
	}
}

func splitWords(raw string) []string {
	return strings.Fields(strings.ReplaceAll(raw, ",", " "))
}

func parseAlgorithms(raw string) ([]oidc.Algorithm, error) {
	words := splitWords(raw)
	if len(words) == 0 {
		return nil, oidc.ErrDisallowedAlgorithm
	}
	algorithms := make([]oidc.Algorithm, 0, len(words))
	for _, word := range words {
		alg := oidc.Algorithm(word)
		if alg.Hash() == 0 {
			return nil, oidc.ErrDisallowedAlgorithm
		}
		algorithms = append(algorithms, alg)
	}
	return algorithms, nil
}

func parseCommaList(raw string) ([]string, error) {
	entries := strings.Split(raw, ",")
	for i, entry := range entries {
		entries[i] = strings.TrimSpace(entry)
		if entries[i] == "" {
			return nil, errors.New("contains an empty list entry")
		}
	}
	return entries, nil
}

func parseTokenAuthMethod(raw string) (oidc.TokenEndpointAuthMethod, error) {
	switch raw {
	case "client_secret_basic":
		return oidc.ClientSecretBasic, nil
	case "client_secret_post":
		return oidc.ClientSecretPost, nil
	default:
		return 0, errors.New("isn't client_secret_basic or client_secret_post")
	}
}

func (c *Config) newClient(env config.Environment) (*oidc.Client, error) {
	c.Transport.AllowInsecureHTTPForTesting = c.Transport.AllowInsecureHTTPForTesting || c.AllowInsecureHTTPForTesting
	if err := validateTransport(c.Transport, env); err != nil {
		return nil, err
	}
	if c.JWTPublicKey != "" {
		key, err := oidc.ParseVerificationKey(c.JWTPublicKey)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid OIDC_JWT_PUBLIC_KEY or OIDC_PUBLIC_KEY", oidc.ErrInvalidConfig)
		}
		c.StaticKeys = append(c.StaticKeys, key)
	}
	// Core validation uses the final settings, including the client secret
	// supplied by the environment or configure callbacks.
	return oidc.NewClientWithTransport(c.Config, c.Transport)
}

func validateTransport(transport oidc.HTTPTransport, env config.Environment) error {
	if transport.AllowInsecureHTTPForTesting && env != config.Testing {
		return fmt.Errorf("%w: insecure HTTP is only allowed when APP_ENV=testing", oidc.ErrInvalidConfig)
	}
	return nil
}
