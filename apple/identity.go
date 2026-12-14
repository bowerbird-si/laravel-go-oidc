package apple

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/internal/cache"
	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

// JWKSURL is the fixed HTTPS endpoint used by IdentityVerifier.
const JWKSURL = Issuer + "/auth/keys"

// IdentityPolicy contains exact audience matches and clock tolerance.
type IdentityPolicy struct {
	audiences []string
	skew      time.Duration
}

// NewIdentityPolicy creates a policy with the supplied client IDs and 60 seconds
// of clock tolerance. For example, use []string{"com.example.ios"}.
func NewIdentityPolicy(audiences []string) (IdentityPolicy, error) {
	if len(audiences) == 0 {
		return IdentityPolicy{}, oidc.ErrInvalidConfig
	}
	for _, aud := range audiences {
		if aud == "" || !utf8.ValidString(aud) || strings.ContainsFunc(aud, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) {
			return IdentityPolicy{}, oidc.ErrInvalidConfig
		}
	}
	return IdentityPolicy{audiences: slices.Clone(audiences), skew: oidc.DefaultClockSkew}, nil
}

// WithClockSkew returns a policy with a clock tolerance of 0 through 300 whole seconds.
func (p IdentityPolicy) WithClockSkew(skew time.Duration) (IdentityPolicy, error) {
	if skew < 0 || skew > 300*time.Second || skew%time.Second != 0 || len(p.audiences) == 0 {
		return IdentityPolicy{}, oidc.ErrInvalidConfig
	}
	p.skew = skew
	return p, nil
}

// NonceCheck matches a saved challenge against the authenticated nonce claim.
// Use nil for flows that already bind the token to the sign-in attempt.
type NonceCheck struct {
	value  string
	hashed bool
}

func (NonceCheck) String() string         { return "apple.NonceCheck{[REDACTED]}" }
func (n NonceCheck) GoString() string     { return n.String() }
func (n NonceCheck) LogValue() slog.Value { return slog.StringValue(n.String()) }

// ExactNonce validates a nonce sent verbatim to Apple.
func ExactNonce(saved string) *NonceCheck { return &NonceCheck{value: saved} }

// SHA256HexNonce validates a nonce sent as the lowercase SHA-256 digest of raw.
func SHA256HexNonce(raw string) *NonceCheck { return &NonceCheck{value: raw, hashed: true} }

func (n NonceCheck) matches(actual string) bool {
	if n.value == "" {
		return false
	}
	if n.hashed {
		hash := sha256.Sum256([]byte(n.value))
		var encoded [sha256.Size * 2]byte
		hex.Encode(encoded[:], hash[:])
		return subtle.ConstantTimeCompare(encoded[:], []byte(actual)) == 1
	}
	return subtle.ConstantTimeCompare([]byte(n.value), []byte(actual)) == 1
}

// Identity contains verified Apple claims. Aud is the first audience in a
// multi-audience token. Use Sub as the account identifier under Apple's issuer.
type Identity struct {
	Sub            string
	Aud            string
	Email          *string
	EmailVerified  *bool
	IsPrivateEmail *bool
	RealUserStatus *uint8
	AuthTime       *uint64
	NonceSupported *bool
	IAT            uint64
	EXP            uint64
}

// JWKS holds an immutable, trusted snapshot of Apple's eligible RSA public keys.
type JWKS struct{ keys []jose.Key }

// ParseJWKS parses Apple's key snapshot using the same rules as online verification.
func ParseJWKS(jsonBytes []byte) (JWKS, error) {
	keys, err := jose.ParseKeys(jsonBytes, true)
	return JWKS{keys: keys}, err
}

// VerifyAt verifies an identity token against a trusted offline snapshot.
func (s JWKS) VerifyAt(token string, policy IdentityPolicy, nonce *NonceCheck, now time.Time) (Identity, error) {
	jws, err := parseIdentityToken(token, policy, now)
	if err != nil {
		return Identity{}, err
	}
	return verifyIdentity(jws, s.keys, policy, nonce, now)
}

// IdentityVerifier verifies Apple identity tokens using a shared rotating JWKS cache.
type IdentityVerifier struct {
	policy    IdentityPolicy
	transport oidc.Transport
	cache     *cache.Cache[JWKS]
}

// NewIdentityVerifier creates a verifier with the hardened HTTPS transport.
func NewIdentityVerifier(policy IdentityPolicy) (*IdentityVerifier, error) {
	if len(policy.audiences) == 0 {
		return nil, oidc.ErrInvalidConfig
	}
	return &IdentityVerifier{
		policy: policy, transport: oidc.HTTPTransport{},
		cache: &cache.Cache[JWKS]{TTL: oidc.DefaultJWKSCacheTTL, Cooldown: oidc.DefaultJWKSRefreshCooldown},
	}, nil
}

// WithTransport creates a verifier with the same policy and a fresh cache.
// For example, inject an oidc.TransportFunc to serve a fixture in tests.
func (v *IdentityVerifier) WithTransport(transport oidc.Transport) (*IdentityVerifier, error) {
	if transport == nil {
		return nil, oidc.ErrInvalidConfig
	}
	next, err := NewIdentityVerifier(v.policy)
	if err != nil {
		return nil, err
	}
	next.transport = transport
	return next, nil
}

// Verify checks an Apple identity token against the system clock.
func (v *IdentityVerifier) Verify(ctx context.Context, token string, nonce *NonceCheck) (Identity, error) {
	return v.VerifyAt(ctx, token, nonce, time.Now())
}

// VerifyAt checks an Apple identity token against an explicit time.
func (v *IdentityVerifier) VerifyAt(ctx context.Context, token string, nonce *NonceCheck, now time.Time) (Identity, error) {
	jws, err := parseIdentityToken(token, v.policy, now)
	if err != nil {
		return Identity{}, err
	}
	set, err := v.cache.Get(ctx, func(set JWKS) bool {
		return jose.HasKeyID(set.keys, jws.Header.KeyID)
	}, func(ctx context.Context) (JWKS, error) {
		ctx, cancel := context.WithTimeout(ctx, oidc.DefaultHTTPTimeout)
		defer cancel()
		resp, err := v.transport.Send(ctx, oidc.HTTPRequest{
			Method: http.MethodGet, URL: JWKSURL, Headers: http.Header{"Accept": {"application/json"}},
		})
		if err != nil {
			for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
				if errors.Is(err, cause) {
					return JWKS{}, fmt.Errorf("%w: Apple key request failed: %w", oidc.ErrJwksFailed, cause)
				}
			}
			return JWKS{}, fmt.Errorf("%w: Apple key request failed", oidc.ErrJwksFailed)
		}
		if resp.StatusCode != http.StatusOK {
			return JWKS{}, fmt.Errorf("%w: Apple key request returned HTTP %d", oidc.ErrJwksFailed, resp.StatusCode)
		}
		return ParseJWKS(resp.Body)
	})
	if err != nil {
		return Identity{}, err
	}
	return verifyIdentity(jws, set.keys, v.policy, nonce, now)
}

func parseIdentityToken(token string, policy IdentityPolicy, now time.Time) (jose.JWS, error) {
	if len(policy.audiences) == 0 {
		return jose.JWS{}, oidc.ErrInvalidConfig
	}
	if now.Unix() < 0 {
		return jose.JWS{}, ErrInvalidTime
	}
	jws, err := jose.Parse(token, []jose.Algorithm{jose.RS256}, oidc.DefaultMaxTokenBytes, true)
	if err != nil {
		return jose.JWS{}, err
	}
	if jws.Header.KeyID == "" {
		return jose.JWS{}, oidc.ErrInvalidToken
	}
	return jws, nil
}

func verifyIdentity(jws jose.JWS, keys []jose.Key, policy IdentityPolicy, nonce *NonceCheck, now time.Time) (Identity, error) {
	claims, err := jws.Verify(keys)
	if err != nil {
		return Identity{}, err
	}
	if iss, _ := claims["iss"].(string); iss != Issuer {
		return Identity{}, claimError("iss")
	}
	var result Identity
	result.Sub, _ = claims["sub"].(string)
	if strings.TrimSpace(result.Sub) == "" {
		return Identity{}, claimError("sub")
	}
	audiences, _ := jose.StringList(claims["aud"])
	if single, ok := claims["aud"].(string); ok {
		audiences = []string{single}
	}
	if len(audiences) == 0 {
		return Identity{}, claimError("aud")
	}
	for _, aud := range audiences {
		if !slices.Contains(policy.audiences, aud) {
			return Identity{}, claimError("aud")
		}
	}
	result.Aud = audiences[0]
	exp, err := optional(claims, "exp", unsigned)
	if err != nil || exp == nil {
		return Identity{}, claimError("exp")
	}
	iat, err := optional(claims, "iat", unsigned)
	if err != nil || iat == nil {
		return Identity{}, claimError("iat")
	}
	current, skew := uint64(now.Unix()), uint64(policy.skew/time.Second)
	// Compare without adding skew to a provider-controlled expiry.
	if *exp == 0 || (current >= skew && *exp <= current-skew) {
		return Identity{}, oidc.ErrTokenExpired
	}
	if *iat > current+skew || *iat >= *exp {
		return Identity{}, oidc.ErrInvalidIssuedAt
	}
	nbf, err := optional(claims, "nbf", unsigned)
	if err != nil {
		return Identity{}, err
	}
	if nbf != nil && *nbf > current+skew {
		return Identity{}, oidc.ErrTokenNotYetValid
	}
	actual, err := optional(claims, "nonce", asString)
	if err != nil || (nonce != nil && (actual == nil || !nonce.matches(*actual))) {
		return Identity{}, oidc.ErrInvalidNonce
	}
	result.IAT, result.EXP = *iat, *exp
	if result.Email, err = optional(claims, "email", asString); err != nil {
		return Identity{}, err
	}
	if result.EmailVerified, err = optional(claims, "email_verified", appleBool); err != nil {
		return Identity{}, err
	}
	if result.IsPrivateEmail, err = optional(claims, "is_private_email", appleBool); err != nil {
		return Identity{}, err
	}
	if result.RealUserStatus, err = optional(claims, "real_user_status", realUserStatus); err != nil {
		return Identity{}, err
	}
	if result.AuthTime, err = optional(claims, "auth_time", unsigned); err != nil {
		return Identity{}, err
	}
	if result.NonceSupported, err = optional(claims, "nonce_supported", asBool); err != nil {
		return Identity{}, err
	}
	return result, nil
}

func optional[T any](claims map[string]any, name string, parse func(any) (T, bool)) (*T, error) {
	value, exists := claims[name]
	if !exists {
		return nil, nil
	}
	parsed, ok := parse(value)
	if !ok {
		return nil, claimError(name)
	}
	return &parsed, nil
}

func claimError(name string) error {
	return fmt.Errorf("%w: invalid Apple %s claim", oidc.ErrInvalidClaims, name)
}

func unsigned(value any) (uint64, bool) {
	num, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(string(num), 10, 64)
	return n, err == nil
}

func realUserStatus(value any) (uint8, bool) {
	n, ok := unsigned(value)
	return uint8(n), ok && n <= 2
}

func asString(value any) (string, bool) {
	s, ok := value.(string)
	return s, ok
}

func asBool(value any) (bool, bool) {
	b, ok := value.(bool)
	return b, ok
}

func appleBool(value any) (bool, bool) {
	switch value {
	case true, "true":
		return true, true
	case false, "false":
		return false, true
	default:
		return false, false
	}
}
