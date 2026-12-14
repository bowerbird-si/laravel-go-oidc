package oidc

import (
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"math"
	"slices"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

const (
	// DefaultMaxTokenBytes bounds the complete compact JWT, including its signature.
	DefaultMaxTokenBytes = 64 * 1024
	// DefaultClockSkew is the default claim time tolerance.
	DefaultClockSkew = 60 * time.Second
	// MaxClockSkew is the maximum tolerated clock difference.
	MaxClockSkew = 10 * time.Minute
	// DefaultMaxIATAge is the maximum age of an ID token's issued-at timestamp.
	DefaultMaxIATAge = 24 * time.Hour
)

// Algorithm identifies a supported asymmetric JOSE signing algorithm.
type Algorithm = jose.Algorithm

// Supported asymmetric algorithms. RS256 is the default pin.
const (
	RS256 = jose.RS256
	RS384 = jose.RS384
	RS512 = jose.RS512
	PS256 = jose.PS256
	PS384 = jose.PS384
	PS512 = jose.PS512
	ES256 = jose.ES256
	ES384 = jose.ES384
	EdDSA = jose.EdDSA
)

// VerificationKey is a parsed public key for Provider::verifyAndDecodeJWT().
type VerificationKey = jose.Key

// ParseVerificationKey parses one SPKI PUBLIC KEY, RSA PUBLIC KEY, X.509
// CERTIFICATE, or JSON Web Key.
func ParseVerificationKey(pemOrJWK string) (VerificationKey, error) {
	return jose.ParseKey([]byte(pemOrJWK))
}

// JWTHeader contains the algorithm, key ID and media type from a checked JWS.
type JWTHeader = jose.Header

// ValidationOptions defines ID token policy for standalone verification.
// Use NewValidationOptions for the default clock skew and single-audience policy.
type ValidationOptions struct {
	Issuer                string
	ClientID              string
	AllowedAlgorithms     []Algorithm
	ExpectedNonce         *string
	AccessToken           *string
	ClockSkew             time.Duration
	RequireSingleAudience bool
	TrustedAudiences      []string
	MaxTokenBytes         int
}

func (ValidationOptions) String() string         { return "oidc.ValidationOptions{[REDACTED]}" }
func (o ValidationOptions) GoString() string     { return o.String() }
func (o ValidationOptions) LogValue() slog.Value { return slog.StringValue(o.String()) }

// NewValidationOptions pins RS256 and requires a single audience by default.
func NewValidationOptions(issuer, clientID string) ValidationOptions {
	return ValidationOptions{
		Issuer: issuer, ClientID: clientID, AllowedAlgorithms: []Algorithm{RS256},
		ClockSkew: DefaultClockSkew, RequireSingleAudience: true, MaxTokenBytes: DefaultMaxTokenBytes,
	}
}

// IDTokenClaims contains verified OIDC claims. Raw preserves claim names and
// values, including custom claims, and represents JSON numbers as json.Number.
type IDTokenClaims struct {
	Issuer          string
	Subject         string
	Audience        []string
	AuthorizedParty string
	ExpiresAt       int64
	IssuedAt        int64
	NotBefore       *int64
	Nonce           string
	AccessTokenHash string
	Raw             map[string]any
}

func (IDTokenClaims) String() string         { return "oidc.IDTokenClaims{[REDACTED]}" }
func (c IDTokenClaims) GoString() string     { return c.String() }
func (c IDTokenClaims) LogValue() slog.Value { return slog.StringValue(c.String()) }

// VerifiedIDToken is returned only after signature and claim validation.
type VerifiedIDToken struct {
	Header JWTHeader
	Claims IDTokenClaims
}

func (VerifiedIDToken) String() string         { return "oidc.VerifiedIDToken{[REDACTED]}" }
func (v VerifiedIDToken) GoString() string     { return v.String() }
func (v VerifiedIDToken) LogValue() slog.Value { return slog.StringValue(v.String()) }

// VerifyIDToken verifies an ID token with local keys and the system clock,
// corresponding to PHP's Provider::verifyAndDecodeJWT().
func VerifyIDToken(token string, keys []VerificationKey, options ValidationOptions) (VerifiedIDToken, error) {
	return VerifyIDTokenAt(token, keys, options, time.Now())
}

// VerifyIDTokenAt verifies an ID token against an explicit time.
func VerifyIDTokenAt(token string, keys []VerificationKey, options ValidationOptions, now time.Time) (VerifiedIDToken, error) {
	jws, err := parseIDToken(token, options)
	if err != nil {
		return VerifiedIDToken{}, err
	}
	claims, err := jws.Verify(keys)
	if err != nil {
		return VerifiedIDToken{}, err
	}
	return validateIDToken(jws.Header, claims, options, now)
}

func parseIDToken(token string, options ValidationOptions) (jose.JWS, error) {
	if options.ClockSkew < 0 || options.ClockSkew > MaxClockSkew || options.Issuer == "" || options.ClientID == "" {
		return jose.JWS{}, ErrInvalidConfig
	}
	limit := options.MaxTokenBytes
	if limit == 0 {
		limit = DefaultMaxTokenBytes
	}
	if limit < 0 || limit > DefaultMaxTokenBytes {
		return jose.JWS{}, ErrInvalidConfig
	}
	return jose.Parse(token, options.AllowedAlgorithms, limit, true)
}

func validSubject(subject string) bool {
	if len(subject) == 0 || len(subject) > 255 {
		return false
	}
	for i := range len(subject) {
		if subject[i] > 127 {
			return false
		}
	}
	return true
}

func validateIDToken(header JWTHeader, raw map[string]any, options ValidationOptions, now time.Time) (VerifiedIDToken, error) {
	issuer, _ := raw["iss"].(string)
	subject, _ := raw["sub"].(string)
	if issuer != options.Issuer || !validSubject(subject) {
		return VerifiedIDToken{}, failure(ErrInvalidClaims, "invalid issuer or subject", nil)
	}
	aud, err := validateAudience(raw["aud"], options)
	if err != nil {
		return VerifiedIDToken{}, err
	}
	azp, ok := raw["azp"].(string)
	if (raw["azp"] != nil && (!ok || azp != options.ClientID)) || (len(aud) > 1 && azp != options.ClientID) {
		return VerifiedIDToken{}, failure(ErrInvalidClaims, "invalid authorized party", nil)
	}
	exp, err := timestamp(raw["exp"])
	if err != nil || exp == nil {
		return VerifiedIDToken{}, failure(ErrInvalidClaims, "invalid expiry timestamp", nil)
	}
	if now.Unix() >= addSeconds(*exp, int64(options.ClockSkew/time.Second)) {
		return VerifiedIDToken{}, ErrTokenExpired
	}
	notBefore, err := timestamp(raw["nbf"])
	if err != nil {
		return VerifiedIDToken{}, err
	}
	latest := addSeconds(now.Unix(), int64(options.ClockSkew/time.Second))
	if notBefore != nil && *notBefore > latest {
		return VerifiedIDToken{}, ErrTokenNotYetValid
	}
	issued, err := timestamp(raw["iat"])
	if err != nil || issued == nil || *issued > latest || *issued < addSeconds(now.Unix(), -int64(DefaultMaxIATAge/time.Second)) {
		return VerifiedIDToken{}, ErrInvalidIssuedAt
	}
	nonce, ok := raw["nonce"].(string)
	if (raw["nonce"] != nil && !ok) || (options.ExpectedNonce != nil && !equalSecret(*options.ExpectedNonce, nonce)) {
		return VerifiedIDToken{}, ErrInvalidNonce
	}
	atHash, ok := raw["at_hash"].(string)
	if raw["at_hash"] != nil && (!ok || options.AccessToken == nil ||
		!equalSecret(atHash, ComputeAtHash(*options.AccessToken, header.Algorithm))) {
		return VerifiedIDToken{}, ErrInvalidAccessTokenHash
	}
	return VerifiedIDToken{Header: header, Claims: IDTokenClaims{
		Issuer: issuer, Subject: subject, Audience: aud, AuthorizedParty: azp,
		ExpiresAt: *exp, IssuedAt: *issued, NotBefore: notBefore, Nonce: nonce, AccessTokenHash: atHash, Raw: raw,
	}}, nil
}

func validateAudience(value any, options ValidationOptions) ([]string, error) {
	aud, _ := jose.StringList(value)
	if single, ok := value.(string); ok {
		aud = []string{single}
	}
	// Additional audiences require an explicit allowlist even when options
	// were constructed as a literal with zero-value booleans.
	if !slices.Contains(aud, options.ClientID) || (options.RequireSingleAudience && len(aud) != 1) {
		return nil, failure(ErrInvalidClaims, "invalid audience", nil)
	}
	for _, entry := range aud {
		if entry == "" || (entry != options.ClientID && !slices.Contains(options.TrustedAudiences, entry)) {
			return nil, failure(ErrInvalidClaims, "untrusted audience", nil)
		}
	}
	return aud, nil
}

func timestamp(value any) (*int64, error) {
	if value == nil {
		return nil, nil
	}
	if n, ok := value.(json.Number); ok {
		if seconds, err := n.Int64(); err == nil {
			return &seconds, nil
		}
		if f, err := n.Float64(); err == nil && f >= math.MinInt64 && f < -float64(math.MinInt64) {
			seconds := int64(f)
			return &seconds, nil
		}
	}
	return nil, failure(ErrInvalidClaims, "invalid timestamp", nil)
}

func addSeconds(value, offset int64) int64 {
	if offset > 0 && value > math.MaxInt64-offset {
		return math.MaxInt64
	}
	if offset < 0 && value < math.MinInt64-offset {
		return math.MinInt64
	}
	return value + offset
}

func equalSecret(expected, actual string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(actual)) == 1
}

// ComputeAtHash computes the base64url-encoded left half of the access token
// digest using the algorithm's hash. Unsupported algorithms return an empty string.
func ComputeAtHash(accessToken string, algorithm Algorithm) string {
	hash := algorithm.Hash()
	if hash == 0 {
		return ""
	}
	h := hash.New()
	h.Write([]byte(accessToken))
	sum := h.Sum(nil)
	return jose.Encoding.EncodeToString(sum[:len(sum)/2])
}

// VerifyJWSSignature returns authenticated JSON claims from a compact JWS.
// It does not impose ID token type or claim rules, for example for signed UserInfo.
func VerifyJWSSignature(token string, keys []VerificationKey, allowed []Algorithm) (JWTHeader, map[string]any, error) {
	jws, err := jose.Parse(token, allowed, DefaultMaxTokenBytes, false)
	if err != nil {
		return JWTHeader{}, nil, err
	}
	claims, err := jws.Verify(keys)
	if err != nil {
		return JWTHeader{}, nil, err
	}
	return jws.Header, claims, nil
}
