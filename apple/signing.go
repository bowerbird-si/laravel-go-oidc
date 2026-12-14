// Package apple creates Sign in with Apple client secrets and verifies Apple
// identity tokens with the Go standard library.
package apple

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

const (
	// Issuer is the Apple issuer and the audience for Apple client secrets.
	Issuer = "https://appleid.apple.com"
	// MaxClientSecretTTL is this package's conservative 180-day (15,552,000-second)
	// ceiling, within Apple's documented six-month (15,777,000-second) maximum.
	MaxClientSecretTTL = 180 * 24 * time.Hour
	maxPEMBytes        = 4096
)

// Sentinel errors classify private-key loading and client-secret creation failures.
var (
	ErrInvalidSigningKey  = errors.New("apple: invalid P-256 PKCS#8 private key")
	ErrSigningKeyTooLarge = errors.New("apple: signing key exceeds 4 KiB")
	ErrInvalidIdentifier  = errors.New("apple: invalid team, key or client identifier")
	ErrInvalidTTL         = errors.New("apple: invalid client secret lifetime")
	ErrInvalidTime        = errors.New("apple: invalid issuance time")
	ErrSigningFailed      = errors.New("apple: client secret signing failed")
)

var (
	oidEC   = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
)

// SigningKey holds the private key from an Apple Developer .p8 file.
type SigningKey struct{ key *ecdsa.PrivateKey }

func (SigningKey) String() string         { return "apple.SigningKey{[REDACTED]}" }
func (k SigningKey) GoString() string     { return k.String() }
func (k SigningKey) LogValue() slog.Value { return slog.StringValue(k.String()) }

// ParseSigningKey loads one unencrypted P-256 PRIVATE KEY block. The embedded
// public point must match the private scalar. Callers own and can clear pemBytes
// after parsing. Scratch copies made by this function are cleared before return.
func ParseSigningKey(pemBytes []byte) (SigningKey, error) {
	if len(pemBytes) > maxPEMBytes {
		return SigningKey{}, ErrSigningKeyTooLarge
	}
	const begin = "-----BEGIN PRIVATE KEY-----"
	const end = "-----END PRIVATE KEY-----"
	header, body, ok := bytes.Cut(pemBytes, []byte("\n"))
	if !ok || !bytes.Equal(bytes.TrimSuffix(header, []byte("\r")), []byte(begin)) {
		return SigningKey{}, ErrInvalidSigningKey
	}
	encoded := make([]byte, 0, len(body))
	defer func() { clear(encoded) }()
	for len(body) != 0 {
		line, rest, _ := bytes.Cut(body, []byte("\n"))
		body = rest
		line = bytes.TrimSuffix(line, []byte("\r"))
		if bytes.Equal(line, []byte(end)) {
			if len(bytes.TrimSpace(body)) != 0 {
				return SigningKey{}, ErrInvalidSigningKey
			}
			der := make([]byte, base64.StdEncoding.DecodedLen(len(encoded)))
			defer clear(der)
			n, err := base64.StdEncoding.Strict().Decode(der, encoded)
			if err != nil {
				return SigningKey{}, ErrInvalidSigningKey
			}
			return parsePrivateKey(der[:n])
		}
		encoded = append(encoded, line...)
	}
	return SigningKey{}, ErrInvalidSigningKey
}

func parsePrivateKey(der []byte) (SigningKey, error) {
	outer, ok := sequence(der)
	if !ok {
		return SigningKey{}, ErrInvalidSigningKey
	}
	var version int
	var algorithm asn1.RawValue
	var private asn1.RawValue
	if !take(&outer, &version) || version != 0 || !take(&outer, &algorithm) ||
		!take(&outer, &private) || !octetString(private) || len(outer) != 0 {
		return SigningKey{}, ErrInvalidSigningKey
	}
	params, ok := sequence(algorithm.FullBytes)
	var kind, curve asn1.ObjectIdentifier
	if !ok || !take(&params, &kind) || !take(&params, &curve) || len(params) != 0 || !kind.Equal(oidEC) || !curve.Equal(oidP256) {
		return SigningKey{}, ErrInvalidSigningKey
	}
	inner, ok := sequence(private.Bytes)
	var scalar asn1.RawValue
	if !ok || !take(&inner, &version) || version != 1 || !take(&inner, &scalar) || !octetString(scalar) || len(scalar.Bytes) != 32 {
		return SigningKey{}, ErrInvalidSigningKey
	}
	var tagged asn1.RawValue
	if !take(&inner, &tagged) {
		return SigningKey{}, ErrInvalidSigningKey
	}
	if tagged.Class == asn1.ClassContextSpecific && tagged.Tag == 0 && tagged.IsCompound {
		param := tagged.Bytes
		if !take(&param, &curve) || len(param) != 0 || !curve.Equal(oidP256) || !take(&inner, &tagged) {
			return SigningKey{}, ErrInvalidSigningKey
		}
	}
	if len(inner) != 0 || tagged.Class != asn1.ClassContextSpecific || tagged.Tag != 1 || !tagged.IsCompound {
		return SigningKey{}, ErrInvalidSigningKey
	}
	pointDER := tagged.Bytes
	var point asn1.BitString
	if !take(&pointDER, &point) || len(pointDER) != 0 || point.BitLength != len(point.Bytes)*8 {
		return SigningKey{}, ErrInvalidSigningKey
	}
	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar.Bytes)
	if err != nil {
		return SigningKey{}, ErrInvalidSigningKey
	}
	derived, err := key.PublicKey.Bytes()
	if err != nil {
		return SigningKey{}, ErrInvalidSigningKey
	}
	if len(point.Bytes) == 33 {
		// SEC 1 compressed point prefix records the parity of Y.
		prefix := byte(2) | (derived[len(derived)-1] & 1)
		derived = append([]byte{prefix}, derived[1:33]...)
	}
	if !bytes.Equal(point.Bytes, derived) {
		return SigningKey{}, ErrInvalidSigningKey
	}
	return SigningKey{key: key}, nil
}

func octetString(raw asn1.RawValue) bool {
	return raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagOctetString && !raw.IsCompound
}

func take(data *[]byte, value any) bool {
	rest, err := asn1.Unmarshal(*data, value)
	if err != nil {
		return false
	}
	*data = rest
	return true
}

func sequence(der []byte) ([]byte, bool) {
	var seq asn1.RawValue
	returnSequence := take(&der, &seq) && len(der) == 0 && seq.Class == asn1.ClassUniversal &&
		seq.Tag == asn1.TagSequence && seq.IsCompound
	return seq.Bytes, returnSequence
}

// ClientSecret holds a signed Apple client authentication JWT.
type ClientSecret struct{ secret string }

func (ClientSecret) String() string         { return "apple.ClientSecret{[REDACTED]}" }
func (s ClientSecret) GoString() string     { return s.String() }
func (s ClientSecret) LogValue() slog.Value { return slog.StringValue(s.String()) }

// ExposeSecret returns the JWT to send in the token request's client_secret field.
func (s ClientSecret) ExposeSecret() string { return s.secret }

// Sign creates an ES256 client secret using the system clock.
func (k SigningKey) Sign(teamID, keyID, clientID string, ttl time.Duration) (ClientSecret, error) {
	return k.SignAt(teamID, keyID, clientID, ttl, time.Now())
}

// SignAt creates an ES256 client secret at the supplied issuance time.
func (k SigningKey) SignAt(teamID, keyID, clientID string, ttl time.Duration, now time.Time) (ClientSecret, error) {
	if k.key == nil {
		return ClientSecret{}, ErrInvalidSigningKey
	}
	if len(teamID) != 10 || len(keyID) != 10 || !validID(teamID, false) || !validID(keyID, false) ||
		len(clientID) == 0 || len(clientID) > 255 || !validID(clientID, true) {
		return ClientSecret{}, ErrInvalidIdentifier
	}
	if ttl < time.Second || ttl > MaxClientSecretTTL || ttl%time.Second != 0 {
		return ClientSecret{}, ErrInvalidTTL
	}
	iat, seconds := now.Unix(), int64(ttl/time.Second)
	if iat < 0 || iat > math.MaxInt64-seconds {
		return ClientSecret{}, ErrInvalidTime
	}
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": keyID})
	claims, _ := json.Marshal(struct {
		Issuer   string `json:"iss"`
		Subject  string `json:"sub"`
		Audience string `json:"aud"`
		IssuedAt int64  `json:"iat"`
		Expiry   int64  `json:"exp"`
	}{teamID, clientID, Issuer, iat, iat + seconds})
	input := jose.Encoding.EncodeToString(header) + "." + jose.Encoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k.key, digest[:])
	if err != nil {
		return ClientSecret{}, ErrSigningFailed
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return ClientSecret{secret: input + "." + jose.Encoding.EncodeToString(signature[:])}, nil
}

func validID(s string, allowSeparators bool) bool {
	for _, b := range []byte(s) {
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' ||
			allowSeparators && (b == '.' || b == '-')) {
			return false
		}
	}
	return true
}
