// Package jose implements the shared asymmetric JWS and JWK verification rules.
package jose

import (
	"crypto"
	_ "crypto/sha256" // Register SHA-256 for crypto.Hash.New.
	_ "crypto/sha512" // Register SHA-384 and SHA-512 for crypto.Hash.New.
	"encoding/base64"
	"errors"
	"slices"
	"strings"

	"github.com/bowerbird-si/laravel-go-oidc/internal/strictjson"
)

var (
	ErrInvalidToken        = errors.New("oidc: invalid token")
	ErrTokenTooLarge       = errors.New("oidc: token exceeds size limit")
	ErrDisallowedAlgorithm = errors.New("oidc: disallowed signing algorithm")
	ErrAlgorithmNotAllowed = errors.New("oidc: signing algorithm is not pinned")
	ErrUnknownKeyID        = errors.New("oidc: unknown signing key ID")
	ErrInvalidSignature    = errors.New("oidc: invalid signature")
	ErrInvalidKey          = errors.New("oidc: invalid verification key")
	ErrJwksFailed          = errors.New("oidc: JWKS failed")
)

type Algorithm string

const (
	RS256 Algorithm = "RS256"
	RS384 Algorithm = "RS384"
	RS512 Algorithm = "RS512"
	PS256 Algorithm = "PS256"
	PS384 Algorithm = "PS384"
	PS512 Algorithm = "PS512"
	ES256 Algorithm = "ES256"
	ES384 Algorithm = "ES384"
	EdDSA Algorithm = "EdDSA"
)

func (alg Algorithm) Hash() crypto.Hash {
	switch alg {
	case RS256, PS256, ES256:
		return crypto.SHA256
	case RS384, PS384, ES384:
		return crypto.SHA384
	case RS512, PS512, EdDSA:
		return crypto.SHA512
	default:
		return 0
	}
}

var Encoding = base64.RawURLEncoding.Strict()

func Decode(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, ErrInvalidToken
	}
	return Encoding.DecodeString(s)
}

type Header struct {
	Algorithm Algorithm
	KeyID     string
	Type      string
}

type JWS struct {
	Header    Header
	input     string
	payload   string
	signature []byte
}

// Parse validates compact serialization and policy before any key lookup.
func Parse(token string, allowed []Algorithm, maxBytes int, idToken bool) (JWS, error) {
	if len(token) > maxBytes {
		return JWS{}, ErrTokenTooLarge
	}
	first, rest, ok := strings.Cut(token, ".")
	payload, signature, hasSig := strings.Cut(rest, ".")
	if !ok || !hasSig || first == "" || payload == "" || strings.Contains(signature, ".") {
		return JWS{}, ErrInvalidToken
	}
	headerBytes, err := Decode(first)
	if err != nil {
		return JWS{}, ErrInvalidToken
	}
	object, err := strictjson.Object(headerBytes)
	if err != nil {
		return JWS{}, ErrInvalidToken
	}
	algString, _ := object["alg"].(string)
	alg := Algorithm(algString)
	if alg.Hash() == 0 {
		return JWS{}, ErrDisallowedAlgorithm
	}
	if len(allowed) == 0 {
		allowed = []Algorithm{RS256}
	}
	if !slices.Contains(allowed, alg) {
		return JWS{}, ErrAlgorithmNotAllowed
	}
	for _, name := range []string{"crit", "jwk", "jku", "x5u", "x5c", "b64"} {
		if _, exists := object[name]; exists {
			return JWS{}, ErrInvalidToken
		}
	}
	header := Header{Algorithm: alg}
	if value, exists := object["kid"]; exists {
		header.KeyID, ok = value.(string)
		if !ok || strings.TrimSpace(header.KeyID) == "" {
			return JWS{}, ErrInvalidToken
		}
	}
	if value, exists := object["typ"]; exists {
		header.Type, ok = value.(string)
		if !ok || (idToken && !strings.EqualFold(header.Type, "JWT") && !strings.EqualFold(header.Type, "application/jwt")) {
			return JWS{}, ErrInvalidToken
		}
	}
	sig, err := Decode(signature)
	if err != nil || len(sig) == 0 {
		return JWS{}, ErrInvalidToken
	}
	// Check the alphabet and trailing bits without interpreting the claims.
	if _, err = Decode(payload); err != nil {
		return JWS{}, ErrInvalidToken
	}
	return JWS{Header: header, input: token[:len(first)+1+len(payload)], payload: payload, signature: sig}, nil
}

// Verify tries every eligible key, then decodes and parses the authenticated payload.
func (j JWS) Verify(keys []Key) (map[string]any, error) {
	kid := j.Header.KeyID
	named := kid != "" && HasKeyID(keys, kid)
	candidate := false
	for _, key := range keys {
		if kid != "" && (named && key.kid != kid || !named && (key.kid != "" || key.remote)) {
			continue
		}
		candidate = true
		if key.verify(j.Header.Algorithm, []byte(j.input), j.signature) {
			data, _ := Decode(j.payload)
			claims, err := strictjson.Object(data)
			if err != nil {
				return nil, ErrInvalidToken
			}
			return claims, nil
		}
	}
	if kid != "" && !candidate {
		return nil, ErrUnknownKeyID
	}
	return nil, ErrInvalidSignature
}

func HasKeyID(keys []Key, kid string) bool {
	return slices.ContainsFunc(keys, func(key Key) bool { return key.kid == kid })
}
