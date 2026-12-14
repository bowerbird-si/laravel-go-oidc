package oidc

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

func FuzzParseJWS(f *testing.F) {
	f.Fuzz(func(t *testing.T, data string) {
		jws, err := jose.Parse(data, []Algorithm{RS256, PS256, ES256, ES384, EdDSA}, DefaultMaxTokenBytes, true)
		if err == nil && (len(data) > DefaultMaxTokenBytes || jws.Header.Algorithm.Hash() == 0) {
			t.Fatal("parser accepted a JWS outside its bounds or algorithm policy")
		}
	})
}

func FuzzParseJWKS(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		set, err := ParseJWKS(data)
		if err == nil && len(set.VerificationKeys()) > MaxJWKSKeys {
			t.Fatal("parser exceeded the key cap")
		}
	})
}

func FuzzParseDiscovery(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		doc, err := ParseDiscovery(data, fixtureIssuer, false)
		if err == nil && (doc.Issuer != fixtureIssuer || doc.AuthorizationEndpoint == "" || doc.TokenEndpoint == "") {
			t.Fatal("parser accepted an invalid issuer or missing endpoint")
		}
	})
}

func FuzzOIDCIdentityClaims(f *testing.F) {
	der, err := os.ReadFile("apple/testdata/keys/apple_test_rsa.der")
	assertError(f, err, nil)
	private, err := x509.ParsePKCS1PrivateKey(der)
	assertError(f, err, nil)
	keys := []VerificationKey{keyPEM(f, &private.PublicKey)}
	options := NewValidationOptions(fixtureIssuer, "client-app")
	nonce, access := "saved-nonce", "access"
	options.ExpectedNonce, options.AccessToken = &nonce, &access
	header := jose.Encoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 || jose.Encoding.EncodedLen(len(data))+len(header)+jose.Encoding.EncodedLen(private.Size())+2 > DefaultMaxTokenBytes {
			return
		}
		input := header + "." + jose.Encoding.EncodeToString(data)
		digest := sha256.Sum256([]byte(input))
		signature, err := rsa.SignPKCS1v15(nil, private, crypto.SHA256, digest[:])
		assertError(t, err, nil)
		token := input + "." + jose.Encoding.EncodeToString(signature)
		verified, err := VerifyIDTokenAt(token, keys, options, fixtureNow)
		if errors.Is(err, ErrInvalidSignature) || errors.Is(err, ErrUnknownKeyID) {
			t.Fatalf("synthetic signing key did not verify: %v", err)
		}
		if err != nil {
			return
		}
		claims := verified.Claims
		if claims.Issuer != fixtureIssuer || !validSubject(claims.Subject) ||
			!slices.Equal(claims.Audience, []string{options.ClientID}) || claims.Nonce != nonce ||
			claims.ExpiresAt <= fixtureNow.Add(-options.ClockSkew).Unix() {
			t.Fatal("accepted ID token outside the configured claim policy")
		}
	})
}

func FuzzParseTokenResponse(f *testing.F) {
	safeError := regexp.MustCompile(`^oidc: authorization code exchange failed: token endpoint returned HTTP 400( \((invalid_request|invalid_client|invalid_grant|unauthorized_client|unsupported_grant_type|invalid_scope|server_error|temporarily_unavailable)\))?$`)
	f.Fuzz(func(t *testing.T, data []byte) {
		result, err := parseTokenResponse(http.StatusOK, data)
		if err == nil && (!usableOpaque(result.AccessToken) || result.IDToken == "" || !strings.EqualFold(result.TokenType, "Bearer")) {
			t.Fatal("accepted an unusable token response")
		}
		_, err = parseTokenResponse(http.StatusBadRequest, data)
		if !errors.Is(err, ErrInvalidCode) || !safeError.MatchString(err.Error()) {
			t.Fatal("token endpoint error is outside the diagnostic allowlist")
		}
	})
}
