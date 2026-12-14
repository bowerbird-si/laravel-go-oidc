package oidc

import (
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
