package apple

import (
	"strings"
	"testing"

	"github.com/bowerbird-si/laravel-go-oidc"
)

func FuzzAppleSigningKey(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		key, err := ParseSigningKey(data)
		if err == nil && (len(data) > maxPEMBytes || key.key == nil) {
			t.Fatal("parser accepted a signing key outside its bounds")
		}
	})
}

func FuzzAppleJWKS(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		set, err := ParseJWKS(data)
		if err == nil && (len(set.keys) == 0 || len(set.keys) > oidc.MaxJWKSKeys) {
			t.Fatal("parser accepted an empty or oversized key set")
		}
	})
}

func FuzzAppleIdentityClaims(f *testing.F) {
	key, set := testRSA(f)
	policy := applePolicy(f)
	f.Fuzz(func(t *testing.T, claims []byte) {
		if len(claims) > oidc.DefaultMaxTokenBytes {
			return
		}
		token := signIdentity(t, key, rsaHeader, claims)
		id, err := set.VerifyAt(token, policy, nil, testNow)
		if err == nil && (strings.TrimSpace(id.Sub) == "" || id.Aud == "" || id.IAT >= id.EXP) {
			t.Fatal("accepted unusable identity claims")
		}
	})
}
