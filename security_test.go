package oidc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

func keyPEM(t testing.TB, pub any) VerificationKey {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	assertError(t, err, nil)
	key, err := ParseVerificationKey(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	assertError(t, err, nil)
	return key
}

func signECDSA(t *testing.T, private *ecdsa.PrivateKey, alg Algorithm, header, payload []byte, der bool) string {
	t.Helper()
	input := jose.Encoding.EncodeToString(header) + "." + jose.Encoding.EncodeToString(payload)
	hash := alg.Hash().New()
	hash.Write([]byte(input))
	var signature []byte
	if der {
		var err error
		signature, err = ecdsa.SignASN1(rand.Reader, private, hash.Sum(nil))
		assertError(t, err, nil)
	} else {
		r, s, err := ecdsa.Sign(rand.Reader, private, hash.Sum(nil))
		assertError(t, err, nil)
		width := (private.Params().BitSize + 7) / 8
		signature = make([]byte, width*2)
		r.FillBytes(signature[:width])
		s.FillBytes(signature[width:])
	}
	return input + "." + jose.Encoding.EncodeToString(signature)
}

func signEd25519(header, payload []byte, key ed25519.PrivateKey) string {
	input := jose.Encoding.EncodeToString(header) + "." + jose.Encoding.EncodeToString(payload)
	return input + "." + jose.Encoding.EncodeToString(ed25519.Sign(key, []byte(input)))
}

func testClaims() map[string]any {
	return map[string]any{
		"iss": fixtureIssuer, "aud": "client-app", "sub": "u1", "exp": fixtureNow.Unix() + 600,
		"iat": fixtureNow.Unix() - 60, "nonce": "saved-nonce", "email": "u1@example.test", "email_verified": true,
	}
}

func ecKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	assertError(t, err, nil)
	return key
}

func changeSegment(token string, i int, contents string) string {
	segments := strings.Split(token, ".")
	segments[i] = contents
	return strings.Join(segments, ".")
}

func TestRSAFormatsAndAlgorithms(t *testing.T) {
	var vectors map[string]string
	readJSON(t, "testdata/keys/rsa_public_vectors.json", &vectors)
	for _, format := range []string{"spki_pem", "pkcs1_pem", "cert_pem"} {
		t.Run(format, func(t *testing.T) {
			key, err := ParseVerificationKey(vectors[format])
			assertError(t, err, nil)
			for _, alg := range []Algorithm{RS256, RS384, RS512, PS256, PS384, PS512} {
				t.Run(string(alg), func(t *testing.T) {
					_, _, err := VerifyJWSSignature(vectors[strings.ToLower(string(alg))], []VerificationKey{key}, []Algorithm{alg})
					assertError(t, err, nil)
				})
			}
		})
	}
	block, _ := pem.Decode([]byte(vectors["pkcs1_pem"]))
	pss := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	for _, parameterized := range []bool{false, true} {
		var identifier struct {
			OID        asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		identifier.OID = pss
		if parameterized {
			identifier.Parameters = asn1.RawValue{FullBytes: []byte{0x30, 0x00}}
		}
		der, err := asn1.Marshal(struct {
			Algorithm any
			Key       asn1.BitString
		}{identifier, asn1.BitString{Bytes: block.Bytes, BitLength: 8 * len(block.Bytes)}})
		assertError(t, err, nil)
		key, err := ParseVerificationKey(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
		if parameterized {
			assertError(t, err, ErrInvalidKey)
		} else {
			assertError(t, err, nil)
			_, _, err := VerifyJWSSignature(vectors["ps256"], []VerificationKey{key}, []Algorithm{PS256})
			assertError(t, err, nil)
			_, _, err = VerifyJWSSignature(vectors["rs256"], []VerificationKey{key}, []Algorithm{RS256})
			assertError(t, err, ErrInvalidSignature)
		}
	}
}

func TestECDSAAndEdDSAFormats(t *testing.T) {
	for _, test := range []struct {
		curve elliptic.Curve
		alg   Algorithm
	}{{elliptic.P256(), ES256}, {elliptic.P384(), ES384}} {
		t.Run(string(test.alg), func(t *testing.T) {
			private := ecKey(t, test.curve)
			width := (private.Params().BitSize + 7) / 8
			point, err := private.PublicKey.Bytes()
			assertError(t, err, nil)
			key, err := ParseVerificationKey(string(jsonBody(t, map[string]string{
				"kty": "EC", "crv": test.curve.Params().Name, "alg": string(test.alg),
				"x": jose.Encoding.EncodeToString(point[1 : 1+width]),
				"y": jose.Encoding.EncodeToString(point[1+width:]),
			})))
			assertError(t, err, nil)
			header := jsonBody(t, map[string]Algorithm{"alg": test.alg})
			payload := jsonBody(t, testClaims())
			opts := NewValidationOptions(fixtureIssuer, "client-app")
			opts.AllowedAlgorithms = []Algorithm{test.alg}
			for _, format := range []VerificationKey{key, keyPEM(t, &private.PublicKey)} {
				_, err := VerifyIDTokenAt(signECDSA(t, private, test.alg, header, payload, false), []VerificationKey{format}, opts, fixtureNow)
				assertError(t, err, nil)
				_, err = VerifyIDTokenAt(signECDSA(t, private, test.alg, header, payload, true), []VerificationKey{format}, opts, fixtureNow)
				assertError(t, err, ErrInvalidSignature)
			}
			curveMismatch := elliptic.P256()
			if test.curve == curveMismatch {
				curveMismatch = elliptic.P384()
			}
			wrong := keyPEM(t, &ecKey(t, curveMismatch).PublicKey)
			_, err = VerifyIDTokenAt(signECDSA(t, private, test.alg, header, payload, false), []VerificationKey{wrong}, opts, fixtureNow)
			assertError(t, err, ErrInvalidSignature)
		})
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	assertError(t, err, nil)
	key, err := ParseVerificationKey(string(jsonBody(t, map[string]string{
		"kty": "OKP", "crv": "Ed25519", "x": jose.Encoding.EncodeToString(pub),
	})))
	assertError(t, err, nil)
	opts := NewValidationOptions(fixtureIssuer, "client-app")
	opts.AllowedAlgorithms = []Algorithm{EdDSA}
	access := "access-token"
	opts.AccessToken = &access
	claims := testClaims()
	claims["at_hash"] = ComputeAtHash(access, EdDSA)
	if len(claims["at_hash"].(string)) != 43 || claims["at_hash"] == ComputeAtHash(access, RS256) {
		t.Fatal("EdDSA at_hash must use SHA-512")
	}
	token := signEd25519([]byte(`{"alg":"EdDSA"}`), jsonBody(t, claims), priv)
	for _, key := range []VerificationKey{key, keyPEM(t, pub)} {
		_, err := VerifyIDTokenAt(token, []VerificationKey{key}, opts, fixtureNow)
		assertError(t, err, nil)
	}
}

func TestJOSEHeaderAndSerialization(t *testing.T) {
	private := ecKey(t, elliptic.P256())
	key := keyPEM(t, &private.PublicKey)
	payload := jsonBody(t, testClaims())
	opts := NewValidationOptions(fixtureIssuer, "client-app")
	opts.AllowedAlgorithms = []Algorithm{ES256}
	verify := func(token string) error {
		_, err := VerifyIDTokenAt(token, []VerificationKey{key}, opts, fixtureNow)
		return err
	}
	for header, want := range map[string]error{
		`{"alg":"none"}`: ErrDisallowedAlgorithm, `{"alg":"NoNe"}`: ErrDisallowedAlgorithm,
		`{"alg":"HS256"}`: ErrDisallowedAlgorithm, `{"alg":"🔒"}`: ErrDisallowedAlgorithm,
		`{"alg":"ES384"}`: ErrAlgorithmNotAllowed, `{"alg":"ES256","crit":[]}`: ErrInvalidToken,
		`{"alg":"ES256","jwk":null}`: ErrInvalidToken, `{"alg":"ES256","jku":"https://other.example"}`: ErrInvalidToken,
		`{"alg":"ES256","x5u":"https://other.example"}`: ErrInvalidToken, `{"alg":"ES256","x5c":[]}`: ErrInvalidToken,
		`{"alg":"RS256","\u0061lg":"ES256"}`: ErrInvalidToken, `{"alg":"ES256","nested":{"x":1,"x":2}}`: ErrInvalidToken,
		`{"alg":"ES256","typ":"at+jwt"}`: ErrInvalidToken, `{"alg":"ES256","typ":"logout+jwt"}`: ErrInvalidToken,
		`{"alg":"ES256","typ":"secevent+jwt"}`: ErrInvalidToken, `{"alg":"ES256","typ":null}`: ErrInvalidToken,
		`{"alg":"ES256","typ":"application/JwT"}`: nil, `{"alg":"ES256","typ":"jwt"}`: nil,
	} {
		t.Run(header, func(t *testing.T) {
			token := signECDSA(t, private, ES256, []byte(header), payload, false)
			assertError(t, verify(token), want)
		})
	}
	validHeader := []byte(`{"alg":"ES256"}`)
	valid := signECDSA(t, private, ES256, validHeader, payload, false)
	segments := strings.Split(valid, ".")
	for _, raw := range []string{valid + ".", " " + valid, valid + "=", valid + "\n", changeSegment(valid, 1, "Zh"), changeSegment(valid, 1, "e3\n0")} {
		assertError(t, verify(raw), ErrInvalidToken)
	}
	assertError(t, verify(strings.Repeat("x", DefaultMaxTokenBytes+1)), ErrTokenTooLarge)
	for _, raw := range []string{
		`{"sub":"a","sub":"b"}`, `{"custom":[{"a":1,"a":2}]}`, `{} {}`,
		`{"nested":` + strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65) + "}",
	} {
		token := signECDSA(t, private, ES256, validHeader, []byte(raw), false)
		assertError(t, verify(token), ErrInvalidToken)
		// Substituting a valid signature for different bytes must fail before
		// an error from parsing the malformed claims becomes observable.
		assertError(t, verify(changeSegment(token, 2, segments[2])), ErrInvalidSignature)
	}
	typed := signECDSA(t, private, ES256, []byte(`{"alg":"ES256","typ":"at+jwt"}`), payload, false)
	_, _, err := VerifyJWSSignature(typed, []VerificationKey{key}, []Algorithm{ES256})
	assertError(t, err, nil)
}

func TestIDTokenClaimsAndBounds(t *testing.T) {
	private := ecKey(t, elliptic.P256())
	keys := []VerificationKey{keyPEM(t, &private.PublicKey)}
	for _, test := range []struct {
		name, claim string
		value       any
		want        error
	}{
		{"issuer slash", "iss", fixtureIssuer + "/", ErrInvalidClaims},
		{"issuer case", "iss", strings.ToUpper(fixtureIssuer), ErrInvalidClaims},
		{"missing subject", "sub", "", ErrInvalidClaims},
		{"long subject", "sub", strings.Repeat("x", 256), ErrInvalidClaims},
		{"non-ASCII subject", "sub", "süb", ErrInvalidClaims},
		{"maximum subject length", "sub", strings.Repeat("x", 255), nil},
		{"wrong audience", "aud", []string{"other"}, ErrInvalidClaims},
		{"extra audience", "aud", []string{"client-app", "other"}, ErrInvalidClaims},
		{"wrong azp", "azp", "other", ErrInvalidClaims},
		{"missing expiry", "exp", nil, ErrInvalidClaims},
		{"bad expiry type", "exp", "1700000700", ErrInvalidClaims},
		{"expiry boundary", "exp", fixtureNow.Unix() - 60, ErrTokenExpired},
		{"future nbf", "nbf", fixtureNow.Unix() + 61, ErrTokenNotYetValid},
		{"boundary nbf", "nbf", fixtureNow.Unix() + 60, nil},
		{"malformed nbf", "nbf", true, ErrInvalidClaims},
		{"missing iat", "iat", nil, ErrInvalidIssuedAt},
		{"old iat", "iat", fixtureNow.Unix() - 86401, ErrInvalidIssuedAt},
		{"future iat", "iat", fixtureNow.Unix() + 61, ErrInvalidIssuedAt},
		{"missing nonce", "nonce", nil, ErrInvalidNonce},
		{"wrong nonce", "nonce", "different", ErrInvalidNonce},
		{"wrong nonce type", "nonce", 2, ErrInvalidNonce},
		{"wrong at_hash", "at_hash", "wrong", ErrInvalidAccessTokenHash},
		{"wrong at_hash type", "at_hash", 1, ErrInvalidAccessTokenHash},
		{"correct at_hash", "at_hash", ComputeAtHash("access", ES256), nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := NewValidationOptions(fixtureIssuer, "client-app")
			opts.AllowedAlgorithms = []Algorithm{ES256}
			nonce, access := "saved-nonce", "access"
			opts.ExpectedNonce, opts.AccessToken = &nonce, &access
			claims := testClaims()
			claims[test.claim] = test.value
			token := signECDSA(t, private, ES256, []byte(`{"alg":"ES256"}`), jsonBody(t, claims), false)
			_, err := VerifyIDTokenAt(token, keys, opts, fixtureNow)
			assertError(t, err, test.want)
		})
	}
	claims := testClaims()
	claims["aud"], claims["azp"] = []string{"client-app", "trusted"}, "client-app"
	token := signECDSA(t, private, ES256, []byte(`{"alg":"ES256"}`), jsonBody(t, claims), false)
	opts := NewValidationOptions(fixtureIssuer, "client-app")
	opts.AllowedAlgorithms, opts.TrustedAudiences = []Algorithm{ES256}, []string{"trusted"}
	_, err := VerifyIDTokenAt(token, keys, opts, fixtureNow)
	assertError(t, err, ErrInvalidClaims)
	opts.RequireSingleAudience = false
	_, err = VerifyIDTokenAt(token, keys, opts, fixtureNow)
	assertError(t, err, nil)
	opts.ClockSkew = MaxClockSkew + time.Second
	_, err = VerifyIDTokenAt(token, keys, opts, fixtureNow)
	assertError(t, err, ErrInvalidConfig)
}

func TestJWKSFilteringAndNormalization(t *testing.T) {
	var vector struct {
		JWKS  struct{ Keys []map[string]any }
		Token string
	}
	readJSON(t, "apple/testdata/keys/apple_rsa_vector.json", &vector)
	key := vector.JWKS.Keys[0]
	data := func(keys ...any) []byte { return jsonBody(t, map[string]any{"keys": keys}) }
	set, err := ParseJWKS(data(key, false, 1, "broken", map[string]string{"kty": "oct", "k": "EAE"}))
	assertError(t, err, nil)
	if len(set.VerificationKeys()) != 1 {
		t.Fatal("wrong number of eligible keys")
	}
	for field, value := range map[string]any{"use": "enc", "key_ops": []string{"sign"}, "alg": "ES256", "e": "Ag"} {
		prev := key[field]
		key[field] = value
		filtered, err := ParseJWKS(data(key))
		assertError(t, err, nil)
		if len(filtered.VerificationKeys()) != 0 {
			t.Errorf("accepted ineligible %s", field)
		}
		key[field] = prev
	}
	for _, field := range []string{"n", "e"} {
		raw, err := jose.Decode(key[field].(string))
		assertError(t, err, nil)
		key[field] = jose.Encoding.EncodeToString(append([]byte{0, 0}, raw...))
	}
	normalized, err := ParseVerificationKey(string(jsonBody(t, key)))
	assertError(t, err, nil)
	set, err = ParseJWKS(data(key))
	assertError(t, err, nil)
	_, _, err = VerifyJWSSignature(vector.Token, append([]VerificationKey{normalized}, set.VerificationKeys()...), []Algorithm{RS256})
	assertError(t, err, nil)
	_, err = ParseJWKS(data(make([]any, MaxJWKSKeys+1)...))
	assertError(t, err, ErrJwksFailed)
	_, err = ParseJWKS([]byte(`{"keys":[],"keys":[]}`))
	assertError(t, err, ErrJwksFailed)

	wrong, err := ParseVerificationKey(string(jsonBody(t, map[string]any{
		"kty": "RSA", "kid": normalized.KeyID(), "n": key["n"], "e": jose.Encoding.EncodeToString(big.NewInt(65539).Bytes()),
	})))
	assertError(t, err, nil)
	_, _, err = VerifyJWSSignature(vector.Token, []VerificationKey{wrong, normalized}, []Algorithm{RS256})
	assertError(t, err, nil)
}

func TestRSAFourByteExponent(t *testing.T) {
	var vectors map[string]string
	readJSON(t, "testdata/keys/rsa_large_exponent.json", &vectors)
	// Go's FIPS-only policy deliberately excludes the public RSA exponent
	// fallback. Assert fail-closed behavior there and interoperability elsewhere.
	var expected error
	if fips140.Enforced() {
		expected = ErrInvalidSignature
	}
	for _, format := range []string{"spki_pem", "cert_pem"} {
		t.Run(format, func(t *testing.T) {
			key, err := ParseVerificationKey(vectors[format])
			assertError(t, err, nil)
			for _, alg := range []Algorithm{RS256, RS384, RS512, PS256, PS384, PS512} {
				_, _, err := VerifyJWSSignature(vectors[strings.ToLower(string(alg))], []VerificationKey{key}, []Algorithm{alg})
				assertError(t, err, expected)
			}
		})
	}
}

func TestJWKSRequiresBoundedKeysArray(t *testing.T) {
	for name, body := range map[string]string{
		"missing":   "{}",
		"null":      "{\"keys\":null}",
		"non-array": "{\"keys\":{}}",
		"over cap":  "{\"keys\":[" + strings.Repeat("null,", MaxJWKSKeys) + "null]}",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseJWKS([]byte(body))
			assertError(t, err, ErrJwksFailed)
		})
	}
	_, err := ParseJWKS([]byte("{\"keys\":[" + strings.Repeat("null,", MaxJWKSKeys-1) + "null]}"))
	assertError(t, err, nil)
}
