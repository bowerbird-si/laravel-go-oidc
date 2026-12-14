package apple

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

var testNow = time.Unix(1200, 0)

func must[T any](t testing.TB, value T, err error) T {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/keys/" + name)
	return must(t, data, err)
}

func assertError(t testing.TB, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}

func secretPEM(t testing.TB, scalar, point []byte, curve asn1.ObjectIdentifier, attrs []byte) []byte {
	t.Helper()
	var inner struct {
		Version    int
		Scalar     []byte
		Parameters asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
		Point      asn1.BitString        `asn1:"optional,explicit,tag:1"`
	}
	inner.Version, inner.Scalar, inner.Parameters = 1, scalar, curve
	if point != nil {
		inner.Point = asn1.BitString{Bytes: point, BitLength: len(point) * 8}
	}
	innerBytes, err := asn1.Marshal(inner)
	must(t, innerBytes, err)
	var outer struct {
		Version   int
		Algorithm struct {
			OID   asn1.ObjectIdentifier
			Curve asn1.ObjectIdentifier
		}
		Private []byte
		Attrs   asn1.RawValue `asn1:"optional"`
	}
	outer.Algorithm.OID, outer.Algorithm.Curve = oidEC, oidP256
	outer.Private, outer.Attrs.FullBytes = innerBytes, attrs
	der, err := asn1.Marshal(outer)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(t, der, err)})
}

// Public generator point for the synthetic P-256 test scalar 1.
const generator = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"

func signingFixture(t testing.TB) (SigningKey, []byte, []byte) {
	t.Helper()
	scalar := make([]byte, 32)
	scalar[31] = 1
	point, err := hex.DecodeString(generator)
	must(t, point, err)
	raw := secretPEM(t, scalar, point, nil, nil)
	key, err := ParseSigningKey(raw)
	return must(t, key, err), scalar, point
}

func TestSigningKeyDERAndPEM(t *testing.T) {
	_, scalar, point := signingFixture(t)
	mismatch := bytes.Clone(point)
	mismatch[31] ^= 1
	valid := secretPEM(t, scalar, point, oidP256, nil)
	for _, test := range []struct {
		name string
		pem  []byte
		want error
	}{
		{"explicit P-256", valid, nil},
		{"CRLF", bytes.ReplaceAll(valid, []byte("\n"), []byte("\r\n")), nil},
		{"missing public point", secretPEM(t, scalar, nil, nil, nil), ErrInvalidSigningKey},
		{"mismatched public point", secretPEM(t, scalar, mismatch, nil, nil), ErrInvalidSigningKey},
		{"31 byte scalar", secretPEM(t, scalar[1:], point, nil, nil), ErrInvalidSigningKey},
		{"zero scalar", secretPEM(t, make([]byte, 32), point, nil, nil), ErrInvalidSigningKey},
		{"wrong curve", secretPEM(t, scalar, point, asn1.ObjectIdentifier{1, 3, 132, 0, 34}, nil), ErrInvalidSigningKey},
		{"outer attributes", secretPEM(t, scalar, point, nil, []byte{0xa0, 0x00}), ErrInvalidSigningKey},
		{"extra PEM", append(bytes.Clone(valid), valid...), ErrInvalidSigningKey},
		{"wrong label", bytes.ReplaceAll(valid, []byte("PRIVATE KEY"), []byte("ENCRYPTED PRIVATE KEY")), ErrInvalidSigningKey},
		{"trailing data", append(bytes.Clone(valid), 'x'), ErrInvalidSigningKey},
		{"oversized", make([]byte, 4097), ErrSigningKeyTooLarge},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := ParseSigningKey(test.pem)
			assertError(t, err, test.want)
		})
	}
}

func TestClientSecretSigningAndRedaction(t *testing.T) {
	key, _, _ := signingFixture(t)
	secret, err := key.SignAt("TEAM123ABC", "KEY1234ABC", "com.example-app.web", MaxClientSecretTTL, testNow)
	must(t, secret, err)
	pubDER, err := x509.MarshalPKIXPublicKey(&key.key.PublicKey)
	must(t, pubDER, err)
	public, err := oidc.ParseVerificationKey(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})))
	must(t, public, err)
	header, claims, err := oidc.VerifyJWSSignature(secret.ExposeSecret(), []oidc.VerificationKey{public}, []oidc.Algorithm{oidc.ES256})
	assertError(t, err, nil)
	if header.KeyID != "KEY1234ABC" || claims["iss"] != "TEAM123ABC" || claims["sub"] != "com.example-app.web" ||
		claims["aud"] != Issuer || claims["iat"] != json.Number("1200") || claims["exp"] != json.Number("15553200") {
		t.Fatal("client-secret JWT metadata did not match Apple policy")
	}
	sig, err := jose.Decode(strings.Split(secret.ExposeSecret(), ".")[2])
	if err != nil || len(sig) != 64 {
		t.Fatal("expected 64 byte P1363 signature")
	}
	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("test", "key", key, "secret", secret, "nonce", ExactNonce("private nonce"))
	formatted := fmt.Sprintf("%+v %#v %v %#v", key, key, secret, secret) + logs.String()
	if strings.Contains(formatted, secret.ExposeSecret()) || strings.Contains(formatted, "private nonce") || !strings.Contains(formatted, "[REDACTED]") {
		t.Fatal("credential formatting was not redacted")
	}
	for _, test := range []struct {
		team, key, client string
		ttl               time.Duration
		now               time.Time
		want              error
	}{
		{"short", "KEY1234ABC", "com.example", time.Second, testNow, ErrInvalidIdentifier},
		{"TEAM123ABC", "KEY1234AB_", "com.example", time.Second, testNow, ErrInvalidIdentifier},
		{"TEAM123ABC", "KEY1234ABC", "com_example", time.Second, testNow, ErrInvalidIdentifier},
		{"TEAM123ABC", "KEY1234ABC", strings.Repeat("a", 256), time.Second, testNow, ErrInvalidIdentifier},
		{"TEAM123ABC", "KEY1234ABC", "com.example", 0, testNow, ErrInvalidTTL},
		{"TEAM123ABC", "KEY1234ABC", "com.example", time.Second + time.Nanosecond, testNow, ErrInvalidTTL},
		{"TEAM123ABC", "KEY1234ABC", "com.example", MaxClientSecretTTL + time.Second, testNow, ErrInvalidTTL},
		{"TEAM123ABC", "KEY1234ABC", "com.example", time.Second, time.Unix(-1, 0), ErrInvalidTime},
		{"TEAM123ABC", "KEY1234ABC", "com.example", time.Second, time.Unix(1<<63-1, 0), ErrInvalidTime},
	} {
		_, err := key.SignAt(test.team, test.key, test.client, test.ttl, test.now)
		assertError(t, err, test.want)
	}
}

func applePolicy(t testing.TB) IdentityPolicy {
	t.Helper()
	p, err := NewIdentityPolicy([]string{"com.example.ios", "com.example.web"})
	return must(t, p, err)
}

func testRSA(t testing.TB) (*rsa.PrivateKey, JWKS) {
	t.Helper()
	key, err := x509.ParsePKCS1PrivateKey(readFixture(t, "apple_test_rsa.der"))
	must(t, key, err)
	set, err := ParseJWKS(readFixture(t, "apple_test_jwks.json"))
	return key, must(t, set, err)
}

func identityClaims() map[string]any {
	return map[string]any{
		"iss": Issuer, "aud": "com.example.ios", "sub": "synthetic-subject", "iat": 1000, "exp": 1500,
		"email": "person@example.test", "email_verified": "true", "is_private_email": false,
		"nonce_supported": false, "real_user_status": 2, "auth_time": 999,
	}
}

func claimsBytes(t testing.TB, claims any) []byte {
	t.Helper()
	bytes, err := json.Marshal(claims)
	return must(t, bytes, err)
}

func signIdentity(t testing.TB, key *rsa.PrivateKey, header string, claims []byte) string {
	t.Helper()
	input := jose.Encoding.EncodeToString([]byte(header)) + "." + jose.Encoding.EncodeToString(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, sum[:])
	must(t, sig, err)
	return input + "." + jose.Encoding.EncodeToString(sig)
}

const rsaHeader = `{"alg":"RS256","kid":"synthetic-rsa"}`

func TestIdentityClaimsAndNonce(t *testing.T) {
	key, set := testRSA(t)
	policy := applePolicy(t)
	claims := identityClaims()
	claims["aud"] = []string{"com.example.web", "com.example.ios"}
	claims["nonce"] = "challenge"
	token := signIdentity(t, key, rsaHeader, claimsBytes(t, claims))
	identity, err := set.VerifyAt(token, policy, ExactNonce("challenge"), testNow)
	must(t, identity, err)
	if identity.Sub != "synthetic-subject" || identity.Aud != "com.example.web" || identity.Email == nil ||
		identity.EmailVerified == nil || !*identity.EmailVerified || identity.IsPrivateEmail == nil || *identity.IsPrivateEmail ||
		identity.AuthTime == nil || *identity.AuthTime != 999 || identity.RealUserStatus == nil || *identity.RealUserStatus != 2 ||
		identity.NonceSupported == nil || *identity.NonceSupported {
		t.Fatal("identity claim mapping failed")
	}
	_, err = set.VerifyAt(token, policy, ExactNonce("wrong"), testNow)
	assertError(t, err, oidc.ErrInvalidNonce)
	hash := sha256.Sum256([]byte("challenge"))
	claims["nonce"] = hex.EncodeToString(hash[:])
	token = signIdentity(t, key, rsaHeader, claimsBytes(t, claims))
	_, err = set.VerifyAt(token, policy, SHA256HexNonce("challenge"), testNow)
	assertError(t, err, nil)
	_, err = set.VerifyAt(token, policy, SHA256HexNonce(""), testNow)
	assertError(t, err, oidc.ErrInvalidNonce)

	for _, test := range []struct {
		claim string
		value any
		want  error
	}{
		{"iss", Issuer + "/", oidc.ErrInvalidClaims},
		{"aud", []string{"com.example.ios", "untrusted"}, oidc.ErrInvalidClaims},
		{"aud", []string{}, oidc.ErrInvalidClaims},
		{"aud", []any{"com.example.ios", true}, oidc.ErrInvalidClaims},
		{"aud", "COM.EXAMPLE.IOS", oidc.ErrInvalidClaims},
		{"sub", " \t", oidc.ErrInvalidClaims},
		{"email", nil, oidc.ErrInvalidClaims},
		{"email_verified", "TRUE", oidc.ErrInvalidClaims},
		{"is_private_email", 0, oidc.ErrInvalidClaims},
		{"nonce_supported", "false", oidc.ErrInvalidClaims},
		{"real_user_status", 3, oidc.ErrInvalidClaims},
		{"auth_time", 1.5, oidc.ErrInvalidClaims},
		{"iat", -1, oidc.ErrInvalidClaims},
		{"iat", 1261, oidc.ErrInvalidIssuedAt},
		{"iat", 1500, oidc.ErrInvalidIssuedAt},
		{"exp", 1499.5, oidc.ErrInvalidClaims},
		{"exp", 1140, oidc.ErrTokenExpired},
		{"exp", 1141, nil},
		{"nbf", 1261, oidc.ErrTokenNotYetValid},
		{"nbf", 1260, nil},
		{"nonce", 2, oidc.ErrInvalidNonce},
	} {
		t.Run(fmt.Sprint(test.claim, "=", test.value), func(t *testing.T) {
			raw := identityClaims()
			raw[test.claim] = test.value
			_, err := set.VerifyAt(signIdentity(t, key, rsaHeader, claimsBytes(t, raw)), policy, nil, testNow)
			assertError(t, err, test.want)
		})
	}
	for _, name := range []string{"iat", "exp"} {
		raw := identityClaims()
		delete(raw, name)
		_, err := set.VerifyAt(signIdentity(t, key, rsaHeader, claimsBytes(t, raw)), policy, nil, testNow)
		assertError(t, err, oidc.ErrInvalidClaims)
	}
	missing := signIdentity(t, key, rsaHeader, claimsBytes(t, identityClaims()))
	_, err = set.VerifyAt(missing, policy, ExactNonce("challenge"), testNow)
	assertError(t, err, oidc.ErrInvalidNonce)
	strict, err := policy.WithClockSkew(0)
	must(t, strict, err)
	_, err = set.VerifyAt(missing, strict, nil, time.Unix(1500, 0))
	assertError(t, err, oidc.ErrTokenExpired)
	for _, skew := range []time.Duration{-time.Second, 301 * time.Second, time.Millisecond} {
		_, err := policy.WithClockSkew(skew)
		assertError(t, err, oidc.ErrInvalidConfig)
	}
	for _, aud := range [][]string{nil, {""}, {"a b"}, {"a\u0000b"}, {"a\u00a0b"}} {
		_, err := NewIdentityPolicy(aud)
		assertError(t, err, oidc.ErrInvalidConfig)
	}
}

func TestIdentityJOSEChecks(t *testing.T) {
	key, set := testRSA(t)
	policy := applePolicy(t)
	claims := claimsBytes(t, identityClaims())
	for header, want := range map[string]error{
		`{"alg":"RS256"}`:                                             oidc.ErrInvalidToken,
		`{"alg":"RS256","kid":"missing"}`:                             oidc.ErrUnknownKeyID,
		`{"alg":"RS256","kid":"synthetic-rsa","typ":"logout+jwt"}`:    oidc.ErrInvalidToken,
		`{"alg":"RS256","kid":"synthetic-rsa","typ":"JWT"}`:           nil,
		`{"alg":"RS256","kid":"synthetic-rsa","jwk":null}`:            oidc.ErrInvalidToken,
		`{"alg":"RS256","kid":"synthetic-rsa","crit":[]}`:             oidc.ErrInvalidToken,
		`{"alg":"RS256","kid":"synthetic-rsa","kid":"synthetic-rsa"}`: oidc.ErrInvalidToken,
		`{"alg":"none","kid":"synthetic-rsa"}`:                        oidc.ErrDisallowedAlgorithm,
		`{"alg":"HS256","kid":"synthetic-rsa"}`:                       oidc.ErrDisallowedAlgorithm,
		`{"alg":"ES256","kid":"synthetic-rsa"}`:                       oidc.ErrAlgorithmNotAllowed,
	} {
		t.Run(header, func(t *testing.T) {
			_, err := set.VerifyAt(signIdentity(t, key, header, claims), policy, nil, testNow)
			assertError(t, err, want)
		})
	}
	duplicate := bytes.Replace(claims, []byte(`"sub":`), []byte(`"sub":"other","sub":`), 1)
	_, err := set.VerifyAt(signIdentity(t, key, rsaHeader, duplicate), policy, nil, testNow)
	assertError(t, err, oidc.ErrInvalidToken)
	valid := signIdentity(t, key, rsaHeader, claims)
	_, err = set.VerifyAt(valid+"=", policy, nil, testNow)
	assertError(t, err, oidc.ErrInvalidToken)
	parts := strings.Split(valid, ".")
	parts[2] = jose.Encoding.EncodeToString(make([]byte, 256))
	_, err = set.VerifyAt(strings.Join(parts, "."), policy, nil, testNow)
	assertError(t, err, oidc.ErrInvalidSignature)
}

func verifierWith(t *testing.T, transport oidc.TransportFunc) *IdentityVerifier {
	t.Helper()
	v, err := NewIdentityVerifier(applePolicy(t))
	must(t, v, err)
	replaced, err := v.WithTransport(transport)
	return must(t, replaced, err)
}

func TestAppleJWKSOnlineAndOffline(t *testing.T) {
	key, _ := testRSA(t)
	valid := readFixture(t, "apple_test_jwks.json")
	var snapshot struct {
		Keys []map[string]any `json:"keys"`
	}
	assertError(t, json.Unmarshal(valid, &snapshot), nil)
	token := signIdentity(t, key, rsaHeader, claimsBytes(t, identityClaims()))
	malformed := map[string][]byte{
		"invalid JSON":     []byte(`{"keys":]`),
		"duplicate":        []byte(`{"keys":[],"keys":[]}`),
		"nested duplicate": bytes.Replace(valid, []byte(`"kty":"RSA"`), []byte(`"kty":"RSA","custom":{"name":1,"name":2}`), 1),
		"deep":             []byte(`{"keys":[],"nested":` + strings.Repeat("[", 65) + "0" + strings.Repeat("]", 65) + "}"),
		"trailing":         append(bytes.Clone(valid), []byte("{}")...),
		"oversized":        make([]byte, oidc.MaxResponseBytes+1),
		"too many keys":    claimsBytes(t, map[string]any{"keys": make([]any, oidc.MaxJWKSKeys+1)}),
	}
	for label, field := range map[string]string{
		"null use": "use", "null key_ops": "key_ops", "null alg": "alg",
	} {
		entry := snapshot.Keys[0]
		original, existed := entry[field]
		entry[field] = nil
		malformed[label] = claimsBytes(t, snapshot)
		if existed {
			entry[field] = original
		} else {
			delete(entry, field)
		}
	}
	for field, value := range map[string]any{"use": "enc", "key_ops": []string{"sign"}, "alg": "PS256", "kid": ""} {
		entry := snapshot.Keys[0]
		original, existed := entry[field]
		entry[field] = value
		malformed["ineligible "+field] = claimsBytes(t, snapshot)
		if existed {
			entry[field] = original
		} else {
			delete(entry, field)
		}
	}
	for _, field := range []string{"n", "e"} {
		entry := snapshot.Keys[0]
		original := entry[field].(string)
		raw, err := jose.Decode(original)
		must(t, raw, err)
		entry[field] = jose.Encoding.EncodeToString(append([]byte{0}, raw...))
		malformed["noncanonical "+field] = claimsBytes(t, snapshot)
		generic, err := oidc.ParseJWKS(malformed["noncanonical "+field])
		must(t, generic, err)
		if len(generic.VerificationKeys()) != 1 {
			t.Fatalf("generic OIDC did not normalize %s", field)
		}
		entry[field] = original
	}
	for mode, body := range malformed {
		t.Run(mode, func(t *testing.T) {
			_, err := ParseJWKS(body)
			assertError(t, err, oidc.ErrJwksFailed)
			var calls int
			v := verifierWith(t, func(context.Context, oidc.HTTPRequest) (oidc.HTTPResponse, error) {
				calls++
				return oidc.HTTPResponse{StatusCode: 200, Body: body}, nil
			})
			for range 2 {
				_, err = v.VerifyAt(t.Context(), token, nil, testNow)
				assertError(t, err, oidc.ErrJwksFailed)
			}
			if calls != 1 {
				t.Fatal("failed JWKS did not cool down")
			}
		})
	}
}

func TestApplePinnedTransportRotationAndCooldown(t *testing.T) {
	key, _ := testRSA(t)
	raw := readFixture(t, "apple_test_jwks.json")
	token := signIdentity(t, key, rsaHeader, claimsBytes(t, identityClaims()))
	var calls atomic.Int32
	v := verifierWith(t, func(_ context.Context, req oidc.HTTPRequest) (oidc.HTTPResponse, error) {
		calls.Add(1)
		if req.URL != JWKSURL || req.Method != http.MethodGet || len(req.Body) != 0 {
			t.Error("untrusted Apple endpoint or unexpected request")
		}
		return oidc.HTTPResponse{StatusCode: 200, Body: raw}, nil
	})
	esKey, _, _ := signingFixture(t)
	es, err := esKey.SignAt("TEAM123ABC", "KEY1234ABC", "com.example.ios", time.Hour, testNow)
	must(t, es, err)
	_, err = v.VerifyAt(t.Context(), es.ExposeSecret(), nil, testNow)
	assertError(t, err, oidc.ErrAlgorithmNotAllowed)
	if calls.Load() != 0 {
		t.Fatal("ES256 reached the Apple JWKS transport")
	}
	var group sync.WaitGroup
	for range 12 {
		group.Go(func() {
			_, err := v.VerifyAt(t.Context(), token, nil, testNow)
			if err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	parts := strings.Split(token, ".")
	parts[2] = jose.Encoding.EncodeToString(make([]byte, 256))
	_, err = v.VerifyAt(t.Context(), strings.Join(parts, "."), nil, testNow)
	assertError(t, err, oidc.ErrInvalidSignature)
	unknown := signIdentity(t, key, `{"alg":"RS256","kid":"unknown"}`, claimsBytes(t, identityClaims()))
	_, err = v.VerifyAt(t.Context(), unknown, nil, testNow)
	assertError(t, err, oidc.ErrUnknownKeyID)
	if calls.Load() != 1 {
		t.Fatal("unexpected Apple refresh")
	}

	calls.Store(0)
	v = verifierWith(t, func(context.Context, oidc.HTTPRequest) (oidc.HTTPResponse, error) {
		if calls.Add(1) == 1 {
			return oidc.HTTPResponse{StatusCode: 200, Body: bytes.ReplaceAll(raw, []byte("synthetic-rsa"), []byte("old-key"))}, nil
		}
		return oidc.HTTPResponse{StatusCode: 200, Body: raw}, nil
	})
	v.cache.Cooldown = 0
	old := signIdentity(t, key, `{"alg":"RS256","kid":"old-key"}`, claimsBytes(t, identityClaims()))
	_, err = v.VerifyAt(t.Context(), old, nil, testNow)
	assertError(t, err, nil)
	_, err = v.VerifyAt(t.Context(), token, nil, testNow)
	assertError(t, err, nil)
	if calls.Load() != 2 {
		t.Fatal("Apple key did not rotate once")
	}

	calls.Store(0)
	v = verifierWith(t, func(context.Context, oidc.HTTPRequest) (oidc.HTTPResponse, error) {
		calls.Add(1)
		return oidc.HTTPResponse{StatusCode: http.StatusFound, Headers: http.Header{"Location": {"https://untrusted.example"}}}, nil
	})
	for range 2 {
		_, err := v.VerifyAt(t.Context(), token, nil, testNow)
		assertError(t, err, oidc.ErrJwksFailed)
	}
	if calls.Load() != 1 {
		t.Fatal("Apple failed request bypassed cooldown")
	}
}

func TestAppleReferenceVector(t *testing.T) {
	var ref struct {
		Token string
		JWKS  json.RawMessage
	}
	assertError(t, json.Unmarshal(readFixture(t, "apple_rsa_vector.json"), &ref), nil)
	set, err := ParseJWKS(ref.JWKS)
	must(t, set, err)
	result, err := set.VerifyAt(ref.Token, applePolicy(t), nil, testNow)
	must(t, result, err)
	if result.Sub != "synthetic-subject" || result.EmailVerified == nil || !*result.EmailVerified || result.IsPrivateEmail == nil || *result.IsPrivateEmail {
		t.Fatal("Apple reference vector claims differ")
	}
}

func TestAppleIdentityVerifierCancellation(t *testing.T) {
	key, _ := testRSA(t)
	raw := readFixture(t, "apple_test_jwks.json")
	token := signIdentity(t, key, rsaHeader, claimsBytes(t, identityClaims()))
	started := make(chan struct{})
	var calls atomic.Int32
	v := verifierWith(t, func(ctx context.Context, _ oidc.HTTPRequest) (oidc.HTTPResponse, error) {
		if calls.Add(1) == 1 {
			close(started)
			<-ctx.Done()
			return oidc.HTTPResponse{}, fmt.Errorf("transport credentials: %w", ctx.Err())
		}
		return oidc.HTTPResponse{StatusCode: http.StatusOK, Body: raw}, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := v.VerifyAt(ctx, token, nil, testNow)
		result <- err
	}()
	<-started
	cancel()
	assertError(t, <-result, context.Canceled)
	identity, err := v.VerifyAt(t.Context(), token, nil, testNow)
	if err != nil || identity.Sub != "synthetic-subject" || calls.Load() != 2 {
		t.Fatalf("healthy verification failed after cancellation: %v", err)
	}

	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		calls.Store(0)
		v := verifierWith(t, func(context.Context, oidc.HTTPRequest) (oidc.HTTPResponse, error) {
			calls.Add(1)
			return oidc.HTTPResponse{}, fmt.Errorf("transport credentials: %w", cause)
		})
		for range 2 {
			_, err := v.VerifyAt(t.Context(), token, nil, testNow)
			assertError(t, err, cause)
			assertError(t, err, oidc.ErrJwksFailed)
			if strings.Contains(err.Error(), "transport credentials") {
				t.Fatal("verification error leaked transport details")
			}
		}
		if calls.Load() != 1 {
			t.Fatal("provider failure bypassed cooldown")
		}
	}
}
