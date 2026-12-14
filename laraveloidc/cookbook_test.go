package laraveloidc_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/apple"
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
	laravel "go.laravel.com"
)

func startLogin(ctx context.Context, save func(oidc.AuthorizationState) error) (string, error) {
	request, err := laraveloidc.AuthorizationURL(ctx, nil)
	if err != nil {
		return "", err
	}
	if err := save(request.State); err != nil {
		return "", err
	}
	return request.URL, nil
}

func completeLogin(
	ctx context.Context,
	code, returnedState string,
	take func(string) (oidc.AuthorizationState, bool),
) (oidc.User, error) {
	saved, ok := take(returnedState)
	if !ok {
		return oidc.User{}, oidc.ErrInvalidState
	}
	return laraveloidc.ExchangeCode(ctx, code, returnedState, saved)
}

func profile(user oidc.User) (string, []string) {
	name := user.DisplayName("given_name|family_name")
	if name == "" {
		name = user.Name
	}
	return name, user.ClaimStringList("realm_access.roles")
}

func logoutURL(ctx context.Context, user oidc.User, logoutState string) (string, error) {
	return laraveloidc.LogoutURL(ctx, oidc.LogoutParams{
		IDTokenHint:           user.Tokens.IDToken,
		PostLogoutRedirectURI: "https://app.example.com/signed-out",
		State:                 logoutState,
	})
}

func manualClient(clientID, secret, publicKey string) (*oidc.Client, error) {
	key, err := oidc.ParseVerificationKey(publicKey)
	if err != nil {
		return nil, err
	}
	cfg := oidc.NewConfig(
		"https://idp.example.com", clientID, secret,
		"https://app.example.com/callback",
	)
	cfg.Discover = false
	cfg.AuthorizationEndpoint = "https://idp.example.com/authorize"
	cfg.TokenEndpoint = "https://idp.example.com/token"
	cfg.AllowedAlgorithms = []oidc.Algorithm{oidc.RS256}
	cfg.StaticKeys = []oidc.VerificationKey{key}
	return oidc.NewClient(cfg)
}

type fixtureTransport map[string][]byte

func (f fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, ok := f[req.Method+" "+req.URL.String()]
	if !ok {
		return nil, errors.New("unexpected fixture request")
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}, nil
}

func offlineOIDC(replies fixtureTransport, now time.Time) *laraveloidc.Package {
	return laraveloidc.New(func(cfg *laraveloidc.Config) {
		cfg.Transport = oidc.HTTPTransport{RoundTripper: replies}
		cfg.Now = func() time.Time { return now }
	})
}

func appleClientSecret(r io.Reader, teamID, keyID, clientID string) (apple.ClientSecret, error) {
	p8, err := io.ReadAll(io.LimitReader(r, 4097))
	defer clear(p8)
	if err != nil {
		return apple.ClientSecret{}, err
	}
	key, err := apple.ParseSigningKey(p8)
	if err != nil {
		return apple.ClientSecret{}, err
	}
	return key.Sign(teamID, keyID, clientID, time.Hour)
}

func appleVerifier() (*apple.IdentityVerifier, error) {
	policy, err := apple.NewIdentityPolicy([]string{"com.example.ios", "com.example.web"})
	if err != nil {
		return nil, err
	}
	return apple.NewIdentityVerifier(policy)
}

func verifyNative(
	ctx context.Context, verifier *apple.IdentityVerifier, identityToken, savedNonce string,
) (apple.Identity, error) {
	var nonce *apple.NonceCheck = apple.SHA256HexNonce(savedNonce)
	return verifier.Verify(ctx, identityToken, nonce)
}

func verifySnapshot(jwks []byte, token, savedNonce string, now time.Time) (apple.Identity, error) {
	policy, err := apple.NewIdentityPolicy([]string{"com.example.ios"})
	if err != nil {
		return apple.Identity{}, err
	}
	snapshot, err := apple.ParseJWKS(jwks)
	if err != nil {
		return apple.Identity{}, err
	}
	return snapshot.VerifyAt(token, policy, apple.ExactNonce(savedNonce), now)
}

func verifyAppleLogin(ctx context.Context, identityToken, savedNonce string) (apple.Identity, error) {
	return laraveloidc.VerifyAppleIdentity(ctx, identityToken, apple.ExactNonce(savedNonce))
}

func oidcOptions() laravel.Options {
	return laravel.Options{Packages: []laravel.Package{laraveloidc.New()}}
}

func appleOptions() laravel.Options {
	return laravel.Options{Packages: []laravel.Package{laraveloidc.NewApple()}}
}

// TestCookbookOIDC exercises the login, claims, logout, and fixture transport recipes.
func TestCookbookOIDC(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	env := oidcEnv()
	env["OIDC_END_SESSION_ENDPOINT"] = issuer + "/logout?mode=browser"
	replies := fixtureTransport{
		"GET " + issuer + "/.well-known/openid-configuration": []byte(`{
			"issuer":"https://idp.example.com",
			"authorization_endpoint":"https://idp.example.com/authorize",
			"token_endpoint":"https://idp.example.com/token",
			"jwks_uri":"https://idp.example.com/jwks"
		}`),
		"GET " + issuer + "/jwks": readFixture(t, "../apple/testdata/keys/apple_test_jwks.json"),
	}
	boot(t, appOptions(env, oidcOptions().Packages...))
	app := boot(t, appOptions(env, offlineOIDC(replies, now)))
	ctx := app.Context(context.Background())

	sessions := make(map[string]oidc.AuthorizationState)
	start, err := startLogin(ctx, func(state oidc.AuthorizationState) error {
		sessions[state.State] = state
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := url.Parse(start)
	if err != nil {
		t.Fatal(err)
	}
	query := redirect.Query()
	state := query.Get("state")
	saved := sessions[state]
	if state == "" || saved.Nonce == "" || query.Get("nonce") != saved.Nonce ||
		query.Get("code_challenge_method") != "S256" ||
		query.Get("code_challenge") != oidc.PKCEChallenge(saved.CodeVerifier) {
		t.Fatal("redirect parameters did not match saved state")
	}

	idToken := signTestToken(t, testRSAKey(t), map[string]any{
		"iss": issuer, "aud": clientID, "sub": "account-42",
		"nonce": saved.Nonce, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
		"email": "account@example.com", "given_name": "Example", "family_name": "Member",
		"realm_access": map[string]any{"roles": []string{"editor"}},
	})
	replies["POST "+issuer+"/token"] = encodeJSON(t, map[string]string{
		"access_token": "fixture-access-token", "token_type": "Bearer", "id_token": idToken,
	})
	take := func(key string) (oidc.AuthorizationState, bool) {
		saved, ok := sessions[key]
		delete(sessions, key)
		return saved, ok
	}
	user, err := completeLogin(ctx, "fixture-code", state, take)
	if err != nil {
		t.Fatal(err)
	}
	name, roles := profile(user)
	if user.Sub != "account-42" || name != "Example Member" || len(roles) != 1 || roles[0] != "editor" {
		t.Fatal("profile did not contain the expected subject, display name, and roles")
	}
	if _, err := completeLogin(ctx, "fixture-code", state, take); !errors.Is(err, oidc.ErrInvalidState) {
		t.Fatalf("replayed callback returned %v", err)
	}

	logout, err := logoutURL(ctx, user, "logout-state")
	if err != nil {
		t.Fatal(err)
	}
	target, err := url.Parse(logout)
	if err != nil {
		t.Fatal(err)
	}
	query = target.Query()
	if target.Path != "/logout" || query.Get("mode") != "browser" ||
		query.Get("client_id") != clientID || query.Get("id_token_hint") != idToken ||
		query.Get("state") != "logout-state" || query.Get("post_logout_redirect_uri") != "https://app.example.com/signed-out" {
		t.Fatal("logout URL lost parameters")
	}

	publicKey := pem.EncodeToMemory(&pem.Block{
		Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&testRSAKey(t).PublicKey),
	})
	client, err := manualClient(clientID, clientSecret, string(publicKey))
	if err != nil {
		t.Fatal(err)
	}
	verified, err := client.VerifyIDTokenAt(ctx, idToken, &saved.Nonce, nil, now)
	if err != nil || verified.Claims.Subject != user.Sub {
		t.Fatalf("manual verification returned %v", err)
	}
}

// TestCookbookApple covers server-side signing and both identity verification paths.
func TestCookbookApple(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	p8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	secret, err := appleClientSecret(bytes.NewReader(p8), "ABCDEF1234", "KEYID12345", "com.example.ios")
	if err != nil || strings.Count(secret.ExposeSecret(), ".") != 2 {
		t.Fatalf("signing returned %v", err)
	}

	now := time.Unix(1_700_000_000, 0)
	jwks := readFixture(t, "../apple/testdata/keys/apple_test_jwks.json")
	keyRSA := testRSAKey(t)
	claims := map[string]any{
		"iss": apple.Issuer, "aud": "com.example.ios", "sub": "apple-account",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": "saved-nonce",
	}
	token := signTestToken(t, keyRSA, claims)
	got, err := verifySnapshot(jwks, token, "saved-nonce", now)
	if err != nil || got.Sub != "apple-account" {
		t.Fatalf("offline verification returned %v", err)
	}

	env := map[string]string{"APPLE_CLIENT_IDS": "com.example.ios,com.example.web", "APPLE_CLOCK_SKEW_SECONDS": "60"}
	boot(t, appOptions(env, appleOptions().Packages...))
	app := boot(t, appOptions(env, laraveloidc.NewApple(func(cfg *laraveloidc.AppleConfig) {
		cfg.Now = func() time.Time { return now }
		cfg.Transport.RoundTripper = fixtureTransport{"GET " + apple.JWKSURL: jwks}
	})))
	got, err = verifyAppleLogin(app.Context(context.Background()), token, "saved-nonce")
	if err != nil || got.Sub != "apple-account" {
		t.Fatalf("Laravel verification returned %v", err)
	}

	verifier, err := appleVerifier()
	if err != nil {
		t.Fatal(err)
	}
	verifier, err = verifier.WithTransport(oidc.HTTPTransport{
		RoundTripper: fixtureTransport{"GET " + apple.JWKSURL: jwks},
	})
	if err != nil {
		t.Fatal(err)
	}
	current := time.Now()
	hash := sha256.Sum256([]byte("saved-nonce"))
	claims["iat"], claims["exp"], claims["nonce"] = current.Unix(), current.Add(time.Minute).Unix(), hex.EncodeToString(hash[:])
	hashedToken := signTestToken(t, keyRSA, claims)
	got, err = verifyNative(context.Background(), verifier, hashedToken, "saved-nonce")
	if err != nil || got.Sub != "apple-account" {
		t.Fatalf("native verification returned %v", err)
	}
	if _, err := verifyNative(context.Background(), verifier, hashedToken, "wrong"); !errors.Is(err, oidc.ErrInvalidNonce) {
		t.Fatalf("wrong native nonce returned %v", err)
	}
}
