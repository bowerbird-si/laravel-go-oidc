package laraveloidc_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/apple"
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
	laravel "go.laravel.com"
)

func TestAppleEnvironmentAndSharedJWKS(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	env := oidcEnv()
	env["APPLE_CLIENT_IDS"] = "com.example.ios, com.example.web"
	env["APPLE_CLOCK_SKEW_SECONDS"] = "0"
	jwks := readFixture(t, "../apple/testdata/keys/apple_test_jwks.json")
	var fetches atomic.Int32
	var configured *laraveloidc.AppleConfig
	pkg := laraveloidc.NewApple(func(cfg *laraveloidc.AppleConfig) {
		configured = cfg
		cfg.Now = func() time.Time { return now }
		cfg.Transport.RoundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodGet || req.URL.String() != apple.JWKSURL {
				return nil, fmt.Errorf("unexpected Apple JWKS request %s %s", req.Method, req.URL)
			}
			fetches.Add(1)
			return fixtureResponse(http.StatusOK, jwks), nil
		})
	})
	app := boot(t, appOptions(env, laraveloidc.New(), pkg))
	first := app.Context(context.Background())
	second := app.Context(context.Background())
	verifier := laraveloidc.AppleFrom(first)
	if verifier != laraveloidc.AppleFrom(second) {
		t.Fatal("application did not reuse the registered Apple verifier")
	}

	cfg := laraveloidc.AppleConfigFrom(first)
	wantIDs := []string{"com.example.ios", "com.example.web"}
	if !slices.Equal(cfg.ClientIDs, wantIDs) || cfg.ClockSkew != 0 {
		t.Fatal("did not load the Apple audience list and explicit zero clock skew")
	}
	cfg.ClientIDs[0], configured.ClientIDs[1] = "changed", "changed"
	if !slices.Equal(laraveloidc.AppleConfigFrom(second).ClientIDs, wantIDs) {
		t.Error("registered Apple config changed through a public config copy")
	}

	key := testRSAKey(t)
	claims := map[string]any{
		"iss": apple.Issuer, "aud": wantIDs, "sub": "apple-user", "nonce": "saved-nonce",
		"iat": now.Unix(), "exp": now.Add(time.Second).Unix(),
	}
	token := signTestToken(t, key, claims)
	nonce := apple.ExactNonce("saved-nonce")
	got, err := verifier.VerifyAt(first, token, nonce, now)
	if err != nil || got.Sub != "apple-user" {
		t.Fatalf("verify with AppleFrom = %v, %v", got, err)
	}
	got, err = laraveloidc.VerifyAppleIdentity(second, token, nonce)
	if err != nil || got.Sub != "apple-user" {
		t.Fatalf("verify with helper = %v, %v", got, err)
	}
	if _, err := laraveloidc.VerifyAppleIdentity(second, token, apple.ExactNonce("wrong")); !errors.Is(err, oidc.ErrInvalidNonce) {
		t.Fatalf("expected nonce mismatch, got %v", err)
	}
	claims["exp"] = now.Unix()
	if _, err := laraveloidc.VerifyAppleIdentity(second, signTestToken(t, key, claims), nonce); !errors.Is(err, oidc.ErrTokenExpired) {
		t.Fatalf("expected no clock tolerance, got %v", err)
	}
	if fetches.Load() != 1 {
		t.Errorf("Apple JWKS fetched %d times, want one shared load", fetches.Load())
	}
}

func TestAppleRejectsInvalidStartupConfig(t *testing.T) {
	for _, tt := range []struct{ name, value string }{
		{"APPLE_CLIENT_IDS", ""}, {"APPLE_CLIENT_IDS", "com.example.ios,"},
		{"APPLE_CLIENT_IDS", "com.example.ios, com.example.bad id"},
		{"APPLE_CLOCK_SKEW_SECONDS", "-1"}, {"APPLE_CLOCK_SKEW_SECONDS", "301"},
		{"APPLE_CLOCK_SKEW_SECONDS", "sixty"}, {"APPLE_CLOCK_SKEW_SECONDS", "9223372036854775807"},
	} {
		t.Run(tt.name+"/"+tt.value, func(t *testing.T) {
			env := map[string]string{"APPLE_CLIENT_IDS": "com.example.ios", tt.name: tt.value}
			_, err := laravel.New(appOptions(env, laraveloidc.NewApple()))
			if !errors.Is(err, oidc.ErrInvalidConfig) || !strings.Contains(err.Error(), tt.name) {
				t.Fatalf("expected invalid %s, got %v", tt.name, err)
			}
		})
	}
	_, err := laravel.New(appOptions(map[string]string{"APP_ENV": "production", "APPLE_CLIENT_IDS": "com.example.ios"},
		laraveloidc.NewApple(func(cfg *laraveloidc.AppleConfig) { cfg.Transport.AllowInsecureHTTPForTesting = true })))
	if !errors.Is(err, oidc.ErrInvalidConfig) {
		t.Fatalf("expected insecure Apple transport to fail startup, got %v", err)
	}
}

func TestAppleDefaultClockSkew(t *testing.T) {
	app := boot(t, appOptions(map[string]string{"APPLE_CLIENT_IDS": "com.example.ios"}, &laraveloidc.ApplePackage{}))
	if got := laraveloidc.AppleConfigFrom(app.Context(context.Background())).ClockSkew; got != 60*time.Second {
		t.Errorf("default Apple clock skew = %v, want 60s", got)
	}
}
