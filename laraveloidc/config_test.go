package laraveloidc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
	laravel "go.laravel.com"
	"go.laravel.com/config"
)

const (
	issuer       = "https://idp.example.com"
	callback     = "https://app.example.com/callback"
	clientID     = "web-app"
	clientSecret = "example-test-only-client-secret"
)

func oidcEnv() map[string]string {
	return map[string]string{
		"OIDC_BASE_URL": issuer, "OIDC_CLIENT_ID": clientID,
		"OIDC_CLIENT_SECRET": clientSecret, "OIDC_REDIRECT_URI": callback,
	}
}

func appOptions(vars map[string]string, packages ...laravel.Package) laravel.Options {
	env := map[string]string{
		"APP_ENV":          "testing",
		"APP_KEY":          "base64:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"APP_URL":          "https://app.example.com",
		"SESSION_DRIVER":   "memory",
		"CACHE_STORE":      "memory",
		"QUEUE_CONNECTION": "sync",
	}
	maps.Copy(env, vars)
	return laravel.Options{
		Env:      config.NewEnv(env),
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Packages: packages,
	}
}

func boot(t *testing.T, options laravel.Options) *laravel.App {
	t.Helper()
	app, err := laravel.New(options)
	if err != nil {
		t.Fatal(err)
	}
	return app
}

func TestOIDCEnvironment(t *testing.T) {
	publicKey := readFixture(t, "../apple/testdata/keys/apple_test_jwks.json")
	var jwks struct{ Keys []json.RawMessage }
	decodeJSON(t, publicKey, &jwks)
	key := string(jwks.Keys[0])
	env := oidcEnv()
	maps.Copy(env, map[string]string{
		"OIDC_ISSUER":                  "https://alias.example.com",
		"OIDC_REDIRECT":                "https://alias.example.com/callback",
		"OIDC_PUBLIC_KEY":              "unused-secondary-alias",
		"OIDC_VERIFY_JWT":              "true",
		"OIDC_ISSUER_DISCOVER":         "true",
		"OIDC_SCOPES":                  "openid, profile  offline_access",
		"OIDC_JWT_PUBLIC_KEY":          key,
		"OIDC_ALLOWED_ALGORITHMS":      "RS256, ES256",
		"OIDC_DISCOVER":                "false",
		"OIDC_AUTH_ENDPOINT":           issuer + "/authorize",
		"OIDC_TOKEN_ENDPOINT":          issuer + "/token",
		"OIDC_USERINFO_ENDPOINT":       issuer + "/userinfo",
		"OIDC_JWKS_URI":                issuer + "/jwks",
		"OIDC_END_SESSION_ENDPOINT":    issuer + "/logout",
		"OIDC_TOKEN_AUTH_METHOD":       "client_secret_post",
		"OIDC_REQUIRE_EMAIL":           "no",
		"OIDC_CLOCK_SKEW_SECONDS":      "17",
		"OIDC_REQUIRE_SINGLE_AUDIENCE": "0",
		"OIDC_TRUSTED_AUDIENCES":       "partner-one, partner-two",
		"OIDC_USES_NONCE":              "off",
		"OIDC_USES_PKCE":               "false",
		"OIDC_JWKS_CACHE_TTL_SECONDS":  "120",
	})
	t.Run("primary settings take precedence", func(t *testing.T) {
		app := boot(t, appOptions(env, &laraveloidc.Package{}))
		cfg := laraveloidc.ConfigFrom(app.Context(context.Background()))
		if cfg.BaseURL != issuer || cfg.RedirectURI != callback || cfg.ClientID != clientID ||
			cfg.ClientSecret != clientSecret || cfg.JWTPublicKey != key || len(cfg.StaticKeys) != 1 {
			t.Error("did not load primary provider settings")
		}
		if cfg.AuthorizationEndpoint != issuer+"/authorize" || cfg.TokenEndpoint != issuer+"/token" ||
			cfg.UserInfoEndpoint != issuer+"/userinfo" || cfg.JWKSURI != issuer+"/jwks" ||
			cfg.EndSessionEndpoint != issuer+"/logout" {
			t.Error("did not load endpoint overrides")
		}
		if cfg.Discover || cfg.RequireEmail || cfg.RequireSingleAudience || cfg.UsesNonce || cfg.UsesPKCE ||
			cfg.ClockSkew != 17*time.Second || cfg.JWKSCacheTTL != 120*time.Second ||
			cfg.TokenAuthMethod != oidc.ClientSecretPost {
			t.Error("did not load verification and exchange settings")
		}
		if !slices.Equal(cfg.Scopes, []string{"openid", "profile", "offline_access"}) ||
			!slices.Equal(cfg.AllowedAlgorithms, []oidc.Algorithm{oidc.RS256, oidc.ES256}) ||
			!slices.Equal(cfg.TrustedAudiences, []string{"partner-one", "partner-two"}) {
			t.Error("did not load configuration lists")
		}
	})
	t.Run("aliases when primary variables are unset", func(t *testing.T) {
		env := maps.Clone(env)
		for _, primary := range []string{"OIDC_BASE_URL", "OIDC_REDIRECT_URI", "OIDC_DISCOVER", "OIDC_JWT_PUBLIC_KEY"} {
			delete(env, primary)
		}
		env["OIDC_PUBLIC_KEY"] = key
		env["OIDC_ISSUER_DISCOVER"] = "false"
		app := boot(t, appOptions(env, laraveloidc.New()))
		cfg := laraveloidc.ConfigFrom(app.Context(context.Background()))
		if cfg.BaseURL != env["OIDC_ISSUER"] || cfg.RedirectURI != env["OIDC_REDIRECT"] ||
			cfg.JWTPublicKey != key || len(cfg.StaticKeys) != 1 || cfg.Discover {
			t.Error("did not load the environment aliases")
		}
	})
}

func TestOIDCRejectsInvalidStartupConfig(t *testing.T) {
	for _, tt := range []struct{ name, value string }{
		{"OIDC_DISCOVER", "sometimes"}, {"OIDC_ISSUER_DISCOVER", "sometimes"},
		{"OIDC_VERIFY_JWT", "false"}, {"OIDC_VERIFY_JWT", "maybe"},
		{"OIDC_REQUIRE_EMAIL", "maybe"}, {"OIDC_REQUIRE_SINGLE_AUDIENCE", "maybe"},
		{"OIDC_USES_NONCE", "maybe"}, {"OIDC_USES_PKCE", "maybe"},
		{"OIDC_CLOCK_SKEW_SECONDS", "-1"}, {"OIDC_CLOCK_SKEW_SECONDS", "601"},
		{"OIDC_CLOCK_SKEW_SECONDS", "not-a-number"}, {"OIDC_JWKS_CACHE_TTL_SECONDS", "9223372036854775807"},
		{"OIDC_ALLOWED_ALGORITHMS", "none"}, {"OIDC_ALLOWED_ALGORITHMS", "RS256,HS256"},
		{"OIDC_ALLOWED_ALGORITHMS", ","}, {"OIDC_TOKEN_AUTH_METHOD", "unsupported"},
		{"OIDC_TRUSTED_AUDIENCES", "audience,"}, {"OIDC_SCOPES", "email"},
		{"OIDC_BASE_URL", "https://user:password@idp.example.com"}, {"OIDC_JWT_PUBLIC_KEY", "bad-key"},
		{"OIDC_AUTH_ENDPOINT", "https://provider.test/#unexpected"},
		{"OIDC_TOKEN_ENDPOINT", "https://"}, {"OIDC_USERINFO_ENDPOINT", "/userinfo"},
		{"OIDC_JWKS_URI", "file:///tmp/jwks"}, {"OIDC_END_SESSION_ENDPOINT", "//provider.test/logout"},
		{"OIDC_REDIRECT_URI", "http://app.example.com/callback"}, {"OIDC_CLIENT_ID", ""},
	} {
		t.Run(tt.name+"/"+tt.value, func(t *testing.T) {
			env := oidcEnv()
			env[tt.name] = tt.value
			_, err := laravel.New(appOptions(env, laraveloidc.New()))
			if !errors.Is(err, oidc.ErrInvalidConfig) {
				t.Fatalf("expected invalid config, got %v", err)
			}
			if strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), "bad-key") {
				t.Error("startup error leaked the invalid URL credentials or key")
			}
		})
	}
}

func TestOIDCInsecureHTTPOnlyInTesting(t *testing.T) {
	for _, appEnv := range []string{"production", "local", "testing"} {
		t.Run(appEnv, func(t *testing.T) {
			env := oidcEnv()
			env["APP_ENV"] = appEnv
			env["OIDC_BASE_URL"] = "http://localhost:9000"
			pkg := laraveloidc.New(func(cfg *laraveloidc.Config) {
				cfg.AllowInsecureHTTPForTesting = true
			})
			_, err := laravel.New(appOptions(env, pkg))
			if appEnv == "testing" {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, oidc.ErrInvalidConfig) || !strings.Contains(err.Error(), "APP_ENV=testing") {
				t.Fatalf("expected testing-only override error, got %v", err)
			}
		})
	}
	env := oidcEnv()
	env["APP_ENV"] = "production"
	_, err := laravel.New(appOptions(env, laraveloidc.New(func(cfg *laraveloidc.Config) {
		cfg.Transport.AllowInsecureHTTPForTesting = true
	})))
	if !errors.Is(err, oidc.ErrInvalidConfig) {
		t.Fatalf("expected HTTPS-only transport error, got %v", err)
	}
}

func TestOIDCConfigSnapshot(t *testing.T) {
	var configured *laraveloidc.Config
	app := boot(t, appOptions(oidcEnv(), laraveloidc.New(func(cfg *laraveloidc.Config) {
		configured = cfg
		cfg.TrustedAudiences = []string{"partner"}
	})))
	ctx := app.Context(context.Background())
	cfg := laraveloidc.ConfigFrom(ctx)
	cfg.Scopes[0], cfg.AllowedAlgorithms[0], cfg.TrustedAudiences[0] = "changed", oidc.ES256, "changed"
	configured.Scopes[1], configured.TrustedAudiences[0] = "changed", "changed"
	cfg = laraveloidc.ConfigFrom(ctx)
	if !slices.Equal(cfg.Scopes, oidc.DefaultScopes()) ||
		!slices.Equal(cfg.AllowedAlgorithms, []oidc.Algorithm{oidc.RS256}) ||
		!slices.Equal(cfg.TrustedAudiences, []string{"partner"}) {
		t.Error("registered config changed through a public config copy")
	}
	if laraveloidc.From(ctx) != laraveloidc.From(app.Context(context.Background())) {
		t.Error("application did not reuse the registered client")
	}
}

func TestConfigRedaction(t *testing.T) {
	oidcConfig := laraveloidc.Config{
		Config:       oidc.NewConfig("https://idp.example.com/?credential="+clientSecret, clientID, clientSecret, callback),
		JWTPublicKey: clientSecret,
	}
	appleConfig := laraveloidc.AppleConfig{ClientIDs: []string{clientSecret}}
	for _, cfg := range []any{oidcConfig, &oidcConfig, appleConfig, &appleConfig} {
		var log bytes.Buffer
		slog.New(slog.NewJSONHandler(&log, nil)).Info("settings", "config", cfg)
		for _, output := range []string{fmt.Sprint(cfg), fmt.Sprintf("%+v", cfg), fmt.Sprintf("%#v", cfg),
			fmt.Sprintf("%x", cfg), log.String()} {
			if strings.Contains(output, clientSecret) || !strings.Contains(output, "[REDACTED]") {
				t.Errorf("configuration formatting did not redact settings for %T", cfg)
			}
		}
	}
}

func readFixture(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestOIDCRequiresClientSecretAtStartup(t *testing.T) {
	for _, method := range []string{"client_secret_basic", "client_secret_post"} {
		t.Run(method, func(t *testing.T) {
			env := oidcEnv()
			env["OIDC_TOKEN_AUTH_METHOD"] = method
			delete(env, "OIDC_CLIENT_SECRET")
			reject := func(t *testing.T, pkg *laraveloidc.Package) {
				t.Helper()
				_, err := laravel.New(appOptions(env, pkg))
				if !errors.Is(err, oidc.ErrInvalidConfig) || !strings.Contains(err.Error(), "client secret is required") {
					t.Fatalf("expected missing client secret error, got %v", err)
				}
			}
			reject(t, laraveloidc.New())
			boot(t, appOptions(env, laraveloidc.New(func(cfg *laraveloidc.Config) {
				cfg.ClientSecret = clientSecret
			})))

			for _, secret := range []string{"", " \t "} {
				env["OIDC_CLIENT_SECRET"] = secret
				reject(t, laraveloidc.New())
			}
			env["OIDC_CLIENT_SECRET"] = clientSecret
			reject(t, laraveloidc.New(func(cfg *laraveloidc.Config) { cfg.ClientSecret = "" }))
		})
	}
}
