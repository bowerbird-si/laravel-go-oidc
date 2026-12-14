package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

const fixtureIssuer = "https://idp.example.com"

var fixtureNow = time.Unix(1_700_000_100, 0)

type fixtureCase struct {
	ID                    string            `json:"id"`
	Fn                    string            `json:"fn"`
	BaseURL               string            `json:"base_url"`
	Status                int               `json:"status"`
	Body                  string            `json:"body"`
	AuthorizationEndpoint string            `json:"authorization_endpoint"`
	ClientID              string            `json:"client_id"`
	RedirectURI           string            `json:"redirect_uri"`
	State                 string            `json:"state"`
	Nonce                 string            `json:"nonce"`
	Scopes                []string          `json:"scopes"`
	Extra                 map[string]string `json:"extra_params"`
	Token                 string            `json:"token"`
	PublicKey             string            `json:"public_key_pem"`
	JWKS                  json.RawMessage   `json:"jwks"`
	ExpectedNonce         string            `json:"expected_nonce"`
	Allowed               []Algorithm       `json:"allowed_algs"`
	Claims                map[string]any    `json:"claims"`
	IDToken               string            `json:"id_token"`
	AccessToken           string            `json:"access_token"`
	RefreshToken          *string           `json:"refresh_token"`
	ExpiresIn             uint64            `json:"expires_in"`
	SavedState            string            `json:"saved_state"`
	ReturnedState         string            `json:"returned_state"`
	SavedNonce            string            `json:"saved_nonce"`
	UserInfo              json.RawMessage   `json:"userinfo_response"`
}

func readJSON(t *testing.T, path string, target any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatal(err)
	}
}

func jsonBody(t *testing.T, value any) []byte {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func jsonResponse(status int, body []byte) HTTPResponse {
	return HTTPResponse{StatusCode: status, Body: body, Headers: http.Header{"Content-Type": {"application/json"}}}
}

func fixtureConfig() Config {
	return NewConfig(fixtureIssuer, "client-app", "fixture-secret", "https://app.example.com/callback")
}

func mustClient(t *testing.T, cfg Config, transport TransportFunc) *Client {
	t.Helper()
	client, err := NewClientWithTransport(cfg, transport)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func assertError(t testing.TB, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("error = %v, want %v", got, want)
	}
}

func sameJSON(t *testing.T, got, want any) {
	t.Helper()
	var actual any
	if err := json.Unmarshal(jsonBody(t, got), &actual); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actual, want) {
		t.Errorf("got %v, want %v", actual, want)
	}
}

func fixtureGroup(t *testing.T, group string, count int, run func(*testing.T, fixtureCase, map[string]any)) {
	t.Helper()
	var input struct{ Cases []fixtureCase }
	var expected struct {
		Cases []struct {
			ID  string
			Out map[string]any
		}
	}
	readJSON(t, "testdata/conformance/cases/"+group+".json", &input)
	readJSON(t, "testdata/conformance/fixtures/"+group+".json", &expected)
	if len(input.Cases) != count || len(expected.Cases) != count {
		t.Fatalf("want %d cases and expected outputs", count)
	}
	for i, c := range input.Cases {
		if c.ID != expected.Cases[i].ID {
			t.Fatalf("case ID mismatch at index %d", i)
		}
		t.Run(c.ID, func(t *testing.T) { run(t, c, expected.Cases[i].Out) })
	}
}

func TestConformanceDiscovery(t *testing.T) {
	fixtureGroup(t, "discovery", 4, func(t *testing.T, c fixtureCase, out map[string]any) {
		cfg := fixtureConfig()
		cfg.BaseURL = c.BaseURL
		client := mustClient(t, cfg, func(_ context.Context, req HTTPRequest) (HTTPResponse, error) {
			want := strings.TrimRight(c.BaseURL, "/") + "/.well-known/openid-configuration"
			if req.Method != http.MethodGet || req.URL != want {
				t.Fatalf("wrong discovery request: want GET %s", want)
			}
			return jsonResponse(c.Status, []byte(c.Body)), nil
		})
		result, err := client.Discover(t.Context())
		if out["ok"] == true {
			assertError(t, err, nil)
			sameJSON(t, result, out["document"])
		} else {
			assertError(t, err, ErrDiscoveryFailed)
			if out["exception"] != `SocialiteProviders\OIDC\ConfigurationFetchingException` {
				t.Fatal("unexpected PHP exception", out["exception"])
			}
		}
	})
}

func TestConformanceURLs(t *testing.T) {
	fixtureGroup(t, "urls", 4, func(t *testing.T, c fixtureCase, out map[string]any) {
		if c.Fn == "provider_metadata" {
			// The Laravel adapter exercises this fixture against registered settings.
			return
		}
		cfg := NewConfig(c.BaseURL, c.ClientID, "fixture-secret", c.RedirectURI)
		cfg.UsesPKCE = false
		cfg.AuthorizationEndpoint = c.AuthorizationEndpoint
		if c.Scopes != nil {
			cfg.Scopes = c.Scopes
		}
		client := mustClient(t, cfg, noNetwork(t))
		extra := make(url.Values)
		for key, value := range c.Extra {
			extra.Set(key, value)
		}
		redirect, err := client.AuthorizationURLWithState(t.Context(), AuthorizationState{State: c.State, Nonce: c.Nonce}, extra)
		assertError(t, err, nil)
		parsed, err := url.Parse(redirect)
		assertError(t, err, nil)
		query := make(map[string]string)
		for key, values := range parsed.Query() {
			if len(values) != 1 {
				t.Fatalf("duplicate parameter %s", key)
			}
			query[key] = values[0]
		}
		sameJSON(t, query, out["query"])
		expectedURL := out["url"].(string)
		expectedPrefix := strings.SplitN(expectedURL, "&prompt=", 2)[0]
		if !strings.HasPrefix(redirect, expectedPrefix) || (len(c.Extra) == 0 && redirect != expectedURL) {
			t.Error("authorization protocol parameters disagree with PHP fixture")
		}
		parsed.RawQuery = ""
		if parsed.String() != out["base"] {
			t.Error("authorization endpoint disagrees with PHP fixture")
		}
	})
}

func TestConformanceJWT(t *testing.T) {
	errorsByID := map[string]error{
		"jwt-tampered-signature-rs256": ErrInvalidSignature, "jwt-expired-rs256": ErrTokenExpired,
		"jwt-wrong-nonce-rs256": ErrInvalidNonce, "jwt-missing-nonce-rs256": ErrInvalidNonce,
		"jwt-alg-none-rejected": ErrDisallowedAlgorithm, "jwt-hs256-key-confusion-rejected": ErrDisallowedAlgorithm,
		"jwt-unknown-kid-jwks": ErrUnknownKeyID,
	}
	fixtureGroup(t, "jwt", 10, func(t *testing.T, c fixtureCase, out map[string]any) {
		cfg := fixtureConfig()
		cfg.AllowedAlgorithms = c.Allowed
		cfg.JWKSURI = fixtureIssuer + "/jwks"
		transport := noNetwork(t)
		if c.PublicKey != "" {
			key, err := ParseVerificationKey(c.PublicKey)
			assertError(t, err, nil)
			cfg.StaticKeys = []VerificationKey{key}
		} else {
			transport = func(_ context.Context, req HTTPRequest) (HTTPResponse, error) {
				if req.URL != cfg.JWKSURI {
					t.Fatal("unexpected JWKS endpoint")
				}
				return jsonResponse(200, c.JWKS), nil
			}
		}
		client := mustClient(t, cfg, transport)
		token, err := client.VerifyIDTokenAt(t.Context(), c.Token, &c.ExpectedNonce, nil, fixtureNow)
		if out["ok"] != true {
			assertError(t, err, errorsByID[c.ID])
			if out["exception"] != `SocialiteProviders\OIDC\JwtVerificationException` {
				t.Fatal("unexpected PHP exception", out["exception"])
			}
			return
		}
		assertError(t, err, nil)
		sameJSON(t, map[string]any{
			"ok": true, "sub": token.Claims.Subject, "email": token.Claims.Raw["email"], "nonce": token.Claims.Nonce,
		}, out)
	})
}

func TestConformanceUser(t *testing.T) {
	fixtureGroup(t, "user", 6, func(t *testing.T, c fixtureCase, out map[string]any) {
		if c.Fn == "map_user" {
			var expectedRaw map[string]any
			assertError(t, json.Unmarshal(jsonBody(t, c.Claims), &expectedRaw), nil)
			user, err := MapUser(c.Claims)
			assertError(t, err, nil)
			sameJSON(t, user.Raw, expectedRaw)
			sameJSON(t, map[string]any{
				"id": user.ID, "email": user.Email, "name": asNullable(user.Name), "nickname": asNullable(user.Nickname),
				"given_name": asNullable(user.GivenName), "family_name": asNullable(user.FamilyName),
				"idp": asNullable(user.IDP), "role": user.Role, "groups": user.Groups,
			}, out)
			return
		}
		key, err := ParseVerificationKey(c.PublicKey)
		assertError(t, err, nil)
		cfg := fixtureConfig()
		cfg.Discover, cfg.UsesPKCE = false, false
		cfg.StaticKeys = []VerificationKey{key}
		cfg.AuthorizationEndpoint, cfg.TokenEndpoint = fixtureIssuer+"/authorize", fixtureIssuer+"/token"
		cfg.UserInfoEndpoint = fixtureIssuer + "/userinfo"
		cfg.TokenAuthMethod = ClientSecretPost
		calls := 0
		client := mustClient(t, cfg, func(_ context.Context, req HTTPRequest) (HTTPResponse, error) {
			calls++
			switch req.URL {
			case cfg.TokenEndpoint:
				form, err := url.ParseQuery(string(req.Body))
				assertError(t, err, nil)
				if form.Get("client_secret") != cfg.ClientSecret || form.Get("code") != "fixture-code" {
					t.Fatal("wrong code exchange form")
				}
				return jsonResponse(200, jsonBody(t, map[string]any{
					"id_token": c.IDToken, "access_token": c.AccessToken, "refresh_token": c.RefreshToken,
					"expires_in": c.ExpiresIn, "token_type": "Bearer",
				})), nil
			case cfg.UserInfoEndpoint:
				if req.Headers.Get("Authorization") != "Bearer "+c.AccessToken || string(c.UserInfo) == "null" {
					t.Fatal("unexpected UserInfo request")
				}
				return jsonResponse(200, c.UserInfo), nil
			default:
				t.Fatal("unexpected endpoint")
				return HTTPResponse{}, nil
			}
		})
		user, err := client.ExchangeCodeAt(t.Context(), "fixture-code", c.ReturnedState, AuthorizationState{
			State: c.SavedState, Nonce: c.SavedNonce,
		}, fixtureNow)
		switch out["exception"] {
		case `SocialiteProviders\OIDC\EmptyEmailException`:
			assertError(t, err, ErrEmptyEmail)
		case `SocialiteProviders\OIDC\InvalidStateException`:
			assertError(t, err, ErrInvalidState)
			if calls != 0 {
				t.Fatal("exchange sent a request for invalid state")
			}
		default:
			assertError(t, err, nil)
			sameJSON(t, map[string]any{
				"ok": true, "id": user.ID, "email": user.Email, "name": user.Name, "token": user.Tokens.AccessToken,
				"refresh_token": asNullable(user.Tokens.RefreshToken), "expires_in": user.Tokens.ExpiresIn,
			}, out)
		}
	})
}

func asNullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func noNetwork(t *testing.T) TransportFunc {
	t.Helper()
	return func(context.Context, HTTPRequest) (HTTPResponse, error) {
		t.Error("unexpected network request")
		return HTTPResponse{}, ErrHTTP
	}
}
