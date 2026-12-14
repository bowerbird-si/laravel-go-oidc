package laraveloidc_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func fixtureResponse(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": {"application/json"}},
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func decodeJSON(t *testing.T, data []byte, target any) {
	t.Helper()
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatal(err)
	}
}

func encodeJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestPHPDiscovery(t *testing.T) {
	var inputs struct {
		Cases []struct {
			ID     string
			Issuer string `json:"base_url"`
			Status int
			Body   string
		}
	}
	var expected struct {
		Cases []struct {
			ID  string
			Out struct {
				OK       bool
				Document oidc.Discovery
			}
		}
	}
	decodeJSON(t, readFixture(t, "../testdata/conformance/cases/discovery.json"), &inputs)
	decodeJSON(t, readFixture(t, "../testdata/conformance/fixtures/discovery.json"), &expected)
	if len(inputs.Cases) != 4 || len(expected.Cases) != len(inputs.Cases) {
		t.Fatal("expected all PHP discovery cases")
	}
	for i, input := range inputs.Cases {
		t.Run(input.ID, func(t *testing.T) {
			want := expected.Cases[i]
			if input.ID != want.ID {
				t.Fatalf("fixture case mismatch: got %q, want %q", input.ID, want.ID)
			}
			env := oidcEnv()
			env["OIDC_BASE_URL"] = input.Issuer
			options := appOptions(env, laraveloidc.New(func(cfg *laraveloidc.Config) {
				cfg.Transport.RoundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					endpoint := strings.TrimRight(input.Issuer, "/") + "/.well-known/openid-configuration"
					if req.Method != http.MethodGet || req.URL.String() != endpoint {
						return nil, fmt.Errorf("unexpected discovery request %s %s", req.Method, req.URL)
					}
					return fixtureResponse(input.Status, []byte(input.Body)), nil
				})
			}))
			app := boot(t, options)
			got, err := laraveloidc.From(app.Context(context.Background())).Discover(context.Background())
			if !want.Out.OK {
				if !errors.Is(err, oidc.ErrDiscoveryFailed) {
					t.Fatalf("expected discovery failure, got %v", err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(got, want.Out.Document) {
				t.Fatalf("discovery = %+v, %v, want %+v", got, err, want.Out.Document)
			}
		})
	}
}

func TestLaravelRedirectAndCallback(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	provider := &testProvider{t: t, now: now, key: testRSAKey(t)}
	options := appOptions(oidcEnv(), laraveloidc.New(func(cfg *laraveloidc.Config) {
		cfg.Transport.RoundTripper = provider
		cfg.Now = func() time.Time { return now }
	}))
	const stateKey = "oidc_attempt"
	options.Routes.Web = func(route *routing.Router, _ *config.Config) {
		route.Get("/login", func(r *web.Request) *web.Response {
			req, err := laraveloidc.AuthorizationURL(r, nil)
			if err != nil {
				return web.Fail(err)
			}
			r.Session().Put(stateKey, req.State)
			return web.Redirect(req.URL)
		})
		route.Get("/callback", func(r *web.Request) *web.Response {
			saved, ok := r.Session().Pull[oidc.AuthorizationState](stateKey)
			if !ok {
				return web.Text("no saved attempt").WithStatus(http.StatusBadRequest)
			}
			query, err := r.Query[struct {
				Code  string `json:"code"`
				State string `json:"state"`
			}]()
			if err != nil {
				return web.Fail(err)
			}
			user, err := laraveloidc.ExchangeCode(r, query.Code, query.State, saved)
			if errors.Is(err, oidc.ErrInvalidState) {
				return web.Text("invalid state").WithStatus(http.StatusBadRequest)
			}
			if err != nil {
				return web.Fail(err)
			}
			return web.Text(user.Sub + " " + user.Email)
		})
	}
	app := boot(t, options)

	start := httptest.NewRecorder()
	app.ServeHTTP(start, httptest.NewRequest(http.MethodGet, "https://app.example.com/login", nil))
	redirect, err := url.Parse(start.Header().Get("Location"))
	if err != nil || start.Code != http.StatusFound || redirect.Host != "idp.example.com" || redirect.Path != "/authorize" {
		t.Fatalf("login redirect status = %d, location = %v, err = %v", start.Code, redirect, err)
	}
	query := redirect.Query()
	if query.Get("client_id") != clientID || query.Get("redirect_uri") != callback ||
		query.Get("scope") != "openid email profile" || query.Get("code_challenge_method") != "S256" ||
		query.Get("state") == "" || query.Get("nonce") == "" || query.Get("code_challenge") == "" {
		t.Fatalf("unexpected authorization parameters: %v", query)
	}

	// Model an identity provider that binds the issued token and code to this redirect.
	provider.nonce, provider.challenge = query.Get("nonce"), query.Get("code_challenge")
	performCallback := func(state string) *httptest.ResponseRecorder {
		t.Helper()
		params := url.Values{"code": {"one-time-code"}, "state": {state}}
		req := httptest.NewRequest(http.MethodGet, callback+"?"+params.Encode(), nil)
		for _, cookie := range start.Result().Cookies() {
			req.AddCookie(cookie)
		}
		res := httptest.NewRecorder()
		app.ServeHTTP(res, req)
		return res
	}
	result := performCallback(query.Get("state"))
	if result.Code != http.StatusOK || result.Body.String() != "verified-user jane@example.com" {
		t.Fatalf("callback response = %d %q", result.Code, result.Body.String())
	}
	if replay := performCallback(query.Get("state")); replay.Code != http.StatusBadRequest {
		t.Fatalf("callback replay status = %d, want 400", replay.Code)
	}
	ctx := app.Context(context.Background())
	accessToken := "access-token"
	verified, err := laraveloidc.VerifyIDToken(ctx, provider.idToken(), &provider.nonce, &accessToken)
	if err != nil || verified.Claims.Subject != "verified-user" {
		t.Fatalf("verify ID token = %v, %v", verified, err)
	}
	info, err := laraveloidc.FetchUserInfo(ctx, accessToken, "verified-user")
	if err != nil || info["email"] != "jane@example.com" {
		t.Fatalf("fetch UserInfo = %v, %v", info, err)
	}
	logout, err := laraveloidc.LogoutURL(ctx, oidc.LogoutParams{})
	if err != nil || logout != issuer+"/logout?client_id="+clientID {
		t.Fatalf("logout URL = %q, %v", logout, err)
	}
	if provider.discovery.Load() != 1 || provider.keys.Load() != 1 || provider.exchanges.Load() != 1 {
		t.Errorf("provider requests: discovery=%d, keys=%d, exchanges=%d, want one each",
			provider.discovery.Load(), provider.keys.Load(), provider.exchanges.Load())
	}
}

type testProvider struct {
	t                          *testing.T
	now                        time.Time
	key                        *rsa.PrivateKey
	nonce, challenge           string
	discovery, keys, exchanges atomic.Int32
}

func (p *testProvider) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" || req.URL.Host != "idp.example.com" {
		return nil, fmt.Errorf("unexpected provider host: %v", req.URL)
	}
	switch req.Method + " " + req.URL.Path {
	case "GET /.well-known/openid-configuration":
		p.discovery.Add(1)
		body := encodeJSON(p.t, map[string]string{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/jwks",
			"userinfo_endpoint": issuer + "/userinfo", "end_session_endpoint": issuer + "/logout",
		})
		return fixtureResponse(http.StatusOK, body), nil
	case "GET /jwks":
		p.keys.Add(1)
		return fixtureResponse(http.StatusOK, readFixture(p.t, "../apple/testdata/keys/apple_test_jwks.json")), nil
	case "POST /token":
		p.exchanges.Add(1)
		user, password, ok := req.BasicAuth()
		if !ok || user != clientID || password != clientSecret {
			return nil, errors.New("invalid client authentication")
		}
		if err := req.ParseForm(); err != nil {
			return nil, err
		}
		if req.Form.Get("code") != "one-time-code" || req.Form.Get("grant_type") != "authorization_code" ||
			req.Form.Get("redirect_uri") != callback || oidc.PKCEChallenge(req.Form.Get("code_verifier")) != p.challenge {
			return nil, errors.New("invalid code exchange form")
		}
		body := encodeJSON(p.t, map[string]string{
			"access_token": "access-token", "token_type": "Bearer", "id_token": p.idToken(),
		})
		return fixtureResponse(http.StatusOK, body), nil
	case "GET /userinfo":
		if req.Header.Get("Authorization") != "Bearer access-token" {
			return nil, errors.New("invalid UserInfo authentication")
		}
		return fixtureResponse(http.StatusOK, []byte(`{"sub":"verified-user","email":"jane@example.com"}`)), nil
	default:
		return nil, fmt.Errorf("unexpected provider request: %s %s", req.Method, req.URL.Path)
	}
}

func (p *testProvider) idToken() string {
	return signTestToken(p.t, p.key, map[string]any{
		"iss": issuer, "aud": clientID, "sub": "verified-user", "nonce": p.nonce,
		"iat": p.now.Unix(), "exp": p.now.Add(time.Minute).Unix(),
		"at_hash": oidc.ComputeAtHash("access-token", oidc.RS256),
	})
}

func testRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := x509.ParsePKCS1PrivateKey(readFixture(t, "../apple/testdata/keys/apple_test_rsa.der"))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func signTestToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	header := `{"alg":"RS256","kid":"synthetic-rsa"}`
	input := encode([]byte(header)) + "." + encode(encodeJSON(t, claims))
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + encode(signature)
}

func TestPHPProviderMetadata(t *testing.T) {
	var fixture struct {
		Cases []struct {
			ID  string
			Out struct {
				Identifier string
				Keys       []string `json:"additional_config_keys"`
			}
		}
	}
	decodeJSON(t, readFixture(t, "../testdata/conformance/fixtures/urls.json"), &fixture)
	env := oidcEnv()
	delete(env, "OIDC_BASE_URL")
	const phpIssuer = "https://php-config.example.test"
	const scopes = "openid groups offline_access"
	var jwks struct{ Keys []json.RawMessage }
	decodeJSON(t, readFixture(t, "../apple/testdata/keys/apple_test_jwks.json"), &jwks)

	mappings := map[string]struct{ name, value string }{
		"base_url":       {"OIDC_BASE_URL", phpIssuer},
		"scopes":         {"OIDC_SCOPES", scopes},
		"verify_jwt":     {"OIDC_VERIFY_JWT", "true"},
		"jwt_public_key": {"OIDC_JWT_PUBLIC_KEY", string(jwks.Keys[0])},
	}
	found := false
	for _, c := range fixture.Cases {
		if c.ID != "provider-metadata-constants" {
			continue
		}
		found = true
		if c.Out.Identifier != "OIDC" || len(c.Out.Keys) != len(mappings) {
			t.Fatalf("unexpected PHP provider metadata: %+v", c.Out)
		}
		for _, key := range c.Out.Keys {
			mapping, ok := mappings[key]
			if !ok {
				t.Fatalf("no Laravel environment mapping for PHP key %q", key)
			}
			env[mapping.name] = mapping.value
			delete(mappings, key)
		}
	}
	if !found {
		t.Fatal("PHP provider metadata fixture is missing")
	}

	now := time.Unix(1_700_000_100, 0)
	discoveryCalls := 0
	pkg := laraveloidc.New(func(cfg *laraveloidc.Config) {
		cfg.Now = func() time.Time { return now }
		cfg.Transport.RoundTripper = roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodGet || req.URL.String() != phpIssuer+"/.well-known/openid-configuration" {
				return nil, fmt.Errorf("unexpected provider request %s %s", req.Method, req.URL)
			}
			discoveryCalls++
			return fixtureResponse(http.StatusOK, encodeJSON(t, map[string]string{
				"issuer": phpIssuer, "authorization_endpoint": phpIssuer + "/authorize",
				"token_endpoint": phpIssuer + "/token", "jwks_uri": phpIssuer + "/jwks",
			})), nil
		})
	})
	ctx := boot(t, appOptions(env, pkg)).Context(t.Context())
	request, err := laraveloidc.AuthorizationURL(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	redirect, err := url.Parse(request.URL)
	if err != nil || redirect.Host != "php-config.example.test" || redirect.Path != "/authorize" ||
		redirect.Query().Get("scope") != scopes || discoveryCalls != 1 {
		t.Fatalf("registered issuer or scopes did not reach discovery and authorization: %v", err)
	}

	token := signTestToken(t, testRSAKey(t), map[string]any{
		"iss": phpIssuer, "aud": clientID, "sub": "php-fixture-user",
		"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	})
	verified, err := laraveloidc.VerifyIDToken(ctx, token, nil, nil)
	if err != nil || verified.Claims.Subject != "php-fixture-user" {
		t.Fatalf("registered static key did not verify the token: %v", err)
	}
	parts := strings.Split(token, ".")
	parts[2] = base64.RawURLEncoding.EncodeToString(make([]byte, 256))
	_, err = laraveloidc.VerifyIDToken(ctx, strings.Join(parts, "."), nil, nil)
	if !errors.Is(err, oidc.ErrInvalidSignature) {
		t.Fatalf("expected mandatory signature verification, got %v", err)
	}

	env["OIDC_VERIFY_JWT"] = "false"
	_, err = laravel.New(appOptions(env, pkg))
	if !errors.Is(err, oidc.ErrInvalidConfig) || !strings.Contains(err.Error(), "OIDC_VERIFY_JWT") {
		t.Fatalf("expected startup to reject disabling verification, got %v", err)
	}
}
