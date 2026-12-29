package oidc

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

func TestAuthorizationAndLogout(t *testing.T) {
	client := mustClient(t, fixtureConfig(), noNetwork(t))
	valid := GenerateAuthorizationState(true, true)
	for _, name := range []string{
		"client_id", "redirect_uri", "scope", "response_type", "state", "nonce",
		"code_challenge", "code_challenge_method", "request", "request_uri",
	} {
		t.Run(name, func(t *testing.T) {
			params := url.Values{name: {"unexpected"}}
			_, err := client.AuthorizationURLWithState(t.Context(), valid, params)
			assertError(t, err, ErrInvalidConfig)

			cfg := fixtureConfig()
			cfg.AuthorizationEndpoint = fixtureIssuer + "/authorize?" + params.Encode()
			configured := mustClient(t, cfg, noNetwork(t))
			_, err = configured.AuthorizationURLWithState(t.Context(), valid, nil)
			assertError(t, err, ErrInvalidConfig)
		})
	}
	for _, test := range []struct {
		edit func(*AuthorizationState)
		want error
	}{
		{func(s *AuthorizationState) { s.State = "" }, ErrInvalidState},
		{func(s *AuthorizationState) { s.Nonce = "" }, ErrInvalidNonce},
		{func(s *AuthorizationState) { s.CodeVerifier = "short" }, ErrInvalidState},
		{func(s *AuthorizationState) { s.CodeChallenge = strings.Repeat("x", 43) }, ErrInvalidState},
	} {
		s := valid
		test.edit(&s)
		_, err := client.AuthorizationURLWithState(t.Context(), s, nil)
		assertError(t, err, test.want)
	}
	cfg := fixtureConfig()
	cfg.AuthorizationEndpoint = fixtureIssuer + "/authorize?%73tate=collision"
	client = mustClient(t, cfg, noNetwork(t))
	_, err := client.AuthorizationURLWithState(t.Context(), valid, nil)
	assertError(t, err, ErrInvalidConfig)
	cfg.AuthorizationEndpoint = fixtureIssuer + "/authorize?provider=one"
	client = mustClient(t, cfg, noNetwork(t))
	req, err := client.AuthorizationURL(t.Context(), url.Values{"prompt": {"consent"}, "max_age": {"60"}})
	assertError(t, err, nil)
	u, err := url.Parse(req.URL)
	assertError(t, err, nil)
	want := map[string]string{
		"client_id": cfg.ClientID, "redirect_uri": cfg.RedirectURI, "scope": "openid email profile", "response_type": "code",
		"state": req.State.State, "nonce": req.State.Nonce, "code_challenge": PKCEChallenge(req.State.CodeVerifier),
		"code_challenge_method": "S256", "prompt": "consent", "provider": "one", "max_age": "60",
	}
	for name, value := range want {
		if value == "" || u.Query().Get(name) != value {
			t.Errorf("invalid %s", name)
		}
	}
	if req.State.State == valid.State || req.State.Nonce == valid.Nonce || req.State.CodeVerifier == valid.CodeVerifier {
		t.Error("authorization state was reused")
	}
	assertError(t, VerifyState(req.State.State, req.State.State), nil)
	assertError(t, VerifyState(req.State.State, "wrong"), ErrInvalidState)

	cfg.EndSessionEndpoint = fixtureIssuer + "/logout?provider=one"
	client = mustClient(t, cfg, noNetwork(t))
	logout, err := client.LogoutURL(t.Context(), LogoutParams{
		IDTokenHint: "hint", PostLogoutRedirectURI: "https://app.example.com/", State: "logout-state",
	})
	assertError(t, err, nil)
	u, err = url.Parse(logout)
	assertError(t, err, nil)
	if q := u.Query(); q.Get("provider") != "one" || q.Get("id_token_hint") != "hint" ||
		q.Get("state") != "logout-state" || q.Get("client_id") != cfg.ClientID || q.Get("post_logout_redirect_uri") != "https://app.example.com/" {
		t.Fatal("wrong logout query")
	}
	for _, unsafe := range []string{"http://app.example.com", "javascript:alert(1)", "//app.example.com/", "https://u:p@app.example.com", "https://app.example.com/#"} {
		_, err := client.LogoutURL(t.Context(), LogoutParams{PostLogoutRedirectURI: unsafe})
		assertError(t, err, ErrUnsafeURL)
	}
	for _, name := range []string{"id_token_hint", "post_logout_redirect_uri", "state", "client_id"} {
		_, err := BuildLogoutURL(cfg.EndSessionEndpoint+"&"+name+"=collision", LogoutParams{}, false)
		assertError(t, err, ErrInvalidConfig)
	}
}

func TestExchangePKCEAndTokenEndpointAuthentication(t *testing.T) {
	key := ecKey(t, elliptic.P256())
	cfg := fixtureConfig()
	cfg.AllowedAlgorithms = []Algorithm{ES256}
	cfg.StaticKeys = []VerificationKey{keyPEM(t, &key.PublicKey)}
	cfg.TokenEndpoint = fixtureIssuer + "/token"
	saved := GenerateAuthorizationState(true, true)

	client := mustClient(t, cfg, noNetwork(t))
	_, err := client.ExchangeCodeAt(t.Context(), "code", saved.State, AuthorizationState{State: saved.State}, fixtureNow)
	assertError(t, err, ErrInvalidNonce)
	_, err = client.ExchangeCodeAt(t.Context(), "code", saved.State, AuthorizationState{State: saved.State, Nonce: saved.Nonce}, fixtureNow)
	assertError(t, err, ErrInvalidState)
	_, err = client.ExchangeCodeAt(t.Context(), "", saved.State, saved, fixtureNow)
	assertError(t, err, ErrInvalidCode)

	cfg.ClientID, cfg.ClientSecret = "a:b name", "secret +:%"
	claims := testClaims()
	claims["aud"], claims["nonce"] = cfg.ClientID, saved.Nonce
	authTime := fixtureNow.Add(-time.Hour).Unix()
	claims["auth_time"] = authTime
	idToken := signECDSA(t, key, ES256, []byte(`{"alg":"ES256"}`), jsonBody(t, claims), false)
	for _, method := range []TokenEndpointAuthMethod{ClientSecretBasic, ClientSecretPost} {
		cfg.TokenAuthMethod = method
		for tokenType, expected := range map[string]error{"bEaReR": nil, "": ErrInvalidToken, "Basic": ErrInvalidToken} {
			client := mustClient(t, cfg, func(_ context.Context, req HTTPRequest) (HTTPResponse, error) {
				if req.URL != cfg.TokenEndpoint || req.Method != http.MethodPost || req.Headers.Get("Content-Type") != "application/x-www-form-urlencoded" {
					t.Fatal("invalid token request")
				}
				params, err := url.ParseQuery(string(req.Body))
				assertError(t, err, nil)
				if params.Get("code_verifier") != saved.CodeVerifier || params.Get("grant_type") != "authorization_code" || params.Get("redirect_uri") != cfg.RedirectURI {
					t.Fatal("invalid token request form")
				}
				auth := req.Headers.Get("Authorization")
				if method == ClientSecretBasic {
					want := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(cfg.ClientID)+":"+url.QueryEscape(cfg.ClientSecret)))
					if auth != want || params.Has("client_secret") || params.Has("client_id") {
						t.Fatal("wrong Basic authentication")
					}
				} else if auth != "" || params.Get("client_id") != cfg.ClientID || params.Get("client_secret") != cfg.ClientSecret {
					t.Fatal("wrong POST authentication")
				}
				return jsonResponse(200, jsonBody(t, map[string]string{
					"access_token": "access", "id_token": idToken, "token_type": tokenType,
				})), nil
			})
			user, err := client.ExchangeCodeAt(t.Context(), "code", saved.State, saved, fixtureNow)
			assertError(t, err, expected)
			if err == nil && user.Raw["auth_time"] != json.Number(strconv.FormatInt(authTime, 10)) {
				t.Fatal("callback did not expose signed auth_time for application policy")
			}
		}
	}
}

func TestTokenEndpointErrorsDoNotReflectProviderText(t *testing.T) {
	cfg := fixtureConfig()
	cfg.TokenEndpoint = fixtureIssuer + "/token"
	saved := GenerateAuthorizationState(true, true)
	basic := base64.StdEncoding.EncodeToString([]byte(cfg.ClientID + ":" + cfg.ClientSecret))
	split := strings.ReplaceAll(cfg.ClientSecret, "-", "\r\n-")
	for _, tt := range []struct {
		name, body, detail string
		status             int
	}{
		{"plaintext credential", string(jsonBody(t, map[string]string{
			"error": cfg.ClientSecret, "error_description": cfg.ClientSecret,
		})), "", 400},
		{"Basic credential", string(jsonBody(t, map[string]string{
			"error": "invalid_grant", "error_description": basic,
		})), " (invalid_grant)", 400},
		{"split credential", string(jsonBody(t, map[string]string{
			"error": "invalid_grant", "error_description": split,
		})), " (invalid_grant)", 400},
		{"non-JSON body", cfg.ClientSecret, "", 500},
		{"non-200 success status", string(jsonBody(t, map[string]string{
			"access_token": "access", "id_token": "id-token", "token_type": "Bearer",
		})), "", 201},
		{"ambiguous error", `{"error":"invalid_grant","error":"invalid_client"}`, "", 400},
		{"OAuth error with HTTP 200", `{"error":"invalid_grant","error_description":"provider text"}`, " (invalid_grant)", 200},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := mustClient(t, cfg, func(context.Context, HTTPRequest) (HTTPResponse, error) {
				return jsonResponse(tt.status, []byte(tt.body)), nil
			})
			_, err := client.ExchangeCodeAt(t.Context(), "code", saved.State, saved, fixtureNow)
			assertError(t, err, ErrInvalidCode)
			want := fmt.Sprintf("%s: token endpoint returned HTTP %d%s", ErrInvalidCode, tt.status, tt.detail)
			if err.Error() != want {
				t.Fatalf("exchange error = %q, want %q", err.Error(), want)
			}
		})
	}
}

func TestUserInfoVerificationAndMerge(t *testing.T) {
	private := ecKey(t, elliptic.P256())
	cfg := fixtureConfig()
	cfg.AllowedAlgorithms = []Algorithm{ES256}
	cfg.StaticKeys = []VerificationKey{keyPEM(t, &private.PublicKey)}
	cfg.UserInfoEndpoint = fixtureIssuer + "/userinfo?tenant=example"
	signed := signECDSA(t, private, ES256, []byte(`{"alg":"ES256","typ":"at+jwt"}`), jsonBody(t, map[string]any{
		"iss": fixtureIssuer, "aud": "client-app", "sub": "u1", "email": "new@example.test", "exp": 0,
	}), false)
	for _, test := range []struct {
		media, body string
		want        error
	}{
		{"application/jwt", signed, nil},
		{"application/vnd.provider+json; charset=UTF-8", `{"sub":"u1","email":"new@example.test"}`, nil},
		{"application/json", `{"sub":"other"}`, ErrUserInfoSubjectMismatch},
		{"text/json", `{"sub":"u1"}`, ErrUserInfoFailed},
		{"application/+json", `{"sub":"u1"}`, ErrUserInfoFailed},
		{"", `{"sub":"u1"}`, ErrUserInfoFailed},
		{"application/json", `{"sub":"u1","sub":"other"}`, ErrUserInfoFailed},
	} {
		client := mustClient(t, cfg, func(_ context.Context, req HTTPRequest) (HTTPResponse, error) {
			if req.Headers.Get("Authorization") != "Bearer access" || req.URL != cfg.UserInfoEndpoint {
				t.Fatal("invalid UserInfo request")
			}
			resp := jsonResponse(200, []byte(test.body))
			resp.Headers.Set("Content-Type", test.media)
			return resp, nil
		})
		claims, err := client.FetchUserInfo(t.Context(), "access", "u1")
		assertError(t, err, test.want)
		if err != nil {
			continue
		}
		raw := testClaims()
		raw["realm_access"] = map[string]any{"roles": []any{"admin", 3, "editor"}}
		raw["given_name"], raw["family_name"], raw["profile.name"] = "Example", "Person", "literal"
		user, err := MapUser(raw)
		assertError(t, err, nil)
		assertError(t, user.MergeUserInfo(claims), nil)
		if user.Email != "new@example.test" || user.EmailVerified != nil || user.Raw["exp"] != raw["exp"] ||
			user.ClaimString("profile.name") != "literal" || strings.Join(user.ClaimStringList("realm_access.roles"), ",") != "admin,editor" ||
			user.DisplayName("given_name|family_name") != "Example Person" {
			t.Fatal("UserInfo merge or claim helper disagrees with policy")
		}
	}
}

func TestHTTPTransportAndRedaction(t *testing.T) {
	var moved atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/moved", http.StatusFound)
		case "/moved":
			moved.Add(1)
		case "/large":
			_, _ = w.Write(bytes.Repeat([]byte{'a'}, MaxResponseBytes+1))
		default:
			_, _ = w.Write(bytes.Repeat([]byte{'a'}, MaxResponseBytes))
		}
	}))
	defer server.Close()
	for _, raw := range []string{server.URL, "https://private:password@provider.example/endpoint", "https://provider.example/#", "//provider.example/path"} {
		_, err := (HTTPTransport{}).Send(t.Context(), HTTPRequest{Method: http.MethodGet, URL: raw})
		assertError(t, err, ErrUnsafeURL)
	}
	transport := HTTPTransport{AllowInsecureHTTPForTesting: true}
	resp, err := transport.Send(t.Context(), getRequest(server.URL+"/redirect", "application/json"))
	assertError(t, err, nil)
	if resp.StatusCode != http.StatusFound || moved.Load() != 0 {
		t.Fatal("transport followed redirect")
	}
	resp, err = transport.Send(t.Context(), getRequest(server.URL, "application/json"))
	assertError(t, err, nil)
	if len(resp.Body) != MaxResponseBytes {
		t.Fatal("response was truncated inside the limit")
	}
	_, err = transport.Send(t.Context(), getRequest(server.URL+"/large", "application/json"))
	assertError(t, err, ErrResponseTooLarge)

	const secret = "PRIVATE_LOG_VALUE"
	var log bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&log, nil))
	for _, v := range []any{
		Config{ClientSecret: secret}, AuthorizationState{Nonce: secret, State: secret, CodeVerifier: secret, CodeChallenge: secret},
		TokenResponse{AccessToken: secret, IDToken: secret, RefreshToken: secret},
		HTTPRequest{URL: "https://provider.example/" + secret, Headers: http.Header{"Authorization": {secret}}, Body: []byte(secret)},
		HTTPResponse{Body: []byte(secret), Headers: http.Header{"Set-Cookie": {secret}}},
		LogoutParams{IDTokenHint: secret, State: secret},
	} {
		logger.Info("test", "value", v)
		formatted := fmt.Sprintf("%v %+v %#v", v, v, v)
		if strings.Contains(formatted, secret) || strings.Contains(log.String(), secret) {
			t.Errorf("%T leaked a credential", v)
		}
	}
}

func TestDiscoveryAndConfigurationHardening(t *testing.T) {
	doc := []byte(`{"issuer":"https://idp.example.com/","authorization_endpoint":"https://idp.example.com/auth","token_endpoint":"https://idp.example.com/token","scopes_supported":null,"response_types_supported":null}`)
	_, err := ParseDiscovery(doc, fixtureIssuer, false)
	assertError(t, err, ErrDiscoveryIssuerMismatch)
	parsed, err := ParseDiscovery(doc, fixtureIssuer+"/", false)
	assertError(t, err, nil)
	if len(parsed.ScopesSupported) != 0 || len(parsed.ResponseTypesSupported) != 0 {
		t.Fatal("unexpected list fields")
	}
	for _, adjust := range []func(*Config){
		func(c *Config) { c.BaseURL = "http://provider.example/" },
		func(c *Config) { c.RedirectURI = "https://user:pass@app.example.com" },
		func(c *Config) { c.Scopes = nil },
		func(c *Config) { c.AllowedAlgorithms = []Algorithm{"HS256"} },
		func(c *Config) { c.MaxTokenBytes = 0 },
		func(c *Config) { c.ClockSkew = MaxClockSkew + time.Second },
		func(c *Config) { c.Discover = false },
	} {
		cfg := fixtureConfig()
		adjust(&cfg)
		assertError(t, cfg.Validate(), ErrInvalidConfig)
	}
}

type waitingContext struct {
	context.Context
	waiting chan<- struct{}
}

func (c waitingContext) Done() <-chan struct{} {
	c.waiting <- struct{}{}
	return c.Context.Done()
}

func runFlight(t *testing.T, run func(context.Context) error, started <-chan struct{}, release chan<- struct{}, want error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	errs := make(chan error, 9)
	go func() { errs <- run(ctx) }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("fetch did not begin")
	}
	waiting := make(chan struct{}, 8)
	for range 8 {
		go func() { errs <- run(waitingContext{ctx, waiting}) }()
	}
	for range 8 {
		select {
		case <-waiting:
		case <-ctx.Done():
			t.Fatal("caller did not join the in-flight fetch")
		}
	}
	close(release)
	for range 9 {
		assertError(t, <-errs, want)
	}
}

func TestSingleFlightDiscoveryFailures(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	client := mustClient(t, fixtureConfig(), func(ctx context.Context, _ HTTPRequest) (HTTPResponse, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return HTTPResponse{}, errors.New("unavailable")
	})
	runFlight(t, func(ctx context.Context) error {
		_, err := client.Discover(ctx)
		return err
	}, started, release, ErrDiscoveryFailed)
	if calls.Load() != 1 {
		t.Fatal("discovery failure was fetched more than once")
	}
}

func TestJWKSConcurrencyRotationAndCooldown(t *testing.T) {
	for _, test := range []struct {
		name   string
		rotate bool
		want   error
	}{
		{"cold success", false, nil}, {"cold failure", false, ErrJwksFailed}, {"unknown ID with unlabelled keys", true, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			key := ecKey(t, elliptic.P256())
			point, err := key.PublicKey.Bytes()
			assertError(t, err, nil)
			raw := map[string]string{
				"kty": "EC", "crv": "P-256",
				"x": jose.Encoding.EncodeToString(point[1:33]),
				"y": jose.Encoding.EncodeToString(point[33:]),
			}
			unlabelled := jsonBody(t, map[string]any{"keys": []any{raw}})
			raw["kid"] = "active"
			labelled := jsonBody(t, map[string]any{"keys": []any{raw}})
			cfg := fixtureConfig()
			cfg.AllowedAlgorithms = []Algorithm{ES256}
			cfg.JWKSURI, cfg.UserInfoEndpoint = fixtureIssuer+"/jwks", fixtureIssuer+"/userinfo"
			cfg.JWKSRefreshCooldown = 0
			if test.want != nil {
				cfg.JWKSRefreshCooldown = DefaultJWKSRefreshCooldown
			}
			started, release := make(chan struct{}), make(chan struct{})
			var jwksCalls atomic.Int32
			wantCalls := int32(1)
			if test.rotate {
				wantCalls++
			}
			claims := jsonBody(t, testClaims())
			active := signECDSA(t, key, ES256, []byte(`{"alg":"ES256","kid":"active"}`), claims, false)
			client := mustClient(t, cfg, func(ctx context.Context, req HTTPRequest) (HTTPResponse, error) {
				if req.URL == cfg.UserInfoEndpoint {
					return HTTPResponse{StatusCode: 200, Headers: http.Header{"Content-Type": {"application/jwt"}}, Body: []byte(active)}, nil
				}
				n := jwksCalls.Add(1)
				if test.rotate && n == 1 {
					return jsonResponse(200, unlabelled), nil
				}
				if n == wantCalls {
					close(started)
				}
				select {
				case <-release:
				case <-ctx.Done():
				}
				if test.want != nil {
					return jsonResponse(503, nil), nil
				}
				return jsonResponse(200, labelled), nil
			})
			if test.rotate {
				token := signECDSA(t, key, ES256, []byte(`{"alg":"ES256"}`), claims, false)
				_, err := client.VerifyIDTokenAt(t.Context(), token, nil, nil, fixtureNow)
				assertError(t, err, nil)
			}
			verify := func(ctx context.Context) error {
				if test.rotate {
					_, err := client.FetchUserInfo(ctx, "access", "u1")
					return err
				}
				_, err := client.VerifyIDTokenAt(ctx, active, nil, nil, fixtureNow)
				return err
			}
			runFlight(t, verify, started, release, test.want)
			assertError(t, verify(t.Context()), test.want)
			if test.want == nil {
				bad := signECDSA(t, ecKey(t, elliptic.P256()), ES256, []byte(`{"alg":"ES256","kid":"active"}`), claims, false)
				_, err := client.VerifyIDTokenAt(t.Context(), bad, nil, nil, fixtureNow)
				assertError(t, err, ErrInvalidSignature)
			}
			if got := jwksCalls.Load(); got != wantCalls {
				t.Fatalf("JWKS fetched %d times, want %d", got, wantCalls)
			}
		})
	}
}

func TestUnknownKeyRefreshCooldown(t *testing.T) {
	var vector struct {
		JWKS  []byte
		Token string
	}
	// The JWKS field in this vector is a JSON object; load it verbatim.
	var raw map[string]any
	readJSON(t, "apple/testdata/keys/apple_rsa_vector.json", &raw)
	vector.JWKS, vector.Token = jsonBody(t, raw["jwks"]), raw["token"].(string)
	cfg := fixtureConfig()
	cfg.JWKSURI = fixtureIssuer + "/jwks"
	var calls int
	client := mustClient(t, cfg, func(context.Context, HTTPRequest) (HTTPResponse, error) {
		calls++
		return jsonResponse(200, vector.JWKS), nil
	})
	for range 10 {
		unknown := changeSegment(vector.Token, 0, jose.Encoding.EncodeToString([]byte(`{"alg":"RS256","kid":"unknown"}`)))
		_, err := client.VerifyIDTokenAt(t.Context(), unknown, nil, nil, fixtureNow)
		assertError(t, err, ErrUnknownKeyID)
	}
	if calls != 1 {
		t.Fatalf("fetched %d times during cooldown", calls)
	}
}

func TestConfigRequiresClientSecret(t *testing.T) {
	for _, method := range []TokenEndpointAuthMethod{ClientSecretBasic, ClientSecretPost} {
		cfg := fixtureConfig()
		cfg.TokenAuthMethod = method
		for _, secret := range []string{"", " \t\n "} {
			cfg.ClientSecret = secret
			assertError(t, cfg.Validate(), ErrInvalidConfig)
		}
	}
}

func TestDiscoveryJWKSURIRotation(t *testing.T) {
	cfg := fixtureConfig()
	cfg.DiscoveryCacheTTL = time.Nanosecond
	cfg.AllowedAlgorithms = []Algorithm{ES256}
	oldKey, newKey := ecKey(t, elliptic.P256()), ecKey(t, elliptic.P256())
	jwks := func(point []byte) []byte {
		return jsonBody(t, map[string]any{"keys": []map[string]string{{
			"kty": "EC", "crv": "P-256", "kid": "same-id",
			"x": jose.Encoding.EncodeToString(point[1:33]), "y": jose.Encoding.EncodeToString(point[33:]),
		}}})
	}
	oldPoint, err := oldKey.PublicKey.Bytes()
	assertError(t, err, nil)
	newPoint, err := newKey.PublicKey.Bytes()
	assertError(t, err, nil)
	oldKeys, newKeys := jwks(oldPoint), jwks(newPoint)
	oldURI, newURI := fixtureIssuer+"/old-keys", fixtureIssuer+"/new-keys"
	uri := oldURI
	var fetched []string
	client := mustClient(t, cfg, func(_ context.Context, req HTTPRequest) (HTTPResponse, error) {
		switch req.URL {
		case fixtureIssuer + "/.well-known/openid-configuration":
			return jsonResponse(200, jsonBody(t, map[string]string{
				"issuer": fixtureIssuer, "authorization_endpoint": fixtureIssuer + "/authorize",
				"token_endpoint": fixtureIssuer + "/token", "jwks_uri": uri,
			})), nil
		case oldURI:
			fetched = append(fetched, req.URL)
			return jsonResponse(200, oldKeys), nil
		case newURI:
			fetched = append(fetched, req.URL)
			return jsonResponse(200, newKeys), nil
		default:
			t.Fatalf("unexpected endpoint %q", req.URL)
			return HTTPResponse{}, nil
		}
	})
	header, claims := []byte("{\"alg\":\"ES256\",\"kid\":\"same-id\"}"), jsonBody(t, testClaims())
	oldToken := signECDSA(t, oldKey, ES256, header, claims, false)
	newToken := signECDSA(t, newKey, ES256, header, claims, false)
	_, err = client.VerifyIDTokenAt(t.Context(), oldToken, nil, nil, fixtureNow)
	assertError(t, err, nil)

	uri = newURI
	_, err = client.VerifyIDTokenAt(t.Context(), newToken, nil, nil, fixtureNow)
	assertError(t, err, nil)
	_, err = client.VerifyIDTokenAt(t.Context(), oldToken, nil, nil, fixtureNow)
	assertError(t, err, ErrInvalidSignature)
	if len(fetched) != 2 || fetched[0] != oldURI || fetched[1] != newURI {
		t.Fatalf("JWKS requests = %v, want [%s %s]", fetched, oldURI, newURI)
	}
}

func TestJWKSURIsHaveIndependentFlightsAndCooldowns(t *testing.T) {
	cache := NewJwksCache(time.Hour, time.Hour)
	oldURI, newURI := fixtureIssuer+"/old-keys", fixtureIssuer+"/new-keys"
	started, release := make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var newCalls atomic.Int32
	transport := TransportFunc(func(ctx context.Context, req HTTPRequest) (HTTPResponse, error) {
		switch req.URL {
		case oldURI:
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return jsonResponse(503, nil), nil
		case newURI:
			newCalls.Add(1)
			return jsonResponse(502, nil), nil
		default:
			return HTTPResponse{}, fmt.Errorf("unexpected URI %s", req.URL)
		}
	})
	oldResult := make(chan error, 1)
	go func() {
		_, err := cache.keysFor(ctx, "kid", oldURI, transport)
		oldResult <- err
	}()
	<-started
	_, err := cache.keysFor(ctx, "kid", newURI, transport)
	assertError(t, err, ErrJwksFailed)
	if !strings.Contains(err.Error(), "HTTP status 502") {
		t.Fatalf("new URI unexpectedly inherited the old flight: %v", err)
	}
	_, err = cache.keysFor(ctx, "kid", newURI, transport)
	assertError(t, err, ErrJwksFailed)
	close(release)
	assertError(t, <-oldResult, ErrJwksFailed)
	if newCalls.Load() != 1 {
		t.Fatalf("new URI fetched %d times", newCalls.Load())
	}
}

func TestJWKSIdleEntries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, durations := range [][2]time.Duration{{time.Minute, time.Hour}, {time.Hour, time.Minute}} {
			c := NewJwksCache(durations[0], durations[1])
			active := c.acquire("active")
			other := c.acquire("active")
			c.release(other)
			for i := range 100 {
				c.release(c.acquire(strconv.Itoa(i)))
			}
			time.Sleep(2 * time.Minute)
			c.release(c.acquire("recent"))
			if len(c.byURI) != 102 {
				t.Fatal("discarded entries before both intervals elapsed")
			}
			time.Sleep(58 * time.Minute)
			again := c.acquire("active")
			if again != active || len(c.byURI) != 2 || c.byURI["recent"] == nil {
				t.Fatalf("retained %d entries, want active and recent", len(c.byURI))
			}
			c.release(again)
			c.release(active)
			time.Sleep(time.Hour)
			c.release(c.acquire("current"))
			if len(c.byURI) != 1 || c.idle.Len() != 1 {
				t.Fatal("expected only the current URI")
			}
		}
	})
}
