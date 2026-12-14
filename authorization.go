package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

// AuthorizationState is the per-request state to save in the user's session
// and consume on callback. Store it privately and reject replay in the app.
type AuthorizationState struct {
	State         string
	Nonce         string
	CodeVerifier  string
	CodeChallenge string
}

func (AuthorizationState) String() string         { return "oidc.AuthorizationState{[REDACTED]}" }
func (s AuthorizationState) GoString() string     { return s.String() }
func (s AuthorizationState) LogValue() slog.Value { return slog.StringValue(s.String()) }

// AuthorizationRequest contains the redirect URL and the state to save.
type AuthorizationRequest struct {
	URL   string
	State AuthorizationState
}

func (AuthorizationRequest) String() string         { return "oidc.AuthorizationRequest{[REDACTED]}" }
func (r AuthorizationRequest) GoString() string     { return r.String() }
func (r AuthorizationRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// GenerateAuthorizationState creates random state, optional nonce and S256 PKCE.
func GenerateAuthorizationState(usesNonce, usesPKCE bool) AuthorizationState {
	s := AuthorizationState{State: randomValue()}
	if usesNonce {
		s.Nonce = randomValue()
	}
	if usesPKCE {
		s.CodeVerifier = randomValue()
		s.CodeChallenge = PKCEChallenge(s.CodeVerifier)
	}
	return s
}

func randomValue() string {
	var bytes [32]byte
	rand.Read(bytes[:])
	return jose.Encoding.EncodeToString(bytes[:])
}

// PKCEChallenge returns the S256 challenge for a PKCE verifier.
func PKCEChallenge(verifier string) string {
	hash := sha256.Sum256([]byte(verifier))
	return jose.Encoding.EncodeToString(hash[:])
}

func validVerifier(verifier string) bool {
	return len(verifier) >= 43 && len(verifier) <= 128 && strings.IndexFunc(verifier, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-._~", r))
	}) == -1
}

func usableOpaque(value string) bool {
	return strings.TrimSpace(value) != "" && strings.IndexFunc(value, unicode.IsControl) == -1
}

// VerifyState validates the saved and returned anti-CSRF state in constant
// time, corresponding to PHP's Provider::hasInvalidState().
func VerifyState(saved, returned string) error {
	if !equalSecret(saved, returned) {
		return ErrInvalidState
	}
	return nil
}

var reservedAuth = []string{
	"client_id", "redirect_uri", "scope", "response_type", "state", "nonce", "code_challenge", "code_challenge_method", "request", "request_uri",
}

func checkReserved(params url.Values, reserved []string) error {
	for _, name := range reserved {
		if params.Has(name) {
			return failure(ErrInvalidConfig, "reserved parameter "+name, nil)
		}
	}
	return nil
}

func endpointQuery(raw string, allowHTTP bool, reserved []string) (*url.URL, url.Values, error) {
	u, err := validateURL(raw, allowHTTP)
	if err != nil {
		return nil, nil, err
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, nil, failure(ErrInvalidConfig, "invalid endpoint query", nil)
	}
	if err := checkReserved(query, reserved); err != nil {
		return nil, nil, err
	}
	return u, query, nil
}

// AuthorizationURL prepares a redirect with newly generated state, nonce and
// S256 PKCE values. It corresponds to PHP's Provider::redirect().
func (c *Client) AuthorizationURL(ctx context.Context, extra url.Values) (AuthorizationRequest, error) {
	state := GenerateAuthorizationState(c.config.UsesNonce, c.config.UsesPKCE)
	redirect, err := c.AuthorizationURLWithState(ctx, state, extra)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	return AuthorizationRequest{URL: redirect, State: state}, nil
}

// AuthorizationURLWithState builds the redirect with previously generated state.
func (c *Client) AuthorizationURLWithState(ctx context.Context, state AuthorizationState, extra url.Values) (string, error) {
	if !usableOpaque(state.State) {
		return "", ErrInvalidState
	}
	if c.config.UsesNonce && !usableOpaque(state.Nonce) {
		return "", ErrInvalidNonce
	}
	if !c.config.UsesNonce && state.Nonce != "" {
		return "", ErrInvalidState
	}
	if c.config.UsesPKCE {
		if !validVerifier(state.CodeVerifier) || !equalSecret(PKCEChallenge(state.CodeVerifier), state.CodeChallenge) {
			return "", ErrInvalidState
		}
	} else if state.CodeVerifier != "" || state.CodeChallenge != "" {
		return "", ErrInvalidState
	}
	if err := checkReserved(extra, reservedAuth); err != nil {
		return "", err
	}
	raw, err := c.resolve(ctx, endpoint{c.config.AuthorizationEndpoint, func(d Discovery) string { return d.AuthorizationEndpoint }})
	if err != nil {
		return "", err
	}
	u, _, err := endpointQuery(raw, c.config.AllowInsecureHTTPForTesting, reservedAuth)
	if err != nil {
		return "", err
	}
	parameters := []string{
		"client_id=" + url.QueryEscape(c.config.ClientID),
		"redirect_uri=" + url.QueryEscape(c.config.RedirectURI),
		"scope=" + url.QueryEscape(strings.Join(c.config.Scopes, " ")),
		"response_type=code",
		"state=" + url.QueryEscape(state.State),
	}
	if c.config.UsesNonce {
		parameters = append(parameters, "nonce="+url.QueryEscape(state.Nonce))
	}
	if c.config.UsesPKCE {
		parameters = append(parameters, "code_challenge="+url.QueryEscape(state.CodeChallenge), "code_challenge_method=S256")
	}
	if u.RawQuery != "" {
		parameters = slices.Insert(parameters, 0, u.RawQuery)
	}
	if extras := extra.Encode(); extras != "" {
		parameters = append(parameters, extras)
	}
	u.RawQuery = strings.Join(parameters, "&")
	return u.String(), nil
}

// LogoutParams contains RP-Initiated Logout parameters. The application must
// select a post-logout redirect registered for this relying party.
type LogoutParams struct {
	IDTokenHint           string
	PostLogoutRedirectURI string
	ClientID              string
	State                 string
}

func (LogoutParams) String() string         { return "oidc.LogoutParams{[REDACTED]}" }
func (p LogoutParams) GoString() string     { return p.String() }
func (p LogoutParams) LogValue() slog.Value { return slog.StringValue(p.String()) }

// BuildLogoutURL validates endpoint and redirect URLs and preserves unrelated
// existing query parameters on the logout endpoint.
func BuildLogoutURL(endpoint string, params LogoutParams, allowInsecureHTTPForTesting bool) (string, error) {
	u, query, err := endpointQuery(endpoint, allowInsecureHTTPForTesting, []string{
		"id_token_hint", "post_logout_redirect_uri", "client_id", "state",
	})
	if err != nil {
		return "", err
	}
	if params.PostLogoutRedirectURI != "" {
		if _, err := validateURL(params.PostLogoutRedirectURI, allowInsecureHTTPForTesting); err != nil {
			return "", err
		}
	}
	for name, value := range map[string]string{
		"id_token_hint": params.IDTokenHint, "post_logout_redirect_uri": params.PostLogoutRedirectURI,
		"client_id": params.ClientID, "state": params.State,
	} {
		if value != "" {
			query.Set(name, value)
		}
	}
	u.RawQuery = query.Encode()
	return u.String(), nil
}

// LogoutURL builds a redirect to the provider's end_session_endpoint.
func (c *Client) LogoutURL(ctx context.Context, params LogoutParams) (string, error) {
	raw, err := c.resolve(ctx, endpoint{c.config.EndSessionEndpoint, func(d Discovery) string { return d.EndSessionEndpoint }})
	if err != nil {
		return "", err
	}
	if raw == "" {
		return "", failure(ErrInvalidConfig, "missing logout endpoint", nil)
	}
	if params.ClientID == "" {
		params.ClientID = c.config.ClientID
	}
	return BuildLogoutURL(raw, params, c.config.AllowInsecureHTTPForTesting)
}
