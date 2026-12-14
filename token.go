package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc/internal/strictjson"
)

// TokenEndpointAuthMethod selects how the relying party authenticates its
// authorization code request (PHP Provider::getAccessTokenResponse()).
type TokenEndpointAuthMethod int

const (
	// ClientSecretBasic sends form-encoded credentials via HTTP Basic (RFC 6749 §2.3.1).
	ClientSecretBasic TokenEndpointAuthMethod = iota
	// ClientSecretPost sends credentials in the form body.
	ClientSecretPost
)

// TokenResponse contains the token endpoint's Bearer credentials and metadata.
type TokenResponse struct {
	AccessToken  string
	IDToken      string
	RefreshToken string
	TokenType    string
	ExpiresIn    *uint64
	Scope        string
}

func (TokenResponse) String() string         { return "oidc.TokenResponse{[REDACTED]}" }
func (r TokenResponse) GoString() string     { return r.String() }
func (r TokenResponse) LogValue() slog.Value { return slog.StringValue(r.String()) }

func (c *Client) exchange(ctx context.Context, endpointURL, code, verifier string) (TokenResponse, error) {
	form := url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {c.config.RedirectURI},
	}
	header := http.Header{
		"Accept":       {"application/json"},
		"Content-Type": {"application/x-www-form-urlencoded"},
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	if c.config.TokenAuthMethod == ClientSecretBasic {
		credentials := url.QueryEscape(c.config.ClientID) + ":" + url.QueryEscape(c.config.ClientSecret)
		header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(credentials)))
	} else {
		form.Set("client_id", c.config.ClientID)
		form.Set("client_secret", c.config.ClientSecret)
	}
	resp, err := c.transport.Send(ctx, HTTPRequest{
		Method: http.MethodPost, URL: endpointURL, Headers: header, Body: []byte(form.Encode()),
	})
	if err != nil {
		return TokenResponse{}, failure(ErrInvalidCode, "token request failed", err)
	}
	if len(resp.Body) > MaxResponseBytes {
		return TokenResponse{}, failure(ErrInvalidToken, "", ErrResponseTooLarge)
	}
	object, err := strictjson.Object(resp.Body)
	if codeName, ok := object["error"].(string); !successful(resp) || (ok && codeName != "") {
		message := fmt.Sprintf("HTTP %d", resp.StatusCode)
		description, _ := object["error_description"].(string)
		detail := strings.TrimSpace(codeName + " " + description)
		for _, secret := range []string{c.config.ClientSecret, code, verifier, header.Get("Authorization")} {
			if secret != "" {
				detail = strings.ReplaceAll(detail, secret, "[REDACTED]")
			}
		}
		if detail = providerText(detail); detail != "" {
			message += " " + detail
		}
		return TokenResponse{}, failure(ErrInvalidCode, message, nil)
	}
	if err != nil {
		return TokenResponse{}, failure(ErrInvalidToken, "invalid token response JSON", nil)
	}
	var result TokenResponse
	for name, target := range map[string]*string{
		"access_token": &result.AccessToken, "id_token": &result.IDToken, "refresh_token": &result.RefreshToken,
		"token_type": &result.TokenType, "scope": &result.Scope,
	} {
		if object[name] != nil {
			value, ok := object[name].(string)
			if !ok {
				return TokenResponse{}, failure(ErrInvalidToken, "invalid token response field "+name, nil)
			}
			*target = value
		}
	}
	if value := object["expires_in"]; value != nil {
		n, ok := value.(json.Number)
		if !ok {
			return TokenResponse{}, failure(ErrInvalidToken, "invalid expires_in", nil)
		}
		var seconds uint64
		if err := json.Unmarshal([]byte(n), &seconds); err != nil {
			return TokenResponse{}, failure(ErrInvalidToken, "invalid expires_in", nil)
		}
		result.ExpiresIn = &seconds
	}
	if !usableOpaque(result.AccessToken) || !strings.EqualFold(result.TokenType, "Bearer") || result.IDToken == "" {
		return TokenResponse{}, failure(ErrInvalidToken, "expected access_token, Bearer token_type and id_token", nil)
	}
	return result, nil
}

// ExchangeCode verifies callback state, exchanges the code, verifies the ID
// token and returns the mapped user. It corresponds to PHP's Provider::user().
func (c *Client) ExchangeCode(ctx context.Context, code, returnedState string, saved AuthorizationState) (User, error) {
	return c.ExchangeCodeAt(ctx, code, returnedState, saved, time.Now())
}

// ExchangeCodeAt completes a callback using the supplied claim validation time.
func (c *Client) ExchangeCodeAt(ctx context.Context, code, returnedState string, saved AuthorizationState, now time.Time) (User, error) {
	if err := VerifyState(saved.State, returnedState); err != nil {
		return User{}, err
	}
	var nonce *string
	if c.config.UsesNonce {
		if !usableOpaque(saved.Nonce) {
			return User{}, ErrInvalidNonce
		}
		nonce = &saved.Nonce
	}
	var verifier string
	if c.config.UsesPKCE {
		if !validVerifier(saved.CodeVerifier) || (saved.CodeChallenge != "" && !equalSecret(PKCEChallenge(saved.CodeVerifier), saved.CodeChallenge)) {
			return User{}, ErrInvalidState
		}
		verifier = saved.CodeVerifier
	}
	if !usableOpaque(code) {
		return User{}, ErrInvalidCode
	}
	raw, err := c.resolve(ctx, endpoint{c.config.TokenEndpoint, func(d Discovery) string { return d.TokenEndpoint }})
	if err != nil {
		return User{}, err
	}
	tokens, err := c.exchange(ctx, raw, code, verifier)
	if err != nil {
		return User{}, err
	}
	verified, err := c.VerifyIDTokenAt(ctx, tokens.IDToken, nonce, &tokens.AccessToken, now)
	if err != nil {
		return User{}, err
	}
	user, err := MapUser(verified.Claims.Raw)
	if err != nil {
		return User{}, err
	}
	user.Tokens = tokens
	if c.config.AlwaysFetchUserInfo || (c.config.FetchUserInfoWhenEmailMissing && user.Email == "") {
		raw, err := c.userInfoEndpoint(ctx)
		if err != nil {
			return User{}, err
		}
		if raw != "" {
			claims, err := c.fetchUserInfo(ctx, raw, tokens.AccessToken, user.Sub)
			if err != nil {
				return User{}, err
			}
			if err := user.MergeUserInfo(claims); err != nil {
				return User{}, err
			}
		}
	}
	if c.config.RequireEmail && user.Email == "" {
		return User{}, ErrEmptyEmail
	}
	return user, nil
}
