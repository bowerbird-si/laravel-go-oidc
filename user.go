package oidc

import (
	"context"
	"log/slog"
	"maps"
	"mime"
	"strings"

	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
	"github.com/bowerbird-si/laravel-go-oidc/internal/strictjson"
)

// User maps the claims and tokens from an authenticated login, corresponding
// to PHP's Provider::mapUserToObject(). Optional strings are empty when absent.
type User struct {
	ID            string
	Sub           string
	Email         string
	EmailVerified *bool
	Name          string
	Nickname      string
	GivenName     string
	FamilyName    string
	Picture       string
	IDP           string
	Role          any
	Groups        []string
	Raw           map[string]any
	Tokens        TokenResponse
}

func (User) String() string         { return "oidc.User{[REDACTED]}" }
func (u User) GoString() string     { return u.String() }
func (u User) LogValue() slog.Value { return slog.StringValue(u.String()) }

// MapUser maps authenticated claims to a user. Callers must verify the claims
// first, for example with VerifyIDToken.
func MapUser(claims map[string]any) (User, error) {
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return User{}, failure(ErrInvalidClaims, "missing subject", nil)
	}
	user := User{ID: sub, Sub: sub, Raw: maps.Clone(claims)}
	user.Email = user.ClaimString("email")
	user.Name = user.ClaimString("name")
	user.Nickname = user.ClaimString("nickname")
	user.GivenName = user.ClaimString("given_name")
	user.FamilyName = user.ClaimString("family_name")
	user.Picture = user.ClaimString("picture")
	user.IDP = user.ClaimString("idp")
	user.Role = claims["role"]
	user.Groups = user.ClaimStringList("groups")
	if verified, ok := claims["email_verified"].(bool); ok {
		user.EmailVerified = &verified
	}
	return user, nil
}

// Claim gets a literal claim name or traverses a dot-delimited claim path,
// for example u.Claim("realm_access.roles").
func (u User) Claim(path string) any {
	if path == "" {
		return nil
	}
	if value, ok := u.Raw[path]; ok {
		return value
	}
	var value any = u.Raw
	for part := range strings.SplitSeq(path, ".") {
		fields, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		value = fields[part]
	}
	return value
}

// ClaimString returns a string claim or an empty string.
func (u User) ClaimString(path string) string {
	value, _ := u.Claim(path).(string)
	return value
}

// ClaimStringList returns the string entries of an array claim.
func (u User) ClaimStringList(path string) []string {
	switch values := u.Claim(path).(type) {
	case []string:
		return append([]string{}, values...)
	case []any:
		result := make([]string, 0, len(values))
		for _, value := range values {
			if s, ok := value.(string); ok {
				result = append(result, s)
			}
		}
		return result
	default:
		return nil
	}
}

// DisplayName joins nonempty claims from a pipe-separated list, for example
// u.DisplayName("given_name|family_name").
func (u User) DisplayName(spec string) string {
	var parts []string
	for segment := range strings.SplitSeq(spec, "|") {
		if value := u.ClaimString(strings.TrimSpace(segment)); value != "" {
			parts = append(parts, value)
		}
	}
	return strings.Join(parts, " ")
}

// MergeUserInfo updates only profile claims and checks that UserInfo belongs
// to the same subject. Verification flags follow the value they describe.
func (u *User) MergeUserInfo(claims map[string]any) error {
	sub, _ := claims["sub"].(string)
	if sub == "" || sub != u.Sub {
		return ErrUserInfoSubjectMismatch
	}
	raw := maps.Clone(u.Raw)
	for name, value := range claims {
		switch name {
		case "iss", "sub", "aud", "azp", "exp", "iat", "nbf", "nonce", "at_hash", "c_hash", "auth_time", "acr", "amr", "sid", "jti":
		default:
			raw[name] = value
		}
	}
	for _, name := range []string{"email", "phone_number"} {
		before := u.ClaimString(name)
		after, _ := raw[name].(string)
		flag := name + "_verified"
		_, hasNewStatus := claims[flag].(bool)
		_, validStatus := raw[flag].(bool)
		if !validStatus || (before != after && !hasNewStatus) {
			delete(raw, flag)
		}
	}
	merged, err := MapUser(raw)
	if err != nil {
		return err
	}
	merged.Tokens = u.Tokens
	*u = merged
	return nil
}

func (c *Client) userInfoEndpoint(ctx context.Context) (string, error) {
	return c.resolve(ctx, endpoint{c.config.UserInfoEndpoint, func(d Discovery) string { return d.UserInfoEndpoint }})
}

// FetchUserInfo calls the provider's UserInfo endpoint with a Bearer access
// token and checks its subject, corresponding to PHP's Provider::getUserByToken().
func (c *Client) FetchUserInfo(ctx context.Context, accessToken, expectedSub string) (map[string]any, error) {
	raw, err := c.userInfoEndpoint(ctx)
	if err != nil {
		return nil, err
	}
	return c.fetchUserInfo(ctx, raw, accessToken, expectedSub)
}

func (c *Client) fetchUserInfo(ctx context.Context, raw, accessToken, expectedSub string) (map[string]any, error) {
	if raw == "" || !usableOpaque(accessToken) || expectedSub == "" {
		return nil, ErrUserInfoFailed
	}
	if _, _, err := endpointQuery(raw, c.config.AllowInsecureHTTPForTesting, []string{"access_token"}); err != nil {
		return nil, failure(ErrUserInfoFailed, "invalid UserInfo endpoint", err)
	}
	req := getRequest(raw, "application/json, application/jwt")
	req.Headers.Set("Authorization", "Bearer "+accessToken)
	resp, err := c.transport.Send(ctx, req)
	if err != nil || !successful(resp) {
		return nil, failure(ErrUserInfoFailed, "request failed", err)
	}
	if len(resp.Body) > MaxResponseBytes {
		return nil, failure(ErrUserInfoFailed, "", ErrResponseTooLarge)
	}
	media, _, err := mime.ParseMediaType(resp.Headers.Get("Content-Type"))
	if err != nil {
		return nil, failure(ErrUserInfoFailed, "invalid Content-Type", nil)
	}
	var claims map[string]any
	switch {
	case media == "application/jwt":
		jws, err := jose.Parse(string(resp.Body), c.config.AllowedAlgorithms, c.config.MaxTokenBytes, false)
		if err != nil {
			return nil, failure(ErrUserInfoFailed, "invalid signed UserInfo", err)
		}
		claims, err = c.verify(ctx, jws)
		if err != nil {
			return nil, failure(ErrUserInfoFailed, "invalid signed UserInfo", err)
		}
		if iss, _ := claims["iss"].(string); iss != c.config.BaseURL {
			return nil, failure(ErrUserInfoFailed, "issuer mismatch", nil)
		}
		if _, err := validateAudience(claims["aud"], c.validationOptions(nil, nil)); err != nil {
			return nil, failure(ErrUserInfoFailed, "audience mismatch", err)
		}
	case media == "application/json" || (strings.HasPrefix(media, "application/") && len(media) > len("application/+json") && strings.HasSuffix(media, "+json")):
		claims, err = strictjson.Object(resp.Body)
		if err != nil {
			return nil, failure(ErrUserInfoFailed, "invalid UserInfo JSON", nil)
		}
	default:
		return nil, failure(ErrUserInfoFailed, "unsupported Content-Type", nil)
	}
	if sub, _ := claims["sub"].(string); sub != expectedSub {
		return nil, ErrUserInfoSubjectMismatch
	}
	return claims, nil
}
