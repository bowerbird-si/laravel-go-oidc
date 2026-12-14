package oidc

import (
	"encoding/json"
	"strings"

	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
	"github.com/bowerbird-si/laravel-go-oidc/internal/strictjson"
)

// Discovery describes the provider metadata returned by PHP's
// Provider::getOpenIdConfig().
type Discovery struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	UserInfoEndpoint                  string   `json:"userinfo_endpoint,omitempty"`
	JWKSURI                           string   `json:"jwks_uri,omitempty"`
	EndSessionEndpoint                string   `json:"end_session_endpoint,omitempty"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported,omitempty"`
	ScopesSupported                   []string `json:"scopes_supported,omitempty"`
	ResponseTypesSupported            []string `json:"response_types_supported,omitempty"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported,omitempty"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported,omitempty"`
}

// DiscoveryURL appends the well-known path to the configured issuer's path.
func DiscoveryURL(issuer string, allowInsecureHTTPForTesting bool) (string, error) {
	u, err := validateURL(issuer, allowInsecureHTTPForTesting)
	if err != nil || u.RawQuery != "" || u.ForceQuery {
		return "", ErrUnsafeURL
	}
	return strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration", nil
}

// ParseDiscovery validates a metadata document and its endpoint URL policies.
// The expected issuer must match the published issuer byte for byte.
func ParseDiscovery(data []byte, expectedIssuer string, allowInsecureHTTPForTesting bool) (Discovery, error) {
	var result Discovery
	if len(data) > MaxResponseBytes {
		return result, failure(ErrDiscoveryFailed, "", ErrResponseTooLarge)
	}
	obj, err := strictjson.Object(data)
	if err != nil {
		return result, failure(ErrDiscoveryFailed, "invalid metadata JSON", nil)
	}
	if issuer, _ := obj["issuer"].(string); issuer == "" || issuer != expectedIssuer {
		return result, ErrDiscoveryIssuerMismatch
	}
	// Keep only exact, case-sensitive metadata keys before decoding typed fields.
	fields := []string{"issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint",
		"jwks_uri", "end_session_endpoint", "id_token_signing_alg_values_supported", "scopes_supported",
		"response_types_supported", "code_challenge_methods_supported", "token_endpoint_auth_methods_supported"}
	selected := make(map[string]any, len(fields))
	for i, field := range fields {
		if value, ok := obj[field]; ok {
			if i >= 6 && value != nil {
				if _, ok := jose.StringList(value); !ok {
					return Discovery{}, failure(ErrDiscoveryFailed, "invalid metadata list", nil)
				}
			}
			selected[field] = value
		}
	}
	filtered, err := json.Marshal(selected)
	if err != nil || json.Unmarshal(filtered, &result) != nil {
		return Discovery{}, failure(ErrDiscoveryFailed, "invalid metadata field", nil)
	}
	if _, err := DiscoveryURL(result.Issuer, allowInsecureHTTPForTesting); err != nil {
		return Discovery{}, failure(ErrDiscoveryFailed, "invalid issuer URL", err)
	}
	if result.AuthorizationEndpoint == "" || result.TokenEndpoint == "" {
		return Discovery{}, failure(ErrDiscoveryFailed, "missing authorization or token endpoint", nil)
	}
	for _, endpoint := range []string{result.AuthorizationEndpoint, result.TokenEndpoint, result.UserInfoEndpoint, result.JWKSURI, result.EndSessionEndpoint} {
		if endpoint != "" {
			if _, err := validateURL(endpoint, allowInsecureHTTPForTesting); err != nil {
				return Discovery{}, failure(ErrDiscoveryFailed, "invalid endpoint URL", err)
			}
		}
	}
	return result, nil
}
