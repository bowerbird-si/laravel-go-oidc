# Cookbook

Store one-time sign-in state, read nested role claims, send users to provider logout, configure manual endpoints and test authenticated flows offline.

## Bind the callback to the browser session

Supply a `save` function that writes `oidc.AuthorizationState` to the current
browser session, keyed by its state string, with a short expiry. Supply a `take`
function that looks up and deletes the entry atomically in that same session and
returns false for a missing or expired entry. In each Laravel handler, pass the
request as `ctx`. These helpers return a redirect URL for the login handler and a
verified user for the callback handler.

```go
package signin

import (
	"context"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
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
```

Redirect only after `startLogin` succeeds. In the callback, use the provider's
returned `code` and `state`, and establish a local session only when
`completeLogin` succeeds. The client also checks the returned state against the
saved value before making any network request. Keep counters, session storage
and expiry in the app so multiple sign-in attempts can have separate states.

## Require recent authentication

Pass `max_age` as an extra authorization parameter and save the requested age
with the same one-time state. The callback validates the ID token and leaves the
`auth_time` check to your app. After exchange, read the signed `auth_time` from
`user.Raw` as a NumericDate. Reject missing, malformed, future or stale values
under your clock-skew policy before you create the session or grant access.
[OpenID Connect Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)

## Read roles and a display name

After exchange, read nested claims from the user's authenticated profile. For
example, `realm_access: {"roles":["editor"]}` produces `[]string{"editor"}`.
With `given_name: "Example"` and `family_name: "Member"`, this recipe returns
`Example Member`.

```go
package signin

import (
	"github.com/bowerbird-si/laravel-go-oidc"
)

func profile(user oidc.User) (string, []string) {
	name := user.DisplayName("given_name|family_name")
	if name == "" {
		name = user.Name
	}
	return name, user.ClaimStringList("realm_access.roles")
}
```

A literal claim name takes precedence over dot-path traversal. Lists keep
string entries. `DisplayName` skips absent or empty strings and joins the
remaining fields with spaces. Configure which trusted issuer and roles grant
access in your application, and use `Sub` with the issuer as the account key.

## Redirect to provider logout

Keep the verified ID token available long enough to supply the provider's
`id_token_hint`. Register the fixed post-logout URI with the provider. If you
want to correlate the return, generate a fresh logout state, store it for one-time
use, and pass it to the URL builder.

```go
package signin

import (
	"context"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
)

func logoutURL(ctx context.Context, user oidc.User, logoutState string) (string, error) {
	return laraveloidc.LogoutURL(ctx, oidc.LogoutParams{
		IDTokenHint:           user.Tokens.IDToken,
		PostLogoutRedirectURI: "https://app.example.com/signed-out",
		State:                 logoutState,
	})
}
```

Expire the local session even when the provider has no logout endpoint.
If using logout state, preserve it in a short-lived record that survives local
session deletion and consume it on return. A discovered or configured
`end_session_endpoint` is used. The client supplies its configured ID when
`LogoutParams.ClientID` is empty and preserves unrelated endpoint query
parameters. `oidc.ErrInvalidConfig` can indicate a missing logout endpoint.

## Configure manual endpoints and a static key

Use this pattern when you have trusted authorization and token URLs and an
RS256 public key. Load the key from authenticated configuration. The client
accepts one SPKI public key, PKCS#1 RSA public key, X.509 certificate or JWK per
call to `oidc.ParseVerificationKey`.

```go
package signin

import (
	"github.com/bowerbird-si/laravel-go-oidc"
)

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
```

Keep the issuer exact for claim verification. Set `UserInfoEndpoint` and
`EndSessionEndpoint` explicitly when you need them. Static keys take precedence
over a configured JWKS URL. Update them when the provider rotates keys, or omit
static keys and set `JWKSURI` to let the client manage rotation.

## Test a callback without an identity provider

Install a custom `http.RoundTripper` in an `oidc.HTTPTransport` and set
`laraveloidc.Config.Now` to a fixed claim-validation time. The fixture lookup uses
the method and full URL so unexpected requests fail immediately.

```go
package signin

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
)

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
```

Use the returned package in `laravel.Options.Packages`. Start authorization,
then sign a synthetic ID token with the generated saved nonce, configured
issuer and audience, and timestamps relative to `now`. Supply fixture responses
for discovery, the token endpoint, and the synthetic public JWKS. The token response
includes `access_token`, `token_type: "Bearer"` and `id_token`. A successful
callback exercises signature and claim checks without real credentials. The app
clock override affects token validation. Discovery and JWKS cache expiry still
use wall-clock time.

See [the runnable cookbook tests](../laraveloidc/cookbook_test.go) for the signed
fixture and assertions. With the standalone client you can also inject
`oidc.TransportFunc` into `oidc.NewClientWithTransport` and use
`Client.ExchangeCodeAt` or `Client.VerifyIDTokenAt`.

## Verify native Apple sign-in

Use the [Apple verifier setup](apple.md#verify-a-native-identity-token) or register
`laraveloidc.NewApple()` in your app. This handler helper uses an exact nonce,
so send the raw challenge in the Apple request and consume the saved copy from
the same login attempt before calling it.

```go
package signin

import (
	"context"

	"github.com/bowerbird-si/laravel-go-oidc/apple"
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
)

func verifyAppleLogin(ctx context.Context, identityToken, savedNonce string) (apple.Identity, error) {
	return laraveloidc.VerifyAppleIdentity(ctx, identityToken, apple.ExactNonce(savedNonce))
}
```

Create an application session using `(apple.Issuer, identity.Sub)` on success.
If your client sends a lowercase SHA-256 hex challenge, pass
`apple.SHA256HexNonce(savedNonce)` instead. For offline verification, use a
[trusted Apple JWKS snapshot](apple.md#verify-with-a-trusted-jwks-snapshot).
