# Getting started

Install the Go module, configure a provider and complete a browser sign-in with a shared client and one-time state stored in the user's session.

Use Go 1.27 or later. Register a web client with your identity provider, obtain its
client ID and secret, and register the exact HTTPS callback URL your application will
serve. Copy the issuer identifier from its discovery document, including any trailing
slash.

```sh
go get github.com/bowerbird-si/laravel-go-oidc
```

## Laravel for Go

With Laravel for Go v0.4.0, add `laraveloidc.New()` to your application's
`laravel.Options.Packages` before calling `laravel.New`. The package validates
settings at startup and installs one client per app so requests share its caches.

```go
package signin

import (
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
	laravel "go.laravel.com"
)

func oidcOptions() laravel.Options {
	return laravel.Options{Packages: []laravel.Package{laraveloidc.New()}}
}
```

Set these values in your app environment. Supply the actual client secret through
your deployment's secret storage.

```dotenv
OIDC_BASE_URL=https://idp.example.com
OIDC_CLIENT_ID=web-app
OIDC_REDIRECT_URI=https://app.example.com/callback
```

### Start sign-in

Pass your `*web.Request` as the context to `laraveloidc.AuthorizationURL(r, nil)`.
Save the returned `State` in the current browser session with a short expiry. Send
the browser to the returned `URL` after the save succeeds. The [session recipe](cookbook.md#bind-the-callback-to-the-browser-session)
shows both halves of the flow with the storage operations supplied by your app.

### Complete the callback

Read `code` and `state` from the provider's callback parameters. Consume the matching
state from the current browser session in a single operation. Pass the saved
`oidc.AuthorizationState`, as well as the returned code and state, to
`laraveloidc.ExchangeCode(r, code, returnedState, savedState)`. Handle any provider
cancellation or exchange error as a failed sign-in. On success, look up the account
by configured issuer and `User.Sub`, then create or rotate the app session.

Use `laraveloidc.From(r)` to access the client directly or `laraveloidc.ConfigFrom(r)`
to inspect a copy of the validated configuration. Outside a handler, pass a context
from `app.Context(ctx)` to the helpers.

### Environment reference

| Variable | Setting |
| --- | --- |
| `OIDC_BASE_URL` or `OIDC_ISSUER` | Exact provider issuer |
| `OIDC_CLIENT_ID` | Registered client ID |
| `OIDC_CLIENT_SECRET` | Nonblank client secret required at startup for either token authentication method |
| `OIDC_REDIRECT_URI` or `OIDC_REDIRECT` | Exact registered callback URL |
| `OIDC_SCOPES` | Space- or comma-separated scopes including `openid`. Defaults to `openid email profile` |
| `OIDC_VERIFY_JWT` | When supplied, must be true. Signature verification is mandatory |
| `OIDC_JWT_PUBLIC_KEY` or `OIDC_PUBLIC_KEY` | Optional PEM or JWK public key. Otherwise the client uses JWKS |
| `OIDC_ALLOWED_ALGORITHMS` | Space- or comma-separated asymmetric algorithm pins. Defaults to `RS256` |
| `OIDC_DISCOVER` or `OIDC_ISSUER_DISCOVER` | Fetch provider metadata. Defaults to true |
| `OIDC_AUTH_ENDPOINT`, `OIDC_TOKEN_ENDPOINT` | Authorization and token endpoint overrides |
| `OIDC_USERINFO_ENDPOINT`, `OIDC_JWKS_URI`, `OIDC_END_SESSION_ENDPOINT` | UserInfo, JWKS and logout endpoint overrides |
| `OIDC_TOKEN_AUTH_METHOD` | `client_secret_basic` by default, or `client_secret_post` |
| `OIDC_USES_NONCE`, `OIDC_USES_PKCE`, `OIDC_REQUIRE_EMAIL` | Each defaults to true |
| `OIDC_REQUIRE_SINGLE_AUDIENCE` | Defaults to true. To accept additional audiences, set it to false and supply an allowlist |
| `OIDC_TRUSTED_AUDIENCES` | Comma-separated additional trusted audiences. Empty entries are invalid |
| `OIDC_CLOCK_SKEW_SECONDS` | Whole seconds from 0 to 600. Defaults to 60 |
| `OIDC_JWKS_CACHE_TTL_SECONDS` | Nonnegative whole seconds within Go's duration range. Unset or 0 uses the default one-hour cache lifetime |

The first name in each alias pair takes precedence. Configure callbacks passed to
`laraveloidc.New` run after the environment is parsed. Use a callback to set options
without environment variables, such as `AlwaysFetchUserInfo`, `DiscoveryCacheTTL`
or `JWKSRefreshCooldown`. Set `AllowInsecureHTTPForTesting` only with
`APP_ENV=testing` for local mock tests.

## Standalone Go usage

Import the root module as `oidc` and create one reusable client with `oidc.NewClient`
and `oidc.NewConfig`. The [runnable quick start](../README.md#quick-start) generates
an S256 authorization URL without contacting a provider. In an application, call
the client's `AuthorizationURL` and `ExchangeCode` methods with your request context
and the same session procedure. Use `oidc.NewConfig` to initialize default-on options.

The default policy enables discovery, RS256, nonce, S256 PKCE, a single audience
and required email. If the ID token lacks an email address and the provider has a
UserInfo endpoint, the client tries that endpoint before returning `oidc.ErrEmptyEmail`.

## Next steps

- [Cookbook](cookbook.md) for claims, logout, manual endpoints and offline tests.
- [Sign in with Apple](apple.md) for native sign-in and client secrets.
- [Troubleshooting](troubleshooting.md) for configuration and provider errors.
