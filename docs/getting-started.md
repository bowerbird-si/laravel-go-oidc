# Getting started

Install the module in your Go application.

```sh
go get github.com/bowerbird-si/laravel-go-oidc
```

Create one client with `oidc.NewClient(oidc.NewConfig(issuer, clientID, clientSecret, callbackURL))` and reuse it across requests. Set the issuer to the exact string from the discovery document, including a trailing slash if the provider publishes one.

## Start sign-in

Call `client.AuthorizationURL(ctx, nil)`. Store the returned `State` in the user's server-side session with a short expiry. Redirect the browser to the returned `URL`. Register the callback URL with the provider before using it.

## Complete the callback

Read the returned `code` and `state` from the callback. Consume the saved session state once and call `client.ExchangeCode(ctx, code, returnedState, savedState)`. Create the application session after the exchange succeeds. Use the issuer and verified `User.Sub` together to identify the account.

The default configuration enables S256 PKCE, nonce validation, RS256 signature verification and email-required sign-in. Email and profile claims may come from UserInfo when the ID token lacks an email address. To pin another supported signature algorithm, set `AllowedAlgorithms` explicitly before constructing the client.

## Laravel for Go

Register the OIDC package to load settings at startup and share discovery and key caches across requests.

```go
import (
    "github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
    laravel "go.laravel.com"
)

var options = laravel.Options{
    Packages: []laravel.Package{laraveloidc.New()},
}
```

Use `laraveloidc.AuthorizationURL(r, nil)` in your login handler and save the returned state in the session. In the callback, consume the saved state and call `laraveloidc.ExchangeCode(r, code, returnedState, savedState)`. Use `laraveloidc.From(r)` to access the shared client directly. Outside a handler, use a context from `app.Context(ctx)`.

| Variable | Setting |
| --- | --- |
| `OIDC_BASE_URL` or `OIDC_ISSUER` | Exact provider issuer |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | Client credentials |
| `OIDC_REDIRECT_URI` or `OIDC_REDIRECT` | Registered callback URL |
| `OIDC_SCOPES` | Space- or comma-separated scopes, defaults to `openid email profile` |
| `OIDC_VERIFY_JWT` | Signature verification is required. If set, this value must be true |
| `OIDC_JWT_PUBLIC_KEY` or `OIDC_PUBLIC_KEY` | Optional PEM or JWK public key |
| `OIDC_ALLOWED_ALGORITHMS` | Space- or comma-separated asymmetric algorithms, defaults to `RS256` |
| `OIDC_DISCOVER` or `OIDC_ISSUER_DISCOVER` | Discover provider metadata, defaults to true |
| `OIDC_AUTH_ENDPOINT`, `OIDC_TOKEN_ENDPOINT` | Authorization and token endpoint overrides |
| `OIDC_USERINFO_ENDPOINT`, `OIDC_JWKS_URI`, `OIDC_END_SESSION_ENDPOINT` | UserInfo, JWKS and logout endpoint overrides |
| `OIDC_TOKEN_AUTH_METHOD` | `client_secret_basic` by default, or `client_secret_post` |
| `OIDC_USES_NONCE`, `OIDC_USES_PKCE`, `OIDC_REQUIRE_EMAIL` | Nonce checking, S256 PKCE and required email, each defaults to true |
| `OIDC_REQUIRE_SINGLE_AUDIENCE`, `OIDC_TRUSTED_AUDIENCES` | Require one audience by default. To permit additional audiences, set the flag to false and supply a comma-separated allowlist |
| `OIDC_CLOCK_SKEW_SECONDS`, `OIDC_JWKS_CACHE_TTL_SECONDS` | Clock skew defaults to 60 seconds. JWKS cache lifetime defaults to 3,600 seconds |

The first name in each alias pair takes precedence. Configure callbacks passed to `laraveloidc.New` run after environment settings are read. Endpoints require HTTPS. A configure callback may enable `AllowInsecureHTTPForTesting` while `APP_ENV=testing`.

Laravel for Go v0.3.0 has two platform limits for this adapter. Its pagination package fails to compile on 386, and its Redis queue package initializes SHA-1 scripts even when you select a different queue driver. That initialization fails under `GODEBUG=fips140=only`. The standard-library OIDC and Apple packages pass tests on 386 and in FIPS-only mode.
