# Migrating from PHP

Map Socialite provider calls and BookStack configuration to Go, then set the session, token exchange and verification policy for the new integration.

## Methods and user fields

| PHP | Go |
| --- | --- |
| `OIDCExtendSocialite::handle()` | Add `laraveloidc.New()` to `laravel.Options.Packages` |
| `Provider::getOpenIdConfig()` | `client.Discover(ctx)` returns `oidc.Discovery` |
| `Socialite::driver('oidc')->redirect()` | `client.AuthorizationURL(ctx, extra)` returns the redirect and session state |
| `Provider::hasInvalidState()` | `oidc.VerifyState(saved, returned)` returns an error on mismatch |
| `Socialite::driver('oidc')->user()` | `client.ExchangeCode(ctx, code, returnedState, savedState)` |
| `Provider::verifyAndDecodeJWT()` | `client.VerifyIDToken(ctx, token, expectedNonce, accessToken)` |
| `Provider::getUserByToken()` | `client.FetchUserInfo(ctx, accessToken, expectedSub)` |
| `Provider::mapUserToObject()` | `oidc.MapUser(verifiedClaims)` |
| `$user->getId()`, `$user->email`, `$user->user` | `user.Sub`, `user.Email`, `user.Raw` |
| BookStack group and display-name claims | `user.ClaimStringList("realm_access.roles")` and `user.DisplayName("given_name\|family_name")` |
| BookStack provider logout | `client.LogoutURL(ctx, params)` with `oidc.LogoutParams` |

A Socialite callback obtains the user through the driver.

```php
$user = Socialite::driver('oidc')->user();
```

In Go, call the exchange with the code and state returned by the provider and a
state record consumed from the current browser session. The
[session recipe](cookbook.md#bind-the-callback-to-the-browser-session) shows how
to implement the app-side save and take functions.

```go
package signin

import (
	"context"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
)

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

## Exceptions and errors

Check categories with `errors.Is`. Exact categories depend on which operation
failed. See [Troubleshooting](troubleshooting.md) for all sentinels.

| PHP exception | Go sentinel examples |
| --- | --- |
| `ConfigurationFetchingException` | `oidc.ErrDiscoveryFailed`, `oidc.ErrDiscoveryIssuerMismatch` |
| `InvalidStateException` | `oidc.ErrInvalidState` |
| `InvalidCodeException` | `oidc.ErrInvalidCode` |
| `InvalidTokenException` | `oidc.ErrInvalidToken`, `oidc.ErrTokenTooLarge` |
| `JwtVerificationException` | `oidc.ErrInvalidSignature`, `oidc.ErrDisallowedAlgorithm`, `oidc.ErrAlgorithmNotAllowed`, `oidc.ErrInvalidClaims`, `oidc.ErrTokenExpired` |
| `InvalidNonceException` | `oidc.ErrInvalidNonce` |
| `EmptyEmailException` | `oidc.ErrEmptyEmail` |

## Configuration keys

The adapter accepts PHP-style names and some BookStack aliases. Migrate
`services.oidc` values into the app environment or into the configure callback
for `laraveloidc.New`. The [environment reference](getting-started.md#environment-reference)
lists defaults and all supported settings.

| Socialite config or BookStack setting | Go environment |
| --- | --- |
| `services.oidc.base_url` or BookStack `OIDC_ISSUER` | `OIDC_BASE_URL` or `OIDC_ISSUER` |
| `services.oidc.client_id`, `services.oidc.client_secret` | `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` |
| `services.oidc.redirect` | `OIDC_REDIRECT_URI` or `OIDC_REDIRECT` |
| `services.oidc.scopes` / BookStack `OIDC_ADDITIONAL_SCOPES` | `OIDC_SCOPES`, the complete scope list including `openid` |
| `services.oidc.jwt_public_key` or BookStack `OIDC_PUBLIC_KEY` | `OIDC_JWT_PUBLIC_KEY` or `OIDC_PUBLIC_KEY` |
| `services.oidc.verify_jwt` | `OIDC_VERIFY_JWT`, accepted only as true when set |
| `services.oidc.uses_nonce` | `OIDC_USES_NONCE` |
| BookStack `OIDC_ISSUER_DISCOVER` | `OIDC_DISCOVER` or `OIDC_ISSUER_DISCOVER` |
| BookStack `OIDC_AUTH_ENDPOINT`, `OIDC_TOKEN_ENDPOINT` | Same names |
| BookStack `OIDC_USERINFO_ENDPOINT`, `OIDC_END_SESSION_ENDPOINT` | Same names |
| BookStack groups and display-name mapping | Implement app mapping with the [claim helpers](cookbook.md#read-roles-and-a-display-name) |

## Deliberate differences from PHP

- **Token exchange.** Go defaults to `client_secret_basic` and requires Bearer
  token type. Choose `client_secret_post` if required by the provider.
- **Signature verification.** The client always verifies the ID token against
  pinned asymmetric algorithms and either a configured public key or provider JWKS.
- **Issuer and claims.** Discovery and ID tokens use the exact configured issuer.
  Verification requires a trusted audience, expiry and issued-at timestamp.
  Configure HTTPS URLs for the provider and your callback.
- **Managed parameters.** Keep state, nonce, redirect URI, scope and PKCE
  parameters out of custom authorize parameters. The client computes and validates
  these values from configuration and saved state. OIDC Request Object parameters
  (`request` and `request_uri`) are reserved in custom parameters and authorization
  endpoint queries. Keep managed logout parameters out of the endpoint query.
- **UserInfo.** The client uses a Bearer header, validates media type and subject,
  and preserves verified protocol claims when applying profile updates.
- **Session and registration.** Register the Go package at app startup. Store
  and consume `oidc.AuthorizationState` in your own session, then call the
  shared client through the request context.

For the fixture coverage and the matching ability IDs, see [parity.toml](../parity.toml).
