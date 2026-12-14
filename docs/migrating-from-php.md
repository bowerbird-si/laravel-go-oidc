# Migrating from PHP

| PHP | Go |
| --- | --- |
| `OIDCExtendSocialite::handle()` | Register `laraveloidc.New()` in `laravel.Options.Packages` |
| `Provider::getOpenIdConfig()` | `client.Discover(ctx)` |
| `Provider::redirect()` | `client.AuthorizationURL(ctx, extra)` |
| `Provider::hasInvalidState()` | `oidc.VerifyState(saved, returned)` |
| `Provider::user()` | `client.ExchangeCode(ctx, code, state, savedState)` |
| `Provider::verifyAndDecodeJWT()` | `client.VerifyIDToken(ctx, token, nonce, accessToken)` |
| `Provider::getUserByToken()` | `client.FetchUserInfo(ctx, accessToken, subject)` |
| `Provider::mapUserToObject()` | `oidc.MapUser(verifiedClaims)` |

Initialize configuration with `oidc.NewConfig` and store the authorization state in your application's session. Use `oidc.ParseVerificationKey` and `Config.StaticKeys` for a configured public key. If the provider uses `client_secret_post`, set `Config.TokenAuthMethod` to `oidc.ClientSecretPost` before constructing the client.

The [Laravel for Go adapter](getting-started.md#laravel-for-go) validates environment settings at application startup and provides a shared OIDC client through the application context.
