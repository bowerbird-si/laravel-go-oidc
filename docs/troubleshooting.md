# Troubleshooting

Find the Go error category behind a failed boot, redirect, callback or Apple sign-in, and check the corresponding provider and session settings.

Use `errors.Is(err, oidc.ErrInvalidState)` for a category check, even if the
error wraps a cause. The tables use the `oidc` package for sentinels unless
marked `apple`. Log categories on the server and show a generic failure in
the browser. Start a fresh login after a callback fails.

## Startup, discovery and HTTP

| Error | What to check |
| --- | --- |
| `ErrInvalidConfig` | Check client ID, exact issuer URL, registered callback, the required `openid` scope and algorithm pins. With discovery disabled, supply authorization and token endpoints and a static key or JWKS URI. In Laravel, check the named environment setting, use `OIDC_VERIFY_JWT=true` when set, and remove any HTTP testing override outside testing. For logout, check that an end-session endpoint is available. For authorize or logout URLs, remove managed parameters from the endpoint query and extras. |
| `ErrUnsafeURL` | Use absolute HTTPS URLs with a hostname and no credentials, fragment or backslash. The issuer also forbids query strings. Check what the provider publishes behind its proxy. |
| `ErrDiscoveryFailed` | Request the issuer's `/.well-known/openid-configuration` suffix and inspect status, JSON shape and endpoint URLs. The document must include authorization and token endpoints. The default client stops at redirects. |
| `ErrDiscoveryIssuerMismatch` | Copy the metadata `issuer` exactly, including path, case and trailing slash. Check the tenant or realm. |
| `ErrHTTP` | Check DNS, TLS trust, proxy and outbound network policy from the application host. Check the deadline if the provider is slow. |
| `ErrResponseTooLarge` | Check for HTML proxy responses or an oversized upstream payload. The default transport reads up to 1 MiB for each response. This error can be wrapped by the operation that received it. |

If a Laravel helper panics when retrieving the registered client or verifier, add
`laraveloidc.New()` or `laraveloidc.NewApple()` to the intended app and pass its
request or application context. See [registration](getting-started.md#laravel-for-go).

## Callback and token exchange

| Error | What to check |
| --- | --- |
| `ErrInvalidState` | Check that the session cookie survived the redirect and the saved value was read once from the same browser session. With PKCE enabled, check the saved verifier and challenge. Keep parallel login attempts keyed by state. |
| `ErrInvalidCode` | Check for a missing or expired code, a redirect URI mismatch, a code already redeemed, or a provider authentication error. The default sends client credentials using HTTP Basic. Select `client_secret_post` if required by the provider. |
| `ErrInvalidToken` | A successful exchange must return a JSON object with `access_token`, `id_token` and `token_type: Bearer`. For compact tokens check segment count, encoding and JOSE fields. Apple also requires a nonempty key ID. |
| `ErrTokenTooLarge` | Compact tokens have a 64 KiB ceiling. Reduce provider-issued custom claims or restore the default if your configuration lowered the limit. |
| `ErrDisallowedAlgorithm` | Confirm the provider signs with a supported asymmetric algorithm. |
| `ErrAlgorithmNotAllowed` | A supported algorithm is outside your pins. Confirm the provider's signing policy before changing your pins. Apple identity tokens must use RS256. |
| `ErrInvalidSignature` | Check that the token is intact, keys belong to the correct issuer and tenant, and the algorithm matches the key. If a provider rotates under the same key ID, the signature failure itself does not trigger a refresh. |
| `ErrUnknownKeyID` | Check the JWKS for the token's `kid`. Refresh a trusted static snapshot after rotation or check that the provider serves the new key. The remote cache throttles refreshes for unknown IDs. |
| `ErrInvalidKey` | Check the PEM or single JWK format, algorithm, curve and RSA bounds. In Laravel, a malformed configured key is reported as `ErrInvalidConfig`. |
| `ErrJwksFailed` | Check the endpoint, HTTP status, response size, `keys` array and eligible signing keys. For Apple, also check connectivity to `apple.JWKSURL` and that the keys have nonblank IDs. |
| `ErrTokenExpired` | Check token lifetime and server clock. Restart the flow to obtain a fresh token. |
| `ErrTokenNotYetValid` | Check the provider's `nbf` and time synchronization. |
| `ErrInvalidIssuedAt` | OIDC requires numeric `iat` at most 24 hours old and within clock skew for future issuance. Apple requires integer `iat` earlier than `exp` and within skew for future issuance. |
| `ErrInvalidNonce` | Save the nonce before redirect, consume it with the same attempt, and verify that the provider echoes it in the ID token. For Apple, match the exact or lowercase SHA-256 hex mode used by the native client. |
| `ErrInvalidAccessTokenHash` | Supply the corresponding access token when directly verifying an ID token with `at_hash`. Ensure the ID and access tokens came from the same exchange. |
| `ErrInvalidClaims` | Check issuer, subject, audience and `azp` for OIDC. Check the claim types and time values. For Apple, check every audience against the allowlist and inspect the named claim for missing or unexpected types. |

If state fails only after the browser returns from the provider, check the
session cookie's domain, path, and SameSite policy. For a top-level GET callback,
a Secure, HttpOnly cookie with SameSite=Lax can carry the session. If your
provider uses a cross-site POST, check whether the cookie is sent for that
request mode and keep state verification in place.

## UserInfo and profile

| Error | What to check |
| --- | --- |
| `ErrUserInfoFailed` | Check the configured or advertised endpoint, Bearer scope, response status and content type. For signed UserInfo, check signature, issuer and audience. Remove any `access_token` parameter from the endpoint URL. |
| `ErrUserInfoSubjectMismatch` | Compare the UserInfo subject with the verified ID token subject. Check which user and client the access token belongs to. |
| `ErrEmptyEmail` | Request the `email` scope and confirm the provider returns it in the ID token or UserInfo. Set `OIDC_REQUIRE_EMAIL=false` only if your app supports sign-in without an email. |

If nested claims are missing, check the provider's claim mapper and whether the
claim comes from the ID token or UserInfo. Use `AlwaysFetchUserInfo` in a configure
callback when you need the profile response on every exchange.

## Apple client credentials

| Error | What to check |
| --- | --- |
| `apple.ErrInvalidSigningKey` | Load the original unencrypted P-256 PKCS#8 `.p8` file with one `PRIVATE KEY` block and a matching embedded public point. Initialize the key through `apple.ParseSigningKey` before signing. |
| `apple.ErrSigningKeyTooLarge` | Check that the input is one file of at most 4 KiB. Inspect secret storage for additional appended blocks. |
| `apple.ErrInvalidIdentifier` | Use the 10-character alphanumeric Team ID and key ID. Use the exact client ID, up to 255 bytes with letters, digits, dots and hyphens. |
| `apple.ErrInvalidTTL` | Supply a duration of 1 through 15,552,000 whole seconds. |
| `apple.ErrInvalidTime` | Check the system or fixture clock. Signing requires an issuance time on or after the Unix epoch without expiry overflow. Identity verification also requires a clock on or after the epoch. |
| `apple.ErrSigningFailed` | Check the runtime crypto environment and that the key was loaded successfully. Treat signing failure as an error before sending a token request. |

If Apple rejects the generated credential, confirm the Team ID owns the key
and the App ID or Services ID, the key is active, and the token request uses the
same `client_id` as the signed subject. Verify that you send the value from
`ExposeSecret` and that it is still within its lifetime.
