# OIDC and Sign in with Apple threat model

This package implements the relying-party side of OIDC authorization code
sign-in, Apple client-secret signing, and native Apple identity verification.
It verifies identity and returns claims. The application owns the browser and
native challenge state, local accounts, authorization decisions and sessions.

## Assets and boundaries

| Boundary | Trusted inputs and assets | Untrusted inputs |
| --- | --- | --- |
| Browser and callback | Private, expiring session record with state, nonce and verifier generated for this login. Registered callback URL | Callback code, state, provider error and any client-supplied redirect or query parameters |
| Relying party and provider | Operator-configured issuer, client credentials, verification policy, manual endpoints and static keys. HTTPS responses from the configured provider and the endpoints it advertises after issuer validation | Wire response structure and size, individual JOSE/JWK fields, decoded claims until verified |
| Native Apple sign-in | Server-selected Apple client IDs, saved challenge, Apple's fixed HTTPS JWKS endpoint or an authenticated offline key snapshot | Identity token, key ID, presented challenge and client-supplied account details |
| Apple client credential | Operator-supplied P-256 key and identifiers from Apple Developer, issuance clock | Malformed key bytes and incidental exposure of the resulting JWT |
| Laravel app | Environment and configure callbacks, framework application context, injected transport and validation clock | Untrusted requests borrowing a configured service and hostile data passed through that service |

Treat all injected transports as part of the trust boundary. The default HTTPS
transport uses Go TLS and system certificate trust. Deployment routing, DNS,
proxies, trust roots and the configured provider all influence where trusted
requests go.

## Front-channel requests and code exchange

| Threat | Control and implementation |
| --- | --- |
| Login CSRF or callback substitution | `GenerateAuthorizationState` takes 32 random bytes each for state, enabled nonce and enabled verifier. `VerifyState` rejects an empty saved state and compares it in constant time before any callback network call. The app binds it to the browser and consumes it atomically. |
| PKCE stripping, invalid state, overriding protocol fields | `AuthorizationURLWithState` checks nonblank, control-free state and configured nonce, and rejects nonce/PKCE fields supplied for disabled mechanisms. PKCE requires a 43–128 character RFC 7636 verifier and a matching S256 challenge. Existing endpoint queries and caller extras cannot set `client_id`, `redirect_uri`, `scope`, `response_type`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `request` or `request_uri`. |
| Removed or altered saved credentials | `ExchangeCodeAt` rejects an unusable code, a missing or unusable saved nonce when enabled, and an invalid verifier when enabled. If a saved PKCE challenge is present, it must match. These checks occur before exchange. The signed nonce must match the saved value in constant time. |
| Credential exposure in token exchange | The request is a POST with form-encoded grant, code, redirect and optional PKCE verifier. Basic auth form-encodes the credentials before constructing the Authorization header. Form credentials require selecting `ClientSecretPost`. A successful exchange requires a nonblank, control-free access token, a case-insensitive Bearer token type and nonempty ID token. Strict JSON checks the field types, including unsigned integer `expires_in` when non-null. |
| Post-logout destination injection | `BuildLogoutURL` validates the endpoint and any supplied post-logout URI with the URL policy. Existing queries cannot set the four managed logout parameter names. Values are query-encoded and unrelated endpoint parameters remain. The app selects a registered destination, ends its session and handles return correlation. |

Coverage includes `TestAuthorizationAndLogout`,
`TestExchangePKCEAndTokenEndpointAuthentication` and the Laravel flow tests.

## Discovery, outbound HTTP and caches

| Threat | Control and implementation |
| --- | --- |
| Issuer spoofing or metadata substitution | `DiscoveryURL` appends the well-known suffix to the issuer after trimming trailing slashes for the request path. `ParseDiscovery` checks the published issuer byte for byte against the original configured issuer. It uses exact JSON field names, checks metadata list element types when non-null, and requires authorization and token endpoints. Every provided endpoint is validated. The token policy uses the same original issuer. |
| Plaintext, URL credentials, redirects or SSRF | `validateURL` requires HTTPS and a hostname and rejects opaque URLs, user info, raw fragments and backslashes. Issuers also reject queries. `HTTPTransport.Send` enforces URL policy at dispatch and its HTTP client stops at the initial response on a redirect. Endpoint operations check status. HTTP requires an explicit testing override. HTTPS alone provides no egress allowlist or private-address check. |
| Slow or oversized provider replies | The default HTTP client has a 15-second timeout and reads at most 1 MiB plus one byte to detect overflow. Token, discovery and UserInfo operations also check response lengths before parsing when given a custom transport. JWKS parsers independently apply the 1 MiB cap. Strict JSON rejects invalid UTF-8, unpaired UTF-16 surrogate escapes, trailing input, duplicate members and values beyond depth 64. |
| Amplification on cache misses | Discovery caches successful documents for 15 minutes by default. JWKS defaults to one hour. Keys, active fetches and cooldowns are scoped to the resolved JWKS URI. `cache.Cache` coalesces in-flight requests including concurrent failures, and waiters can cancel. A failed fetch whose caller canceled leaves the cooldown unchanged. Healthy waiters can retry. A fresh key set with a matching `kid` goes straight to verification. An unknown ID can start or join a refresh subject to the 30-second default cooldown. The cooldown applies after failed fetches too. A still-fresh previously cached set can be used during cooldown. Expired keys cannot be used after refresh failure. Discovery has no separate failure cooldown. |
| Extra verification work and ambiguous key IDs | A JWKS has at most 64 entries. Every eligible key with the matching ID can be tried. Without a token key ID, compatible keys can be tried across the set. A token with a key ID may fall back to an unlabelled static key only when no key has the ID. An unlabelled JWKS key cannot be used as that fallback. Rate limits belong at the application boundary. |

Coverage includes `TestHTTPTransportAndRedaction`,
`TestDiscoveryAndConfigurationHardening`, `TestSingleFlightDiscoveryFailures`,
`TestJWKSConcurrencyRotationAndCooldown` and `TestUnknownKeyRefreshCooldown`.

## JWS and public keys

| Threat | Control and implementation |
| --- | --- |
| Algorithm confusion | `jose.Parse` recognizes only RS256/384/512, PS256/384/512, ES256/384 and EdDSA and enforces the configured pins before key lookup. Algorithm and key type must agree, including JWK `alg`, curve restrictions and PSS-only SPKI keys. PSS fixes salt length to the digest length. |
| Attacker-supplied keys, critical extensions or token-type confusion | Headers containing `crit`, `jwk`, `jku`, `x5u`, `x5c` or `b64` fail. Present `kid` must be a nonblank string. A present ID-token `typ` must be `JWT` or `application/jwt` ignoring case. Signed UserInfo uses its own verification path and claim policy. |
| Serialization and parser differentials | Compact JWS is bounded to 64 KiB by default, with three nonempty canonical unpadded base64url segments. Only the header is interpreted before signature verification. The decoded payload is parsed as a strict JSON object only after verification. |
| Malformed static keys | `ParseVerificationKey` accepts one PEM SPKI public key, PKCS#1 RSA public key, certificate or JWK. It rejects trailing PEM blocks and PEM headers. RSA SPKI requires NULL parameters for rsaEncryption and absent parameters for RSASSA-PSS. ASN.1 sequence, bit-string and RSA integer checks bound accepted encodings. Certificates provide public keys without certificate chain or validity checks. The wide-exponent certificate path checks the envelope and extracts SPKI. |
| Malformed JWKS or public key components | The general parser requires a unique top-level `keys` array, stops before decoding entry 65, isolates entries, and skips ineligible objects using the strict parser. When present and non-null, signing metadata must allow signature verification. RSA accepts leading zero JWK octets after normalization and requires an odd 2,048–8,192 bit modulus and an odd exponent from 3 to 2³²−1. EC accepts P-256 and P-384 with fixed-width coordinates checked on the curve. Ed25519 keys require 32 bytes. ECDSA JWS signatures use fixed-width raw `R \|\| S`, 64 bytes for ES256 and 96 for ES384. |
| 32-bit exponent truncation or policy bypass | The RSA exponent is stored independently of Go's platform `int`. Usual exponents use `crypto/rsa`. For larger unsigned four-byte exponents, the library performs public modular exponentiation and checks the full RFC 8017 signature encoding, including modulus and length checks, canonical PKCS#1 v1.5 padding or PSS mask, trailer and digest-length salt. FIPS-only runtime policy disables this path. |

Coverage includes `TestJOSEHeaderAndSerialization`,
`TestRSAFormatsAndAlgorithms`, `TestECDSAAndEdDSAFormats`,
`TestJWKSFilteringAndNormalization` and `TestRSAFourByteExponent`.
`VerifyJWSSignature` authenticates a generic compact JWS and returns claims.
The application must enforce the policy for its token type if it calls this
primitive directly. Use `VerifyIDToken` for relying-party ID tokens.

## OIDC identity claims and UserInfo

| Threat | Control and implementation |
| --- | --- |
| Cross-issuer, cross-client or unidentified principal | `validateIDToken` requires exact `iss`, a string `sub` of 1–255 ASCII characters, and `aud` as a string or string list containing the client ID. Single audience is the default from the constructors. In multi-audience mode every additional entry must be explicitly trusted and `azp` must be the client ID. Any non-null `azp` must match. |
| Expired, premature or stale token | `exp` and `iat` are required numbers. NumericDate fractions are converted to whole seconds. A non-null `nbf` must be numeric. `now >= exp + skew`, `nbf > now + skew`, `iat > now + skew` and `iat < now - 24h` fail. Timestamp arithmetic saturates rather than overflowing. Skew defaults to 60 seconds with a 10-minute maximum. |
| Mixing access tokens or attempts | A non-null nonce must be a string and must match when an expected nonce is supplied. Direct callers supply the nonce from the flow, and enabled callback nonce checks require it. A non-null `at_hash` must match the left half of the access token digest, encoded with unpadded base64url and compared in constant time. The algorithm selects SHA-256, SHA-384 or SHA-512, with SHA-512 for EdDSA. |
| Stale authentication when requesting reauthentication | The app retains the `max_age` policy with the authorization state and checks the signed `auth_time` before granting access. The callback leaves this check to the app. |
| UserInfo token leakage or spoofing | `FetchUserInfo` requires a usable Bearer token and expected subject and rejects an `access_token` query parameter. It accepts `application/json` or an application JSON subtype with a `+json` suffix, or signed `application/jwt`. Signed responses verify with the same algorithm pins and key source, then require exact issuer and trusted audience. All responses must match the expected `sub`. |
| Overwriting validated claims or carrying over verification flags | `MergeUserInfo` rechecks the subject and preserves `iss`, `sub`, `aud`, `azp`, `exp`, `iat`, `nbf`, `nonce`, `at_hash`, `c_hash`, `auth_time`, `acr`, `amr`, `sid` and `jti`. It retains only boolean verification flags and clears stale email or phone flags if the value changes without a new boolean. `MapUser` expects authenticated input. |
| Missing attributes and privilege confusion | Missing email triggers UserInfo by default when an endpoint is available, and `RequireEmail` defaults to true. Use subject plus issuer to link accounts. Treat roles and other custom claims as issuer assertions and apply app authorization policy. |

Coverage includes `TestIDTokenClaimsAndBounds`, `TestUserInfoVerificationAndMerge`
and the conformance callback and user fixtures.

## Sign in with Apple

| Threat | Control and implementation |
| --- | --- |
| Malformed or substituted client signing key | `ParseSigningKey` limits input to 4 KiB and requires one unencrypted PKCS#8 private key with no trailing block. It checks ASN.1 versions, EC and P-256 OIDs, a 32-byte valid scalar and the embedded public point against the derived point, including supported compressed encoding. Temporary base64 and DER buffers are cleared. The caller owns the source bytes and parsed key lifetime. |
| Incorrect or overlong Apple client credential | `SignAt` checks ten-character alphanumeric Team and key IDs, a client ID of 1–255 ASCII letters, digits, dots or hyphens, and a lifetime of 1–15,552,000 whole seconds. Issuance must be nonnegative and expiry arithmetic must fit. It signs ES256 with Apple's issuer as audience, the Team ID as issuer and client ID as subject. The signature is a fixed 64-byte JWS value. |
| Key injection and rotation | `IdentityVerifier` fetches only `apple.JWKSURL` and requires HTTP 200. It bounds the fetch context to 15 seconds and shares the one-hour cache and 30-second cooldown behavior. Online and offline parsers require strict JSON for the entire snapshot and at least one usable RSA key with a nonblank ID. They skip keys with explicit null signing metadata or noncanonical RSA integers. Identity tokens require a matching key ID and pin RS256 before network lookup. |
| Audience, time and nonce substitution | Policy requires a nonempty list of valid UTF-8, nonblank IDs without whitespace or control characters. Every audience must match an entry. Verification checks Apple's exact issuer, a nonblank subject, unsigned integer `exp` and `iat`, optional unsigned `nbf`, and a clock at or after the Unix epoch. Expiry must be nonzero and later than the current time minus skew, `iat` must precede expiry and satisfy future skew, and `nbf` cannot be further ahead than skew. Policy accepts 0–300 whole seconds, default 60. The optional nonce policy matches the exact string or lowercase SHA-256 hex of a saved raw nonce in constant time. |
| Claim coercion | Optional claims reject explicit nulls and invalid types. Email and nonce use strings. Email verification and private-relay status permit booleans or lowercase boolean strings. `auth_time` is an unsigned integer, `real_user_status` is 0–2 and `nonce_supported` is a boolean. |

Coverage includes `TestSigningKeyDERAndPEM`, `TestClientSecretSigningAndRedaction`,
`TestIdentityClaimsAndNonce`, `TestIdentityJOSEChecks`,
`TestAppleJWKSOnlineAndOffline`, `TestApplePinnedTransportRotationAndCooldown`
and the reference vector in `apple/apple_test.go`.

## Laravel registration and secret handling

- `New` and `NewApple` parse and check environment settings before applying configure
  callbacks, then validate the resulting policy and transport. OIDC registration rejects
  an environment request to turn off verification and requires a nonblank client
  secret after configure callbacks. The adapter rejects insecure HTTP settings outside `APP_ENV=testing`. The core testing flag itself relies on the caller.
- The adapter clones configured slices and returns configuration copies. Each app shares
  the registered client or verifier and its caches. The optional clock changes claim
  validation time through the adapter helpers. Cache expiry uses the system clock.
- Sensitive package types redact common formatted and structured log output. Adapter
  settings also implement `fmt.Formatter`. Error text for URL policy omits the original
  URL. OIDC operation errors omit formatted underlying causes. Token exchange error
  include the HTTP status and, when recognized, an allowlisted OAuth error code.
  Keep errors server-side and avoid logging fields, custom transport dumps,
  callback URLs or logout URLs.
- Clearing parser scratch buffers is best effort. Go values, caller-managed copies,
  parsed keys and exposed JWT strings can remain in memory. Store and rotate real
  credentials according to the app's secret policy.

Coverage includes adapter startup failure, redaction, config snapshot, shared-cache and
callback tests under `laraveloidc/`. The dependency test checks that `oidc` and `apple`
use only the standard library. The adapter depends on Laravel for Go v0.3.0.

## Fuzz targets and committed corpora

The Go test runner replays these corpus seeds during ordinary tests. Paths are
relative to the module root.

| Target | Corpus directory and seeds | Invariant on acceptance |
| --- | --- | --- |
| `FuzzParseJWS` | `testdata/fuzz/FuzzParseJWS/` with `rsa`, `noncanonical`, `duplicate` | Parsed JWS is within the byte limit and uses a recognized algorithm |
| `FuzzParseJWKS` | `testdata/fuzz/FuzzParseJWKS/` with `rsa`, `mixed` | Parsed set stays within the key cap |
| `FuzzParseDiscovery` | `testdata/fuzz/FuzzParseDiscovery/` with `valid`, `wrong-issuer` | The accepted issuer is exact and the authorization and token endpoints exist |
| `FuzzOIDCIdentityClaims` | `testdata/fuzz/FuzzOIDCIdentityClaims/` with `valid`, `audience-array`, `unpaired-surrogate` | Payloads signed by the synthetic RSA key reach the OIDC claim validator. Acceptance requires the configured issuer, audience and nonce, a valid subject and current expiry |
| `FuzzParseTokenResponse` | `testdata/fuzz/FuzzParseTokenResponse/` with `success`, `oauth-error`, `duplicate-error` | Success requires a usable Bearer response. HTTP failure text contains only the status and optional allowlisted OAuth code |
| `FuzzAppleSigningKey` | `apple/testdata/fuzz/FuzzAppleSigningKey/` with `scalar-31-point-1`, `scalar-32-point-0`, `scalar-32-point-1` | Accepted input is within 4 KiB and yields a private key |
| `FuzzAppleJWKS` | `apple/testdata/fuzz/FuzzAppleJWKS/` with `rsa`, `duplicate` | The parsed set is nonempty and within the key cap |
| `FuzzAppleIdentityClaims` | `apple/testdata/fuzz/FuzzAppleIdentityClaims/` with `duplicate`, `invalid-audience`, `valid` | Bytes signed by the synthetic RSA key and accepted by the verifier produce a nonblank subject, audience and `iat < exp` |

For example, run `go test ./apple -run '^$' -fuzz '^FuzzAppleIdentityClaims$' -fuzztime 30s`
to fuzz Apple claim parsing and verification against the synthetic key.
