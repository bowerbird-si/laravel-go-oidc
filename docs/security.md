# Security

The client verifies every ID token before it returns an authenticated user. Review the algorithm pins, bounds, and responsibilities that apply to your deployment.

## Tokens and trust

Set the exact issuer, client ID and callback URL in trusted configuration.
Trust the verified HTTPS metadata from that issuer or configure endpoints and
verification keys yourself. Pin a signing algorithm with `Config.AllowedAlgorithms`
or `OIDC_ALLOWED_ALGORITHMS`. The default is RS256. The supported pins are
RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384 and EdDSA (Ed25519).
Discovery lists describe provider capabilities and do not change your pins.

ID token verification checks the signature, exact issuer, 1–255 character ASCII subject,
audience and timestamps. The default audience is the client ID alone. If you
enable multiple audiences, the client ID must still be present, each additional
audience must be trusted, and `azp` must equal the client ID. A non-null
`azp` must match even with one audience.

| Check | Rule or default |
| --- | --- |
| Compact JWT | Three canonical, unpadded base64url segments, up to 64 KiB. You can lower the configured limit |
| JOSE header | Pinned asymmetric algorithm and compatible key. Rejects `crit`, `b64`, `jwk`, `jku`, `x5u` and `x5c`. ID token `typ` may be absent, `JWT` or `application/jwt` (case-insensitive) |
| Strict JSON | UTF-8 object with unique member names, paired UTF-16 surrogate escapes and a depth limit of 64 in the strict parser |
| Time | Numeric `exp` and `iat` required. `exp` must be later than now minus skew. `iat` must be within the last 24 hours or at most skew in the future. Non-null `nbf` may be at most skew in the future |
| Clock skew | 60 seconds by default, at most 10 minutes for OIDC |
| Browser callback | Nonempty saved state compared in constant time before exchange. Enabled by default, nonce validation binds the ID token and PKCE uses S256 with a 43–128 character verifier |
| Access token binding | Non-null `at_hash` must match the access token using the signing algorithm's hash. Exchange requires a usable access token and Bearer token type |
| Default HTTP | HTTPS with system trust, no redirects, 15 seconds per request, and at most 1 MiB read from the response |
| RSA keys | Odd positive modulus of 2,048–8,192 bits and odd exponent from 3 to 2³²−1, subject to runtime crypto policy |
| Discovery and JWKS | 15-minute discovery TTL, one-hour JWKS TTL, at most 64 keys per fetched JWKS, and a 30-second default JWKS refresh cooldown per resolved JWKS URI |

The core `oidc` and `apple` packages use only the Go standard library with zero
third-party dependencies. They build and are tested with `GOARCH=386` and
`GODEBUG=fips140=only`. In FIPS-only mode the public RSA verification path for
exponents above the signed 32-bit range is disabled, and Go's crypto policy applies
to the remaining algorithms and keys. The `laraveloidc` adapter uses
`go.laravel.com` v0.3.0 and requires a platform and runtime supported by that framework.

## UserInfo

The client sends the access token in the Bearer header. It accepts a JSON
object with `application/json` or an `application/*+json` media type, or a signed
`application/jwt` with the configured issuer and an accepted audience. Every
response must match the verified subject. Profile merging preserves the ID
token's protocol claims. A change to email or phone number clears the associated
verification flag unless UserInfo supplies a replacement JSON boolean.

## Sign in with Apple

The signer accepts one unencrypted P-256 PKCS#8 private key up to 4 KiB, checks
that the embedded public point matches the private scalar, and signs a fixed-width
ES256 JWS for Apple. Its lifetime must be 1 through 15,552,000 whole seconds.

Native identity verification pins RS256 and requires a nonempty `kid` matching
an eligible RSA key. The verifier obtains keys from Apple's fixed HTTPS URL,
or uses a caller-supplied trusted snapshot. It requires the exact Apple issuer,
a nonblank subject, and an allowlisted client ID for every audience. It checks
unsigned integer expiry and issued-at timestamps, requires `iat < exp` and checks
`nbf` when supplied. Clock skew is 60 seconds by default and accepts 0 to 300
whole seconds. Pass a saved nonce check to bind the identity token to the attempt.
Typed optional claims reject unexpected types. The email verification and private
relay flags also accept lowercase strings `"true"` and `"false"`.

## Application responsibilities

- Save state privately with a short expiry. Consume it once in the same browser
  session. Apply the same rule to the challenge for native Apple sign-in.
- If you pass `max_age` in extra authorization parameters, retain the requested
  maximum age with the saved state. Callback verification leaves the `auth_time`
  policy to you. Before granting access, require a valid signed `auth_time` and
  check that it satisfies the saved policy.
  [OpenID Connect Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)
- Use the verified issuer and subject as the account key. Apply your own role
  policy and check the provider's email verification before using email as proof
  of ownership.
- Choose registered callback and post-logout URLs from app configuration. Apply
  your own egress restrictions if your deployment must restrict hosts or addresses.
  The client permits endpoints on different HTTPS origins.
- Keep secrets, tokens and raw claims private. Redacted formatting of package
  types does not cover individual fields you log or secrets you serialize. Use
  generic sign-in errors in browser responses.
- Keep the HTTP testing flag off in production. An injected transport must preserve
  TLS authentication, bounds, cancellation and redirect policy. Treat local keys and
  JWKS snapshots as trusted inputs. Configured X.509 certificates serve as public
  key containers without chain or validity checks.
- Rate-limit sign-in and native token verification endpoints. A token can consume
  signature verification work even when its key set is cached.

The [threat model](../design/threat-model.md) details the controls, residual risks
and test coverage.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting as described in the
[security policy](../SECURITY.md).
