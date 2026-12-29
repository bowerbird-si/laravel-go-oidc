# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.3.1] - 2026-12-30

### Fixed

- Long-lived clients now discard idle JWKS cache entries after the key lifetime and refresh cooldown have both elapsed. Concurrent lookups still share one fetch per URI.

## [0.3.0] - 2026-12-28

Requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.7.0 (was v0.4.0).

### Migration from 0.2

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-oidc v0.2.0
    go.laravel.com v0.4.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.7.0 github.com/bowerbird-si/laravel-go-oidc@v0.3.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-oidc v0.3.0
    go.laravel.com v0.7.0
)
```

No package API changes are needed.

## [0.2.0] - 2026-12-17

Requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Changed

- **Breaking:** requires `go.laravel.com` v0.4.0 (was v0.3.0).

### Migration from 0.1

Before, your application's `go.mod` listed:

```go
require (
    github.com/bowerbird-si/laravel-go-oidc v0.1.0
    go.laravel.com v0.3.0
)
```

Update both dependencies:

```sh
go get go.laravel.com@v0.4.0 github.com/bowerbird-si/laravel-go-oidc@v0.2.0
go mod tidy
```

After, your `go.mod` should list:

```go
require (
    github.com/bowerbird-si/laravel-go-oidc v0.2.0
    go.laravel.com v0.4.0
)
```

No package API changes are needed.

## [0.1.0] - 2026-12-14

### Added

- Standard-library-only OpenID Connect 1.0 core (`github.com/bowerbird-si/laravel-go-oidc`): discovery with exact issuer validation, S256 PKCE, authorization code exchange (`client_secret_basic` default, `client_secret_post` opt-in), mandatory asymmetric JWT signature verification (`RS256` default; opt-in `RS*`, `PS*`, `ES256`, `ES384`, `EdDSA`), URI-scoped JWKS caching with single-flight cooldowns, Bearer UserInfo with `sub` enforcement and claim merging, nested claim helpers, and RP-Initiated Logout.
- Standard-library-only Sign in with Apple package (`github.com/bowerbird-si/laravel-go-oidc/apple`): `.p8` PKCS#8 ES256 client-secret signing (strict RFC 5915 P-256 checks, 180-day ceiling) and RS256-pinned native `identityToken` verification with shared online/offline strict JWKS parsing and constant-time nonce checks.
- Laravel for Go `v0.3.0` adapter (`github.com/bowerbird-si/laravel-go-oidc/laraveloidc`): `Package` (`OIDC_*` env vars and BookStack aliases) and `ApplePackage` (`APPLE_CLIENT_IDS`, `APPLE_CLOCK_SKEW_SECONDS`) with startup validation and redacted configuration formatting.
- Full PHP parity verified against 24 shared `kovah/laravel-socialite-oidc` v0.8.0 fixtures, 8 Go fuzz targets with committed seed corpora, threat model, and full user documentation.
