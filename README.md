# laravel-go-oidc

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-oidc/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-oidc/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-oidc) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-oidc/) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%2024%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`kovah/laravel-socialite-oidc`](https://github.com/Kovah/laravel-socialite-oidc): OpenID Connect discovery, authorization code sign-in with S256 PKCE, and mandatory ID token verification. Use the standard-library client in any Go service or register the Laravel for Go adapter to share discovery and key caches across requests.

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-oidc
```

```go
package oidc_test

import (
	"context"
	"fmt"
	"net/url"

	"github.com/bowerbird-si/laravel-go-oidc"
)

func Example() {
	config := oidc.NewConfig(
		"https://issuer.example.com", "example-client", "example-secret",
		"https://app.example.com/sign-in/callback",
	)
	config.AuthorizationEndpoint = "https://issuer.example.com/authorize"
	client, err := oidc.NewClient(config)
	if err != nil {
		fmt.Println(err)
		return
	}

	request, err := client.AuthorizationURL(context.Background(), nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	// Save request.State in the user's session before redirecting to request.URL.
	target, err := url.Parse(request.URL)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(target.Host, target.Query().Get("code_challenge_method"))
	// Output: issuer.example.com S256
}
```

Run this example with `go test -run '^Example$' .`. It prints the provider host and PKCE method without making a network request. In a real sign-in, save the state before redirecting and consume it on callback. [Runnable example](example_test.go)

## PHP parity

<!-- kit:parity -->
Follows [kovah/laravel-socialite-oidc](https://github.com/Kovah/laravel-socialite-oidc) 0.8.0 (commit `cfd9c9a658da`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 12 | 6 | 6 | 0 | 24 | 2026-12-14 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-oidc/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- Token exchange defaults to HTTP Basic client authentication and requires a client secret and a Bearer token type. Set `TokenAuthMethod` to `oidc.ClientSecretPost` when the provider requires form credentials.
- ID tokens require a verified signature from a pinned asymmetric algorithm. The verifier rejects embedded keys, critical JOSE extensions and ambiguous JSON.
- Discovery and ID tokens require an exact issuer match. ID tokens require a trusted audience, expiry and issued-at timestamp. Endpoints require HTTPS by default.
- Authorization URLs reject managed parameters, including Request Object parameters, in both endpoint queries and caller extras. Logout URLs reject managed parameters in endpoint queries. Supplied authorization state must satisfy the configured nonce and PKCE policy.
- UserInfo sends the access token in the Bearer header and verifies the response's content type and subject. Profile claims merge into the verified ID token claims.
- In Laravel for Go, register `laraveloidc.New()` to load environment settings at startup and access the shared OIDC client from the application context.

## Installation and configuration

For Laravel for Go, add `laraveloidc.New()` to `laravel.Options.Packages` and configure the issuer, client credentials and registered callback URL. The client can resolve discovery and JWKS itself or use manual endpoints and a static public key. [Getting started](docs/getting-started.md)

### Sign in with Apple

Use `apple.ParseSigningKey` to load a P-256 PKCS#8 `.p8` key and mint an ES256 client secret. For native sign-in, use `apple.NewIdentityVerifier` for RS256 verification against Apple's cached JWKS or `apple.ParseJWKS` for a trusted offline snapshot. Register `laraveloidc.NewApple()` to share a verifier in Laravel for Go. [Sign in with Apple](docs/apple.md)

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-oidc` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

The `oidc` and `apple` packages have zero third-party dependencies and are tested on 386 and with `GODEBUG=fips140=only`. The `laraveloidc` adapter uses Laravel for Go v0.7.0. [Security and runtime policy](docs/security.md)

<!-- kit:counts -->
54 tests · 24 PHP fixtures · 8 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-oidc`](https://github.com/bowerbird-si/laravel-rust-oidc): the Rust version of this package.
<!-- /kit:related -->

## Contributing

Bug reports, failing test cases, documentation fixes and features are welcome, including contributions written with coding agents. Say what you checked and run `scripts/kit ci` before opening a pull request. [Contributing guide](CONTRIBUTING.md)

## Credits

Based on [kovah/laravel-socialite-oidc](https://github.com/Kovah/laravel-socialite-oidc). Its licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
