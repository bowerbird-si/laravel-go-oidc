# Sign in with Apple

Use the `apple` package to sign an OAuth client secret from a server-side Apple Developer key or to authenticate a native Sign in with Apple identity token.

Import `github.com/bowerbird-si/laravel-go-oidc/apple`. Both flows use Go's
standard library. Generating client credentials uses the private key from Apple
Developer. Verifying a native identity token uses Apple's public keys.

## Generate a client secret

Open your unencrypted P-256 PKCS#8 `.p8` file from secret storage on the server and
pass its reader to this helper. It reads at most 4,097 bytes so a file exceeding
the 4 KiB parser limit is rejected, and clears the caller-owned input buffer on
return. Close the file in the caller.

```go
package signin

import (
	"io"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc/apple"
)

func appleClientSecret(r io.Reader, teamID, keyID, clientID string) (apple.ClientSecret, error) {
	p8, err := io.ReadAll(io.LimitReader(r, 4097))
	defer clear(p8)
	if err != nil {
		return apple.ClientSecret{}, err
	}
	key, err := apple.ParseSigningKey(p8)
	if err != nil {
		return apple.ClientSecret{}, err
	}
	return key.Sign(teamID, keyID, clientID, time.Hour)
}
```

Use the Team ID and key ID associated with the signing key and the same App ID
or Services ID you send as `client_id`. `Sign` mints an ES256 JWT for a lifetime
of 1 through 15,552,000 whole seconds (180 days). Use `SignAt` with an explicit
`time.Time` in tests. Put `secret.ExposeSecret()` in the Apple token request's
`client_secret` form field. Renew the secret before it expires and keep the key
and JWT out of logs and client responses.

## Verify a native identity token

Generate a random nonce for each login and bind it to a short-lived session or
challenge on the server. If the native client sends the lowercase hexadecimal
SHA-256 digest of that nonce to Apple, pass its raw saved value to
`apple.SHA256HexNonce`. Use `apple.ExactNonce` for a challenge sent verbatim.
Consume the saved challenge once at verification time. Supply a nil
`*apple.NonceCheck` only if you already bind the token to the attempt by other means.

```go
package signin

import (
	"context"

	"github.com/bowerbird-si/laravel-go-oidc/apple"
)

func appleVerifier() (*apple.IdentityVerifier, error) {
	policy, err := apple.NewIdentityPolicy([]string{"com.example.ios", "com.example.web"})
	if err != nil {
		return nil, err
	}
	return apple.NewIdentityVerifier(policy)
}

func verifyNative(
	ctx context.Context, verifier *apple.IdentityVerifier, identityToken, savedNonce string,
) (apple.Identity, error) {
	var nonce *apple.NonceCheck = apple.SHA256HexNonce(savedNonce)
	return verifier.Verify(ctx, identityToken, nonce)
}
```

Create one verifier and reuse it across requests. It fetches and caches public
keys from `https://appleid.apple.com/auth/keys`. Set the policy to the App IDs
and Services IDs you intend to accept. Tokens may carry one audience or an array.
Every audience must be in the policy, and `Identity.Aud` gives the first entry.
Use the verified `Identity.Sub` under `apple.Issuer` as the account key. Optional
claims such as `Identity.Email` may be absent.

## Verify with a trusted JWKS snapshot

Load a trusted Apple JWKS into memory and pass it to `apple.ParseJWKS`. This
example verifies at a caller-supplied time and expects an exact nonce.

```go
package signin

import (
	"time"

	"github.com/bowerbird-si/laravel-go-oidc/apple"
)

func verifySnapshot(jwks []byte, token, savedNonce string, now time.Time) (apple.Identity, error) {
	policy, err := apple.NewIdentityPolicy([]string{"com.example.ios"})
	if err != nil {
		return apple.Identity{}, err
	}
	snapshot, err := apple.ParseJWKS(jwks)
	if err != nil {
		return apple.Identity{}, err
	}
	return snapshot.VerifyAt(token, policy, apple.ExactNonce(savedNonce), now)
}
```

The same parser filters keys in online verification. Obtain snapshots from Apple
and manage rotation when verifying offline.

## Register in Laravel for Go

Configure the accepted client IDs and optionally set the skew, in whole seconds
from 0 through 300 (default 60).

```dotenv
APPLE_CLIENT_IDS=com.example.ios,com.example.web
APPLE_CLOCK_SKEW_SECONDS=60
```

```go
package signin

import (
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
	laravel "go.laravel.com"
)

func appleOptions() laravel.Options {
	return laravel.Options{Packages: []laravel.Package{laraveloidc.NewApple()}}
}
```

Add the package to your existing `laravel.Options.Packages`. The adapter validates
the policy at startup and shares the verifier and its key cache across requests.
Pass your request as context to `laraveloidc.VerifyAppleIdentity` with a
`*apple.NonceCheck`, as in the [native sign-in recipe](cookbook.md#verify-native-apple-sign-in).
Use `laraveloidc.AppleFrom` if you need the verifier directly.

See [Security](security.md#sign-in-with-apple) for claim, key and cache checks.
