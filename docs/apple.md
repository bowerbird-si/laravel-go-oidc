# Sign in with Apple

Import `github.com/bowerbird-si/laravel-go-oidc/apple` on your server.

## Create a client secret

Load the unencrypted P-256 `.p8` file from Apple Developer with `apple.ParseSigningKey`. Limit file reads to 4,097 bytes and clear the caller-owned input bytes after parsing. Call `key.Sign(teamID, keyID, clientID, time.Hour)` and pass `secret.ExposeSecret()` to the token endpoint as the client secret. Renew it before expiry. Apple permits a lifetime from one second to 180 days.

## Verify an identity token

Create a policy using `apple.NewIdentityPolicy([]string{"com.example.ios", "com.example.web"})` and create one reusable verifier with `apple.NewIdentityVerifier(policy)`. Call `verifier.Verify(ctx, token, apple.ExactNonce(savedNonce))` if you sent the saved nonce verbatim. Use `apple.SHA256HexNonce(savedNonce)` if your authorization request sent its lowercase hexadecimal SHA-256 digest. Consume the saved challenge once.

Use `Identity.Sub` as the account identifier under Apple's issuer. Every audience in the token must appear in the policy. `Identity.Aud` gives the first audience when Apple sends an array.

For offline verification, parse a trusted key snapshot with `apple.ParseJWKS`, then call `snapshot.VerifyAt(token, policy, nonce, now)`. The online verifier applies the same JWKS rules and fetches keys from Apple's fixed HTTPS endpoint.
