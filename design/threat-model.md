# OIDC threat model

The server trusts its configured issuer, registered callback, pinned algorithms and trusted local keys. With discovery enabled, it also trusts the HTTPS endpoints published by that exact issuer. Keep configuration out of user input and enable normal certificate validation when using a custom transport.

| Threat | Control |
| --- | --- |
| Login CSRF, code interception or substitution | Compare callback state and nonce in constant time, use per-login S256 PKCE, and exchange the code only after checking saved state. |
| An attacker-controlled issuer or redirected metadata request | Compare issuer strings byte for byte, require HTTPS and reject credentials, fragments and redirects in the default transport. |
| Algorithm confusion, embedded signing keys or ambiguous claims | Pin asymmetric algorithms, match each algorithm to its key type, reject embedded keys and critical extensions, and verify compact JWS signatures before parsing claims. Parse claims with unique object keys and a nesting limit. |
| Untrusted token reuse in another application or protocol | Check the ID token type, issuer, audience, authorized party, timestamps and nonce. Verify an access token against `at_hash` when the claim is present. |
| Key rotation and fetch amplification | Coalesce concurrent key fetches, limit cache refreshes after unknown keys or failures, and use cached known keys without refreshing on a bad signature. |
| Mismatched UserInfo or inherited email verification | Verify the subject, preserve protocol claims and clear verification flags when their paired profile values change without valid replacement flags. |
| Apple key substitution or unbound identity tokens | Fetch a canonical RS256 key set from Apple's fixed URL. The client-secret signer checks the embedded public point against the private scalar. Identity verification checks every audience and any required nonce. |

The application owns the session and must expire and consume its saved authorization state once. Keep client secrets, tokens and raw claims private. Only select post-logout redirect URIs registered for the relying party. Set `AllowInsecureHTTPForTesting` only for local mock tests. Deployments using Go's FIPS-only mode use its cryptographic module for signature verification, subject to that module's key policy.
