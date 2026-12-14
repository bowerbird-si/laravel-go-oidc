# Getting started

Install the module in your Go application.

```sh
go get github.com/bowerbird-si/laravel-go-oidc
```

Create one client with `oidc.NewClient(oidc.NewConfig(issuer, clientID, clientSecret, callbackURL))` and reuse it across requests. Set the issuer to the exact string from the discovery document, including a trailing slash if the provider publishes one.

## Start sign-in

Call `client.AuthorizationURL(ctx, nil)`. Store the returned `State` in the user's server-side session with a short expiry. Redirect the browser to the returned `URL`. Register the callback URL with the provider before using it.

## Complete the callback

Read the returned `code` and `state` from the callback. Consume the saved session state once and call `client.ExchangeCode(ctx, code, returnedState, savedState)`. Create the application session after the exchange succeeds. Use the issuer and verified `User.Sub` together to identify the account.

The default configuration enables S256 PKCE, nonce validation, RS256 signature verification and email-required sign-in. Email and profile claims may come from UserInfo when the ID token lacks an email address. To pin another supported signature algorithm, set `AllowedAlgorithms` explicitly before constructing the client.
