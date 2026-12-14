// Package laraveloidc integrates OpenID Connect and Sign in with Apple with
// Laravel for Go. [New] is the counterpart to PHP's OIDCExtendSocialite
// registration. [NewApple] installs the Apple identity verifier independently.
//
// Register either package in laravel.Options.Packages. Access the shared client
// or verifier from a request context or an application context created by
// laravel.App.Context. The application owns the sign-in routes and session,
// including storing and consuming authorization state.
package laraveloidc
