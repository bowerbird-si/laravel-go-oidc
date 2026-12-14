package laraveloidc_test

import (
	"context"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/apple"
	"github.com/bowerbird-si/laravel-go-oidc/laraveloidc"
	laravel "go.laravel.com"
)

func ExampleNew() {
	// Set OIDC_BASE_URL, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET and OIDC_REDIRECT_URI.
	app, err := laravel.New(laravel.Options{
		Packages: []laravel.Package{laraveloidc.New(func(cfg *laraveloidc.Config) {
			cfg.TokenAuthMethod = oidc.ClientSecretPost
		})},
	})
	if err != nil {
		return
	}
	ctx := app.Context(context.Background())
	request, err := laraveloidc.AuthorizationURL(ctx, nil)
	if err != nil {
		return
	}
	// In the login handler, store request.State in the user's session.
	// Then redirect the user to request.URL.
	_ = request
}

func ExampleNewApple() {
	// Set APPLE_CLIENT_IDS to the comma-separated App IDs and Services IDs.
	_, _ = laravel.New(laravel.Options{
		Packages: []laravel.Package{laraveloidc.NewApple()},
	})
}

func ExampleVerifyAppleIdentity() {
	verify := func(ctx context.Context, token, savedNonce string) (apple.Identity, error) {
		return laraveloidc.VerifyAppleIdentity(ctx, token, apple.ExactNonce(savedNonce))
	}
	_ = verify
}
