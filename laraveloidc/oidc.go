package laraveloidc

import (
	"context"
	"fmt"
	"net/url"
	"slices"

	"github.com/bowerbird-si/laravel-go-oidc"
	laravel "go.laravel.com"
)

var _ laravel.Package = (*Package)(nil)

// Package installs a shared OIDC client in a Laravel for Go application. Its
// zero value loads settings from the environment, like PHP's OIDCExtendSocialite.
type Package struct {
	configure []func(*Config)
}

// New creates a [Package]. Configure callbacks run in order after OIDC_*
// settings are loaded. For example, add New() to laravel.Options.Packages.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: slices.Clone(configure)}
}

// Register validates the settings and installs a per-application singleton.
func (p *Package) Register(app *laravel.Registrar) error {
	if p == nil {
		return fmt.Errorf("%w: nil laraveloidc.Package", oidc.ErrInvalidConfig)
	}
	cfg := Config{Config: oidc.NewConfig("", "", "", "")}
	env := app.Env()
	cfg.readFrom(env)
	verifyJWT := env.Bool("OIDC_VERIFY_JWT", true)
	if err := env.Err(); err != nil {
		return fmt.Errorf("laraveloidc: %w: %w", oidc.ErrInvalidConfig, err)
	}
	if !verifyJWT {
		return fmt.Errorf("laraveloidc: %w: OIDC_VERIFY_JWT must be true", oidc.ErrInvalidConfig)
	}
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}

	validated := cfg.clone()
	client, err := validated.newClient(app.Config().App.Env)
	if err != nil {
		return fmt.Errorf("laraveloidc: %w", err)
	}
	app.Services(&service{config: validated, client: client})
	return nil
}

type service struct {
	config Config
	client *oidc.Client
}

// From returns the OIDC client registered with the application. Like
// laravel.ServicesOf, it panics if ctx has no application with [Package].
func From(ctx context.Context) *oidc.Client {
	return laravel.ServicesOf[*service](ctx).client
}

// ConfigFrom returns a copy of the validated OIDC settings.
func ConfigFrom(ctx context.Context) Config {
	return laravel.ServicesOf[*service](ctx).config.clone()
}

// AuthorizationURL implements PHP's Provider::redirect(). Save the returned
// state in the user's session before redirecting to the returned URL.
func AuthorizationURL(ctx context.Context, extra url.Values) (oidc.AuthorizationRequest, error) {
	return From(ctx).AuthorizationURL(ctx, extra)
}

// ExchangeCode completes the callback like PHP's Provider::user(). Pass the
// authorization state consumed from the user's session.
func ExchangeCode(ctx context.Context, code, returnedState string, saved oidc.AuthorizationState) (oidc.User, error) {
	s := laravel.ServicesOf[*service](ctx)
	if s.config.Now != nil {
		return s.client.ExchangeCodeAt(ctx, code, returnedState, saved, s.config.Now())
	}
	return s.client.ExchangeCode(ctx, code, returnedState, saved)
}

// VerifyIDToken verifies the signature and claims, like PHP's
// Provider::verifyAndDecodeJWT(). Supply the expected nonce and access token
// when they are available from the flow.
func VerifyIDToken(ctx context.Context, token string, expectedNonce, accessToken *string) (oidc.VerifiedIDToken, error) {
	s := laravel.ServicesOf[*service](ctx)
	if s.config.Now != nil {
		return s.client.VerifyIDTokenAt(ctx, token, expectedNonce, accessToken, s.config.Now())
	}
	return s.client.VerifyIDToken(ctx, token, expectedNonce, accessToken)
}

// FetchUserInfo fetches claims for the verified subject, like PHP's
// Provider::getUserByToken().
func FetchUserInfo(ctx context.Context, accessToken, expectedSub string) (map[string]any, error) {
	return From(ctx).FetchUserInfo(ctx, accessToken, expectedSub)
}

// LogoutURL builds a provider logout URL using the configured or discovered
// end_session_endpoint.
func LogoutURL(ctx context.Context, params oidc.LogoutParams) (string, error) {
	return From(ctx).LogoutURL(ctx, params)
}
