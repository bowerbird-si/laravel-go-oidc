package laraveloidc

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc"
	"github.com/bowerbird-si/laravel-go-oidc/apple"
	laravel "go.laravel.com"
)

var _ laravel.Package = (*ApplePackage)(nil)

// AppleConfig holds the application's Sign in with Apple verification settings.
type AppleConfig struct {
	// ClientIDs is the allowlist of App IDs and Services IDs (APPLE_CLIENT_IDS,
	// comma-separated, for example "com.example.ios,com.example.web").
	ClientIDs []string
	// ClockSkew accepts 0 to 300 whole seconds (APPLE_CLOCK_SKEW_SECONDS,
	// default 60 seconds).
	ClockSkew time.Duration
	// Transport overrides HTTP request dispatch to Apple's fixed JWKS endpoint.
	Transport oidc.HTTPTransport
	// Now overrides the validation clock used by [VerifyAppleIdentity].
	Now func() time.Time
}

// String returns a redacted representation of c.
func (AppleConfig) String() string { return "laraveloidc.AppleConfig{[REDACTED]}" }

// GoString returns a redacted representation of c for %#v.
func (c AppleConfig) GoString() string { return c.String() }

// Format writes the redacted representation for every fmt verb.
func (c AppleConfig) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(c.String())) }

// LogValue returns the redacted representation for log/slog.
func (c AppleConfig) LogValue() slog.Value { return slog.StringValue(c.String()) }

func (c AppleConfig) clone() AppleConfig {
	c.ClientIDs = slices.Clone(c.ClientIDs)
	return c
}

// ApplePackage installs an Apple identity verifier with a shared JWKS cache.
// Its zero value loads settings from the environment.
type ApplePackage struct {
	configure []func(*AppleConfig)
}

// NewApple creates an [ApplePackage]. Configure callbacks run in order after
// settings are loaded. Add NewApple() to laravel.Options.Packages.
func NewApple(configure ...func(*AppleConfig)) *ApplePackage {
	return &ApplePackage{configure: slices.Clone(configure)}
}

// Register validates the Apple audience policy and installs the verifier.
func (p *ApplePackage) Register(app *laravel.Registrar) error {
	if p == nil {
		return fmt.Errorf("%w: nil laraveloidc.ApplePackage", oidc.ErrInvalidConfig)
	}
	env := app.Env()
	cfg := AppleConfig{
		ClientIDs: env.Value("APPLE_CLIENT_IDS", nil, parseCommaList),
		ClockSkew: env.Value("APPLE_CLOCK_SKEW_SECONDS", oidc.DefaultClockSkew, secondsUpTo(300*time.Second)),
	}
	if err := env.Err(); err != nil {
		return fmt.Errorf("laraveloidc: %w: %w", oidc.ErrInvalidConfig, err)
	}
	for _, change := range p.configure {
		if change != nil {
			change(&cfg)
		}
	}

	validated := cfg.clone()
	if err := validateTransport(validated.Transport, app.Config().App.Env); err != nil {
		return err
	}
	policy, err := apple.NewIdentityPolicy(validated.ClientIDs)
	if err != nil {
		return fmt.Errorf("laraveloidc: invalid APPLE_CLIENT_IDS: %w", err)
	}
	policy, err = policy.WithClockSkew(validated.ClockSkew)
	if err != nil {
		return fmt.Errorf("laraveloidc: invalid APPLE_CLOCK_SKEW_SECONDS: %w", err)
	}
	verifier, err := apple.NewIdentityVerifier(policy)
	if err != nil {
		return err
	}
	if validated.Transport.RoundTripper != nil || validated.Transport.AllowInsecureHTTPForTesting {
		verifier, err = verifier.WithTransport(validated.Transport)
		if err != nil {
			return err
		}
	}
	app.Services(&appleService{config: validated, verifier: verifier})
	return nil
}

type appleService struct {
	config   AppleConfig
	verifier *apple.IdentityVerifier
}

// AppleFrom returns the shared Apple identity verifier. Like
// laravel.ServicesOf, it panics if ctx has no application with [ApplePackage].
func AppleFrom(ctx context.Context) *apple.IdentityVerifier {
	return laravel.ServicesOf[*appleService](ctx).verifier
}

// AppleConfigFrom returns a copy of the validated Apple settings.
func AppleConfigFrom(ctx context.Context) AppleConfig {
	return laravel.ServicesOf[*appleService](ctx).config.clone()
}

// VerifyAppleIdentity verifies an Apple identity token with the shared
// verifier. Use apple.ExactNonce or apple.SHA256HexNonce to check a saved nonce.
func VerifyAppleIdentity(ctx context.Context, token string, nonce *apple.NonceCheck) (apple.Identity, error) {
	s := laravel.ServicesOf[*appleService](ctx)
	if s.config.Now != nil {
		return s.verifier.VerifyAt(ctx, token, nonce, s.config.Now())
	}
	return s.verifier.Verify(ctx, token, nonce)
}
