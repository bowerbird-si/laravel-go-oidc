package oidc

import (
	"errors"
	"strings"
	"unicode"

	"github.com/bowerbird-si/laravel-go-oidc/internal/jose"
)

// Sentinel errors classify provider and protocol failures. Use errors.Is to
// check the category, including when an operation returns an *Error.
var (
	ErrInvalidConfig           = errors.New("oidc: invalid configuration")
	ErrUnsafeURL               = errors.New("oidc: unsafe endpoint URL")
	ErrDiscoveryFailed         = errors.New("oidc: discovery failed")
	ErrDiscoveryIssuerMismatch = errors.New("oidc: discovery issuer mismatch")
	ErrHTTP                    = errors.New("oidc: HTTP request failed")
	ErrResponseTooLarge        = errors.New("oidc: HTTP response exceeds size limit")
	ErrInvalidState            = errors.New("oidc: invalid state")
	ErrInvalidCode             = errors.New("oidc: authorization code exchange failed")
	ErrInvalidToken            = jose.ErrInvalidToken
	ErrTokenTooLarge           = jose.ErrTokenTooLarge
	ErrDisallowedAlgorithm     = jose.ErrDisallowedAlgorithm
	ErrAlgorithmNotAllowed     = jose.ErrAlgorithmNotAllowed
	ErrInvalidSignature        = jose.ErrInvalidSignature
	ErrUnknownKeyID            = jose.ErrUnknownKeyID
	ErrInvalidKey              = jose.ErrInvalidKey
	ErrJwksFailed              = jose.ErrJwksFailed
	ErrTokenExpired            = errors.New("oidc: expired token")
	ErrTokenNotYetValid        = errors.New("oidc: token is not yet valid")
	ErrInvalidIssuedAt         = errors.New("oidc: invalid issued-at timestamp")
	ErrInvalidNonce            = errors.New("oidc: invalid nonce")
	ErrInvalidAccessTokenHash  = errors.New("oidc: invalid access token hash")
	ErrInvalidClaims           = errors.New("oidc: invalid claims")
	ErrUserInfoFailed          = errors.New("oidc: UserInfo failed")
	ErrUserInfoSubjectMismatch = errors.New("oidc: UserInfo subject mismatch")
	ErrEmptyEmail              = errors.New("oidc: user has no email address")
)

// Error adds a safe diagnostic to a sentinel Kind. The underlying error can
// be inspected with errors.Is or errors.As and is omitted from formatted output.
type Error struct {
	Kind    error
	Message string
	cause   error
}

func (e *Error) Error() string {
	if e.Message == "" {
		return e.Kind.Error()
	}
	return e.Kind.Error() + ": " + e.Message
}

// GoString redacts underlying error details in Go-syntax formatting.
func (e *Error) GoString() string { return e.Error() }

// Unwrap exposes the error category and underlying cause.
func (e *Error) Unwrap() []error {
	if e.cause == nil {
		return []error{e.Kind}
	}
	return []error{e.Kind, e.cause}
}

func failure(kind error, message string, cause error) error {
	return &Error{Kind: kind, Message: message, cause: cause}
}

func providerText(s string) string {
	var result strings.Builder
	count := 0
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		if count == 256 {
			break
		}
		result.WriteRune(r)
		count++
	}
	return result.String()
}
