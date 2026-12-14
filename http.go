package oidc

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultHTTPTimeout bounds each discovery, token, UserInfo or JWKS request.
	DefaultHTTPTimeout = 15 * time.Second
	// MaxResponseBytes is the largest response the default transport reads.
	MaxResponseBytes = 1 << 20
)

// HTTPRequest holds an outbound OIDC request. Its formatting methods redact
// the URL, headers and body because any of them may contain credentials.
type HTTPRequest struct {
	Method  string
	URL     string
	Headers http.Header
	Body    []byte
}

func (HTTPRequest) String() string         { return "oidc.HTTPRequest{[REDACTED]}" }
func (r HTTPRequest) GoString() string     { return r.String() }
func (r HTTPRequest) LogValue() slog.Value { return slog.StringValue(r.String()) }

// HTTPResponse is a bounded response returned by a Transport.
type HTTPResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

func (HTTPResponse) String() string         { return "oidc.HTTPResponse{[REDACTED]}" }
func (r HTTPResponse) GoString() string     { return r.String() }
func (r HTTPResponse) LogValue() slog.Value { return slog.StringValue(r.String()) }

// Transport sends provider requests. Implementations must respect cancellation,
// keep TLS verification enabled in production, and avoid following redirects.
type Transport interface {
	Send(context.Context, HTTPRequest) (HTTPResponse, error)
}

// TransportFunc adapts a function to Transport, for example in offline tests.
type TransportFunc func(context.Context, HTTPRequest) (HTTPResponse, error)

// Send calls the transport function.
func (f TransportFunc) Send(ctx context.Context, req HTTPRequest) (HTTPResponse, error) {
	return f(ctx, req)
}

// HTTPTransport sends requests over HTTPS without following redirects.
// Its zero value uses the standard TLS transport and a 15-second timeout.
type HTTPTransport struct {
	// AllowInsecureHTTPForTesting permits HTTP in local tests.
	AllowInsecureHTTPForTesting bool
	// RoundTripper overrides the standard HTTP implementation, for example
	// with httptest.Server.Client().Transport to trust a test certificate.
	RoundTripper http.RoundTripper
}

// Send validates the URL and sends a request with a bounded response body.
func (t HTTPTransport) Send(ctx context.Context, req HTTPRequest) (HTTPResponse, error) {
	u, err := validateURL(req.URL, t.AllowInsecureHTTPForTesting)
	if err != nil {
		return HTTPResponse{}, err
	}
	request, err := http.NewRequestWithContext(ctx, req.Method, u.String(), bytes.NewReader(req.Body))
	if err != nil {
		return HTTPResponse{}, failure(ErrHTTP, "invalid request", err)
	}
	request.Header = req.Headers.Clone()
	client := http.Client{
		Transport:     t.RoundTripper,
		Timeout:       DefaultHTTPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		return HTTPResponse{}, failure(ErrHTTP, "request failed", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxResponseBytes+1))
	if err != nil {
		return HTTPResponse{}, failure(ErrHTTP, "reading response failed", err)
	}
	if len(body) > MaxResponseBytes {
		return HTTPResponse{}, ErrResponseTooLarge
	}
	return HTTPResponse{StatusCode: response.StatusCode, Headers: response.Header, Body: body}, nil
}

func validateURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		strings.ContainsAny(raw, "#\\") || (u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) {
		return nil, ErrUnsafeURL
	}
	return u, nil
}

func getRequest(endpoint, accept string) HTTPRequest {
	return HTTPRequest{
		Method: http.MethodGet, URL: endpoint,
		Headers: http.Header{"Accept": {accept}},
	}
}

func successful(resp HTTPResponse) bool {
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}
