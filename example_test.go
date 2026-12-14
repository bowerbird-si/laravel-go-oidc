package oidc_test

import (
	"context"
	"fmt"
	"net/url"

	"github.com/bowerbird-si/laravel-go-oidc"
)

func Example() {
	config := oidc.NewConfig(
		"https://issuer.example.com", "example-client", "example-secret",
		"https://app.example.com/sign-in/callback",
	)
	config.AuthorizationEndpoint = "https://issuer.example.com/authorize"
	client, err := oidc.NewClient(config)
	if err != nil {
		fmt.Println(err)
		return
	}

	request, err := client.AuthorizationURL(context.Background(), nil)
	if err != nil {
		fmt.Println(err)
		return
	}
	// Save request.State in the user's session before redirecting to request.URL.
	target, err := url.Parse(request.URL)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(target.Host, target.Query().Get("code_challenge_method"))
	// Output: issuer.example.com S256
}
