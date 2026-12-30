package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	OIDCCallbackPath = "/api/v1/auth/oidc/callback"

	oidcSessionPurpose = "oidc-session:"
	oidcStatePurpose   = "oidc-state:"

	oidcStateCookieName = "trivy-ui-oidc-state"
	oidcStateDuration   = 10 * time.Minute
	oidcRequestTimeout  = 10 * time.Second
)

var (
	ErrOIDCUnavailable = errors.New("identity provider is unavailable")
	ErrOIDCRejected    = errors.New("sign-in was rejected")
)

type OIDCConfig struct {
	IssuerURL     string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	Scopes        []string
	UsernameClaim string
	GroupsClaim   string
}

func (c OIDCConfig) validate() error {
	if c.IssuerURL == "" || c.ClientID == "" || c.RedirectURL == "" {
		return fmt.Errorf("AUTH_OIDC_ISSUER_URL, AUTH_OIDC_CLIENT_ID and AUTH_OIDC_REDIRECT_URL are required")
	}
	redirect, err := url.Parse(c.RedirectURL)
	if err != nil || redirect.Host == "" || (redirect.Scheme != "https" && redirect.Scheme != "http") || !strings.HasSuffix(redirect.Path, OIDCCallbackPath) {
		return fmt.Errorf("AUTH_OIDC_REDIRECT_URL must be an absolute URL that ends with %s", OIDCCallbackPath)
	}
	return nil
}

// OIDCClient runs the authorization code flow with PKCE.
type OIDCClient struct {
	config     OIDCConfig
	cookies    *CookieSessionManager
	httpClient *http.Client

	mu       sync.Mutex
	provider *oidc.Provider
}

type oidcState struct {
	State    string `json:"state"`
	Nonce    string `json:"nonce"`
	Verifier string `json:"verifier"`
	ReturnTo string `json:"returnTo"`
	Expiry   int64  `json:"exp"`
}

func newOIDCClient(config OIDCConfig, cookies *CookieSessionManager) (*OIDCClient, error) {
	if err := config.validate(); err != nil {
		return nil, err
	}
	return &OIDCClient{config: config, cookies: cookies, httpClient: &http.Client{Timeout: oidcRequestTimeout}}, nil
}

// discover is lazy and retried, so that the server can start while the identity
// provider is down. The provider keeps its context to refresh signing keys, so
// it must not be a request context.
func (c *OIDCClient) discover() (*oidc.Provider, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.provider != nil {
		return c.provider, nil
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(context.Background(), c.httpClient), c.config.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrOIDCUnavailable, err)
	}
	c.provider = provider
	return provider, nil
}

func (c *OIDCClient) oauthConfig(provider *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     c.config.ClientID,
		ClientSecret: c.config.ClientSecret,
		Endpoint:     provider.Endpoint(),
		RedirectURL:  c.config.RedirectURL,
		Scopes:       c.config.Scopes,
	}
}

// Begin stores the login state in a signed cookie and returns the URL of the
// identity provider.
func (c *OIDCClient) Begin(w http.ResponseWriter, returnTo string) (string, error) {
	provider, err := c.discover()
	if err != nil {
		return "", err
	}
	state := oidcState{
		State:    oauth2.GenerateVerifier(),
		Nonce:    oauth2.GenerateVerifier(),
		Verifier: oauth2.GenerateVerifier(),
		ReturnTo: localPath(returnTo),
		Expiry:   time.Now().Add(oidcStateDuration).Unix(),
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	c.setStateCookie(w, c.cookies.seal(oidcStatePurpose, raw), int(oidcStateDuration.Seconds()))
	return c.oauthConfig(provider).AuthCodeURL(state.State, oidc.Nonce(state.Nonce), oauth2.S256ChallengeOption(state.Verifier)), nil
}

// Complete verifies the callback and returns the signed-in principal together
// with the local path to return to.
func (c *OIDCClient) Complete(w http.ResponseWriter, r *http.Request) (Principal, string, error) {
	state, err := c.readState(r)
	c.setStateCookie(w, "", -1)
	if err != nil {
		return Principal{}, "/", fmt.Errorf("%w: %w", ErrOIDCRejected, err)
	}
	query := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(state.State)) != 1 {
		return Principal{}, "/", fmt.Errorf("%w: state does not match", ErrOIDCRejected)
	}
	if code := query.Get("error"); code != "" {
		return Principal{}, state.ReturnTo, fmt.Errorf("%w: provider returned %q", ErrOIDCRejected, code)
	}
	provider, err := c.discover()
	if err != nil {
		return Principal{}, state.ReturnTo, err
	}

	ctx := oidc.ClientContext(r.Context(), c.httpClient)
	token, err := c.oauthConfig(provider).Exchange(ctx, query.Get("code"), oauth2.VerifierOption(state.Verifier))
	if err != nil {
		var rejected *oauth2.RetrieveError
		if errors.As(err, &rejected) && rejected.Response != nil && rejected.Response.StatusCode < http.StatusInternalServerError {
			return Principal{}, state.ReturnTo, fmt.Errorf("%w: token endpoint returned %d %s", ErrOIDCRejected, rejected.Response.StatusCode, rejected.ErrorCode)
		}
		return Principal{}, state.ReturnTo, fmt.Errorf("%w: exchange code: %w", ErrOIDCUnavailable, err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return Principal{}, state.ReturnTo, fmt.Errorf("%w: response has no id_token", ErrOIDCRejected)
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: c.config.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return Principal{}, state.ReturnTo, fmt.Errorf("%w: %w", ErrOIDCRejected, err)
	}
	if subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(state.Nonce)) != 1 {
		return Principal{}, state.ReturnTo, fmt.Errorf("%w: nonce does not match", ErrOIDCRejected)
	}
	claims := map[string]any{}
	if err := idToken.Claims(&claims); err != nil {
		return Principal{}, state.ReturnTo, fmt.Errorf("%w: %w", ErrOIDCRejected, err)
	}
	if err := c.addUserInfo(ctx, provider, token, idToken.Subject, claims); err != nil {
		return Principal{}, state.ReturnTo, err
	}
	principal, err := c.config.principal(idToken.Subject, claims)
	if err != nil {
		return Principal{}, state.ReturnTo, fmt.Errorf("%w: %w", ErrOIDCRejected, err)
	}
	return principal, state.ReturnTo, nil
}

// addUserInfo covers providers that leave claims out of the ID token.
func (c *OIDCClient) addUserInfo(ctx context.Context, provider *oidc.Provider, token *oauth2.Token, subject string, claims map[string]any) error {
	_, hasUsername := claims[c.config.UsernameClaim]
	_, hasGroups := findClaim(claims, c.config.GroupsClaim)
	if (hasUsername && hasGroups) || provider.UserInfoEndpoint() == "" {
		return nil
	}
	info, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil {
		return fmt.Errorf("%w: read user info: %w", ErrOIDCUnavailable, err)
	}
	if info.Subject != subject {
		return fmt.Errorf("%w: user info belongs to another subject", ErrOIDCRejected)
	}
	extra := map[string]any{}
	if err := info.Claims(&extra); err != nil {
		return fmt.Errorf("%w: %w", ErrOIDCRejected, err)
	}
	for name, value := range extra {
		if _, ok := claims[name]; !ok {
			claims[name] = value
		}
	}
	return nil
}

// findClaim also accepts a path such as realm_access.roles. The whole name is
// tried first, because names like https://example.com/groups contain dots.
func findClaim(claims map[string]any, name string) (any, bool) {
	if value, ok := claims[name]; ok {
		return value, true
	}
	parent, rest, nested := strings.Cut(name, ".")
	if !nested {
		return nil, false
	}
	object, ok := claims[parent].(map[string]any)
	if !ok {
		return nil, false
	}
	return findClaim(object, rest)
}

func (c OIDCConfig) principal(subject string, claims map[string]any) (Principal, error) {
	username, _ := claims[c.UsernameClaim].(string)
	username = strings.TrimSpace(username)
	if username == "" {
		return Principal{}, fmt.Errorf("claim %q is missing", c.UsernameClaim)
	}
	if c.UsernameClaim == "email" {
		if verified, present := claims["email_verified"]; present && verified != true && verified != "true" {
			return Principal{}, fmt.Errorf("email address is not verified")
		}
		username = strings.ToLower(username)
	}
	var groups []string
	claim, _ := findClaim(claims, c.GroupsClaim)
	switch value := claim.(type) {
	case string:
		groups = []string{value}
	case []any:
		for _, item := range value {
			if group, ok := item.(string); ok {
				groups = append(groups, group)
			}
		}
	}
	return Principal{Subject: subject, Username: username, Groups: groups}, nil
}

func (c *OIDCClient) readState(r *http.Request) (oidcState, error) {
	cookie, err := r.Cookie(oidcStateCookieName)
	if err != nil {
		return oidcState{}, fmt.Errorf("login state is missing")
	}
	raw, err := c.cookies.open(oidcStatePurpose, cookie.Value)
	if err != nil {
		return oidcState{}, err
	}
	var state oidcState
	if err := json.Unmarshal(raw, &state); err != nil || state.State == "" {
		return oidcState{}, fmt.Errorf("invalid login state")
	}
	if !time.Unix(state.Expiry, 0).After(time.Now()) {
		return oidcState{}, fmt.Errorf("login state expired")
	}
	return state, nil
}

// The state cookie is always Lax: Strict would drop it on the redirect back
// from the identity provider.
func (c *OIDCClient) setStateCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookieName, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: c.cookies.secure, SameSite: http.SameSiteLaxMode,
	})
}

// localPath keeps redirects on this site.
func localPath(value string) string {
	if !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") || strings.ContainsAny(value, "\\\r\n\t") {
		return "/"
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return "/"
	}
	return value
}
