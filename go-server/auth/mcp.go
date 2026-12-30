package auth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	MCPPath         = "/api/mcp"
	MCPMetadataPath = "/.well-known/oauth-protected-resource" + MCPPath

	// Groups and other claims of a person are read again after this.
	bearerCacheDuration = 5 * time.Minute
	bearerCacheSize     = 1000
)

var ErrTokenRejected = errors.New("access token was rejected")

type MCPConfig struct {
	Enabled      bool
	OIDCAudience string
	OIDCScopes   []string
	TokensPath   string
}

// mcpAuth accepts bearer tokens on the MCP endpoint: static ones, and those the identity provider issues for it.
type mcpAuth struct {
	tokens   *TokenStore
	oidc     *OIDCClient
	audience string
	scopes   []string

	mu       sync.Mutex
	verified map[[sha256.Size]byte]verifiedBearer
}

type verifiedBearer struct {
	principal Principal
	until     time.Time
}

func newMCPAuth(cfg Config, client *OIDCClient) (*mcpAuth, error) {
	m := &mcpAuth{oidc: client, verified: make(map[[sha256.Size]byte]verifiedBearer)}
	if cfg.MCP.TokensPath != "" {
		if cfg.PolicyPath == "" {
			return nil, fmt.Errorf("AUTH_POLICY_PATH is required with MCP_TOKENS_PATH: the policy says what a token may read")
		}
		var err error
		if m.tokens, err = LoadTokenStore(cfg.MCP.TokensPath); err != nil {
			return nil, err
		}
	}
	if client == nil {
		if m.tokens == nil {
			return nil, fmt.Errorf("MCP_TOKENS_PATH is required when MCP_ENABLED=true and AUTH_MODE=local")
		}
		return m, nil
	}
	m.scopes = cfg.MCP.OIDCScopes
	if len(m.scopes) == 0 {
		m.scopes = client.config.Scopes
	}
	m.audience = cfg.MCP.OIDCAudience
	if m.audience == "" {
		m.audience = client.MCPResource()
	}
	// The ID tokens of the dashboard carry its client ID as audience and are no access tokens.
	if m.audience == client.config.ClientID {
		return nil, fmt.Errorf("MCP_OIDC_AUDIENCE must differ from AUTH_OIDC_CLIENT_ID")
	}
	return m, nil
}

// MCPResource is the public URL of the MCP endpoint, next to the redirect URL.
func (c *OIDCClient) MCPResource() string { return c.publicURL() + MCPPath }

func (c *OIDCClient) MCPMetadataURL() string { return c.publicURL() + MCPMetadataPath }

func (c *OIDCClient) publicURL() string {
	return strings.TrimSuffix(c.config.RedirectURL, OIDCCallbackPath)
}

func (c *OIDCClient) Issuer() string { return c.config.IssuerURL }

// MCPScopes are the scopes that an MCP client should request.
func (s *Service) MCPScopes() []string {
	if s.mcp == nil {
		return nil
	}
	return s.mcp.scopes
}

// ResolveMCPToken returns the principal of a bearer token of the MCP endpoint and their scope.
func (s *Service) ResolveMCPToken(ctx context.Context, token string) (Principal, ScopeSnapshot, error) {
	if s.mcp == nil {
		return Principal{}, ScopeSnapshot{}, ErrTokenRejected
	}
	principal, err := s.mcp.authenticate(ctx, token)
	if err != nil {
		return Principal{}, ScopeSnapshot{}, err
	}
	scope, err := s.ScopesFor(principal)
	return principal, scope, err
}

func (m *mcpAuth) authenticate(ctx context.Context, token string) (Principal, error) {
	if m.tokens != nil {
		if principal, ok := m.tokens.Authenticate(token); ok {
			return principal, nil
		}
	}
	if m.oidc == nil {
		return Principal{}, ErrTokenRejected
	}
	key := sha256.Sum256([]byte(token))
	m.mu.Lock()
	known, ok := m.verified[key]
	m.mu.Unlock()
	if ok && time.Now().Before(known.until) {
		return known.principal, nil
	}
	principal, expiry, err := m.oidc.verifyAccessToken(ctx, token, m.audience)
	if err != nil {
		return Principal{}, err
	}
	m.remember(key, principal, expiry)
	return principal, nil
}

func (m *mcpAuth) remember(key [sha256.Size]byte, principal Principal, expiry time.Time) {
	now := time.Now()
	until := now.Add(bearerCacheDuration)
	if expiry.Before(until) {
		until = expiry
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for other, entry := range m.verified {
		if !now.Before(entry.until) {
			delete(m.verified, other)
		}
	}
	if len(m.verified) < bearerCacheSize {
		m.verified[key] = verifiedBearer{principal: principal, until: until}
	}
}

// verifyAccessToken takes a JWT that the identity provider issued for the audience.
func (c *OIDCClient) verifyAccessToken(ctx context.Context, raw, audience string) (Principal, time.Time, error) {
	provider, err := c.discover()
	if err != nil {
		return Principal{}, time.Time{}, err
	}
	ctx = oidc.ClientContext(ctx, c.httpClient)
	token, err := provider.Verifier(&oidc.Config{ClientID: audience}).Verify(ctx, raw)
	if err != nil {
		return Principal{}, time.Time{}, fmt.Errorf("%w: %w", ErrTokenRejected, err)
	}
	claims := map[string]any{}
	if err := token.Claims(&claims); err != nil {
		return Principal{}, time.Time{}, fmt.Errorf("%w: %w", ErrTokenRejected, err)
	}
	if err := c.addUserInfo(ctx, provider, &oauth2.Token{AccessToken: raw}, token.Subject, claims); err != nil {
		return Principal{}, time.Time{}, err
	}
	principal, err := c.config.principal(token.Subject, claims)
	if err != nil {
		return Principal{}, time.Time{}, fmt.Errorf("%w: %w", ErrTokenRejected, err)
	}
	return principal, token.Expiry, nil
}
