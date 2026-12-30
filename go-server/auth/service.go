package auth

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	ModeNone  = "none"
	ModeLocal = "local"
	ModeOIDC  = "oidc"
)

type Service struct {
	mode     string
	identity IdentityProvider
	oidc     *OIDCClient
	policy   *Policy
	session  *CookieSessionManager
	mcp      *mcpAuth

	mcpEnabled bool
}

type Config struct {
	Mode            string
	Backend         string
	FilePath        string
	PolicyPath      string
	SessionSecret   string
	SessionDuration time.Duration
	CookieSecure    bool
	CookieSameSite  string
	OIDC            OIDCConfig
	MCP             MCPConfig
}

func ConfigFromEnv() (Config, error) {
	duration, err := ParseDuration(os.Getenv("AUTH_SESSION_DURATION"), 12*time.Hour)
	if err != nil {
		return Config{}, fmt.Errorf("parse AUTH_SESSION_DURATION: %w", err)
	}
	secure, err := strconv.ParseBool(getEnv("AUTH_COOKIE_SECURE", "true"))
	if err != nil {
		return Config{}, fmt.Errorf("parse AUTH_COOKIE_SECURE: %w", err)
	}
	mcpEnabled, err := strconv.ParseBool(getEnv("MCP_ENABLED", "false"))
	if err != nil {
		return Config{}, fmt.Errorf("parse MCP_ENABLED: %w", err)
	}
	return Config{
		Mode:            getEnv("AUTH_MODE", ModeNone),
		Backend:         getEnv("AUTH_LOCAL_BACKEND", "file"),
		FilePath:        getEnv("AUTH_FILE_PATH", "/etc/trivy-ui/auth/auth.yaml"),
		PolicyPath:      os.Getenv("AUTH_POLICY_PATH"),
		SessionSecret:   os.Getenv("AUTH_SESSION_SECRET"),
		SessionDuration: duration,
		CookieSecure:    secure,
		CookieSameSite:  getEnv("AUTH_COOKIE_SAME_SITE", "lax"),
		OIDC: OIDCConfig{
			IssuerURL:     os.Getenv("AUTH_OIDC_ISSUER_URL"),
			ClientID:      os.Getenv("AUTH_OIDC_CLIENT_ID"),
			ClientSecret:  os.Getenv("AUTH_OIDC_CLIENT_SECRET"),
			RedirectURL:   os.Getenv("AUTH_OIDC_REDIRECT_URL"),
			Scopes:        strings.Fields(getEnv("AUTH_OIDC_SCOPES", "openid email profile")),
			UsernameClaim: getEnv("AUTH_OIDC_USERNAME_CLAIM", "email"),
			GroupsClaim:   getEnv("AUTH_OIDC_GROUPS_CLAIM", "groups"),
		},
		MCP: MCPConfig{
			Enabled:      mcpEnabled,
			OIDCAudience: os.Getenv("MCP_OIDC_AUDIENCE"),
			OIDCScopes:   strings.Fields(os.Getenv("MCP_OIDC_SCOPES")),
			TokensPath:   os.Getenv("MCP_TOKENS_PATH"),
		},
	}, nil
}

func NewService(cfg Config) (*Service, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	switch mode {
	case ModeNone:
		if cfg.MCP.Enabled && cfg.MCP.TokensPath != "" {
			return nil, fmt.Errorf("MCP_TOKENS_PATH needs AUTH_MODE local or oidc: without authentication every report is public")
		}
		return &Service{mode: ModeNone, mcpEnabled: cfg.MCP.Enabled}, nil
	case ModeLocal, ModeOIDC:
	default:
		return nil, fmt.Errorf("unsupported auth mode %q", cfg.Mode)
	}
	session, err := NewCookieSessionManager([]byte(cfg.SessionSecret), cfg.SessionDuration, cfg.CookieSecure, cfg.CookieSameSite)
	if err != nil {
		return nil, err
	}
	service := &Service{mode: mode, session: session, mcpEnabled: cfg.MCP.Enabled}

	var rules policyRules
	if mode == ModeLocal {
		if cfg.Backend != "file" {
			return nil, fmt.Errorf("unsupported local auth backend %q", cfg.Backend)
		}
		store, err := LoadFileStore(cfg.FilePath)
		if err != nil {
			return nil, err
		}
		service.identity = store
		rules = store.policyRules()
	} else {
		if cfg.PolicyPath == "" {
			return nil, fmt.Errorf("AUTH_POLICY_PATH is required when AUTH_MODE=oidc")
		}
		session.purpose = oidcSessionPurpose
		if service.oidc, err = newOIDCClient(cfg.OIDC, session); err != nil {
			return nil, err
		}
	}
	if cfg.PolicyPath != "" {
		fileRules, err := loadPolicyFile(cfg.PolicyPath)
		if err != nil {
			return nil, err
		}
		rules.permissions = append(rules.permissions, fileRules.permissions...)
		rules.grants = fileRules.grants
	}
	if service.policy, err = newPolicy(rules); err != nil {
		return nil, err
	}
	if cfg.MCP.Enabled {
		if service.mcp, err = newMCPAuth(cfg, service.oidc); err != nil {
			return nil, err
		}
	}
	return service, nil
}

func (s *Service) Mode() string { return s.mode }

func (s *Service) MCPEnabled() bool { return s.mcpEnabled }

func (s *Service) IsEnabled() bool { return s.mode != ModeNone }

// OIDC is nil unless the mode is oidc.
func (s *Service) OIDC() *OIDCClient { return s.oidc }

func (s *Service) Authenticate(ctx context.Context, username, password string) (Principal, error) {
	if s.identity == nil {
		return Principal{}, fmt.Errorf("password sign-in is disabled")
	}
	return s.identity.Authenticate(ctx, username, password)
}

// CreateSession signs the principal in. In local mode the auth file stays the
// source of the groups; in oidc mode the session carries them, reduced to the
// groups of the policy to fit into a cookie.
func (s *Service) CreateSession(w http.ResponseWriter, principal Principal) error {
	if s.mode == ModeLocal {
		return s.session.Create(w, Principal{Subject: principal.Subject})
	}
	principal.Groups = s.policy.KnownGroups(principal.Groups)
	return s.session.Create(w, principal)
}

func (s *Service) ClearSession(w http.ResponseWriter) {
	if s.session != nil {
		s.session.Clear(w)
	}
}

// ResolveRequest returns the principal of the session cookie and their scope.
func (s *Service) ResolveRequest(r *http.Request) (Principal, ScopeSnapshot, error) {
	if !s.IsEnabled() {
		return Principal{Subject: "anonymous", Username: "anonymous"}, UnrestrictedScope(), nil
	}
	session, err := s.session.Read(r)
	if err != nil {
		return Principal{}, ScopeSnapshot{}, err
	}
	principal := session.Principal
	if s.identity != nil {
		if principal, err = s.identity.Resolve(r.Context(), principal.Subject); err != nil {
			return Principal{}, ScopeSnapshot{}, err
		}
	}
	scope, err := s.ScopesFor(principal)
	return principal, scope, err
}

func (s *Service) ScopesFor(principal Principal) (ScopeSnapshot, error) {
	return s.policy.ScopesFor(principal)
}

func getEnv(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
