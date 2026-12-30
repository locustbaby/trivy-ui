package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"trivy-ui/auth"
)

// fakeIssuer is an identity provider that signs in whoever claims describes.
type fakeIssuer struct {
	server       *httptest.Server
	signer       jose.Signer
	claims       map[string]any
	userInfo     map[string]any
	denyWith     string
	forgeNonce   bool
	challenge    string
	nonce        string
	exchangeHits int
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &fakeIssuer{signer: signer}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, value any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
	}
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		base := issuer.server.URL
		reply(w, map[string]any{
			"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
			"jwks_uri": base + "/keys", "userinfo_endpoint": base + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		issuer.challenge, issuer.nonce = query.Get("code_challenge"), query.Get("nonce")
		result := url.Values{"state": {query.Get("state")}, "code": {"the-code"}}
		if issuer.denyWith != "" {
			result = url.Values{"state": {query.Get("state")}, "error": {issuer.denyWith}}
		}
		http.Redirect(w, r, query.Get("redirect_uri")+"?"+result.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		issuer.exchangeHits++
		digest := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if r.FormValue("code") != "the-code" || base64.RawURLEncoding.EncodeToString(digest[:]) != issuer.challenge {
			w.WriteHeader(http.StatusBadRequest)
			reply(w, map[string]string{"error": "invalid_grant"})
			return
		}
		claims := map[string]any{"iss": issuer.server.URL, "aud": "trivy-ui", "sub": "subject-1", "nonce": issuer.nonce, "exp": time.Now().Add(time.Minute).Unix()}
		if issuer.forgeNonce {
			claims["nonce"] = "other"
		}
		for name, value := range issuer.claims {
			claims[name] = value
		}
		token, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Error(err)
		}
		reply(w, map[string]any{"access_token": "access", "token_type": "Bearer", "id_token": token})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		info := map[string]any{"sub": "subject-1"}
		for name, value := range issuer.userInfo {
			info[name] = value
		}
		reply(w, info)
	})
	issuer.server = httptest.NewServer(mux)
	t.Cleanup(issuer.server.Close)
	return issuer
}

const oidcPolicy = `
p, role:team-a, prod, team-a, *, allow
g, group:team-a, role:team-a
g, user:sam@example.com, role:team-a
`

func newOIDCServer(t *testing.T, issuerURL string) *httptest.Server {
	t.Helper()
	policyPath := filepath.Join(t.TempDir(), "policy.csv")
	if err := os.WriteFile(policyPath, []byte(oidcPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	var router *Router
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { router.ServeHTTP(w, r) }))
	t.Cleanup(server.Close)
	service, err := auth.NewService(auth.Config{
		Mode: "oidc", PolicyPath: policyPath, SessionSecret: strings.Repeat("s", 32), SessionDuration: time.Hour,
		OIDC: auth.OIDCConfig{
			IssuerURL: issuerURL, ClientID: "trivy-ui", ClientSecret: "secret", RedirectURL: server.URL + auth.OIDCCallbackPath,
			Scopes: []string{"openid"}, UsernameClaim: "email", GroupsClaim: "groups",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	router = NewRouter(nil, t.TempDir(), &stubCacheService{reports: authFlowReports()}, nil, nil, service, nil)
	return server
}

// signIn follows the flow until it returns to the application.
func signIn(t *testing.T, server *httptest.Server, returnTo string) (*http.Client, *url.URL) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	var last *url.URL
	client := &http.Client{Jar: jar, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		last = r.URL
		if r.URL.Host == strings.TrimPrefix(server.URL, "http://") && r.URL.Path != auth.OIDCCallbackPath {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	resp, err := client.Get(server.URL + "/api/v1/auth/oidc/login?returnTo=" + url.QueryEscape(returnTo))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return client, last
}

func reportsStatus(t *testing.T, client *http.Client, server *httptest.Server) (int, string) {
	t.Helper()
	resp, err := client.Get(server.URL + "/api/v1/reports?type=vulns")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var body json.RawMessage
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return resp.StatusCode, string(body)
}

func TestOIDC_GroupMemberSeesOnlyTheirReports(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.claims = map[string]any{"email": "Alex@Example.com", "email_verified": true, "groups": []string{"unrelated", "team-a"}}
	server := newOIDCServer(t, issuer.server.URL)

	client, last := signIn(t, server, "/?cluster=prod")
	if last.RequestURI() != "/?cluster=prod" {
		t.Fatalf("returned to %s, want the page the user came from", last)
	}
	status, body := reportsStatus(t, client, server)
	if status != http.StatusOK || !strings.Contains(body, "allowed-one") || strings.Contains(body, "forbidden-one") {
		t.Fatalf("status=%d body=%s", status, body)
	}
}

func TestOIDC_ClaimsFromUserInfo(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.userInfo = map[string]any{"email": "sam@example.com"}
	server := newOIDCServer(t, issuer.server.URL)
	client, _ := signIn(t, server, "/")
	if status, body := reportsStatus(t, client, server); status != http.StatusOK || !strings.Contains(body, "allowed-one") {
		t.Fatalf("status=%d body=%s", status, body)
	}
}

func TestOIDC_RefusedSignIns(t *testing.T) {
	member := map[string]any{"email": "sam@example.com", "email_verified": true}
	tests := map[string]struct {
		setup func(*fakeIssuer)
		want  string
	}{
		"user without any grant": {func(i *fakeIssuer) { i.claims = map[string]any{"email": "stranger@example.com"} }, authErrorNoAccess},
		"unverified email": {func(i *fakeIssuer) {
			i.claims = map[string]any{"email": "sam@example.com", "email_verified": false}
		}, authErrorRejected},
		"missing username":     {func(i *fakeIssuer) {}, authErrorRejected},
		"provider refuses":     {func(i *fakeIssuer) { i.denyWith = "access_denied" }, authErrorRejected},
		"nonce of other login": {func(i *fakeIssuer) { i.claims = member; i.forgeNonce = true }, authErrorRejected},
		"token for another client": {func(i *fakeIssuer) {
			i.claims = map[string]any{"email": "sam@example.com", "aud": "someone-else"}
		}, authErrorRejected},
		"expired token": {func(i *fakeIssuer) {
			i.claims = map[string]any{"email": "sam@example.com", "exp": time.Now().Add(-time.Hour).Unix()}
		}, authErrorRejected},
		"user info of another subject": {func(i *fakeIssuer) {
			i.userInfo = map[string]any{"email": "sam@example.com", "sub": "subject-2"}
		}, authErrorRejected},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			issuer := newFakeIssuer(t)
			test.setup(issuer)
			server := newOIDCServer(t, issuer.server.URL)
			client, last := signIn(t, server, "/")
			if last.Query().Get("auth_error") != test.want {
				t.Fatalf("ended at %s, want auth_error=%s", last, test.want)
			}
			if status, _ := reportsStatus(t, client, server); status != http.StatusUnauthorized {
				t.Fatalf("status=%d, want 401 after a refused sign-in", status)
			}
		})
	}
}

func TestOIDC_CallbackNeedsTheBrowserThatStarted(t *testing.T) {
	issuer := newFakeIssuer(t)
	server := newOIDCServer(t, issuer.server.URL)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(server.URL + auth.OIDCCallbackPath + "?code=the-code&state=guess")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if location := resp.Header.Get("Location"); location != "/?auth_error="+authErrorRejected || issuer.exchangeHits != 0 {
		t.Fatalf("location=%q exchanges=%d, want a rejection without contacting the provider", location, issuer.exchangeHits)
	}
}

func TestOIDC_ReturnToStaysOnThisSite(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.claims = map[string]any{"email": "sam@example.com"}
	server := newOIDCServer(t, issuer.server.URL)
	for _, target := range []string{"https://evil.example", "//evil.example", "/\\evil.example", "/\t/evil.example", ""} {
		if _, last := signIn(t, server, target); last.String() != server.URL+"/" {
			t.Errorf("returnTo %q ended at %s", target, last)
		}
	}
}

func TestOIDC_ProviderDownKeepsServerRunning(t *testing.T) {
	issuer := newFakeIssuer(t)
	issuer.claims = map[string]any{"email": "sam@example.com"}
	down := true
	proxy := httptest.NewUnstartedServer(nil)
	proxy.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		issuer.server.Config.Handler.ServeHTTP(w, r)
	})
	proxy.Start()
	t.Cleanup(proxy.Close)
	issuer.server.URL = proxy.URL
	server := newOIDCServer(t, proxy.URL)
	if _, last := signIn(t, server, "/"); last.Query().Get("auth_error") != authErrorUnavailable {
		t.Fatalf("ended at %s, want auth_error=unavailable", last)
	}
	down = false
	if _, last := signIn(t, server, "/"); last.String() != server.URL+"/" {
		t.Fatalf("sign-in did not recover: %s", last)
	}
}

func TestOIDC_PasswordLoginAndLocalCookiesAreRefused(t *testing.T) {
	server := newOIDCServer(t, newFakeIssuer(t).server.URL)
	resp := login(t, server.URL, "sam@example.com", "x")
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("password login status=%d", resp.StatusCode)
	}
	local, err := auth.NewCookieSessionManager([]byte(strings.Repeat("s", 32)), time.Hour, false, "lax")
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	if err := local.Create(recorder, auth.Principal{Subject: "x", Username: "sam@example.com"}); err != nil {
		t.Fatal(err)
	}
	if status, _ := getWithCookies(t, server.URL+"/api/v1/reports?type=vulns", recorder.Result().Cookies()); status != http.StatusUnauthorized {
		t.Fatalf("a local-mode cookie was accepted in oidc mode: %d", status)
	}
}
