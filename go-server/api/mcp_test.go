package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"trivy-ui/auth"
)

const mcpPolicy = oidcPolicy + `
g, token:agent, role:team-a
`

type mcpFixture struct {
	server *httptest.Server
	issuer *fakeIssuer
	token  string
	unused string
}

func newMCPFixture(t *testing.T, mode string) *mcpFixture {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	f := &mcpFixture{}
	var router *Router
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { router.ServeHTTP(w, r) }))
	t.Cleanup(f.server.Close)

	config := auth.Config{Mode: mode, SessionSecret: strings.Repeat("s", 32), SessionDuration: time.Hour, MCP: auth.MCPConfig{Enabled: true}}
	if mode != auth.ModeNone {
		token, hash := auth.GenerateToken()
		unused, unusedHash := auth.GenerateToken()
		f.token, f.unused = token, unused
		config.PolicyPath = write("policy.csv", mcpPolicy)
		config.MCP.TokensPath = write("tokens.yaml", "tokens:\n  agent: "+hash+"\n  unused: "+unusedHash+"\n")
	}
	if mode == auth.ModeLocal {
		config.Backend, config.FilePath = "file", writeAuthFile(t, []authUser{{username: "alice", password: "alice-pass", scopes: allScope}})
	}
	if mode == auth.ModeOIDC {
		f.issuer = newFakeIssuer(t)
		config.OIDC = auth.OIDCConfig{
			IssuerURL: f.issuer.server.URL, ClientID: "trivy-ui", ClientSecret: "secret", RedirectURL: f.server.URL + auth.OIDCCallbackPath,
			Scopes: []string{"openid", "email"}, UsernameClaim: "email", GroupsClaim: "groups",
		}
	}
	service, err := auth.NewService(config)
	if err != nil {
		t.Fatal(err)
	}
	router = NewRouter(nil, dir, &stubCacheService{reports: authFlowReports()}, nil, nil, service, nil)
	return f
}

func (f *mcpFixture) accessToken(t *testing.T, change map[string]any) string {
	t.Helper()
	claims := map[string]any{
		"iss": f.issuer.server.URL, "aud": f.server.URL + auth.MCPPath, "sub": "subject-1",
		"exp": time.Now().Add(time.Minute).Unix(), "email": "sam@example.com", "groups": []string{},
	}
	for name, value := range change {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}
	token, err := jwt.Signed(f.issuer.signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

type bearerTransport string

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	if b != "" {
		r.Header.Set("Authorization", "Bearer "+string(b))
	}
	return http.DefaultTransport.RoundTrip(r)
}

func (f *mcpFixture) connect(t *testing.T, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: f.server.URL + auth.MCPPath, HTTPClient: &http.Client{Transport: bearerTransport(token)}, DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func reportNames(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_reports", Arguments: map[string]any{"type": "vulns", "sort": "name"}})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("list_reports failed: %+v", result.Content[0])
	}
	raw, _ := json.Marshal(result.StructuredContent)
	var found mcpReports
	if err := json.Unmarshal(raw, &found); err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, report := range found.Reports {
		names = append(names, report.Name)
	}
	if found.Total != len(names) {
		t.Errorf("total = %d for %d reports", found.Total, len(names))
	}
	return names
}

func (f *mcpFixture) post(t *testing.T, header http.Header) *http.Response {
	t.Helper()
	request, _ := http.NewRequest(http.MethodPost, f.server.URL+auth.MCPPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	request.Header = header.Clone()
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	return response
}

func bearer(token string) http.Header { return http.Header{"Authorization": {"Bearer " + token}} }

const teamAReports = "allowed-one,allowed-two"

func TestMCP_StaticTokenFollowsThePolicy(t *testing.T) {
	for _, mode := range []string{auth.ModeLocal, auth.ModeOIDC} {
		f := newMCPFixture(t, mode)
		session := f.connect(t, f.token)
		if names := reportNames(t, session); strings.Join(names, ",") != teamAReports {
			t.Errorf("%s: reports = %v", mode, names)
		}
		tools, err := session.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(tools.Tools) != 4 {
			t.Errorf("%s: %d tools", mode, len(tools.Tools))
		}
		for _, tool := range tools.Tools {
			if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
				t.Errorf("%s: %s is not marked as read-only", mode, tool.Name)
			}
		}
		if status := f.post(t, bearer(f.unused)).StatusCode; status != http.StatusForbidden {
			t.Errorf("%s: token without rules: status %d, want 403", mode, status)
		}
	}
}

func TestMCP_OIDCTokenFollowsThePolicy(t *testing.T) {
	f := newMCPFixture(t, auth.ModeOIDC)
	for name, claims := range map[string]map[string]any{
		"by user":                  {},
		"by group":                 {"email": "kim@example.com", "groups": []string{"team-a"}},
		"by group from user info":  {"email": nil, "groups": nil},
		"with several audiences":   {"aud": []string{"other", f.server.URL + auth.MCPPath}},
		"with nothing but a grant": {"groups": []string{"unknown"}},
	} {
		f.issuer.userInfo = map[string]any{"email": "kim@example.com", "groups": []string{"team-a"}}
		if names := reportNames(t, f.connect(t, f.accessToken(t, claims))); strings.Join(names, ",") != teamAReports {
			t.Errorf("%s: reports = %v", name, names)
		}
	}
	if status := f.post(t, bearer(f.accessToken(t, map[string]any{"email": "kim@example.com"}))).StatusCode; status != http.StatusForbidden {
		t.Errorf("person without rules: status %d, want 403", status)
	}
}

func TestMCP_RefusesOtherCredentials(t *testing.T) {
	f := newMCPFixture(t, auth.ModeOIDC)
	other := newFakeIssuer(t)
	forged, _ := jwt.Signed(other.signer).Claims(map[string]any{
		"iss": f.issuer.server.URL, "aud": f.server.URL + auth.MCPPath, "sub": "1", "exp": time.Now().Add(time.Minute).Unix(), "email": "sam@example.com",
	}).Serialize()
	for name, token := range map[string]string{
		"id token of the dashboard": f.accessToken(t, map[string]any{"aud": "trivy-ui"}),
		"token for another server":  f.accessToken(t, map[string]any{"aud": "https://other.example.com/mcp"}),
		"token without audience":    f.accessToken(t, map[string]any{"aud": nil}),
		"expired token":             f.accessToken(t, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"token of another issuer":   f.accessToken(t, map[string]any{"iss": other.server.URL}),
		"forged token":              forged,
		"unverified address":        f.accessToken(t, map[string]any{"email_verified": false}),
		"unknown static token":      f.token + "x",
	} {
		response := f.post(t, bearer(token))
		if response.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, response.StatusCode)
		}
	}

	response := f.post(t, http.Header{})
	want := `resource_metadata="` + f.server.URL + auth.MCPMetadataPath + `"`
	if response.StatusCode != http.StatusUnauthorized || !strings.Contains(response.Header.Get("WWW-Authenticate"), want) {
		t.Errorf("without a token: status %d, challenge %q", response.StatusCode, response.Header.Get("WWW-Authenticate"))
	}
	metadata, err := http.Get(f.server.URL + auth.MCPMetadataPath)
	if err != nil {
		t.Fatal(err)
	}
	defer metadata.Body.Close()
	var document map[string]any
	if err := json.NewDecoder(metadata.Body).Decode(&document); err != nil {
		t.Fatal(err)
	}
	if scopes, _ := json.Marshal(document["scopes_supported"]); string(scopes) != `["openid","email"]` {
		t.Errorf("scopes = %s", scopes)
	}
	if document["resource"] != f.server.URL+auth.MCPPath || document["authorization_servers"].([]any)[0] != f.issuer.server.URL {
		t.Errorf("metadata = %v", document)
	}
}

func TestMCP_RefusesTheSessionCookie(t *testing.T) {
	f := newMCPFixture(t, auth.ModeLocal)
	response := login(t, f.server.URL, "alice", "alice-pass")
	_ = response.Body.Close()
	if len(response.Cookies()) == 0 {
		t.Fatal("no session")
	}
	if status := f.post(t, http.Header{"Cookie": {response.Cookies()[0].String()}}).StatusCode; status != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", status)
	}
	request, _ := http.NewRequest(http.MethodGet, f.server.URL+"/api/v1/reports?type=vulns", nil)
	request.Header = bearer(f.token)
	api, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = api.Body.Close()
	if api.StatusCode != http.StatusUnauthorized {
		t.Errorf("an MCP token on the API: status %d, want 401", api.StatusCode)
	}
}

func TestMCP_WithoutAuthentication(t *testing.T) {
	f := newMCPFixture(t, auth.ModeNone)
	if names := reportNames(t, f.connect(t, "")); len(names) != 3 {
		t.Errorf("reports = %v", names)
	}
	if status := f.post(t, http.Header{"Origin": {"https://evil.example.com"}, "Sec-Fetch-Site": {"cross-site"}}).StatusCode; status != http.StatusForbidden {
		t.Errorf("cross-site request: status %d, want 403", status)
	}
}

func TestMCP_ToolWithoutIdentityFails(t *testing.T) {
	m := &mcpServer{routes: http.NotFoundHandler()}
	if _, err := m.getOverview(context.Background(), mcpOverviewInput{}); err == nil || !strings.Contains(err.Error(), "no identity") {
		t.Errorf("error = %v", err)
	}
}

func TestMCP_Configuration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.csv")
	if err := os.WriteFile(path, []byte(oidcPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	oidcConfig := auth.OIDCConfig{IssuerURL: "https://idp.example.com", ClientID: "trivy-ui", RedirectURL: "https://ui.example.com" + auth.OIDCCallbackPath}
	secret := strings.Repeat("s", 32)
	for name, config := range map[string]auth.Config{
		"tokens without authentication": {Mode: auth.ModeNone, MCP: auth.MCPConfig{Enabled: true, TokensPath: path}},
		"local without tokens":          {Mode: auth.ModeLocal, Backend: "file", FilePath: writeAuthFile(t, []authUser{{username: "a", password: "b", scopes: allScope}}), MCP: auth.MCPConfig{Enabled: true}},
		"audience of the dashboard":     {Mode: auth.ModeOIDC, PolicyPath: path, OIDC: oidcConfig, MCP: auth.MCPConfig{Enabled: true, OIDCAudience: "trivy-ui"}},
	} {
		config.SessionSecret, config.SessionDuration = secret, time.Hour
		if _, err := auth.NewService(config); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReportDetailsForMCP(t *testing.T) {
	entry := func(id, severity, fixed string) map[string]any {
		return map[string]any{"vulnerabilityID": id, "severity": severity, "fixedVersion": fixed, "links": []any{"x"}}
	}
	routes := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, Response{Data: Report{Type: "vulnerabilityreports", Name: "r", Data: map[string]any{"report": map[string]any{
			"vulnerabilities": []any{entry("CVE-1", "LOW", ""), entry("CVE-2", "CRITICAL", "2"), entry("CVE-3", "HIGH", ""), entry("CVE-4", "UNKNOWN", "4")},
		}}}})
	})
	m := &mcpServer{routes: routes}
	ctx := withRequestAuth(context.Background(), RequestAuth{})
	for _, test := range []struct {
		input mcpReportInput
		want  string
		total int
		more  bool
	}{
		{mcpReportInput{}, "CVE-2 CVE-3 CVE-1 CVE-4", 4, false},
		{mcpReportInput{Limit: 1, Offset: 1}, "CVE-3", 4, true},
		{mcpReportInput{Fixable: true}, "CVE-2 CVE-4", 2, false},
		{mcpReportInput{Severities: []string{"unknown", "High"}}, "CVE-3 CVE-4", 2, false},
		{mcpReportInput{Offset: 9}, "", 4, false},
	} {
		got, err := m.getReport(ctx, test.input)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, entry := range got.Entries {
			ids = append(ids, entry["vulnerabilityID"].(string))
			if entry["links"] != nil {
				t.Errorf("links were kept")
			}
		}
		if strings.Join(ids, " ") != test.want || got.Total != test.total || got.HasNext != test.more {
			t.Errorf("%+v: %v, total %d, more %v", test.input, ids, got.Total, got.HasNext)
		}
	}
}
