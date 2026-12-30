package auth

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTokenStore(t *testing.T) {
	token, hash := GenerateToken()
	path := filepath.Join(t.TempDir(), "tokens.yaml")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("tokens:\n  agent: " + hash + "\n")
	store, err := LoadTokenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if principal, ok := store.Authenticate(token); !ok || principal.Username != "token:agent" {
		t.Errorf("Authenticate = %+v, %v", principal, ok)
	}
	other, _ := GenerateToken()
	for _, value := range []string{other, hash, "", token + "x"} {
		if _, ok := store.Authenticate(value); ok {
			t.Errorf("%q was accepted", value)
		}
	}
	for _, content := range []string{"tokens: {}", "tokens:\n  agent: " + token, "tokens:\n  \"\": " + hash} {
		write(content)
		if _, err := LoadTokenStore(path); err == nil {
			t.Errorf("%q was accepted", content)
		}
	}
}

func TestPolicy_TokenIsNotAUserOfTheSameName(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.csv")
	if err := os.WriteFile(path, []byte("p, token:agent, prod, *, *, allow\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := loadPolicyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := newPolicy(rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		principal Principal
		want      bool
	}{
		{Principal{Subject: "token:agent", Username: "token:agent", isToken: true}, true},
		{Principal{Subject: "1", Username: "token:agent"}, false},
		{Principal{Subject: "1", Username: "agent", Groups: []string{"token:agent"}}, false},
	} {
		scope, err := policy.ScopesFor(test.principal)
		if err != nil {
			t.Fatal(err)
		}
		if got := scope.AllowsAnything(); got != test.want {
			t.Errorf("%+v: allowed = %v, want %v", test.principal, got, test.want)
		}
	}
}
