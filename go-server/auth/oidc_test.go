package auth

import (
	"slices"
	"testing"
)

func TestGroupsClaimMayBeNested(t *testing.T) {
	claims := map[string]any{
		"email":                      "alex@example.com",
		"groups":                     []any{"flat"},
		"https://example.com/groups": []any{"url"},
		"realm_access":               map[string]any{"roles": []any{"nested"}},
	}
	for claim, want := range map[string][]string{
		"groups":                     {"flat"},
		"https://example.com/groups": {"url"},
		"realm_access.roles":         {"nested"},
		"realm_access.missing":       nil,
		"groups.roles":               nil,
		"missing.roles":              nil,
	} {
		principal, err := OIDCConfig{UsernameClaim: "email", GroupsClaim: claim}.principal("1", claims)
		if err != nil || !slices.Equal(principal.Groups, want) {
			t.Errorf("claim %q: groups = %v, %v; want %v", claim, principal.Groups, err, want)
		}
	}
}
