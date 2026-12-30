package auth

import (
	"context"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
)

func mustPolicy(t testing.TB, text string) *Policy {
	t.Helper()
	rules, err := parsePolicy(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	policy, err := newPolicy(rules)
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func accessFor(t testing.TB, policy *Policy, username string, groups ...string) AccessSnapshot {
	t.Helper()
	scope, err := policy.ScopesFor(context.Background(), Principal{Username: username, Groups: groups})
	if err != nil {
		t.Fatal(err)
	}
	return NewAccessSnapshot(scope, UnrestrictedScope())
}

const examplePolicy = `
# everyone
p, role:viewer, *, *, *, allow
p, role:viewer, *, *, exposedsecretreports, deny
p, role:auditor, *, _, *, allow
p, role:admin, *, *, *, allow
p, role:admin, *, _, *, allow
p, role:team-a, prod, team-a, *, allow
p, user:sam@example.com, prod, team-b, vulnerabilityreports, allow

g, group:security, role:admin
g, group:team-a, role:team-a
g, group:leads, role:lead
g, role:lead, role:team-a
g, role:lead, role:auditor
g, group:everyone-reads, role:viewer
`

func TestPolicyDecisions(t *testing.T) {
	policy := mustPolicy(t, examplePolicy)
	tests := []struct {
		name                           string
		user                           string
		groups                         []string
		cluster, namespace, reportType string
		want                           bool
	}{
		{"no rules means no access", "nobody", nil, "prod", "team-a", "vulnerabilityreports", false},
		{"group role", "a", []string{"team-a"}, "prod", "team-a", "vulnerabilityreports", true},
		{"group role stays in its namespace", "a", []string{"team-a"}, "prod", "team-b", "vulnerabilityreports", false},
		{"group role stays in its cluster", "a", []string{"team-a"}, "dev", "team-a", "vulnerabilityreports", false},
		{"inherited role", "a", []string{"leads"}, "prod", "team-a", "sbomreports", true},
		{"inherited cluster-scoped role", "a", []string{"leads"}, "dev", "", "clustercompliancereports", true},
		{"direct user rule", "sam@example.com", nil, "prod", "team-b", "vulnerabilityreports", true},
		{"direct user rule is limited to its type", "sam@example.com", nil, "prod", "team-b", "sbomreports", false},
		{"wildcard namespace excludes cluster-scoped", "a", []string{"everyone-reads"}, "prod", "_", "clustercompliancereports", false},
		{"deny inside a role", "a", []string{"everyone-reads"}, "prod", "x", "exposedsecretreports", false},
		{"deny from one group beats allow from another", "a", []string{"security", "everyone-reads"}, "prod", "x", "exposedsecretreports", false},
		{"admin alone sees it", "a", []string{"security"}, "prod", "x", "exposedsecretreports", true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := accessFor(t, policy, test.user, test.groups...).CanRead(test.cluster, test.namespace, test.reportType); got != test.want {
				t.Fatalf("CanRead = %v, want %v", got, test.want)
			}
		})
	}
}

func TestPolicyIdentityNamesCannotBecomeRoles(t *testing.T) {
	policy := mustPolicy(t, examplePolicy)
	for _, access := range []AccessSnapshot{
		accessFor(t, policy, "role:admin"),
		accessFor(t, policy, "group:security"),
		accessFor(t, policy, "x", "role:admin", "user:sam@example.com", "*"),
		accessFor(t, policy, "*"),
	} {
		if access.User.AllowsAnything() {
			t.Fatal("a user or group name was read as another kind of subject")
		}
	}
}

func TestPolicyEveryoneSubject(t *testing.T) {
	policy := mustPolicy(t, "p, role:viewer, dev, *, *, allow\ng, *, role:viewer\n")
	if !accessFor(t, policy, "anyone").CanRead("dev", "x", "vulnerabilityreports") {
		t.Fatal("a grant to * must reach every signed-in user")
	}
}

func TestAccessVisibilityWithDeny(t *testing.T) {
	access := accessFor(t, mustPolicy(t, `
p, user:a, prod, *, *, allow
p, user:a, prod, *, exposedsecretreports, deny
p, user:a, prod, hidden, *, deny
p, user:a, dev, team-a, *, allow
p, user:a, dev, team-a, *, deny
`), "a")
	if access.CanReadNamespace("prod", "hidden") || !access.CanReadNamespace("prod", "open") {
		t.Fatal("namespace visibility ignores deny rules")
	}
	if access.CanReadAllReportTypes("prod", "open") {
		t.Fatal("a denied type must not count as full access")
	}
	if access.CanReadReportType("prod", "exposedsecretreports", true) || !access.CanReadReportType("prod", "sbomreports", true) {
		t.Fatal("report type visibility ignores deny rules")
	}
	if access.CanReadReportType("prod", "clustersbomreports", false) {
		t.Fatal("* must not expose cluster-scoped types")
	}
	if !access.CanReadCluster("prod") || access.CanReadCluster("dev") {
		t.Fatal("a cluster where everything is denied must be hidden")
	}
	if access.IsUnrestricted() {
		t.Fatal("an access with deny rules is not unrestricted")
	}
}

func TestPolicyRejectsMistakes(t *testing.T) {
	for _, text := range []string{
		"p, admin, *, *, *, allow",
		"p, role:, *, *, *, allow",
		"p, role:a, *, *, allow",
		"p, role:a, *, *, *, permit",
		"p, role:a, prod-*, *, *, allow",
		"p, role:a, *, team-*, *, allow",
		"p, role:a, *, *, exposedsecretreport, deny",
		"p, role:a, *, *, ExposedSecretReports, deny",
		"p, user:Sam@example.com, *, *, *, allow",
		"p, role:a, *, *, *, allow\ng, group:x, group:y",
		"g, group:x, role:missing",
		"q, role:a",
	} {
		if _, err := parsePolicy(strings.NewReader(text)); err == nil {
			t.Errorf("accepted %q", text)
		}
	}
}

func TestPolicyFingerprintFollowsPermissions(t *testing.T) {
	policy := mustPolicy(t, examplePolicy)
	first, second := accessFor(t, policy, "a", "team-a"), accessFor(t, policy, "b", "team-a", "unknown")
	if first.Fingerprint != second.Fingerprint {
		t.Fatal("users with the same permissions should share cached results")
	}
	if first.Fingerprint == accessFor(t, policy, "a", "everyone-reads").Fingerprint {
		t.Fatal("different permissions must not share cached results")
	}
	changed := mustPolicy(t, strings.Replace(examplePolicy, "p, role:viewer, *, *, exposedsecretreports, deny\n", "", 1))
	if accessFor(t, policy, "a", "everyone-reads").Fingerprint == accessFor(t, changed, "a", "everyone-reads").Fingerprint {
		t.Fatal("a policy change must change the fingerprint")
	}
}

func TestPolicyConcurrentUse(t *testing.T) {
	policy := mustPolicy(t, examplePolicy)
	var group sync.WaitGroup
	for i := range 16 {
		group.Add(1)
		go func() {
			defer group.Done()
			for j := range 50 {
				access := accessFor(t, policy, fmt.Sprint("user", i), "team-a", "leads")
				if !access.CanRead("prod", "team-a", "sbomreports") || access.CanRead("prod", fmt.Sprint("ns", j), "sbomreports") {
					t.Error("wrong decision under concurrency")
				}
			}
		}()
	}
	group.Wait()
}

// The scopes of auth.yaml predate the policy engine. This keeps their original
// matching rules as the reference for the engine.
func referenceCanRead(rules []ScopeRule, cluster, namespace string) bool {
	for _, rule := range rules {
		if rule.Cluster != "*" && rule.Cluster != cluster {
			continue
		}
		for _, allowed := range rule.Namespaces {
			if allowed == namespace || allowed == "*" && namespace != ClusterScopedNamespace {
				return true
			}
		}
	}
	return false
}

func TestScopesMatchReference(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	clusters := []string{"*", "a", "b", "_"}
	namespaces := []string{"*", "_", "x", "y"}
	randomRules := func() []ScopeRule {
		rules := make([]ScopeRule, random.Intn(4))
		for i := range rules {
			rules[i].Cluster = clusters[random.Intn(len(clusters))]
			for range 1 + random.Intn(3) {
				rules[i].Namespaces = append(rules[i].Namespaces, namespaces[random.Intn(len(namespaces))])
			}
		}
		return rules
	}
	for range 300 {
		user, source := randomRules(), randomRules()
		access := NewAccessSnapshot(NewScopeSnapshot(user), NewScopeSnapshot(source))
		for _, cluster := range []string{"a", "b", "c", "_"} {
			anyNamespaced, any := false, false
			for _, namespace := range []string{"_", "x", "y", "z"} {
				want := referenceCanRead(user, cluster, namespace) && referenceCanRead(source, cluster, namespace)
				any = any || want
				anyNamespaced = anyNamespaced || want && namespace != ClusterScopedNamespace
				if got := access.CanRead(cluster, namespace, "sbomreports"); got != want {
					t.Fatalf("CanRead(%s, %s) = %v, want %v; user %v source %v", cluster, namespace, got, want, user, source)
				}
				if got := access.CanReadNamespace(cluster, namespace); got != want {
					t.Fatalf("CanReadNamespace(%s, %s) = %v, want %v; user %v source %v", cluster, namespace, got, want, user, source)
				}
			}
			if got := access.CanReadCluster(cluster); got != any {
				t.Fatalf("CanReadCluster(%s) = %v, want %v; user %v source %v", cluster, got, any, user, source)
			}
			if got := access.CanReadReportType(cluster, "sbomreports", true); got != anyNamespaced {
				t.Fatalf("CanReadReportType(%s) = %v, want %v; user %v source %v", cluster, got, anyNamespaced, user, source)
			}
		}
	}
}

func BenchmarkAccessDecisions(b *testing.B) {
	access := accessFor(b, mustPolicy(b, examplePolicy), "a", "everyone-reads", "leads")
	for b.Loop() {
		fresh := NewAccessSnapshot(access.User, access.Source)
		for i := range 1000 {
			fresh.CanRead("prod", fmt.Sprint("ns", i), "sbomreports")
		}
	}
}
