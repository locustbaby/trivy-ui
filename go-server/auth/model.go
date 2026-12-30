package auth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/casbin/casbin/v3"
)

const ClusterScopedNamespace = "_"

// unlisted stands for every namespace or report type that no rule names. Rules
// match exact names or "*", so all unlisted names get the same decision, and
// checking the named values plus this one answers "is there any" questions.
const unlisted = "\x00unlisted"

type Principal struct {
	Subject  string
	Username string
	Groups   []string

	isToken bool
}

type ScopeRule struct {
	Cluster    string   `yaml:"cluster" json:"cluster"`
	Namespaces []string `yaml:"namespaces" json:"namespaces"`
}

// ScopeSnapshot is an immutable set of permissions. The zero value allows nothing.
type ScopeSnapshot struct {
	Fingerprint string
	Permissions []permission

	enforcer     *casbin.Enforcer
	namespaces   []string
	reportTypes  []string
	allows       bool
	unrestricted bool
}

type decisionKey struct {
	cluster, namespace, reportType string
}

type AccessSnapshot struct {
	User        ScopeSnapshot
	Source      ScopeSnapshot
	Fingerprint string

	decisions *sync.Map
}

func NewAccessSnapshot(user, source ScopeSnapshot) AccessSnapshot {
	data, _ := json.Marshal([]string{user.Fingerprint, source.Fingerprint})
	digest := sha256.Sum256(data)
	return AccessSnapshot{User: user, Source: source, Fingerprint: hex.EncodeToString(digest[:]), decisions: &sync.Map{}}
}

func (a AccessSnapshot) CanRead(cluster, namespace, reportType string) bool {
	if namespace == "" {
		namespace = ClusterScopedNamespace
	}
	if a.decisions == nil {
		return a.User.CanRead(cluster, namespace, reportType) && a.Source.CanRead(cluster, namespace, reportType)
	}
	key := decisionKey{cluster, namespace, reportType}
	if allowed, ok := a.decisions.Load(key); ok {
		return allowed.(bool)
	}
	allowed := a.User.CanRead(cluster, namespace, reportType) && a.Source.CanRead(cluster, namespace, reportType)
	a.decisions.Store(key, allowed)
	return allowed
}

// CanReadNamespace reports whether at least one report type is readable there.
func (a AccessSnapshot) CanReadNamespace(cluster, namespace string) bool {
	for _, reportType := range a.reportTypeCandidates() {
		if a.CanRead(cluster, namespace, reportType) {
			return true
		}
	}
	return false
}

func (a AccessSnapshot) CanReadAllReportTypes(cluster, namespace string) bool {
	for _, reportType := range a.reportTypeCandidates() {
		if !a.CanRead(cluster, namespace, reportType) {
			return false
		}
	}
	return true
}

func (a AccessSnapshot) CanReadCluster(cluster string) bool {
	if a.CanReadNamespace(cluster, ClusterScopedNamespace) {
		return true
	}
	for _, namespace := range a.namespaceCandidates() {
		if a.CanReadNamespace(cluster, namespace) {
			return true
		}
	}
	return false
}

func (a AccessSnapshot) CanReadReportType(cluster, reportType string, namespaced bool) bool {
	if !namespaced {
		return a.CanRead(cluster, ClusterScopedNamespace, reportType)
	}
	for _, namespace := range a.namespaceCandidates() {
		if namespace != ClusterScopedNamespace && a.CanRead(cluster, namespace, reportType) {
			return true
		}
	}
	return false
}

func (a AccessSnapshot) IsUnrestricted() bool {
	return a.User.IsUnrestricted() && a.Source.IsUnrestricted()
}

func (a AccessSnapshot) namespaceCandidates() []string {
	candidates := append([]string{unlisted}, a.User.namespaces...)
	return append(candidates, a.Source.namespaces...)
}

func (a AccessSnapshot) reportTypeCandidates() []string {
	candidates := append([]string{unlisted}, a.User.reportTypes...)
	return append(candidates, a.Source.reportTypes...)
}

var unrestrictedScope = sync.OnceValue(func() ScopeSnapshot {
	return NewScopeSnapshot([]ScopeRule{{Cluster: "*", Namespaces: []string{"*", ClusterScopedNamespace}}})
})

func UnrestrictedScope() ScopeSnapshot {
	return unrestrictedScope()
}

// NewScopeSnapshot allows all report types in the given clusters and namespaces.
func NewScopeSnapshot(rules []ScopeRule) ScopeSnapshot {
	scope, err := newScope(normalizePermissions(scopePermissions(scopeSubject, rules)))
	if err != nil {
		panic(fmt.Sprintf("auth: built-in access model is invalid: %v", err))
	}
	return scope
}

func (s ScopeSnapshot) CanRead(cluster, namespace, reportType string) bool {
	if s.enforcer == nil {
		return false
	}
	if namespace == "" {
		namespace = ClusterScopedNamespace
	}
	allowed, err := s.enforcer.Enforce(scopeSubject, cluster, namespace, reportType)
	return err == nil && allowed
}

// AllowsAnything is false for a user who has signed in but was granted nothing.
func (s ScopeSnapshot) AllowsAnything() bool { return s.allows }

func (s ScopeSnapshot) IsUnrestricted() bool { return s.unrestricted }

func ValidateScopeRules(rules []ScopeRule) error {
	for i, rule := range rules {
		if rule.Cluster != strings.TrimSpace(rule.Cluster) {
			return fmt.Errorf("scope rule %d cluster %q contains surrounding whitespace", i, rule.Cluster)
		}
		if strings.TrimSpace(rule.Cluster) == "" {
			return fmt.Errorf("scope rule %d has an empty cluster", i)
		}
		if strings.Contains(rule.Cluster, "*") && rule.Cluster != "*" {
			return fmt.Errorf("scope rule %d has an invalid partial cluster wildcard %q", i, rule.Cluster)
		}
		if len(rule.Namespaces) == 0 {
			return fmt.Errorf("scope rule %d has no namespaces", i)
		}
		for _, namespace := range rule.Namespaces {
			if namespace != strings.TrimSpace(namespace) {
				return fmt.Errorf("scope rule %d namespace %q contains surrounding whitespace", i, namespace)
			}
			if strings.TrimSpace(namespace) == "" {
				return fmt.Errorf("scope rule %d has an empty namespace", i)
			}
			if strings.Contains(namespace, "*") && namespace != "*" {
				return fmt.Errorf("scope rule %d has an invalid partial namespace wildcard %q", i, namespace)
			}
		}
	}
	return nil
}
