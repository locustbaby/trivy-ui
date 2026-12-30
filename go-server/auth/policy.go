package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"

	"trivy-ui/utils"

	"github.com/casbin/casbin/v3"
	"github.com/casbin/casbin/v3/model"
)

const policyModel = `
[request_definition]
r = sub, cluster, namespace, reporttype

[policy_definition]
p = sub, cluster, namespace, reporttype, eft

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow)) && !some(where (p.eft == deny))

[matchers]
m = g(r.sub, p.sub) && (p.cluster == "*" || p.cluster == r.cluster) && (p.namespace == r.namespace || (p.namespace == "*" && r.namespace != "_")) && (p.reporttype == "*" || p.reporttype == r.reporttype)
`

// Subjects carry their kind so that a name chosen in the identity provider can
// never be read as another kind, for example a group called "role:admin".
const (
	userSubjectPrefix  = "user:"
	groupSubjectPrefix = "group:"
	roleSubjectPrefix  = "role:"
	tokenSubjectPrefix = "token:"
	everyoneSubject    = "*"
)

const (
	effectAllow = "allow"
	effectDeny  = "deny"
)

type permission struct {
	Subject    string `json:"-"`
	Cluster    string `json:"cluster"`
	Namespace  string `json:"namespace"`
	ReportType string `json:"reportType"`
	Effect     string `json:"effect"`
}

type roleGrant struct {
	Subject string
	Role    string
}

type policyRules struct {
	permissions []permission
	grants      []roleGrant
}

// Policy resolves the permissions of a principal from the configured rules.
type Policy struct {
	mu       sync.Mutex
	enforcer *casbin.Enforcer
	subjects map[string]struct{}
	scopes   map[string]ScopeSnapshot
}

func loadPolicyFile(path string) (policyRules, error) {
	data, err := utils.ReadFile(path)
	if err != nil {
		return policyRules{}, fmt.Errorf("read auth policy %q: %w", path, err)
	}
	rules, err := parsePolicy(bytes.NewReader(data))
	if err != nil {
		return policyRules{}, fmt.Errorf("parse auth policy %q: %w", path, err)
	}
	return rules, nil
}

func parsePolicy(source io.Reader) (policyRules, error) {
	reader := csv.NewReader(source)
	reader.Comment = '#'
	reader.TrimLeadingSpace = true
	reader.FieldsPerRecord = -1

	var rules policyRules
	for {
		fields, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return policyRules{}, err
		}
		line, _ := reader.FieldPos(0)
		for i := range fields {
			fields[i] = strings.TrimSpace(fields[i])
		}
		switch fields[0] {
		case "p":
			if len(fields) != 6 {
				return policyRules{}, fmt.Errorf("line %d: want \"p, subject, cluster, namespace, report type, allow|deny\"", line)
			}
			rule := permission{Subject: fields[1], Cluster: fields[2], Namespace: fields[3], ReportType: fields[4], Effect: fields[5]}
			if err := rule.validate(); err != nil {
				return policyRules{}, fmt.Errorf("line %d: %w", line, err)
			}
			rules.permissions = append(rules.permissions, rule)
		case "g":
			if len(fields) != 3 {
				return policyRules{}, fmt.Errorf("line %d: want \"g, subject, role\"", line)
			}
			grant := roleGrant{Subject: fields[1], Role: fields[2]}
			if err := validateSubject(grant.Subject); err != nil {
				return policyRules{}, fmt.Errorf("line %d: %w", line, err)
			}
			if !strings.HasPrefix(grant.Role, roleSubjectPrefix) || grant.Role == roleSubjectPrefix {
				return policyRules{}, fmt.Errorf("line %d: %q is not a role; roles are written as \"role:<name>\"", line, grant.Role)
			}
			rules.grants = append(rules.grants, grant)
		default:
			return policyRules{}, fmt.Errorf("line %d: unknown rule kind %q (supported: p, g)", line, fields[0])
		}
	}
	return rules, rules.validateRoles()
}

func (r policyRules) validateRoles() error {
	defined := make(map[string]struct{})
	for _, rule := range r.permissions {
		defined[rule.Subject] = struct{}{}
	}
	for _, grant := range r.grants {
		defined[grant.Subject] = struct{}{}
	}
	for _, grant := range r.grants {
		if _, ok := defined[grant.Role]; !ok {
			return fmt.Errorf("%q is granted to %q but has no rules", grant.Role, grant.Subject)
		}
	}
	return nil
}

func (p permission) validate() error {
	if err := validateSubject(p.Subject); err != nil {
		return err
	}
	if err := ValidateScopeRules([]ScopeRule{{Cluster: p.Cluster, Namespaces: []string{p.Namespace}}}); err != nil {
		return err
	}
	// A misspelled type in a deny rule would silently deny nothing.
	if p.ReportType != "*" && (strings.Contains(p.ReportType, "*") || p.ReportType != strings.ToLower(p.ReportType) || !strings.HasSuffix(p.ReportType, "reports")) {
		return fmt.Errorf("invalid report type %q; use \"*\" or a resource name such as \"vulnerabilityreports\"", p.ReportType)
	}
	if p.Effect != effectAllow && p.Effect != effectDeny {
		return fmt.Errorf("invalid effect %q (supported: allow, deny)", p.Effect)
	}
	return nil
}

func validateSubject(subject string) error {
	if subject == everyoneSubject {
		return nil
	}
	for _, prefix := range []string{userSubjectPrefix, groupSubjectPrefix, roleSubjectPrefix, tokenSubjectPrefix} {
		name, ok := strings.CutPrefix(subject, prefix)
		if !ok || name == "" {
			continue
		}
		if prefix == userSubjectPrefix && strings.Contains(name, "@") && name != strings.ToLower(name) {
			return fmt.Errorf("subject %q must be lowercase, because email addresses are compared in lowercase", subject)
		}
		return nil
	}
	return fmt.Errorf("invalid subject %q; use \"user:<name>\", \"group:<name>\", \"role:<name>\", \"token:<name>\" or \"*\" for every signed-in user and token", subject)
}

func scopePermissions(subject string, rules []ScopeRule) []permission {
	var permissions []permission
	for _, rule := range rules {
		for _, namespace := range rule.Namespaces {
			permissions = append(permissions, permission{Subject: subject, Cluster: rule.Cluster, Namespace: namespace, ReportType: "*", Effect: effectAllow})
		}
	}
	return permissions
}

func newEnforcer(permissions []permission, grants []roleGrant) (*casbin.Enforcer, error) {
	definition, err := model.NewModelFromString(policyModel)
	if err != nil {
		return nil, err
	}
	enforcer, err := casbin.NewEnforcer(definition)
	if err != nil {
		return nil, err
	}
	for _, rule := range permissions {
		if _, err := enforcer.AddPolicy(rule.Subject, rule.Cluster, rule.Namespace, rule.ReportType, rule.Effect); err != nil {
			return nil, err
		}
	}
	for _, grant := range grants {
		if _, err := enforcer.AddGroupingPolicy(grant.Subject, grant.Role); err != nil {
			return nil, err
		}
	}
	return enforcer, nil
}

func newPolicy(rules policyRules) (*Policy, error) {
	enforcer, err := newEnforcer(rules.permissions, rules.grants)
	if err != nil {
		return nil, fmt.Errorf("build auth policy: %w", err)
	}
	subjects := make(map[string]struct{})
	for _, rule := range rules.permissions {
		subjects[rule.Subject] = struct{}{}
	}
	for _, grant := range rules.grants {
		subjects[grant.Subject] = struct{}{}
	}
	return &Policy{enforcer: enforcer, subjects: subjects, scopes: make(map[string]ScopeSnapshot)}, nil
}

// KnownGroups returns the groups that the policy mentions, in their given order.
func (p *Policy) KnownGroups(groups []string) []string {
	var known []string
	for _, group := range groups {
		if _, ok := p.subjects[groupSubjectPrefix+group]; ok {
			known = append(known, group)
		}
	}
	return known
}

// ScopesFor merges the rules of the user, their groups and all inherited roles
// before they are evaluated, so that a deny from any of them wins.
func (p *Policy) ScopesFor(principal Principal) (ScopeSnapshot, error) {
	subject := userSubjectPrefix + principal.Username
	if principal.isToken {
		subject = principal.Subject
	}
	subjects := []string{everyoneSubject, subject}
	for _, group := range principal.Groups {
		subjects = append(subjects, groupSubjectPrefix+group)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	var permissions []permission
	for _, subject := range subjects {
		if _, ok := p.subjects[subject]; !ok {
			continue
		}
		rules, err := p.enforcer.GetImplicitPermissionsForUser(subject)
		if err != nil {
			return ScopeSnapshot{}, fmt.Errorf("resolve permissions of %q: %w", subject, err)
		}
		for _, rule := range rules {
			permissions = append(permissions, permission{Cluster: rule[1], Namespace: rule[2], ReportType: rule[3], Effect: rule[4]})
		}
	}
	permissions, fingerprint := normalizePermissions(permissions)
	if scope, ok := p.scopes[fingerprint]; ok {
		return scope, nil
	}
	scope, err := newScope(permissions, fingerprint)
	if err != nil {
		return ScopeSnapshot{}, err
	}
	p.scopes[fingerprint] = scope
	return scope, nil
}

const scopeSubject = "principal"

func normalizePermissions(permissions []permission) ([]permission, string) {
	seen := make(map[permission]struct{}, len(permissions))
	normalized := make([]permission, 0, len(permissions))
	for _, rule := range permissions {
		rule.Subject = scopeSubject
		if _, ok := seen[rule]; !ok {
			seen[rule] = struct{}{}
			normalized = append(normalized, rule)
		}
	}
	sort.Slice(normalized, func(i, j int) bool {
		a, b := normalized[i], normalized[j]
		if a.Cluster != b.Cluster {
			return a.Cluster < b.Cluster
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		if a.ReportType != b.ReportType {
			return a.ReportType < b.ReportType
		}
		return a.Effect < b.Effect
	})
	data, _ := json.Marshal(normalized)
	digest := sha256.Sum256(data)
	return normalized, hex.EncodeToString(digest[:])
}

func newScope(permissions []permission, fingerprint string) (ScopeSnapshot, error) {
	enforcer, err := newEnforcer(permissions, nil)
	if err != nil {
		return ScopeSnapshot{}, fmt.Errorf("build access scope: %w", err)
	}
	scope := ScopeSnapshot{Fingerprint: fingerprint, Permissions: permissions, enforcer: enforcer}
	namespaces := map[string]struct{}{}
	reportTypes := map[string]struct{}{}
	allNamespaced, allClusterScoped, denies := false, false, false
	for _, rule := range permissions {
		if rule.Effect == effectDeny {
			denies = true
		} else {
			scope.allows = true
			if rule.Namespace != "*" {
				namespaces[rule.Namespace] = struct{}{}
			}
			if rule.Cluster == "*" && rule.ReportType == "*" {
				allNamespaced = allNamespaced || rule.Namespace == "*"
				allClusterScoped = allClusterScoped || rule.Namespace == ClusterScopedNamespace
			}
		}
		if rule.ReportType != "*" {
			reportTypes[rule.ReportType] = struct{}{}
		}
	}
	scope.unrestricted = allNamespaced && allClusterScoped && !denies
	scope.namespaces = sortedKeys(namespaces)
	scope.reportTypes = sortedKeys(reportTypes)
	return scope, nil
}

func sortedKeys(values map[string]struct{}) []string {
	keys := make([]string, 0, len(values))
	for value := range values {
		keys = append(keys, value)
	}
	sort.Strings(keys)
	return keys
}
