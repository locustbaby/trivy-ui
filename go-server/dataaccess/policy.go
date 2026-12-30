package dataaccess

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"trivy-ui/auth"
)

// Policy describes the cluster sources that were successfully initialized.
// User-level visibility is evaluated separately from this source scope.
type Policy struct {
	mu    sync.RWMutex
	scope auth.ScopeSnapshot
}

func NewFromEnv() (*Policy, error) {
	if mode := strings.ToLower(strings.TrimSpace(os.Getenv("DATA_ACCESS_MODE"))); mode != "" && mode != "cluster" {
		return nil, fmt.Errorf("DATA_ACCESS_MODE=%q is no longer supported; collection is always cluster-wide", mode)
	}
	if strings.TrimSpace(os.Getenv("DATA_ACCESS_CLUSTERS")) != "" {
		return nil, fmt.Errorf("DATA_ACCESS_CLUSTERS is no longer supported; use authentication scopes to restrict user access")
	}
	return &Policy{scope: auth.NewScopeSnapshot(nil)}, nil
}

func (p *Policy) Scope() auth.ScopeSnapshot {
	if p == nil {
		return auth.UnrestrictedScope()
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.scope
}

func (p *Policy) Fingerprint() string {
	if p == nil {
		return "cluster"
	}
	return p.Scope().Fingerprint
}

func (p *Policy) SetInitializedClusters(clusters []string) {
	if p == nil {
		return
	}
	rules := make([]auth.ScopeRule, 0, len(clusters))
	for _, cluster := range clusters {
		if strings.TrimSpace(cluster) != "" {
			rules = append(rules, auth.ScopeRule{Cluster: cluster, Namespaces: []string{"*", auth.ClusterScopedNamespace}})
		}
	}
	scope := auth.NewScopeSnapshot(rules)
	p.mu.Lock()
	p.scope = scope
	p.mu.Unlock()
}
