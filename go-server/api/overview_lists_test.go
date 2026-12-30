package api

import (
	"slices"
	"testing"
)

func TestSortClusters(t *testing.T) {
	clusters := []Cluster{{Name: "staging"}, {Name: "production"}, {Name: "dev"}}
	sortClusters(clusters)
	if !slices.IsSortedFunc(clusters, func(a, b Cluster) int {
		if a.Name < b.Name {
			return -1
		}
		return 1
	}) {
		t.Errorf("clusters = %v", clusters)
	}
}

func TestIsRated(t *testing.T) {
	report := func(summary map[string]interface{}) Report {
		return Report{Data: map[string]interface{}{"report": map[string]interface{}{"summary": summary}}}
	}
	if !isRated(report(map[string]interface{}{"criticalCount": 0})) {
		t.Error("a clean report is rated")
	}
	if isRated(report(map[string]interface{}{"componentsCount": 12})) || isRated(Report{}) {
		t.Error("a report without severities is not rated")
	}
}
