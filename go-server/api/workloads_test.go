package api

import (
	"fmt"
	"testing"
)

func TestTopWorkloads(t *testing.T) {
	scores := map[string]*WorkloadSummary{}
	for i := 0; i < 20; i++ {
		name := fmt.Sprintf("w%02d", i)
		scores[name] = &WorkloadSummary{Name: name, Critical: i / 10}
	}
	top := topWorkloads(scores)
	if len(top) != maxTopWorkloads {
		t.Fatalf("got %d workloads", len(top))
	}
	for i, workload := range top {
		if want := fmt.Sprintf("w%02d", i+10); workload.Name != want {
			t.Errorf("place %d = %s, want %s", i, workload.Name, want)
		}
	}
}

func TestNewWorkloadSummary_NamesTheResource(t *testing.T) {
	for _, labels := range []interface{}{
		map[string]interface{}{"trivy-operator.resource.name": "web", "trivy-operator.container.name": "app"},
		map[string]string{"trivy-operator.resource.name": "web", "trivy-operator.container.name": "app"},
	} {
		got := newWorkloadSummary(Report{Name: "deployment-web-app", Data: map[string]interface{}{
			"metadata": map[string]interface{}{"labels": labels},
		}})
		if got.Resource != "web" || got.Container != "app" {
			t.Errorf("summary = %+v", got)
		}
	}
	if got := newWorkloadSummary(Report{Name: "a"}); got.Resource != "" {
		t.Errorf("summary = %+v", got)
	}
}
