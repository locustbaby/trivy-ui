package kubernetes

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func complianceObject(status map[string]interface{}) map[string]interface{} {
	return map[string]interface{}{
		"apiVersion": "aquasecurity.github.io/v1alpha1",
		"kind":       "ClusterComplianceReport",
		"metadata":   map[string]interface{}{"name": "k8s-nsa-1.0"},
		"spec":       map[string]interface{}{"compliance": map[string]interface{}{"controls": []interface{}{"large"}}},
		"status":     status,
	}
}

func summaryOf(t *testing.T, obj map[string]interface{}) map[string]interface{} {
	t.Helper()
	stripped, err := stripLargeFields(&unstructured.Unstructured{Object: obj})
	if err != nil {
		t.Fatal(err)
	}
	kept := stripped.(*unstructured.Unstructured).DeepCopy().Object
	if _, ok := kept["status"]; ok {
		t.Error("status should be stripped")
	}
	if _, ok := kept["spec"]; ok {
		t.Error("spec should be stripped")
	}
	report := newManager().extractSummaryData(kept)["report"].(map[string]interface{})
	if report["updateTimestamp"] != "2026-01-01T00:00:00Z" {
		t.Errorf("updateTimestamp = %v", report["updateTimestamp"])
	}
	return report["summary"].(map[string]interface{})
}

func expectSummary(t *testing.T, summary map[string]interface{}) {
	t.Helper()
	want := map[string]interface{}{
		"title": "NSA", "criticalCount": int64(1), "highCount": int64(0), "mediumCount": int64(1), "lowCount": int64(0),
		"failCount": int64(2), "controlCount": int64(3),
	}
	for key, value := range want {
		if summary[key] != value {
			t.Errorf("%s = %v, want %v", key, summary[key], value)
		}
	}
}

func TestComplianceSummaryFormat(t *testing.T) {
	expectSummary(t, summaryOf(t, complianceObject(map[string]interface{}{
		"updateTimestamp": "2026-01-01T00:00:00Z",
		"summaryReport": map[string]interface{}{
			"title": "NSA",
			"controlCheck": []interface{}{
				map[string]interface{}{"id": "1", "severity": "CRITICAL", "totalFail": int64(40)},
				map[string]interface{}{"id": "2", "severity": "MEDIUM", "totalFail": float64(1)},
				map[string]interface{}{"id": "3", "severity": "HIGH", "totalFail": int64(0)},
				map[string]interface{}{"id": "4", "severity": "HIGH"},
			},
		},
	})))
}

func TestComplianceDetailFormat(t *testing.T) {
	failed := []interface{}{map[string]interface{}{"success": false}}
	passed := []interface{}{map[string]interface{}{"success": true}}
	expectSummary(t, summaryOf(t, complianceObject(map[string]interface{}{
		"updateTimestamp": "2026-01-01T00:00:00Z",
		"detailReport": map[string]interface{}{
			"title": "NSA",
			"results": []interface{}{
				map[string]interface{}{"severity": "CRITICAL", "checks": failed},
				map[string]interface{}{"severity": "MEDIUM", "checks": failed},
				map[string]interface{}{"severity": "HIGH", "checks": passed},
				map[string]interface{}{"severity": "HIGH", "checks": passed, "status": "FAIL"},
			},
		},
	})))
}

func TestComplianceWithoutResults(t *testing.T) {
	report, ok := complianceReport(complianceObject(nil))
	if !ok || report["summary"].(map[string]interface{})["controlCount"] != int64(0) {
		t.Fatalf("report = %v, ok = %v", report, ok)
	}
	if _, ok := complianceReport(map[string]interface{}{"kind": "SbomReport"}); ok {
		t.Fatal("only compliance reports are converted")
	}
}

func TestComplianceWithoutResultsHasNoCounts(t *testing.T) {
	obj := complianceObject(nil)
	obj["spec"] = map[string]interface{}{"compliance": map[string]interface{}{"title": "NSA"}}
	report, ok := complianceReport(obj)
	if !ok {
		t.Fatal("not recognised")
	}
	summary := report["summary"].(map[string]interface{})
	if summary["title"] != "NSA" || summary["controlCount"] != int64(0) {
		t.Errorf("summary = %v", summary)
	}
	if _, ok := summary["criticalCount"]; ok {
		t.Error("zero failures without results look like a pass")
	}
}
