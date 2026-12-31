package kubernetes

import (
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"trivy-ui/config"
)

func TestStripLargeFields_KeepsFindings(t *testing.T) {
	object := &unstructured.Unstructured{Object: map[string]interface{}{"report": map[string]interface{}{
		"summary": map[string]interface{}{"highCount": int64(1)},
		"vulnerabilities": []interface{}{
			map[string]interface{}{"vulnerabilityID": "CVE-2024-1", "severity": "HIGH", "resource": "openssl", "packagePURL": "pkg:deb/debian/openssl@1", "installedVersion": "1", "fixedVersion": "2", "description": "long"},
			map[string]interface{}{"vulnerabilityID": "CVE-2024-2", "severity": ""},
			map[string]interface{}{"severity": "LOW"},
		},
	}}}
	// The informer can strip an object more than once.
	for range 2 {
		if _, err := stripLargeFields(object); err != nil {
			t.Fatal(err)
		}
	}
	if _, kept := object.Object["report"].(map[string]interface{})["vulnerabilities"]; kept {
		t.Error("the full list is still in memory")
	}
	report := (&ReportInformerManager{clusterName: "prod"}).convertToReport(config.ReportKind{Name: "vulnerabilityreports"}, object)
	if len(report.Findings) != 2 {
		t.Fatalf("%d findings, want 2", len(report.Findings))
	}
	want := Finding{ID: "CVE-2024-1", Severity: "high", Package: "openssl", PackageType: "deb", Installed: "1", Fixed: "2"}
	if got := report.Findings[0].Value(); got != want {
		t.Errorf("finding = %+v, want %+v", got, want)
	}
	if got := report.Findings[1].Value().Severity; got != "unknown" {
		t.Errorf("severity = %q", got)
	}
}
