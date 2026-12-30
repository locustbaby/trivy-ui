package api

import "testing"

func TestImageCounter_CountsAnImageOnce(t *testing.T) {
	report := func(kind, digest, tag, scanned string, critical, unknown int) Report {
		return Report{Type: kind, Data: map[string]interface{}{"report": map[string]interface{}{
			"updateTimestamp": scanned,
			"summary":         map[string]interface{}{"criticalCount": critical, "unknownCount": unknown},
			"artifact":        map[string]interface{}{"repository": "team/web", "tag": tag, "digest": digest},
		}}}
	}
	images := imageCounter{}
	images.add(report("vulnerabilityreports", "sha256:a", "1", "2026-01-01T00:00:00Z", 5, 0))
	images.add(report("vulnerabilityreports", "sha256:a", "1", "2026-01-02T00:00:00Z", 3, 0))
	images.add(report("vulnerabilityreports", "", "2", "2026-01-01T00:00:00Z", 1, 2))
	images.add(report("vulnerabilityreports", "", "2", "2026-01-01T00:00:00Z", 1, 2))
	images.add(report("vulnerabilityreports", "", "1", "2025-12-31T00:00:00Z", 7, 0))
	images.add(report("exposedsecretreports", "sha256:b", "3", "2026-01-01T00:00:00Z", 9, 0))
	images.add(Report{Type: "vulnerabilityreports"})
	want := ImageTotals{Count: 2, SeverityTotals: SeverityTotals{Critical: 4, Unknown: 2}}
	if got := images.totals(); got != want {
		t.Errorf("totals = %+v, want %+v", got, want)
	}
}
