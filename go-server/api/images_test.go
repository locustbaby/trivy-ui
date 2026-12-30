package api

import (
	"maps"
	"testing"
)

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
	critical, unknown := map[string]int{}, map[string]int{}
	for image, scans := range images.images() {
		counts := countSeverities(scans[0].report)
		critical[image], unknown[image] = counts.Critical, counts.Unknown
	}
	if want := map[string]int{"sha256:a": 3, "team/web:2": 1}; !maps.Equal(critical, want) {
		t.Errorf("critical = %v, want %v", critical, want)
	}
	if want := map[string]int{"sha256:a": 0, "team/web:2": 2}; !maps.Equal(unknown, want) {
		t.Errorf("unknown = %v, want %v", unknown, want)
	}
}
