package api

import "strings"

func (t *SeverityTotals) add(other SeverityTotals) {
	t.Critical += other.Critical
	t.High += other.High
	t.Medium += other.Medium
	t.Low += other.Low
	t.Unknown += other.Unknown
}

func (t *SeverityTotals) count(severity string) {
	switch severity {
	case "critical":
		t.Critical++
	case "high":
		t.High++
	case "medium":
		t.Medium++
	case "low":
		t.Low++
	default:
		t.Unknown++
	}
}

func (t SeverityTotals) any() bool {
	return t != SeverityTotals{}
}

// reportBody is where a report keeps its summary: under "report", or at the top for older cached entries.
func reportBody(report Report) map[string]interface{} {
	data, _ := report.Data.(map[string]interface{})
	if nested, ok := data["report"].(map[string]interface{}); ok {
		return nested
	}
	return data
}

func reportSummary(report Report) map[string]interface{} {
	if summary, ok := reportBody(report)["summary"].(map[string]interface{}); ok {
		return summary
	}
	data, _ := report.Data.(map[string]interface{})
	summary, _ := data["summary"].(map[string]interface{})
	return summary
}

func countSeverities(report Report) SeverityTotals {
	summary := reportSummary(report)
	count := func(key string) int {
		switch value := summary[key].(type) {
		case float64:
			return int(value)
		case int:
			return value
		case int64:
			return int(value)
		}
		return 0
	}
	return SeverityTotals{
		Critical: count("criticalCount"),
		High:     count("highCount"),
		Medium:   count("mediumCount"),
		Low:      count("lowCount"),
		Unknown:  count("unknownCount"),
	}
}

func isRated(report Report) bool {
	_, ok := reportSummary(report)["criticalCount"]
	return ok
}

const (
	resourceKindKey  = "trivy-operator.resource.kind"
	resourceNameKey  = "trivy-operator.resource.name"
	containerNameKey = "trivy-operator.container.name"
)

// resourceField reads what the operator says about the scanned resource. A value that is no valid label, such as the
// name "system:node", is in the annotations.
func resourceField(report Report, key string) string {
	data, _ := report.Data.(map[string]interface{})
	metadata, _ := data["metadata"].(map[string]interface{})
	for _, source := range []string{"labels", "annotations"} {
		switch values := metadata[source].(type) {
		case map[string]interface{}:
			if value, _ := values[key].(string); value != "" {
				return value
			}
		case map[string]string:
			if values[key] != "" {
				return values[key]
			}
		}
	}
	return ""
}

func reportMatchesSearch(report Report, searchLower string) bool {
	artifact, _ := reportBody(report)["artifact"].(map[string]interface{})
	repository, _ := artifact["repository"].(string)
	for _, text := range []string{
		report.Name,
		report.Cluster,
		report.Namespace,
		repository,
		resourceField(report, resourceNameKey),
		resourceField(report, containerNameKey),
	} {
		if strings.Contains(strings.ToLower(text), searchLower) {
			return true
		}
	}
	return false
}
