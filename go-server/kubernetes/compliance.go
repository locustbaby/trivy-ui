package kubernetes

import "strings"

// complianceReport gives a ClusterComplianceReport, whose results are in status,
// the shape of the other reports. The counts are failed controls by severity.
func complianceReport(obj map[string]interface{}) (map[string]interface{}, bool) {
	if obj["kind"] != "ClusterComplianceReport" {
		return nil, false
	}
	status, _ := obj["status"].(map[string]interface{})
	title, controls := complianceControls(status)
	if title == "" {
		spec, _ := obj["spec"].(map[string]interface{})
		compliance, _ := spec["compliance"].(map[string]interface{})
		title, _ = compliance["title"].(string)
	}
	failed := map[string]int64{}
	var assessed, failures int64
	for _, control := range controls {
		if !control.assessed {
			continue
		}
		assessed++
		if control.failed {
			failures++
			failed[strings.ToUpper(control.severity)]++
		}
	}
	summary := map[string]interface{}{"title": title, "controlCount": assessed}
	// Without results, zero failures would look like a pass.
	if assessed > 0 {
		summary["criticalCount"] = failed["CRITICAL"]
		summary["highCount"] = failed["HIGH"]
		summary["mediumCount"] = failed["MEDIUM"]
		summary["lowCount"] = failed["LOW"]
		summary["failCount"] = failures
	}
	report := map[string]interface{}{"summary": summary}
	if updated, ok := status["updateTimestamp"]; ok {
		report["updateTimestamp"] = updated
	}
	return report, true
}

type complianceControl struct {
	severity string
	assessed bool
	failed   bool
}

// complianceControls reads both report formats of the operator: "summary" and "all".
func complianceControls(status map[string]interface{}) (string, []complianceControl) {
	if summary, ok := status["summaryReport"].(map[string]interface{}); ok {
		title, _ := summary["title"].(string)
		return title, mapControls(summary["controlCheck"], func(item map[string]interface{}) (assessed, failed bool) {
			// Controls that need a manual check carry no totalFail.
			total, assessed := item["totalFail"]
			return assessed, assessed && toInt64(total) > 0
		})
	}
	detail, _ := status["detailReport"].(map[string]interface{})
	title, _ := detail["title"].(string)
	return title, mapControls(detail["results"], func(item map[string]interface{}) (assessed, failed bool) {
		checks, _ := item["checks"].([]interface{})
		for _, entry := range checks {
			if check, ok := entry.(map[string]interface{}); ok && check["success"] == false {
				return true, true
			}
		}
		manual, _ := item["status"].(string)
		return manual == "", false
	})
}

func mapControls(list interface{}, result func(map[string]interface{}) (assessed, failed bool)) []complianceControl {
	entries, _ := list.([]interface{})
	controls := make([]complianceControl, 0, len(entries))
	for _, entry := range entries {
		item, ok := entry.(map[string]interface{})
		if !ok {
			continue
		}
		severity, _ := item["severity"].(string)
		assessed, failed := result(item)
		controls = append(controls, complianceControl{severity: severity, assessed: assessed, failed: failed})
	}
	return controls
}

func toInt64(value interface{}) int64 {
	switch number := value.(type) {
	case int64:
		return number
	case float64:
		return int64(number)
	}
	return 0
}
