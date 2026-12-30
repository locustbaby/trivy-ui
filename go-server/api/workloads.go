package api

import "sort"

const maxTopWorkloads = 10

func newWorkloadSummary(report Report) *WorkloadSummary {
	data, _ := report.Data.(map[string]interface{})
	metadata, _ := data["metadata"].(map[string]interface{})
	return &WorkloadSummary{
		Cluster:   report.Cluster,
		Namespace: report.Namespace,
		Name:      report.Name,
		Resource:  label(metadata["labels"], "trivy-operator.resource.name"),
		Container: label(metadata["labels"], "trivy-operator.container.name"),
		Type:      report.Type,
	}
}

func label(labels interface{}, key string) string {
	switch values := labels.(type) {
	case map[string]interface{}:
		value, _ := values[key].(string)
		return value
	case map[string]string:
		return values[key]
	}
	return ""
}

func topWorkloads(scores map[string]*WorkloadSummary) []WorkloadSummary {
	keys := make([]string, 0, len(scores))
	for key := range scores {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := scores[keys[i]], scores[keys[j]]
		if a.Critical != b.Critical {
			return a.Critical > b.Critical
		}
		if a.High != b.High {
			return a.High > b.High
		}
		return keys[i] < keys[j]
	})
	if len(keys) > maxTopWorkloads {
		keys = keys[:maxTopWorkloads]
	}
	top := make([]WorkloadSummary, 0, len(keys))
	for _, key := range keys {
		top = append(top, *scores[key])
	}
	return top
}
