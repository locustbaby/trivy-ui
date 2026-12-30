package api

import "sort"

const maxTopWorkloads = 10

func newWorkloadSummary(report Report) *WorkloadSummary {
	return &WorkloadSummary{
		Cluster:   report.Cluster,
		Namespace: report.Namespace,
		Name:      report.Name,
		Kind:      resourceField(report, resourceKindKey),
		Resource:  resourceField(report, resourceNameKey),
		Container: resourceField(report, containerNameKey),
		Type:      report.Type,
	}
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
