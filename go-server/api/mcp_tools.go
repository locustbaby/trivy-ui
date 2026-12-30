package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	mcpDefaultReports  = 20
	mcpDefaultFindings = 50
	mcpMaxItems        = 100
	// Clients cut or refuse a longer answer.
	mcpMaxContentBytes = 60_000
)

type mcpCluster struct {
	Name        string   `json:"name"`
	SyncState   string   `json:"sync_state" jsonschema:"FullySynced or Cached means that the data is complete"`
	Namespaces  []string `json:"namespaces"`
	ReportTypes []string `json:"report_types"`
}

type mcpClusters struct {
	Clusters []mcpCluster `json:"clusters"`
}

type mcpReport struct {
	Cluster      string         `json:"cluster"`
	Namespace    string         `json:"namespace,omitempty" jsonschema:"empty for a report about the cluster itself"`
	Type         string         `json:"type"`
	Name         string         `json:"name" jsonschema:"name of the report, for get_report"`
	ResourceKind string         `json:"resource_kind,omitempty"`
	ResourceName string         `json:"resource_name,omitempty" jsonschema:"the scanned resource, as named in the report"`
	Container    string         `json:"container,omitempty"`
	Image        string         `json:"image,omitempty"`
	ScannedAt    string         `json:"scanned_at,omitempty"`
	Findings     SeverityTotals `json:"findings"`
}

type mcpReports struct {
	Total   int         `json:"total"`
	Page    int         `json:"page"`
	HasNext bool        `json:"has_next"`
	Reports []mcpReport `json:"reports"`
}

type mcpReportDetails struct {
	Report  mcpReport        `json:"report"`
	Total   int              `json:"total" jsonschema:"findings that match the filters"`
	HasNext bool             `json:"has_next"`
	Entries []map[string]any `json:"entries,omitempty" jsonschema:"the findings, most severe first"`
	Content map[string]any   `json:"content,omitempty" jsonschema:"the whole report, for a type without findings such as compliance"`
}

type mcpOverviewInput struct {
	Cluster   string `json:"cluster,omitempty" jsonschema:"all clusters when empty"`
	Namespace string `json:"namespace,omitempty" jsonschema:"all namespaces when empty; _ for reports about the cluster itself"`
}

type mcpReportsInput struct {
	Type         string   `json:"type" jsonschema:"report type from list_clusters, such as vulnerabilityreports; several are separated by commas"`
	Cluster      string   `json:"cluster,omitempty" jsonschema:"all clusters when empty"`
	Namespaces   []string `json:"namespaces,omitempty" jsonschema:"all namespaces when empty; _ for reports about the cluster itself"`
	Search       string   `json:"search,omitempty" jsonschema:"part of the name of a report, resource, container or image"`
	WithFindings bool     `json:"with_findings,omitempty" jsonschema:"leave out reports without findings"`
	Sort         string   `json:"sort,omitempty" jsonschema:"severity (default), critical, high, medium, low, unknown, scanned or name"`
	Ascending    bool     `json:"ascending,omitempty"`
	Page         int      `json:"page,omitempty" jsonschema:"starts at 1"`
	PageSize     int      `json:"page_size,omitempty" jsonschema:"20 by default, 100 at most"`
}

type mcpReportInput struct {
	Cluster    string   `json:"cluster"`
	Namespace  string   `json:"namespace,omitempty" jsonschema:"empty or _ for a report about the cluster itself"`
	Type       string   `json:"type"`
	Name       string   `json:"name" jsonschema:"name of the report from list_reports"`
	Severities []string `json:"severities,omitempty" jsonschema:"critical, high, medium, low or unknown; all when empty"`
	Fixable    bool     `json:"fixable,omitempty" jsonschema:"only vulnerabilities that a newer version fixes"`
	Offset     int      `json:"offset,omitempty"`
	Limit      int      `json:"limit,omitempty" jsonschema:"50 by default, 100 at most"`
}

type mcpVulnerabilitiesInput struct {
	Cluster    string   `json:"cluster,omitempty" jsonschema:"all clusters when empty"`
	Namespaces []string `json:"namespaces,omitempty" jsonschema:"all namespaces when empty; _ for reports about the cluster itself"`
	Search     string   `json:"search,omitempty" jsonschema:"part of an ID, title, package, image, resource, container or namespace"`
	Severities []string `json:"severities,omitempty" jsonschema:"critical, high, medium, low or unknown; all when empty"`
	Fixable    bool     `json:"fixable,omitempty" jsonschema:"only what a newer package version fixes"`
	Page       int      `json:"page,omitempty" jsonschema:"starts at 1"`
	PageSize   int      `json:"page_size,omitempty" jsonschema:"20 by default, 100 at most"`
}

type mcpVulnerabilities struct {
	Total           int             `json:"total"`
	Page            int             `json:"page"`
	HasNext         bool            `json:"has_next"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
}

type mcpVulnerabilityInput struct {
	ID         string   `json:"id" jsonschema:"such as CVE-2024-1234"`
	Cluster    string   `json:"cluster,omitempty" jsonschema:"all clusters when empty"`
	Namespaces []string `json:"namespaces,omitempty" jsonschema:"all namespaces when empty; _ for reports about the cluster itself"`
	Offset     int      `json:"offset,omitempty"`
	Limit      int      `json:"limit,omitempty" jsonschema:"50 by default, 100 at most"`
}

type mcpVulnerabilityDetails struct {
	VulnerabilityDetails
	Total   int  `json:"total" jsonschema:"number of affected packages"`
	HasNext bool `json:"has_next"`
}

func (m *mcpServer) addTools(server *mcp.Server) {
	addReadTool(m, server, "list_clusters", "List clusters",
		"Lists the clusters with their namespaces and report types. Call it first to learn the names that the other tools take.", m.listClusters)
	addReadTool(m, server, "get_overview", "Get overview",
		"Counts the findings by severity and report type for all clusters, one cluster or one namespace, and names the workloads, namespaces and clusters with the most critical ones.", m.getOverview)
	addReadTool(m, server, "list_vulnerabilities", "List vulnerabilities",
		"Lists every vulnerability once across reports, with the number of containers and images it affects, the worst first. Use it to find a CVE, or what a package or image is affected by.", m.listVulnerabilities)
	addReadTool(m, server, "get_vulnerability", "Get vulnerability",
		"Names the containers, images and packages that one vulnerability affects, with the version that fixes each.", m.getVulnerability)
	addReadTool(m, server, "list_reports", "List reports",
		"Lists reports with their finding counts, by default the most severe first. A report covers one container or one resource.", m.listReports)
	addReadTool(m, server, "get_report", "Get report",
		"Lists the findings of one report, such as the CVEs of a container with the version that fixes each.", m.getReport)
}

func (m *mcpServer) listClusters(ctx context.Context, _ struct{}) (mcpClusters, error) {
	caller, err := m.caller(ctx)
	if err != nil {
		return mcpClusters{}, err
	}
	var clusters []Cluster
	if err := m.get(ctx, "/api/v1/clusters", nil, &clusters); err != nil {
		return mcpClusters{}, err
	}
	result := mcpClusters{Clusters: []mcpCluster{}}
	for _, cluster := range clusters {
		item := mcpCluster{Name: cluster.Name, SyncState: cluster.SyncState, Namespaces: []string{}, ReportTypes: []string{}}
		for _, namespace := range m.handler.namespacesWithReports(cluster.Name, caller.Access) {
			item.Namespaces = append(item.Namespaces, namespace.Name)
		}
		for _, kind := range m.handler.reportTypesForScope(cluster.Name, caller.Access) {
			item.ReportTypes = append(item.ReportTypes, kind.Name)
		}
		result.Clusters = append(result.Clusters, item)
	}
	return result, nil
}

func (m *mcpServer) getOverview(ctx context.Context, input mcpOverviewInput) (ClusterOverview, error) {
	var overview ClusterOverview
	err := m.get(ctx, "/api/v1/overview", url.Values{"cluster": {input.Cluster}, "namespace": {input.Namespace}}, &overview)
	return overview, err
}

func (m *mcpServer) listVulnerabilities(ctx context.Context, input mcpVulnerabilitiesInput) (mcpVulnerabilities, error) {
	page := max(input.Page, 1)
	query := url.Values{
		"cluster": {input.Cluster}, "namespace": {strings.Join(input.Namespaces, ",")}, "search": {input.Search},
		"severity": {strings.Join(input.Severities, ",")}, "fixable": {strconv.FormatBool(input.Fixable)},
		"page": {strconv.Itoa(page)}, "pageSize": {strconv.Itoa(limitOr(input.PageSize, mcpDefaultReports))},
	}
	var found struct {
		Total   int             `json:"total"`
		HasNext bool            `json:"hasNext"`
		Data    []Vulnerability `json:"data"`
	}
	if err := m.get(ctx, "/api/v1/vulnerabilities", query, &found); err != nil {
		return mcpVulnerabilities{}, err
	}
	return mcpVulnerabilities{Total: found.Total, Page: page, HasNext: found.HasNext, Vulnerabilities: found.Data}, nil
}

func (m *mcpServer) getVulnerability(ctx context.Context, input mcpVulnerabilityInput) (mcpVulnerabilityDetails, error) {
	var details VulnerabilityDetails
	query := url.Values{"cluster": {input.Cluster}, "namespace": {strings.Join(input.Namespaces, ",")}}
	if err := m.get(ctx, "/api/v1/vulnerabilities/"+url.PathEscape(input.ID), query, &details); err != nil {
		return mcpVulnerabilityDetails{}, err
	}
	total := len(details.Affected)
	start := min(max(input.Offset, 0), total)
	end := min(start+limitOr(input.Limit, mcpDefaultFindings), total)
	details.Affected = details.Affected[start:end]
	return mcpVulnerabilityDetails{VulnerabilityDetails: details, Total: total, HasNext: end < total}, nil
}

func (m *mcpServer) listReports(ctx context.Context, input mcpReportsInput) (mcpReports, error) {
	page := max(input.Page, 1)
	query := url.Values{
		"type": {input.Type}, "cluster": {input.Cluster}, "namespace": {strings.Join(input.Namespaces, ",")},
		"search": {input.Search}, "onlyVulnerable": {strconv.FormatBool(input.WithFindings)}, "sort": {input.Sort},
		"page": {strconv.Itoa(page)}, "pageSize": {strconv.Itoa(limitOr(input.PageSize, mcpDefaultReports))},
	}
	if input.Sort == "" {
		query.Set("sort", "severity")
	}
	if input.Ascending {
		query.Set("order", "asc")
	}
	var found struct {
		Total   int      `json:"total"`
		HasNext bool     `json:"hasNext"`
		Data    []Report `json:"data"`
	}
	if err := m.get(ctx, "/api/v1/reports", query, &found); err != nil {
		return mcpReports{}, err
	}
	result := mcpReports{Total: found.Total, Page: page, HasNext: found.HasNext, Reports: []mcpReport{}}
	for _, report := range found.Data {
		result.Reports = append(result.Reports, describeReport(report))
	}
	return result, nil
}

func (m *mcpServer) getReport(ctx context.Context, input mcpReportInput) (mcpReportDetails, error) {
	var report Report
	query := url.Values{"cluster": {input.Cluster}, "namespace": {input.Namespace}, "type": {input.Type}, "name": {input.Name}}
	if err := m.get(ctx, "/api/v1/reports/detail", query, &report); err != nil {
		return mcpReportDetails{}, err
	}
	result := mcpReportDetails{Report: describeReport(report)}
	entries, ok := reportEntries(report)
	if !ok {
		data, _ := report.Data.(map[string]any)
		content := map[string]any{}
		for _, key := range []string{"spec", "status", "report"} {
			if value, ok := data[key]; ok {
				content[key] = value
			}
		}
		if size, err := json.Marshal(content); err != nil || len(size) > mcpMaxContentBytes {
			return mcpReportDetails{}, errors.New("this report is too large for a tool; open it in the dashboard")
		}
		result.Content = content
		return result, nil
	}

	entries = slices.DeleteFunc(entries, func(entry map[string]any) bool {
		wanted := len(input.Severities) == 0 || slices.ContainsFunc(input.Severities, func(severity string) bool {
			return strings.EqualFold(severity, severityOf(entry))
		})
		return !wanted || (input.Fixable && (entry["fixedVersion"] == nil || entry["fixedVersion"] == ""))
	})
	slices.SortStableFunc(entries, func(a, b map[string]any) int { return severityRank(a) - severityRank(b) })
	start := min(max(input.Offset, 0), len(entries))
	end := min(start+limitOr(input.Limit, mcpDefaultFindings), len(entries))
	result.Total, result.HasNext = len(entries), end < len(entries)
	for _, entry := range entries[start:end] {
		result.Entries = append(result.Entries, compactEntry(entry))
	}
	return result, nil
}

func limitOr(value, fallback int) int {
	if value <= 0 {
		return fallback
	}
	return min(value, mcpMaxItems)
}

func describeReport(report Report) mcpReport {
	image, _ := imageOf(report)
	scanned, _ := reportBody(report)["updateTimestamp"].(string)
	return mcpReport{
		Cluster: report.Cluster, Namespace: report.Namespace, Type: report.Type, Name: report.Name,
		ResourceKind: resourceField(report, resourceKindKey),
		ResourceName: resourceField(report, resourceNameKey),
		Container:    resourceField(report, containerNameKey),
		Image:        image,
		ScannedAt:    scanned,
		Findings:     countSeverities(report),
	}
}

// reportEntries returns the failed checks, vulnerabilities or secrets of a report.
func reportEntries(report Report) ([]map[string]any, bool) {
	body := reportBody(report)
	for _, key := range []string{"vulnerabilities", "checks", "secrets"} {
		values, ok := body[key].([]any)
		if !ok {
			continue
		}
		entries := make([]map[string]any, 0, len(values))
		for _, value := range values {
			if entry, ok := value.(map[string]any); ok && entry["success"] != true {
				entries = append(entries, entry)
			}
		}
		return entries, true
	}
	return nil, false
}

var severityOrder = []string{"critical", "high", "medium", "low"}

func severityOf(entry map[string]any) string {
	severity, _ := entry["severity"].(string)
	return severity
}

func severityRank(entry map[string]any) int {
	return rankSeverity(severityOf(entry))
}

func rankSeverity(severity string) int {
	if rank := slices.Index(severityOrder, strings.ToLower(severity)); rank >= 0 {
		return rank
	}
	return len(severityOrder)
}

// compactEntry leaves out what repeats for every finding and what an agent has no use for.
func compactEntry(entry map[string]any) map[string]any {
	compact := make(map[string]any, len(entry))
	for key, value := range entry {
		switch key {
		case "links", "cvss", "packagePURL", "lastModifiedDate", "class", "packageType", "success":
			continue
		}
		switch value := value.(type) {
		case nil:
			continue
		case string:
			if value == "" {
				continue
			}
		case []any:
			if len(value) == 0 {
				continue
			}
		}
		compact[key] = value
	}
	return compact
}
