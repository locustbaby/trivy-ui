package api

import (
	"cmp"
	"net/http"
	"slices"
	"strings"
	"unique"

	"trivy-ui/auth"
	"trivy-ui/kubernetes"
)

// Vulnerability is one advisory with everything it affects.
type Vulnerability struct {
	ID         string   `json:"id"`
	Severity   string   `json:"severity"`
	Title      string   `json:"title,omitempty"`
	Link       string   `json:"link,omitempty"`
	Fixable    bool     `json:"fixable"`
	Packages   []string `json:"packages"`
	Containers int      `json:"containers"`
	Images     int      `json:"images"`
}

type VulnerabilityList struct {
	PaginatedResponse
	// Vulnerabilities by severity, before the severity filter.
	Severities SeverityTotals `json:"severities"`
}

// VulnerabilityTotals counts every vulnerability once, however many containers have it.
type VulnerabilityTotals struct {
	SeverityTotals
	Fixable SeverityTotals `json:"fixable"`
}

func totalVulnerabilities(reports []Report) VulnerabilityTotals {
	var totals VulnerabilityTotals
	for _, vulnerability := range (vulnerabilityQuery{}).vulnerabilities(reports) {
		totals.count(vulnerability.Severity)
		if vulnerability.Fixable {
			totals.Fixable.count(vulnerability.Severity)
		}
	}
	return totals
}

type VulnerabilityDetails struct {
	Vulnerability
	Affected []AffectedPackage `json:"affected"`
}

// AffectedPackage is a package with the vulnerability in one container.
type AffectedPackage struct {
	Report       ReportRef `json:"report"`
	ResourceKind string    `json:"resource_kind,omitempty"`
	ResourceName string    `json:"resource_name,omitempty"`
	Container    string    `json:"container,omitempty"`
	Image        string    `json:"image,omitempty"`
	// The image without its registry.
	ImageName string `json:"image_name,omitempty"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
}

type vulnerabilityQuery struct {
	access     auth.AccessSnapshot
	filter     overviewFilter
	search     string
	severities []string
	fixable    bool
}

func readVulnerabilityQuery(r *http.Request) vulnerabilityQuery {
	values := r.URL.Query()
	query := vulnerabilityQuery{
		access:  requestAuth(r).Access,
		filter:  overviewFilter{cluster: values.Get("cluster"), namespace: values.Get("namespace")},
		search:  strings.ToLower(strings.TrimSpace(values.Get("search"))),
		fixable: values.Get("fixable") == "true",
	}
	for _, severity := range strings.Split(values.Get("severity"), ",") {
		if severity = strings.ToLower(strings.TrimSpace(severity)); severity != "" {
			query.severities = append(query.severities, severity)
		}
	}
	return query
}

func listsVulnerabilities(report Report) bool {
	return strings.Contains(strings.ToLower(report.Type), "vulnerabilityreports")
}

// vulnerabilityReports returns the reports in the place of the query that the caller may read.
func (h *Handler) vulnerabilityReports(query vulnerabilityQuery) []Report {
	matches := query.filter.matcher()
	return slices.DeleteFunc(h.reportSummaries(), func(report Report) bool {
		return !listsVulnerabilities(report) || !matches(report) ||
			!query.access.CanRead(report.Cluster, report.Namespace, report.Type)
	})
}

type vulnerabilityEntry struct {
	Vulnerability
	packages map[string]bool
	images   map[string]bool
	report   ReportRef
}

// collect visits every finding that matches the search. The search finds a vulnerability by its own
// text, or all of those in the container, image or namespace it names.
func (q vulnerabilityQuery) collect(reports []Report, visit func(report Report, image string, finding kubernetes.Finding)) {
	matching := map[unique.Handle[kubernetes.Finding]]bool{}
	for _, report := range reports {
		image, _ := imageOf(report)
		everything := scanMatches(report, image, q.search)
		seen := make(map[unique.Handle[kubernetes.Finding]]bool, len(report.Findings))
		for _, handle := range report.Findings {
			finding := handle.Value()
			// A package can be found in several files of one container.
			if seen[handle] {
				continue
			}
			seen[handle] = true
			if !everything {
				matches, known := matching[handle]
				if !known {
					matches = containsFold(finding.ID, q.search) || containsFold(finding.Title, q.search) || containsFold(finding.Package, q.search)
					matching[handle] = matches
				}
				if !matches {
					continue
				}
			}
			visit(report, image, finding)
		}
	}
}

func (q vulnerabilityQuery) vulnerabilities(reports []Report) []Vulnerability {
	entries := map[string]*vulnerabilityEntry{}
	q.collect(reports, func(report Report, image string, finding kubernetes.Finding) {
		entry := entries[finding.ID]
		if entry == nil {
			entry = &vulnerabilityEntry{packages: map[string]bool{}, images: map[string]bool{}}
			entry.ID, entry.Severity = finding.ID, finding.Severity
			entries[finding.ID] = entry
		}
		// Distributions rate the same vulnerability differently; the worst counts.
		if rankSeverity(finding.Severity) < rankSeverity(entry.Severity) {
			entry.Severity = finding.Severity
		}
		if entry.Title == "" {
			entry.Title = finding.Title
		}
		if entry.Link == "" {
			entry.Link = finding.Link
		}
		entry.Fixable = entry.Fixable || finding.Fixed != ""
		entry.packages[finding.Package] = true
		entry.images[image] = true
		if entry.report != report.Ref {
			entry.report = report.Ref
			entry.Containers++
		}
	})
	vulnerabilities := make([]Vulnerability, 0, len(entries))
	for _, entry := range entries {
		for name := range entry.packages {
			entry.Packages = append(entry.Packages, name)
		}
		slices.Sort(entry.Packages)
		entry.Images = len(entry.images)
		vulnerabilities = append(vulnerabilities, entry.Vulnerability)
	}
	slices.SortFunc(vulnerabilities, func(a, b Vulnerability) int {
		fixed := 0
		if a.Fixable != b.Fixable {
			fixed = 1
			if a.Fixable {
				fixed = -1
			}
		}
		return cmp.Or(
			cmp.Compare(rankSeverity(a.Severity), rankSeverity(b.Severity)), fixed,
			cmp.Compare(b.Containers, a.Containers), cmp.Compare(a.ID, b.ID),
		)
	})
	return vulnerabilities
}

func (q vulnerabilityQuery) wantsSeverity(severity string) bool {
	return len(q.severities) == 0 || slices.Contains(q.severities, severity)
}

// GetVulnerabilities godoc
// @Summary List vulnerabilities
// @Description Every vulnerability once, with the number of containers and images it affects
// @Tags vulnerabilities
// @Produce json
// @Param cluster query string false "Cluster name"
// @Param namespace query string false "Namespaces, separated by commas"
// @Param search query string false "Part of the ID, title, package, image, resource, container or namespace"
// @Param severity query string false "Severities, separated by commas"
// @Param fixable query bool false "Only what a newer package version fixes"
// @Param page query int false "Page, from 1"
// @Param pageSize query int false "Vulnerabilities per page, at most 200"
// @Param format query string false "csv for all matches as a file, with a row for every affected package"
// @Success 200 {object} Response
// @Router /api/v1/vulnerabilities [get]
func (h *Handler) GetVulnerabilities(w http.ResponseWriter, r *http.Request) {
	query := readVulnerabilityQuery(r)
	reports := h.vulnerabilityReports(query)
	// Filters choose vulnerabilities and never change what is said about one.
	all := slices.DeleteFunc(query.vulnerabilities(reports), func(vulnerability Vulnerability) bool {
		return query.fixable && !vulnerability.Fixable
	})
	var severities SeverityTotals
	for _, vulnerability := range all {
		severities.count(vulnerability.Severity)
	}
	wanted := slices.DeleteFunc(all, func(vulnerability Vulnerability) bool { return !query.wantsSeverity(vulnerability.Severity) })

	if !wantsCSV(r) {
		page := pageOf(h, r, wanted)
		writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: VulnerabilityList{PaginatedResponse: page, Severities: severities}})
		return
	}
	listed := make(map[string]bool, len(wanted))
	for _, vulnerability := range wanted {
		listed[vulnerability.ID] = true
	}
	writeCSV(w, "vulnerabilities", vulnerabilityColumns, func(yield func([]string) bool) {
		more := true
		query.collect(sortedReports(reports), func(report Report, image string, finding kubernetes.Finding) {
			if !listed[finding.ID] || !more || (query.fixable && finding.Fixed == "") {
				return
			}
			affected := affectedPackage(report, image, finding)
			more = yield([]string{
				finding.ID, finding.Severity, finding.Title, report.Cluster, report.Namespace,
				affected.ResourceKind, affected.ResourceName, affected.Container, affected.Image,
				affected.Package, affected.Installed, affected.Fixed,
			})
		})
	})
}

var vulnerabilityColumns = []string{
	"id", "severity", "title", "cluster", "namespace", "resource_kind", "resource_name", "container", "image",
	"package", "installed", "fixed",
}

// GetVulnerability godoc
// @Summary Get a vulnerability
// @Description The containers and packages that a vulnerability affects
// @Tags vulnerabilities
// @Produce json
// @Param id path string true "ID, such as CVE-2024-1234"
// @Param cluster query string false "Cluster name"
// @Param namespace query string false "Namespaces, separated by commas"
// @Success 200 {object} Response
// @Failure 404 {object} Response
// @Router /api/v1/vulnerabilities/{id} [get]
func (h *Handler) GetVulnerability(w http.ResponseWriter, r *http.Request) {
	query := readVulnerabilityQuery(r)
	query.search = ""
	id := r.PathValue("id")
	reports := sortedReports(h.vulnerabilityReports(query))
	var only []Report
	for _, report := range reports {
		report.Findings = slices.DeleteFunc(slices.Clone(report.Findings), func(handle unique.Handle[kubernetes.Finding]) bool {
			return !strings.EqualFold(handle.Value().ID, id)
		})
		if len(report.Findings) > 0 {
			only = append(only, report)
		}
	}
	found := query.vulnerabilities(only)
	if len(found) == 0 {
		writeError(w, r, http.StatusNotFound, ErrReportNotFound, "no readable report has this vulnerability")
		return
	}
	details := VulnerabilityDetails{Vulnerability: found[0]}
	query.collect(only, func(report Report, image string, finding kubernetes.Finding) {
		details.Affected = append(details.Affected, affectedPackage(report, image, finding))
	})
	writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: details})
}

func affectedPackage(report Report, image string, finding kubernetes.Finding) AffectedPackage {
	return AffectedPackage{
		Report:       report.Ref,
		ResourceKind: resourceField(report, resourceKindKey),
		ResourceName: resourceField(report, resourceNameKey),
		Container:    resourceField(report, containerNameKey),
		Image:        image,
		ImageName:    imageName(report),
		Package:      finding.Package, Installed: finding.Installed, Fixed: finding.Fixed,
	}
}

func reportOrder(report Report) string {
	return strings.Join([]string{report.Cluster, report.Namespace, report.Type, report.Name}, "\x00")
}

func sortedReports(reports []Report) []Report {
	slices.SortFunc(reports, func(a, b Report) int { return cmp.Compare(reportOrder(a), reportOrder(b)) })
	return reports
}

func scanMatches(report Report, image, search string) bool {
	return search == "" || containsFold(image, search) || containsFold(report.Namespace, search) ||
		containsFold(resourceField(report, resourceNameKey), search) || containsFold(resourceField(report, containerNameKey), search)
}

// containsFold expects a search in lower case.
func containsFold(text, search string) bool {
	return strings.Contains(strings.ToLower(text), search)
}
