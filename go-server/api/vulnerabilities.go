package api

import (
	"cmp"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unique"

	"trivy-ui/auth"
	"trivy-ui/kubernetes"
)

// The same findings are listed by vulnerability, by package and by image. Every list counts a vulnerability once,
// however many containers have it, and can be limited to one entry of another list.

type Vulnerability struct {
	ID       string   `json:"id"`
	Severity string   `json:"severity"`
	Title    string   `json:"title,omitempty"`
	Link     string   `json:"link,omitempty"`
	Fixable  bool     `json:"fixable"`
	Packages []string `json:"packages"`
	affected
}

type VulnerablePackage struct {
	Name string `json:"name"`
	// The kind of package, such as npm or deb: different packages share a name.
	Type string `json:"type,omitempty"`
	VulnerabilityTotals
	affected
}

type VulnerableImage struct {
	Image string `json:"image"`
	// The image without its registry.
	Name string `json:"name,omitempty"`
	VulnerabilityTotals
	affected
	Clusters  []string `json:"clusters"`
	UsedBy    []string `json:"used_by"`
	ScannedAt string   `json:"scanned_at,omitempty"`
	// The newest report of the image.
	Report ReportRef `json:"report"`
}

type affected struct {
	Images     int `json:"images"`
	Containers int `json:"containers"`
	// Versions are named once the list is limited to a vulnerability, a package or an image.
	Installed []string `json:"installed,omitempty"`
	Fixed     []string `json:"fixed,omitempty"`
}

// VulnerabilityTotals counts every vulnerability once, however many containers have it.
type VulnerabilityTotals struct {
	SeverityTotals
	Fixable SeverityTotals `json:"fixable"`
}

type VulnerabilityList struct {
	PaginatedResponse
	// Vulnerabilities by severity, before the severity filter.
	Severities SeverityTotals `json:"severities"`
}

type vulnerabilityQuery struct {
	access     auth.AccessSnapshot
	filter     overviewFilter
	search     string
	severities []string
	fixable    bool

	vulnerability, packageName, packageType, image string
}

func readVulnerabilityQuery(r *http.Request) vulnerabilityQuery {
	values := r.URL.Query()
	query := vulnerabilityQuery{
		access:        requestAuth(r).Access,
		filter:        overviewFilter{cluster: values.Get("cluster"), namespace: values.Get("namespace")},
		search:        strings.ToLower(strings.TrimSpace(values.Get("search"))),
		fixable:       values.Get("fixable") == "true",
		vulnerability: values.Get("vulnerability"), packageName: values.Get("package"), packageType: values.Get("packageType"),
		image: values.Get("image"),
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

// collect visits every finding that matches the search. The search finds a vulnerability by its own text, or all of
// those in the container, image or namespace it names.
func (q vulnerabilityQuery) collect(reports []Report, visit func(report Report, image string, finding kubernetes.Finding)) {
	selected, mentioned := map[unique.Handle[kubernetes.Finding]]bool{}, map[unique.Handle[kubernetes.Finding]]bool{}
	remember := func(known map[unique.Handle[kubernetes.Finding]]bool, handle unique.Handle[kubernetes.Finding], check func(kubernetes.Finding) bool) bool {
		answer, ok := known[handle]
		if !ok {
			answer = check(handle.Value())
			known[handle] = answer
		}
		return answer
	}
	mentions := func(finding kubernetes.Finding) bool {
		return containsFold(finding.ID, q.search) || containsFold(finding.Title, q.search) || containsFold(finding.Package, q.search)
	}
	for _, report := range reports {
		image := imageOf(report)
		if q.image != "" && image != q.image {
			continue
		}
		everything := scanMatches(report, image, q.search)
		seen := make(map[unique.Handle[kubernetes.Finding]]bool, len(report.Findings))
		for _, handle := range report.Findings {
			// A package can be found in several files of one container.
			if seen[handle] {
				continue
			}
			seen[handle] = true
			if remember(selected, handle, q.selects) && (everything || remember(mentioned, handle, mentions)) {
				visit(report, image, handle.Value())
			}
		}
	}
}

func (q vulnerabilityQuery) selects(finding kubernetes.Finding) bool {
	return (q.vulnerability == "" || strings.EqualFold(finding.ID, q.vulnerability)) &&
		(q.packageName == "" || finding.Package == q.packageName) &&
		(q.packageType == "" || finding.PackageType == q.packageType)
}

type rating struct {
	severity string
	fixable  bool
}

// findingGroup gathers what one vulnerability, package or image has in all reports.
type findingGroup struct {
	finding                                              kubernetes.Finding
	image                                                string
	ratings                                              map[string]rating
	packages, images, clusters, usedBy, installed, fixed map[string]bool
	containers                                           int
	last                                                 ReportRef
	newest                                               Report
	scanned                                              time.Time
}

func (q vulnerabilityQuery) group(reports []Report, keyOf func(image string, finding kubernetes.Finding) string) []*findingGroup {
	groups := map[string]*findingGroup{}
	q.collect(reports, func(report Report, image string, finding kubernetes.Finding) {
		key := keyOf(image, finding)
		if key == "" {
			return
		}
		group := groups[key]
		if group == nil {
			group = &findingGroup{
				finding: finding, image: image, ratings: map[string]rating{},
				packages: map[string]bool{}, images: map[string]bool{}, clusters: map[string]bool{}, usedBy: map[string]bool{},
				installed: map[string]bool{}, fixed: map[string]bool{},
			}
			groups[key] = group
		}
		group.add(report, image, finding)
	})
	return slices.DeleteFunc(slices.Collect(maps.Values(groups)), func(group *findingGroup) bool { return !q.wants(group) })
}

func (g *findingGroup) add(report Report, image string, finding kubernetes.Finding) {
	rated, known := g.ratings[finding.ID]
	// Distributions rate the same vulnerability differently; the worst counts.
	if !known || rankSeverity(finding.Severity) < rankSeverity(rated.severity) {
		rated.severity = finding.Severity
	}
	rated.fixable = rated.fixable || finding.Fixed != ""
	// Reports come in no fixed order, so the choice between two texts must not depend on it.
	g.finding.Title, g.finding.Link = firstText(g.finding.Title, finding.Title), firstText(g.finding.Link, finding.Link)
	g.ratings[finding.ID] = rated
	g.packages[finding.Package] = true
	g.installed[finding.Installed] = true
	g.fixed[finding.Fixed] = true
	if g.last == report.Ref {
		return
	}
	g.last = report.Ref
	g.containers++
	g.images[image] = true
	g.clusters[report.Cluster] = true
	if name := resourceField(report, resourceNameKey); name != "" {
		g.usedBy[strings.TrimPrefix(report.Namespace+"/"+name, "/")] = true
	}
	if scanned := scannedAt(report); g.containers == 1 ||
		cmp.Or(scanned.Compare(g.scanned), cmp.Compare(reportOrder(g.newest), reportOrder(report))) > 0 {
		g.newest, g.scanned = report, scanned
	}
}

// wants keeps a group with a vulnerability that passes the filters. They never change what is said about a group.
func (q vulnerabilityQuery) wants(group *findingGroup) bool {
	for _, rated := range group.ratings {
		if (len(q.severities) == 0 || slices.Contains(q.severities, rated.severity)) && (!q.fixable || rated.fixable) {
			return true
		}
	}
	return false
}

func (g *findingGroup) totals() VulnerabilityTotals {
	var totals VulnerabilityTotals
	for _, rated := range g.ratings {
		totals.count(rated.severity)
		if rated.fixable {
			totals.Fixable.count(rated.severity)
		}
	}
	return totals
}

func (q vulnerabilityQuery) affected(group *findingGroup) affected {
	result := affected{Images: len(names(group.images)), Containers: group.containers}
	if q.vulnerability != "" || q.packageName != "" || q.image != "" {
		result.Installed, result.Fixed = names(group.installed), names(group.fixed)
	}
	return result
}

func (q vulnerabilityQuery) vulnerabilities(reports []Report) []Vulnerability {
	var list []Vulnerability
	for _, group := range q.group(reports, func(_ string, finding kubernetes.Finding) string { return finding.ID }) {
		rated := group.ratings[group.finding.ID]
		list = append(list, Vulnerability{
			ID: group.finding.ID, Severity: rated.severity, Fixable: rated.fixable, Title: group.finding.Title, Link: group.finding.Link,
			Packages: names(group.packages), affected: q.affected(group),
		})
	}
	slices.SortFunc(list, func(a, b Vulnerability) int {
		return cmp.Or(
			cmp.Compare(rankSeverity(a.Severity), rankSeverity(b.Severity)), trueFirst(a.Fixable, b.Fixable),
			cmp.Compare(b.Images, a.Images), cmp.Compare(b.Containers, a.Containers), cmp.Compare(a.ID, b.ID),
		)
	})
	return list
}

func (q vulnerabilityQuery) packages(reports []Report) []VulnerablePackage {
	var list []VulnerablePackage
	for _, group := range q.group(reports, func(_ string, finding kubernetes.Finding) string {
		if finding.Package == "" {
			return ""
		}
		return finding.PackageType + "\x00" + finding.Package
	}) {
		list = append(list, VulnerablePackage{
			Name: group.finding.Package, Type: group.finding.PackageType, VulnerabilityTotals: group.totals(), affected: q.affected(group),
		})
	}
	slices.SortFunc(list, func(a, b VulnerablePackage) int {
		return cmp.Or(
			worstFirst(a.SeverityTotals, b.SeverityTotals), cmp.Compare(b.Images, a.Images),
			cmp.Compare(a.Name, b.Name), cmp.Compare(a.Type, b.Type),
		)
	})
	return list
}

func (q vulnerabilityQuery) images(reports []Report) []VulnerableImage {
	var list []VulnerableImage
	for _, group := range q.group(reports, func(image string, _ kubernetes.Finding) string { return image }) {
		scanned, _ := reportBody(group.newest)["updateTimestamp"].(string)
		list = append(list, VulnerableImage{
			Image: group.image, Name: imageName(group.newest), VulnerabilityTotals: group.totals(), affected: q.affected(group),
			Clusters: names(group.clusters), UsedBy: names(group.usedBy), ScannedAt: scanned, Report: group.newest.Ref,
		})
	}
	slices.SortFunc(list, func(a, b VulnerableImage) int {
		return cmp.Or(worstFirst(a.SeverityTotals, b.SeverityTotals), cmp.Compare(a.Image, b.Image))
	})
	return list
}

func names(set map[string]bool) []string {
	list := make([]string, 0, len(set))
	for name := range set {
		if name != "" {
			list = append(list, name)
		}
	}
	slices.Sort(list)
	return list
}

func firstText(a, b string) string {
	if a == "" || (b != "" && b < a) {
		return b
	}
	return a
}

func trueFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}

func worstFirst(a, b SeverityTotals) int {
	return cmp.Or(
		cmp.Compare(b.Critical, a.Critical), cmp.Compare(b.High, a.High), cmp.Compare(b.Medium, a.Medium),
		cmp.Compare(b.Low, a.Low), cmp.Compare(b.Unknown, a.Unknown),
	)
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

// GetVulnerabilities godoc
// @Summary List vulnerabilities
// @Description Every vulnerability once, with the packages that have it and the number of images it affects
// @Tags vulnerabilities
// @Produce json
// @Param cluster query string false "Cluster name"
// @Param namespace query string false "Namespaces, separated by commas"
// @Param search query string false "Part of the ID, title, package, image, resource, container or namespace"
// @Param severity query string false "Severities, separated by commas"
// @Param fixable query bool false "Only what a newer package version fixes"
// @Param package query string false "Name of a package"
// @Param packageType query string false "Kind of package, such as npm or deb"
// @Param image query string false "Image, as the list of images names it"
// @Param page query int false "Page, from 1"
// @Param pageSize query int false "Entries per page, at most 200"
// @Param format query string false "csv for all matches as a file, with a row for every affected package of a container"
// @Success 200 {object} Response
// @Router /api/v1/vulnerabilities [get]
func (h *Handler) GetVulnerabilities(w http.ResponseWriter, r *http.Request) {
	query := readVulnerabilityQuery(r)
	reports := h.vulnerabilityReports(query)
	list := query.vulnerabilities(reports)
	if !wantsCSV(r) {
		writeVulnerable(h, w, r, query, reports, list)
		return
	}
	listed := make(map[string]bool, len(list))
	for _, vulnerability := range list {
		listed[vulnerability.ID] = true
	}
	slices.SortFunc(reports, func(a, b Report) int { return cmp.Compare(reportOrder(a), reportOrder(b)) })
	writeCSV(w, "vulnerabilities", vulnerabilityColumns, func(yield func([]string) bool) {
		more := true
		query.collect(reports, func(report Report, image string, finding kubernetes.Finding) {
			if !listed[finding.ID] || !more || (query.fixable && finding.Fixed == "") {
				return
			}
			more = yield([]string{
				finding.ID, finding.Severity, finding.Title, finding.Package, finding.PackageType, finding.Installed, finding.Fixed,
				image, report.Cluster, report.Namespace, resourceField(report, resourceKindKey), resourceField(report, resourceNameKey),
				resourceField(report, containerNameKey),
			})
		})
	})
}

var vulnerabilityColumns = []string{
	"id", "severity", "title", "package", "package_type", "installed", "fixed",
	"image", "cluster", "namespace", "resource_kind", "resource_name", "container",
}

// GetPackages godoc
// @Summary List vulnerable packages
// @Description Every package with vulnerabilities once, with how many it has and the number of images it is in
// @Tags vulnerabilities
// @Produce json
// @Param cluster query string false "Cluster name"
// @Param namespace query string false "Namespaces, separated by commas"
// @Param search query string false "Part of the ID, title, package, image, resource, container or namespace"
// @Param severity query string false "Severities, separated by commas"
// @Param fixable query bool false "Only what a newer package version fixes"
// @Param vulnerability query string false "ID of a vulnerability"
// @Param image query string false "Image, as the list of images names it"
// @Param page query int false "Page, from 1"
// @Param pageSize query int false "Entries per page, at most 200"
// @Param format query string false "csv for all matches as a file"
// @Success 200 {object} Response
// @Router /api/v1/packages [get]
func (h *Handler) GetPackages(w http.ResponseWriter, r *http.Request) {
	query := readVulnerabilityQuery(r)
	reports := h.vulnerabilityReports(query)
	list := query.packages(reports)
	if !wantsCSV(r) {
		writeVulnerable(h, w, r, query, reports, list)
		return
	}
	writeCSV(w, "packages", slices.Concat([]string{"package", "package_type"}, totalColumns, []string{"images", "containers"}), func(yield func([]string) bool) {
		for _, item := range list {
			if !yield(slices.Concat([]string{item.Name, item.Type}, item.row(), []string{strconv.Itoa(item.Images), strconv.Itoa(item.Containers)})) {
				return
			}
		}
	})
}

// GetImages godoc
// @Summary List vulnerable images
// @Description Every image with vulnerabilities once, with how many it has and the resources that run it
// @Tags vulnerabilities
// @Produce json
// @Param cluster query string false "Cluster name"
// @Param namespace query string false "Namespaces, separated by commas"
// @Param search query string false "Part of the ID, title, package, image, resource, container or namespace"
// @Param severity query string false "Severities, separated by commas"
// @Param fixable query bool false "Only what a newer package version fixes"
// @Param vulnerability query string false "ID of a vulnerability"
// @Param package query string false "Name of a package"
// @Param packageType query string false "Kind of package, such as npm or deb"
// @Param page query int false "Page, from 1"
// @Param pageSize query int false "Entries per page, at most 200"
// @Param format query string false "csv for all matches as a file"
// @Success 200 {object} Response
// @Router /api/v1/images [get]
func (h *Handler) GetImages(w http.ResponseWriter, r *http.Request) {
	query := readVulnerabilityQuery(r)
	reports := h.vulnerabilityReports(query)
	list := query.images(reports)
	if !wantsCSV(r) {
		writeVulnerable(h, w, r, query, reports, list)
		return
	}
	writeCSV(w, "images", slices.Concat([]string{"image"}, totalColumns, []string{"containers", "clusters", "used_by", "scanned_at"}), func(yield func([]string) bool) {
		for _, item := range list {
			if !yield(slices.Concat([]string{item.Image}, item.row(), []string{
				strconv.Itoa(item.Containers), strings.Join(item.Clusters, " "), strings.Join(item.UsedBy, " "), item.ScannedAt,
			})) {
				return
			}
		}
	})
}

func writeVulnerable[T any](h *Handler, w http.ResponseWriter, r *http.Request, query vulnerabilityQuery, reports []Report, list []T) {
	query.severities = nil
	var severities SeverityTotals
	for _, vulnerability := range query.vulnerabilities(reports) {
		severities.count(vulnerability.Severity)
	}
	if list == nil {
		list = []T{}
	}
	writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: VulnerabilityList{PaginatedResponse: pageOf(h, r, list), Severities: severities}})
}

var totalColumns = []string{
	"critical", "high", "medium", "low", "unknown",
	"fixable_critical", "fixable_high", "fixable_medium", "fixable_low", "fixable_unknown",
}

func (t VulnerabilityTotals) row() []string {
	var row []string
	for _, counts := range []SeverityTotals{t.SeverityTotals, t.Fixable} {
		for _, count := range []int{counts.Critical, counts.High, counts.Medium, counts.Low, counts.Unknown} {
			row = append(row, strconv.Itoa(count))
		}
	}
	return row
}

func reportOrder(report Report) string {
	return strings.Join([]string{report.Cluster, report.Namespace, report.Type, report.Name}, "\x00")
}

func scanMatches(report Report, image, search string) bool {
	return search == "" || containsFold(image, search) || containsFold(report.Namespace, search) ||
		containsFold(resourceField(report, resourceNameKey), search) || containsFold(resourceField(report, containerNameKey), search)
}

// containsFold expects a search in lower case.
func containsFold(text, search string) bool {
	return strings.Contains(strings.ToLower(text), search)
}
