package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"unique"

	"trivy-ui/auth"
	"trivy-ui/kubernetes"
)

func vulnerabilityHandler() *Handler {
	finding := func(id, severity, name, fixed string) unique.Handle[kubernetes.Finding] {
		return unique.Make(kubernetes.Finding{ID: id, Severity: severity, Title: "about " + name, Package: name, Installed: "1", Fixed: fixed})
	}
	openssl := finding("CVE-2024-1", "high", "openssl", "2")
	report := func(namespace, kind, name, image string, findings ...unique.Handle[kubernetes.Finding]) Report {
		ref := ReportRef{Cluster: "prod", Namespace: namespace, Type: kind, Name: name}
		return Report{Cluster: "prod", Namespace: namespace, Type: kind, Name: name, Ref: ref, Findings: findings, Data: map[string]interface{}{
			"metadata": map[string]interface{}{"labels": map[string]interface{}{resourceNameKey: name + "-app"}},
			"report": map[string]interface{}{
				"artifact": map[string]interface{}{"repository": image, "tag": "1"},
				"summary":  map[string]interface{}{"highCount": len(findings)},
			},
		}}
	}
	items := map[string]interface{}{}
	for _, r := range []Report{
		report("team-a", "vulnerabilityreports", "web", "shop/web", openssl, openssl, finding("CVE-2024-2", "low", "=zlib", "")),
		report("team-a", "vulnerabilityreports", "worker", "shop/web", openssl),
		report("team-b", "vulnerabilityreports", "search", "find/search", finding("CVE-2024-1", "critical", "libssl3", "3")),
		report("team-a", "exposedsecretreports", "web", "shop/web", finding("secret", "critical", "key", "")),
	} {
		items[reportKey(r.Cluster, r.Namespace, r.Type, r.Name)] = r
	}
	cache := &reportItemsCache{items: items}
	return NewHandler(nil, cache, nil, NewQueryService(cache), nil, nil, nil)
}

func getAs(t *testing.T, rules []auth.ScopeRule, path string, serve http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, path, nil)
	if id, found := strings.CutPrefix(request.URL.Path, "/api/v1/vulnerabilities/"); found {
		request.SetPathValue("id", id)
	}
	access := auth.NewAccessSnapshot(auth.NewScopeSnapshot(rules), auth.UnrestrictedScope())
	recorder := httptest.NewRecorder()
	serve(recorder, request.WithContext(context.WithValue(request.Context(), authContextKey{}, RequestAuth{Access: access})))
	return recorder
}

func decodeData(t *testing.T, recorder *httptest.ResponseRecorder, into any) {
	t.Helper()
	response := struct{ Data any }{Data: into}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil || recorder.Code != http.StatusOK {
		t.Fatalf("status %d, %v: %s", recorder.Code, err, recorder.Body)
	}
}

var (
	everywhere = []auth.ScopeRule{{Cluster: "*", Namespaces: []string{"*"}}}
	onlyTeamA  = []auth.ScopeRule{{Cluster: "prod", Namespaces: []string{"team-a"}}}
)

func TestGetVulnerabilities(t *testing.T) {
	first := Vulnerability{ID: "CVE-2024-1", Severity: "critical", Fixable: true, Packages: []string{"libssl3", "openssl"}, Containers: 3, Images: 2}
	inTeamA := Vulnerability{ID: "CVE-2024-1", Severity: "high", Title: "about openssl", Fixable: true, Packages: []string{"openssl"}, Containers: 2, Images: 1}
	second := Vulnerability{ID: "CVE-2024-2", Severity: "low", Title: "about =zlib", Packages: []string{"=zlib"}, Containers: 1, Images: 1}
	for name, tc := range map[string]struct {
		rules []auth.ScopeRule
		query string
		want  []Vulnerability
	}{
		"each once, with the worst severity": {everywhere, "", []Vulnerability{first, second}},
		"only what the caller may read":      {onlyTeamA, "", []Vulnerability{inTeamA, second}},
		"namespace":                          {everywhere, "?namespace=team-a", []Vulnerability{inTeamA, second}},
		"severity":                           {onlyTeamA, "?severity=LOW", []Vulnerability{second}},
		"fixable":                            {onlyTeamA, "?fixable=true", []Vulnerability{inTeamA}},
		"package":                            {onlyTeamA, "?search=ZLIB", []Vulnerability{second}},
		"resource":                           {onlyTeamA, "?search=web-app", []Vulnerability{{ID: "CVE-2024-1", Severity: "high", Title: "about openssl", Fixable: true, Packages: []string{"openssl"}, Containers: 1, Images: 1}, second}},
		"nothing":                            {onlyTeamA, "?search=libssl3", []Vulnerability{}},
		"page":                               {everywhere, "?page=2&pageSize=1", []Vulnerability{second}},
		"page after the end":                 {everywhere, "?page=9", []Vulnerability{}},
	} {
		t.Run(name, func(t *testing.T) {
			var got struct{ Data []Vulnerability }
			decodeData(t, getAs(t, tc.rules, "/api/v1/vulnerabilities"+tc.query, vulnerabilityHandler().GetVulnerabilities), &got)
			for i := range got.Data {
				if len(got.Data[i].Packages) > 1 {
					got.Data[i].Title = "" // that of any of the packages
				}
			}
			if !reflect.DeepEqual(got.Data, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got.Data, tc.want)
			}
		})
	}
}

func TestGetVulnerability(t *testing.T) {
	var got VulnerabilityDetails
	decodeData(t, getAs(t, onlyTeamA, "/api/v1/vulnerabilities/cve-2024-1", vulnerabilityHandler().GetVulnerability), &got)
	if len(got.Affected) != 2 || got.Affected[0].ResourceName != "web-app" || got.Affected[1].ResourceName != "worker-app" {
		t.Errorf("affected = %+v", got.Affected)
	}
	if recorder := getAs(t, onlyTeamA, "/api/v1/vulnerabilities/CVE-0", vulnerabilityHandler().GetVulnerability); recorder.Code != http.StatusNotFound {
		t.Errorf("unknown vulnerability: status %d", recorder.Code)
	}
}

func TestGetVulnerabilities_FiltersKeepTheCounts(t *testing.T) {
	finding := func(severity, fixed string) unique.Handle[kubernetes.Finding] {
		return unique.Make(kubernetes.Finding{ID: "CVE-2024-1", Severity: severity, Package: "ssh", Installed: "1", Fixed: fixed})
	}
	items := map[string]interface{}{}
	for name, handle := range map[string]unique.Handle[kubernetes.Finding]{"a": finding("critical", ""), "b": finding("low", "2")} {
		ref := ReportRef{Cluster: "prod", Namespace: "team-a", Type: "vulnerabilityreports", Name: name}
		items[reportKey(ref.Cluster, ref.Namespace, ref.Type, name)] = Report{
			Cluster: ref.Cluster, Namespace: ref.Namespace, Type: ref.Type, Name: name, Ref: ref, Findings: kubernetes.Findings{handle},
		}
	}
	cache := &reportItemsCache{items: items}
	h := NewHandler(nil, cache, nil, NewQueryService(cache), nil, nil, nil)
	for _, query := range []string{"", "?fixable=true"} {
		var got struct{ Data []Vulnerability }
		decodeData(t, getAs(t, everywhere, "/api/v1/vulnerabilities"+query, h.GetVulnerabilities), &got)
		if len(got.Data) != 1 || got.Data[0].Severity != "critical" || got.Data[0].Containers != 2 {
			t.Errorf("%q: %+v", query, got.Data)
		}
	}
	rows, err := csv.NewReader(getAs(t, everywhere, "/api/v1/vulnerabilities?fixable=true&format=csv", h.GetVulnerabilities).Body).ReadAll()
	if err != nil || len(rows) != 2 || rows[1][11] != "2" {
		t.Errorf("rows = %v, %v; want only the package that can be fixed", rows, err)
	}
	totals := h.getOverviewForScope(overviewFilter{}, auth.NewAccessSnapshot(auth.UnrestrictedScope(), auth.UnrestrictedScope())).Vulnerabilities
	if want := (VulnerabilityTotals{SeverityTotals: SeverityTotals{Critical: 1}, Fixable: SeverityTotals{Critical: 1}}); totals != want {
		t.Errorf("overview = %+v, want %+v", totals, want)
	}
}

func TestGetVulnerabilities_CSV(t *testing.T) {
	recorder := getAs(t, everywhere, "/api/v1/vulnerabilities?format=csv&pageSize=1", vulnerabilityHandler().GetVulnerabilities)
	rows, err := csv.NewReader(recorder.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("%d rows, want a header and one for each affected package: %v", len(rows), rows)
	}
	for _, row := range rows[1:] {
		if row[0] == "CVE-2024-2" && row[9] != "'=zlib" {
			t.Errorf("package %q could run as a formula", row[9])
		}
	}
}

func TestGetImages(t *testing.T) {
	var got struct{ Data []ImageSummary }
	decodeData(t, getAs(t, onlyTeamA, "/api/v1/images", vulnerabilityHandler().GetImages), &got)
	if len(got.Data) != 1 {
		t.Fatalf("images = %+v", got.Data)
	}
	image := got.Data[0]
	if image.Image != "shop/web:1" || image.Name != "shop/web:1" || strings.Join(image.Clusters, " ") != "prod" || image.Containers != 2 || image.Fixable.High == 0 || strings.Join(image.UsedBy, " ") != "team-a/web-app team-a/worker-app" {
		t.Errorf("image = %+v", image)
	}
	decodeData(t, getAs(t, everywhere, "/api/v1/images?search=search-app", vulnerabilityHandler().GetImages), &got)
	if len(got.Data) != 1 || got.Data[0].Image != "find/search:1" {
		t.Errorf("search by resource = %+v", got.Data)
	}
}

func TestReports_LeaveOutFindings(t *testing.T) {
	report := Report{Findings: kubernetes.Findings{unique.Make(kubernetes.Finding{ID: "CVE-2024-1"})}}
	if data, err := json.Marshal(report); err != nil || strings.Contains(string(data), "CVE-2024-1") {
		t.Errorf("report = %s, %v", data, err)
	}
}
