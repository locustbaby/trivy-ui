package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCountSeverities_UnknownIsAFinding(t *testing.T) {
	report := Report{Data: map[string]interface{}{"report": map[string]interface{}{
		"summary": map[string]interface{}{"criticalCount": float64(0), "unknownCount": float64(3)},
	}}}
	if got := countSeverities(report); got != (SeverityTotals{Unknown: 3}) {
		t.Errorf("counts = %+v", got)
	}
	if !hasVulnerabilitiesInReport(report) {
		t.Error("a report with only unknown findings looks clean")
	}
}

func TestReportMatchesSearch_ByResource(t *testing.T) {
	report := Report{Name: "clusterrole-1", Data: map[string]interface{}{"metadata": map[string]interface{}{
		"labels":      map[string]interface{}{"trivy-operator.container.name": "sidecar"},
		"annotations": map[string]interface{}{"trivy-operator.resource.name": "system:Node"},
	}}}
	for search, want := range map[string]bool{"system:node": true, "sidecar": true, "other": false} {
		if got := reportMatchesSearch(report, search); got != want {
			t.Errorf("search %q = %v, want %v", search, got, want)
		}
	}
}

func TestDebugEndpointsAndPolicy(t *testing.T) {
	get := func(path string) *httptest.ResponseRecorder {
		router := NewRouter(nil, t.TempDir(), &stubCacheService{}, nil, nil, nil, nil)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		return response
	}
	for _, path := range []string{"/swagger/index.html", "/api/cache/stats"} {
		if code := get(path).Code; code != http.StatusNotFound {
			t.Errorf("%s = %d by default, want 404", path, code)
		}
	}
	if policy := get("/healthz").Header().Get("Content-Security-Policy"); !strings.Contains(policy, "script-src 'self';") {
		t.Errorf("policy = %q", policy)
	}
	t.Setenv("ENABLE_SWAGGER", "true")
	response := get("/swagger/index.html")
	if response.Code != http.StatusOK || response.Header().Get("Content-Security-Policy") != "" {
		t.Errorf("enabled Swagger UI = %d with policy %q", response.Code, response.Header().Get("Content-Security-Policy"))
	}
}
