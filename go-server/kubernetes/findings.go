package kubernetes

import (
	"strings"
	"unique"
)

// Finding is the part of a vulnerability that the lists across reports need.
type Finding struct {
	ID       string
	Severity string
	Title    string
	Package  string
	// The kind of package, such as npm or deb: different packages share a name.
	PackageType string
	Installed   string
	Fixed       string
	Link        string
}

// Findings are handles, because containers of one image repeat the same entries: each is held once in memory.
type Findings []unique.Handle[Finding]

const findingsKey = "findings"

func readFindings(report map[string]interface{}) (Findings, bool) {
	vulnerabilities, ok := report["vulnerabilities"].([]interface{})
	if !ok {
		return nil, false
	}
	findings := make(Findings, 0, len(vulnerabilities))
	for _, item := range vulnerabilities {
		vulnerability, _ := item.(map[string]interface{})
		text := func(key string) string {
			value, _ := vulnerability[key].(string)
			return strings.TrimSpace(value)
		}
		id := text("vulnerabilityID")
		if id == "" {
			continue
		}
		severity := strings.ToLower(text("severity"))
		switch severity {
		case "critical", "high", "medium", "low":
		default:
			severity = "unknown"
		}
		findings = append(findings, unique.Make(Finding{
			ID: id, Severity: severity, Title: text("title"),
			Package: text("resource"), PackageType: packageType(text("packagePURL")), Installed: text("installedVersion"), Fixed: text("fixedVersion"), Link: text("primaryLink"),
		}))
	}
	return findings, true
}

// packageType reads "npm" from pkg:npm/tar@6.2.1, the form that https://github.com/package-url/purl-spec defines.
func packageType(purl string) string {
	name, isPURL := strings.CutPrefix(purl, "pkg:")
	kind, _, found := strings.Cut(name, "/")
	if !isPURL || !found {
		return ""
	}
	return kind
}
