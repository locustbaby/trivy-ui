package api

import (
	"cmp"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

type scannedImage struct {
	reference string
	report    Report
	scanned   time.Time
}

// imageCounter groups reports by image. Several containers can run one image, and each has a report.
// Some reports of an image lack its digest, so a digest found in one report holds for its reference.
type imageCounter struct {
	scans   []scannedImage
	digests map[string]string
}

func (c *imageCounter) add(report Report) {
	if !listsVulnerabilities(report) {
		return
	}
	reference, digest := imageOf(report)
	if reference == "" {
		return
	}
	if digest != "" {
		if c.digests == nil {
			c.digests = map[string]string{}
		}
		c.digests[reference] = digest
	}
	c.scans = append(c.scans, scannedImage{reference: reference, report: report, scanned: scannedAt(report)})
}

// images returns the scans of each image, the newest first.
func (c *imageCounter) images() map[string][]scannedImage {
	images := map[string][]scannedImage{}
	for _, scan := range c.scans {
		image := scan.reference
		if digest := c.digests[image]; digest != "" {
			image = digest
		}
		images[image] = append(images[image], scan)
	}
	for _, scans := range images {
		slices.SortFunc(scans, func(a, b scannedImage) int {
			return cmp.Or(b.scanned.Compare(a.scanned), cmp.Compare(reportOrder(a.report), reportOrder(b.report)))
		})
	}
	return images
}

func countFixable(report Report) SeverityTotals {
	var totals SeverityTotals
	for _, handle := range report.Findings {
		if finding := handle.Value(); finding.Fixed != "" {
			totals.count(finding.Severity)
		}
	}
	return totals
}

// imageName leaves out the registry, which many images share.
func imageName(report Report) string {
	artifact, _ := reportBody(report)["artifact"].(map[string]interface{})
	repository, _ := artifact["repository"].(string)
	tag, _ := artifact["tag"].(string)
	if repository == "" || tag == "" {
		return repository
	}
	return repository + ":" + tag
}

func imageOf(report Report) (reference, digest string) {
	body := reportBody(report)
	artifact, _ := body["artifact"].(map[string]interface{})
	digest, _ = artifact["digest"].(string)
	repository, _ := artifact["repository"].(string)
	if repository == "" {
		return digest, digest
	}
	registry, _ := body["registry"].(map[string]interface{})
	server, _ := registry["server"].(string)
	tag, _ := artifact["tag"].(string)
	if tag == "" && digest != "" {
		return digest, digest
	}
	return strings.TrimPrefix(server+"/"+repository+":"+tag, "/"), digest
}

// ImageSummary counts the vulnerabilities of an image once, however many containers run it.
type ImageSummary struct {
	Image string `json:"image"`
	// The image without its registry.
	Name   string `json:"name,omitempty"`
	Digest string `json:"digest,omitempty"`
	SeverityTotals
	Fixable    SeverityTotals `json:"fixable"`
	Containers int            `json:"containers"`
	Clusters   []string       `json:"clusters"`
	UsedBy     []string       `json:"used_by"`
	ScannedAt  string         `json:"scanned_at,omitempty"`
	// The newest report of the image.
	Report ReportRef `json:"report"`
}

// GetImages godoc
// @Summary List images
// @Description Every scanned image once, with its vulnerabilities and the resources that run it
// @Tags images
// @Produce json
// @Param cluster query string false "Cluster name"
// @Param namespace query string false "Namespaces, separated by commas"
// @Param search query string false "Part of the image, resource, container or namespace"
// @Param page query int false "Page, from 1"
// @Param pageSize query int false "Images per page, at most 200"
// @Param format query string false "csv for all matches as a file"
// @Success 200 {object} Response
// @Router /api/v1/images [get]
func (h *Handler) GetImages(w http.ResponseWriter, r *http.Request) {
	query := readVulnerabilityQuery(r)
	var counter imageCounter
	for _, report := range h.vulnerabilityReports(query) {
		counter.add(report)
	}
	images := make([]ImageSummary, 0, len(counter.scans))
	for _, scans := range counter.images() {
		if image, ok := summarizeImage(scans, counter.digests, query.search); ok {
			images = append(images, image)
		}
	}
	slices.SortFunc(images, func(a, b ImageSummary) int {
		return cmp.Or(
			cmp.Compare(b.Critical, a.Critical), cmp.Compare(b.High, a.High), cmp.Compare(b.Medium, a.Medium),
			cmp.Compare(b.Low, a.Low), cmp.Compare(b.Unknown, a.Unknown), cmp.Compare(a.Image, b.Image),
		)
	})
	if wantsCSV(r) {
		writeCSV(w, "images", imageColumns, func(yield func([]string) bool) {
			for _, image := range images {
				if !yield(image.row()) {
					return
				}
			}
		})
		return
	}
	writeJSON(w, http.StatusOK, Response{Code: CodeSuccess, Message: "Success", Data: pageOf(h, r, images)})
}

func summarizeImage(scans []scannedImage, digests map[string]string, search string) (ImageSummary, bool) {
	newest := scans[0]
	image := ImageSummary{
		Image: newest.reference, Name: imageName(newest.report), Digest: digests[newest.reference],
		SeverityTotals: countSeverities(newest.report), Fixable: countFixable(newest.report),
		Containers: len(scans), Report: newest.report.Ref,
	}
	image.ScannedAt, _ = reportBody(newest.report)["updateTimestamp"].(string)
	matches := containsFold(image.Digest, search)
	for _, scan := range scans {
		matches = matches || scanMatches(scan.report, scan.reference, search)
		image.Clusters = append(image.Clusters, scan.report.Cluster)
		if name := resourceField(scan.report, resourceNameKey); name != "" {
			image.UsedBy = append(image.UsedBy, strings.TrimPrefix(scan.report.Namespace+"/"+name, "/"))
		}
	}
	slices.Sort(image.Clusters)
	image.Clusters = slices.Compact(image.Clusters)
	slices.Sort(image.UsedBy)
	image.UsedBy = slices.Compact(image.UsedBy)
	return image, matches
}

var imageColumns = []string{
	"image", "digest", "critical", "high", "medium", "low", "unknown",
	"fixable_critical", "fixable_high", "fixable_medium", "fixable_low", "fixable_unknown",
	"containers", "clusters", "used_by", "scanned_at",
}

func (i ImageSummary) row() []string {
	row := []string{i.Image, i.Digest}
	for _, counts := range []SeverityTotals{i.SeverityTotals, i.Fixable} {
		for _, count := range []int{counts.Critical, counts.High, counts.Medium, counts.Low, counts.Unknown} {
			row = append(row, strconv.Itoa(count))
		}
	}
	return append(row, strconv.Itoa(i.Containers), strings.Join(i.Clusters, " "), strings.Join(i.UsedBy, " "), i.ScannedAt)
}
