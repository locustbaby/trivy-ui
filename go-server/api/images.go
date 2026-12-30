package api

import (
	"strings"
	"time"
)

type ImageTotals struct {
	Count int `json:"count"`
	SeverityTotals
}

type scannedImage struct {
	reference string
	counts    SeverityTotals
	scanned   time.Time
}

// imageCounter counts each image once. Several containers can run one image, and each has a report.
// Some reports of an image lack its digest, so a digest found in one report holds for its reference.
type imageCounter struct {
	scans   []scannedImage
	digests map[string]string
}

func (c *imageCounter) add(report Report, counts SeverityTotals) {
	if !strings.Contains(strings.ToLower(report.Type), "vulnerabilityreports") {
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
	c.scans = append(c.scans, scannedImage{reference: reference, counts: counts, scanned: scannedAt(report)})
}

func (c *imageCounter) totals() ImageTotals {
	newest := map[string]scannedImage{}
	for _, scan := range c.scans {
		image := scan.reference
		if digest := c.digests[image]; digest != "" {
			image = digest
		}
		if known, ok := newest[image]; !ok || scan.scanned.After(known.scanned) {
			newest[image] = scan
		}
	}
	totals := ImageTotals{Count: len(newest)}
	for _, scan := range newest {
		totals.add(scan.counts)
	}
	return totals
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
	return server + "/" + repository + ":" + tag, digest
}
