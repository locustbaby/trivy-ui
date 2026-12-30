package api

import "strings"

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

func imageOf(report Report) string {
	body := reportBody(report)
	artifact, _ := body["artifact"].(map[string]interface{})
	digest, _ := artifact["digest"].(string)
	repository, _ := artifact["repository"].(string)
	tag, _ := artifact["tag"].(string)
	if repository == "" || (tag == "" && digest != "") {
		return digest
	}
	registry, _ := body["registry"].(map[string]interface{})
	server, _ := registry["server"].(string)
	return strings.TrimPrefix(server+"/"+repository+":"+tag, "/")
}
