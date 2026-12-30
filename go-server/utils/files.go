package utils

import (
	"os"
	"path/filepath"
)

// ReadFile reads a configured file through its directory, so that a link in it
// cannot lead to a file elsewhere. The relative links of Kubernetes volumes work.
func ReadFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(filepath.Base(path))
}
