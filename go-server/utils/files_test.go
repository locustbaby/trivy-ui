package utils

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadFileFollowsVolumeLinksButStaysInTheDirectory(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Kubernetes mounts config.yaml -> ..data/config.yaml, ..data -> ..2026_01_01.
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "..2026_01_01"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "..2026_01_01", "config.yaml"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"..data": "..2026_01_01", "config.yaml": filepath.Join("..data", "config.yaml"), "escape": outside,
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	if data, err := ReadFile(filepath.Join(dir, "config.yaml")); err != nil || string(data) != "inside" {
		t.Errorf("volume file: %q, %v", data, err)
	}
	if _, err := ReadFile(filepath.Join(dir, "escape")); err == nil {
		t.Error("a link out of the directory was followed")
	}
}
