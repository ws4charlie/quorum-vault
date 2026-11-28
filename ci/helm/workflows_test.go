package helmcheck

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestWorkflowsParse fails when a workflow file is not valid YAML. GitHub does not run such a workflow and shows no check on the pull request, so a
// broken file looks green (#181 merged a kind.yml whose step name held ": "; the kind lane silently did not run).
func TestWorkflowsParse(t *testing.T) {
	files, err := filepath.Glob("../../.github/workflows/*.y*ml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflow files found: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
			continue
		}
		if _, ok := doc["jobs"]; !ok {
			t.Errorf("%s: no jobs", filepath.Base(f))
		}
	}
}
