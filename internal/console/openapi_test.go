package console

import (
	"os"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// Guard: api/console-v1.openapi.yaml is the source of truth. Every route of the rule table is in the file (same method, same path) and every
// operation in the file has a rule, so a route cannot be added to one and forgotten in the other.
func TestRoutesMatchTheOpenAPIFile(t *testing.T) {
	b, err := os.ReadFile("../../api/console-v1.openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	inFile := map[string]bool{}
	for path, ops := range doc.Paths {
		for m := range ops {
			switch m {
			case "get", "post", "put", "patch", "delete":
				inFile[strings.ToUpper(m)+" "+path] = true
			}
		}
	}
	if len(inFile) == 0 {
		t.Fatal("the OpenAPI file has no operations")
	}
	var missing, extra []string
	for r := range consoleRules {
		if !inFile[r] {
			missing = append(missing, r)
		}
	}
	for r := range inFile {
		if _, ok := consoleRules[r]; !ok {
			extra = append(extra, r)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		t.Errorf("routes with a rule but not in api/console-v1.openapi.yaml: %v", missing)
	}
	if len(extra) > 0 {
		t.Errorf("operations in api/console-v1.openapi.yaml with no rule in consoleRules: %v", extra)
	}
}
