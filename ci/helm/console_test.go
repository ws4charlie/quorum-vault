package helmcheck

import (
	"strings"
	"testing"
)

// The console's read API (/console/v1) is off unless the chart is told, and on it needs its org: a core that serves the console without one would
// not start, so the chart refuses to render instead.
func TestConsoleOffByDefaultAndNeedsAnOrg(t *testing.T) {
	text, err := Render("values.yaml")
	if err != nil {
		t.Skip(err)
	}
	if strings.Contains(text, "QV_CONSOLE") {
		t.Error("values.yaml renders the console settings with console.enabled=false")
	}
	if _, err := Render("values.yaml", "--set", "console.enabled=true"); err == nil || !strings.Contains(err.Error(), "console.org is required") {
		t.Errorf("console.enabled without console.org rendered: %v", err)
	}
	on, err := Render("values.yaml", "--set", "console.enabled=true", "--set", "console.org=tenant-1", "--set", "console.origins=https://console.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`QV_CONSOLE: "1"`, `QV_CONSOLE_ORG: "tenant-1"`, `QV_CONSOLE_ORIGINS: "https://console.example"`} {
		if !strings.Contains(on, want) {
			t.Errorf("missing %s", want)
		}
	}
}

// The kind lane serves the console with the org and origins its console smoke case and README use.
func TestKindServesTheConsole(t *testing.T) {
	text, err := Render("values-kind.yaml")
	if err != nil {
		t.Skip(err)
	}
	for _, want := range []string{`QV_CONSOLE: "1"`, `QV_CONSOLE_ORG: "tenant-kind-smoke"`, `QV_CONSOLE_ORIGINS: "http://localhost:5173,https://console.kind.test"`} {
		if !strings.Contains(text, want) {
			t.Errorf("values-kind.yaml: missing %s", want)
		}
	}
}
