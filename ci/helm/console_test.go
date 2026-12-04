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
	if _, err := Render("values.yaml", "--set", "console.enabled=true", "--set", "console.org=tenant-1"); err == nil || !strings.Contains(err.Error(), "approval page's origin") {
		t.Errorf("console.enabled without an approval page origin rendered: %v", err)
	}
	on, err := Render("values.yaml", "--set", "console.enabled=true", "--set", "console.org=tenant-1", "--set", "console.origins=https://console.example", "--set", "console.approvalOrigin=https://approve.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`QV_CONSOLE: "1"`, `QV_CONSOLE_ORG: "tenant-1"`, `QV_CONSOLE_ORIGINS: "https://console.example"`, `QV_APPROVAL_PAGE_ORIGIN: "https://approve.example"`} {
		if !strings.Contains(on, want) {
			t.Errorf("missing %s", want)
		}
	}
}

// With the approval page on, the console's links use its ingress host and the page's return origins are the console's origins, so the two lists cannot disagree.
func TestConsoleLinksToTheApprovalPageAndThePageReturnsToTheConsole(t *testing.T) {
	text, err := Render("values.yaml", "--set", "console.enabled=true", "--set", "console.org=t", "--set", "console.origins=https://console.example", "--set", "approval.enabled=true", "--set", "approval.ingress.host=approve.example.test", "--set", "ingress.public.host=core.example.test")
	if err != nil {
		t.Skip(err)
	}
	for _, want := range []string{`QV_APPROVAL_PAGE_ORIGIN: "https://approve.example.test"`, `QV_APPROVAL_RETURN_ORIGINS: "https://console.example"`} {
		if !strings.Contains(text, want) {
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
	for _, want := range []string{`QV_CONSOLE: "1"`, `QV_CONSOLE_ORG: "tenant-kind-smoke"`, `QV_CONSOLE_ORIGINS: "http://localhost:5173,https://console.kind.test"`, `QV_APPROVAL_PAGE_ORIGIN: "https://approval.localtest.me"`} {
		if !strings.Contains(text, want) {
			t.Errorf("values-kind.yaml: missing %s", want)
		}
	}
}

// V9.2: console.approvalPageOrigins puts further approval-page origins into the core's QV_APPROVAL_ORIGINS (a page run elsewhere, e.g. http://localhost:8090), with or
// without approval.enabled, joined with the page's own origin without duplicates. The rules are the core's (internal/weborigin): exact origins, http only on loopback and
// only with core.env dev or test.
func TestConsoleApprovalPageOrigins(t *testing.T) {
	origins := func(text string) string {
		for _, l := range strings.Split(text, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(l), ": "); ok && k == "QV_APPROVAL_ORIGINS" {
				return strings.Trim(v, `"`)
			}
		}
		return "(none)"
	}
	// kind's values: console on, approval page off, core.env dev
	set := func(list string, more ...string) []string {
		return append([]string{"--set-json", "console.approvalPageOrigins=" + list}, more...)
	}
	on, err := Render("values-kind.yaml", set(`["http://localhost:8090"]`)...)
	if err != nil {
		t.Fatal(err)
	}
	if got := origins(on); got != "http://localhost:8090" {
		t.Errorf("console on, approval off, one loopback http origin, dev: QV_APPROVAL_ORIGINS = %q", got)
	}
	if got := origins(renderText(t, "values-kind.yaml")); got != "(none)" {
		t.Errorf("without the value: QV_APPROVAL_ORIGINS = %q", got)
	}
	// the page's own origin first, the list after it, duplicates dropped
	both := renderText(t, "values-kind.yaml", set(`["http://localhost:8090","https://approve.example.test","https://other.example.test","http://localhost:8090"]`,
		"--set", "approval.enabled=true", "--set", "approval.ingress.host=approve.example.test", "--set", "ingress.public.host=core.example.test")...)
	if got := origins(both); got != "https://approve.example.test,http://localhost:8090,https://other.example.test" {
		t.Errorf("approval host and the list: QV_APPROVAL_ORIGINS = %q", got)
	}
	// ignored while the console is off
	if got := origins(renderText(t, "values-kind.yaml", set(`["http://localhost:8090"]`, "--set", "console.enabled=false", "--set", "gateCert.enabled=false")...)); got != "(none)" {
		t.Errorf("console off: QV_APPROVAL_ORIGINS = %q", got)
	}

	bad := map[string]struct {
		list string
		env  string
		want string
	}{
		"http loopback in production":   {`["http://localhost:8090"]`, "", "allowed only with core.env dev or test"},
		"http 127.0.0.1 in production":  {`["http://127.0.0.1:8090"]`, "", "allowed only with core.env dev or test"},
		"a non-loopback http origin":    {`["http://approve.example.test"]`, "dev", "must be exactly scheme://host"},
		"http on a lookalike host":      {`["http://localhost.evil.test"]`, "dev", "must be exactly scheme://host"},
		"a path":                        {`["https://approve.example.test/page"]`, "", "must be exactly scheme://host"},
		"a trailing slash":              {`["https://approve.example.test/"]`, "", "must be exactly scheme://host"},
		"a query":                       {`["https://approve.example.test?x=1"]`, "", "must be exactly scheme://host"},
		"a trailing dot":                {`["https://approve.example.test."]`, "", "must be exactly scheme://host"},
		"userinfo":                      {`["https://u@approve.example.test"]`, "", "must be exactly scheme://host"},
		"a wildcard":                    {`["https://*.example.test"]`, "", "must be exactly scheme://host"},
		"upper case":                    {`["https://Approve.example.test"]`, "", "must be exactly scheme://host"},
		"the default port":              {`["https://approve.example.test:443"]`, "", "default"},
		"a port out of range":           {`["https://approve.example.test:70000"]`, "", "out of range"},
		"a leading-zero port":           {`["https://approve.example.test:0443"]`, "", "must be exactly scheme://host"},
		"http default port on loopback": {`["http://localhost:80"]`, "dev", "default"},
		"no scheme":                     {`["approve.example.test"]`, "", "must be exactly scheme://host"},
	}
	for name, c := range bad {
		_, err := Render("values-kind.yaml", set(c.list, "--set", "core.env="+c.env)...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want a render failure containing %q, got %v", name, c.want, err)
		}
	}
	// the rules also hold with the approval page on, and a good https origin renders in production
	if got := origins(renderText(t, "values-kind.yaml", set(`["https://page.example.test"]`, "--set", "core.env=")...)); got != "https://page.example.test" {
		t.Errorf("https in production: %q", got)
	}
}

func renderText(t *testing.T, values string, args ...string) string {
	t.Helper()
	text, err := Render(values, args...)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// V9.2 fix1: the approval page's own origin (approval.ingress.host) goes through the same exact-origin check as the list: a value the core would refuse at start
// (and crash-loop on) does not render. A valid host still renders.
func TestApprovalIngressHostMustBeAnExactOrigin(t *testing.T) {
	on := []string{"--set", "approval.enabled=true", "--set", "ingress.public.host=core.example.test"}
	for name, host := range map[string]string{
		"upper case":          "Approve.Example.test",
		"a trailing dot":      "approve.example.test.",
		"an explicit default": "approve.example.test:443",
		"a port":              "approve.example.test:8443",
		"a scheme":            "https://approve.example.test",
		"a path":              "approve.example.test/page",
		"a wildcard":          "*.example.test",
	} {
		args := append(append([]string{}, on...), "--set", "approval.ingress.host="+host)
		if _, err := Render("values-kind.yaml", args...); err == nil {
			t.Errorf("%s (%q) rendered", name, host) // values.schema.json refuses most of these first
		}
		// and the template's own check holds without the schema (a chart used as a subchart, or rendered with the schema off)
		if _, err := Render("values-kind.yaml", append(args, "--skip-schema-validation")...); err == nil || !strings.Contains(err.Error(), "approval.ingress.host") {
			t.Errorf("%s (%q): the template itself does not refuse it: %v", name, host, err)
		}
	}
	text := renderText(t, "values-kind.yaml", append(append([]string{}, on...), "--set", "approval.ingress.host=approve.example.test")...)
	if !strings.Contains(text, `QV_APPROVAL_ORIGINS: "https://approve.example.test"`) {
		t.Error("a valid host does not render its origin")
	}
}

// V9.2 fix1: a console.approvalPageOrigins entry may not be the core's own public or passthrough origin (the page must be another origin than the API).
func TestApprovalPageOriginsRefuseTheCoresOwnOrigin(t *testing.T) {
	for name, args := range map[string][]string{
		"the public origin":      {"--set-json", `console.approvalPageOrigins=["https://core.example.test"]`, "--set", "ingress.public.host=core.example.test"},
		"the passthrough origin": {"--set-json", `console.approvalPageOrigins=["https://internal.example.test"]`, "--set", "ingress.public.host=core.example.test", "--set", "ingress.passthrough.enabled=true", "--set", "ingress.passthrough.host=internal.example.test"},
	} {
		if _, err := Render("values-kind.yaml", args...); err == nil || !strings.Contains(err.Error(), "the core's own origin") {
			t.Errorf("%s: %v", name, err)
		}
	}
	renderText(t, "values-kind.yaml", "--set-json", `console.approvalPageOrigins=["https://page.example.test"]`, "--set", "ingress.public.host=core.example.test") // another origin renders
}

// V9.2 fix1: with the console on and no approval Deployment, the checker still refuses a bad origin in the core's QV_APPROVAL_ORIGINS (the path CheckApproval used to skip).
func TestCheckApprovalRefusesABadOriginWithTheConsoleOn(t *testing.T) {
	good := renderText(t, "values-kind.yaml", "--set-json", `console.approvalPageOrigins=["http://localhost:8090"]`)
	for name, c := range map[string]struct{ to, want string }{
		"upper case":        {`https://Approve.example.test`, "not an exact origin"},
		"a trailing dot":    {`https://approve.example.test.`, "not an exact origin"},
		"a default port":    {`https://approve.example.test:443`, "not an exact origin"},
		"a path":            {`https://approve.example.test/x`, "not an exact origin"},
		"non-loopback http": {`http://approve.example.test`, "not an exact origin"},
	} {
		const from = `QV_APPROVAL_ORIGINS: "http://localhost:8090"`
		if !strings.Contains(good, from) {
			t.Fatalf("stale: %q not rendered", from)
		}
		objs, err := Parse(strings.Replace(good, from, `QV_APPROVAL_ORIGINS: "`+c.to+`"`, 1))
		if err != nil {
			t.Fatal(err)
		}
		if !anyContains(CheckApproval(objs, 8090), c.want) {
			t.Errorf("%s: no violation; got %v", name, CheckApproval(objs, 8090))
		}
	}
	objs, _ := Parse(good)
	if m := CheckApproval(objs, 8090); len(m) > 0 {
		t.Errorf("the good render is refused: %v", m)
	}
}
