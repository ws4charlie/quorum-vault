package helmcheck

// Guards of the kind lane's QV_KIND_PROFILE (ci/kind/lib.sh, ci/kind/README.md "Small machines"), with no cluster:
//   - default (and unset) is today's lane, byte for byte: the same values flags, raw manifests and kind config;
//   - small: every container the lane renders requests at most 50m CPU, and no CPU or memory limit and no memory request differs from default;
//   - an unknown profile is refused, also through make;
//   - every chart install and every raw manifest of the lane goes through lib.sh's kind_values / kind_requests.
// The lane's own functions are called through bash (lib.sh is the one source of the profile), and the charts are rendered with helm as the lane installs them.

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/resource"
)

const kindTestName = "qv-kind-profiletest"

// smallCPUMax is the most a container may request in the small profile.
var smallCPUMax = resource.MustParse("50m")

// smallExceptions: containers (kind/name/container) allowed over smallCPUMax in the small profile, with the reason. Empty: none is.
var smallExceptions = map[string]string{}

func repoRoot(t *testing.T) string {
	t.Helper()
	r, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// lane runs a bash snippet after sourcing ci/kind/lib.sh with QV_KIND_PROFILE=profile ("" = unset), from the repository root.
func lane(t *testing.T, profile, script string) (string, error) {
	t.Helper()
	root := repoRoot(t)
	t.Cleanup(func() { os.RemoveAll(filepath.Join(root, "ci", "kind", ".work", kindTestName)) })
	cmd := exec.Command("bash", "-c", ". ci/kind/lib.sh\n"+script)
	cmd.Dir = root
	env := []string{"QV_KIND_NAME=" + kindTestName, "QV_KIND_KUBECONFIG=" + filepath.Join(t.TempDir(), "kubeconfig")}
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "QV_KIND_") {
			env = append(env, e)
		}
	}
	if profile != "" {
		env = append(env, "QV_KIND_PROFILE="+profile)
	}
	cmd.Env = env
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.String() + errb.String(), fmt.Errorf("%w: %s", err, errb.String())
	}
	return out.String(), nil
}

func mustLane(t *testing.T, profile, script string) string {
	t.Helper()
	out, err := lane(t, profile, script)
	if err != nil {
		t.Fatalf("QV_KIND_PROFILE=%q: %s: %v", profile, script, err)
	}
	return out
}

func needHelm(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("helm"); err != nil {
		if os.Getenv("CI") == "" {
			t.Skip(err)
		}
		t.Fatal(err)
	}
}

// container is one container of a rendered workload with its resources.
type container struct {
	id       string
	requests map[string]string
	limits   map[string]string
}

// profileContainers lists every container (init and main) of every workload in a multi-document YAML stream, by kind/name/container.
// CloudNativePG Clusters carry one resources block for every container of the instance pod.
func profileContainers(t *testing.T, text string) map[string]container {
	t.Helper()
	objs, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]container{}
	for _, o := range objs {
		if o.Kind == "Cluster" {
			var s struct {
				Resources struct {
					Requests map[string]string `yaml:"requests"`
					Limits   map[string]string `yaml:"limits"`
				} `yaml:"resources"`
			}
			if err := o.Spec.Decode(&s); err != nil {
				t.Fatal(err)
			}
			id := "Cluster/" + o.Metadata.Name
			out[id] = container{id, s.Resources.Requests, s.Resources.Limits}
			continue
		}
		p, ok := o.Pod()
		if !ok {
			continue
		}
		for _, c := range append(append([]Container{}, p.InitContainers...), p.Containers...) {
			id := o.Kind + "/" + o.Metadata.Name + "/" + c.Name
			out[id] = container{id, c.Resources.Requests, c.Resources.Limits}
		}
	}
	return out
}

// compareProfiles checks a small render against the default render of the same thing.
func compareProfiles(t *testing.T, what string, def, small map[string]container) {
	t.Helper()
	if len(def) == 0 {
		t.Fatalf("%s: no container rendered", what)
	}
	var ids []string
	for id := range def {
		ids = append(ids, id)
		if _, ok := small[id]; !ok {
			t.Errorf("%s: %s only in the default profile", what, id)
		}
	}
	for id := range small {
		if _, ok := def[id]; !ok {
			t.Errorf("%s: %s only in the small profile", what, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		d, s := def[id], small[id]
		if !reflect.DeepEqual(d.limits, s.limits) {
			t.Errorf("%s: %s limits differ: default %v, small %v", what, id, d.limits, s.limits)
		}
		if d.requests["memory"] != s.requests["memory"] {
			t.Errorf("%s: %s memory request differs: default %q, small %q", what, id, d.requests["memory"], s.requests["memory"])
		}
		cpu, ok := s.requests["cpu"]
		if !ok {
			t.Errorf("%s: %s has no CPU request in the small profile", what, id)
			continue
		}
		q, err := resource.ParseQuantity(cpu)
		if err != nil {
			t.Errorf("%s: %s CPU request %q: %v", what, id, cpu, err)
			continue
		}
		if q.Cmp(smallCPUMax) > 0 {
			if why, ok := smallExceptions[id]; ok {
				t.Logf("%s: %s requests %s (exception: %s)", what, id, cpu, why)
			} else {
				t.Errorf("%s: %s requests %s CPU in the small profile, more than %s", what, id, cpu, smallCPUMax.String())
			}
		}
	}
}

// chartCase is one helm install of the lane: the chart, the test inputs before the lane's values (pins, keys the lane generates), and after.
type chartCase struct {
	name, chart string
	pre, post   []string
}

func chartCases(root string) []chartCase {
	h := filepath.Join(root, "ci", "helm")
	party := func(role string) chartCase {
		return chartCase{"qv-party " + role, "qv-party", []string{"--set", "role=" + role, "-f", filepath.Join(h, "ci-party-values.yaml")}, nil}
	}
	teesim := []string{"-f", "deploy/helm/qv-party/values-kind-teesim.yaml", "-f", filepath.Join(h, "ci-party-attested.yaml")}
	return []chartCase{
		{"qv-business", "qv-business", nil, nil},
		{"qv-business approval", "qv-business", nil, []string{"--set", "approval.enabled=true"}},
		// gate.sh's second release (base-sepolia): AgentGate on, no archiver and no migration (gate-sepolia.sh sep_values)
		{"qv-business base-sepolia", "qv-business", nil, []string{"--set", "agentgate.enabled=true", "--set", "archiver.enabled=false", "--set", "migration.enabled=false"}},
		party("A"), party("B"), party("C"),
		{"qv-signing-core", "qv-signing-core", []string{"-f", filepath.Join(h, "signing-core-ci.yaml")}, []string{"--set", "hsm.mode=none"}},
		{"qv-attest-broker", "qv-attest-broker", []string{"-f", "deploy/helm/qv-attest-broker/values.yaml", "-f", filepath.Join(h, "ci-broker-values.yaml")}, nil},
		// teesim.sh's attested parties: values.yaml, the lane's values, the tee-sim overlay; the two phases that run while the party does not
		{"qv-party B attested", "qv-party", []string{"--set", "role=B", "-f", "deploy/helm/qv-party/values.yaml", "-f", filepath.Join(h, "ci-party-values.yaml")}, teesim},
		{"qv-party B attested enrol", "qv-party", []string{"--set", "role=B", "-f", "deploy/helm/qv-party/values.yaml", "-f", filepath.Join(h, "ci-party-values.yaml")}, append(append([]string{}, teesim...), "--set", "attested.phase=enrol", "--set", "attested.stopPartyAck=true")},
		{"qv-party B attested migrate", "qv-party", []string{"--set", "role=B", "-f", "deploy/helm/qv-party/values.yaml", "-f", filepath.Join(h, "ci-party-values.yaml")}, append(append([]string{}, teesim...), "--set", "attested.phase=migrate", "--set", "attested.stopPartyAck=true", "--set", "attested.migrate.partyStopped=true", "--set", "attested.tlsSealed=false", "--set", "hsm.softhsm.enabled=true")},
	}
}

func laneRender(t *testing.T, root string, c chartCase, values []string) string {
	t.Helper()
	args := append([]string{"template", "qv-test", "deploy/helm/" + c.chart, "--namespace", "qv"}, c.pre...)
	args = append(append(args, values...), c.post...)
	cmd := exec.Command("helm", args...)
	cmd.Dir = root
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		t.Fatalf("%s: helm %s: %v\n%s", c.name, strings.Join(args, " "), err, errb.String())
	}
	return out.String()
}

func TestKindProfileUnknownRefused(t *testing.T) {
	for _, p := range []string{"large", "Small", "small ", "none"} {
		out, err := lane(t, p, "echo reached")
		if err == nil || strings.Contains(out, "reached") {
			t.Errorf("QV_KIND_PROFILE=%q accepted: %s", p, out)
		} else if !strings.Contains(out, "unknown profile") {
			t.Errorf("QV_KIND_PROFILE=%q refused for another reason: %s", p, out)
		}
	}
	for _, p := range []string{"", "default", "small"} {
		want := p
		if want == "" {
			want = "default"
		}
		if got := strings.TrimSpace(mustLane(t, p, `echo "$QV_KIND_PROFILE"`)); got != want {
			t.Errorf("QV_KIND_PROFILE=%q: lib.sh has %q, want %q", p, got, want)
		}
	}
	// through make: a kind target hands the variable to the lane (kind-down: the only target that is harmless without a cluster)
	root := repoRoot(t)
	cmd := exec.Command("make", "-s", "kind-down", "QV_KIND_PROFILE=large", "QV_KIND_NAME="+kindTestName)
	cmd.Dir = root
	t.Cleanup(func() { os.RemoveAll(filepath.Join(root, "ci", "kind", ".work", kindTestName)) })
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "unknown profile") {
		t.Errorf("make kind-down QV_KIND_PROFILE=large: not refused (%v): %s", err, out)
	}
}

func TestKindProfileCharts(t *testing.T) {
	needHelm(t)
	root := repoRoot(t)
	for _, c := range chartCases(root) {
		t.Run(c.name, func(t *testing.T) {
			// default and unset: exactly today's flag, so the render is today's render
			for _, p := range []string{"", "default"} {
				if got, want := mustLane(t, p, "kind_values "+c.chart), "-f deploy/helm/"+c.chart+"/values-kind.yaml "; got != want {
					t.Fatalf("QV_KIND_PROFILE=%q: kind_values %s = %q, want %q (today's)", p, c.chart, got, want)
				}
			}
			small := strings.Fields(mustLane(t, "small", "kind_values "+c.chart))
			def := []string{"-f", "deploy/helm/" + c.chart + "/values-kind.yaml"}
			compareProfiles(t, c.name, profileContainers(t, laneRender(t, root, c, def)), profileContainers(t, laneRender(t, root, c, small)))
		})
	}
}

// pgClusterScript renders install.sh's own pg_cluster function (as phase_deps calls it) without running install.sh.
const pgClusterScript = `eval "$(sed -n '/^pg_cluster() {/,/^}/p' ci/kind/install.sh)"
pg_cluster qv qv-business-db quorumvault qv qv-postgres-tls qv-business deploy/postgres/business.pg_ident.conf "ALTER ROLE qv CREATEROLE CREATEDB"`

func TestKindProfileRawManifests(t *testing.T) {
	root := repoRoot(t)
	files, err := filepath.Glob(filepath.Join(root, "ci", "kind", "deps", "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no ci/kind/deps/*.yaml: %v", err)
	}
	for _, f := range files {
		rel, _ := filepath.Rel(root, f)
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{"", "default"} {
			if got := mustLane(t, p, "kind_requests < "+rel); got != string(raw) {
				t.Errorf("QV_KIND_PROFILE=%q: kind_requests changed %s", p, rel)
			}
		}
		small := mustLane(t, "small", "kind_requests < "+rel)
		// a manifest with an @PLACEHOLDER@ parses as YAML all the same (the placeholders are scalars)
		compareProfiles(t, rel, profileContainers(t, string(raw)), profileContainers(t, small))
	}
	def := mustLane(t, "default", pgClusterScript)
	if got := mustLane(t, "default", pgClusterScript+" | kind_requests"); got != def {
		t.Errorf("default: kind_requests changed install.sh's pg_cluster")
	}
	compareProfiles(t, "install.sh pg_cluster", profileContainers(t, def), profileContainers(t, mustLane(t, "small", pgClusterScript+" | kind_requests")))
}

func TestKindProfileSystem(t *testing.T) {
	root := repoRoot(t)
	today := mustLane(t, "default", `sed "s#^    image: .*#    image: $KIND_NODE_IMAGE#" "$KDIR/kind.yaml"`)
	for _, p := range []string{"", "default"} {
		if got := mustLane(t, p, `kind_config /x`); got != today {
			t.Errorf("QV_KIND_PROFILE=%q: kind_config differs from today's kind.yaml:\n%s", p, got)
		}
	}
	small := mustLane(t, "small", `kind_config /x`)
	for _, want := range []string{"hostPath: /x,", "kind: InitConfiguration", "directory: /kind/qv-kubeadm-patches"} {
		if !strings.Contains(small, want) {
			t.Errorf("small kind_config lacks %q:\n%s", want, small)
		}
	}
	d := t.TempDir()
	mustLane(t, "small", "kind_kubeadm_patches "+d)
	for _, comp := range []string{"kube-apiserver", "kube-controller-manager", "kube-scheduler", "etcd"} {
		b, err := os.ReadFile(filepath.Join(d, comp+"+strategic.yaml"))
		if err != nil {
			t.Error(err)
			continue
		}
		text := "apiVersion: v1\nkind: Pod\nmetadata: { name: " + comp + " }\n" + string(b)
		var p PodSpec
		objs, err := Parse(text)
		if err != nil || len(objs) != 1 || objs[0].Spec.Decode(&p) != nil || len(p.Containers) != 1 {
			t.Errorf("%s patch does not parse as one container: %v\n%s", comp, err, b)
			continue
		}
		c := p.Containers[0]
		if c.Name != comp || len(c.Resources.Limits) != 0 || len(c.Resources.Requests) != 1 {
			t.Errorf("%s patch: want container %s with a CPU request only, got %+v", comp, comp, c)
		}
		if q, err := resource.ParseQuantity(c.Resources.Requests["cpu"]); err != nil || q.Cmp(smallCPUMax) > 0 {
			t.Errorf("%s patch: CPU request %q over %s", comp, c.Resources.Requests["cpu"], smallCPUMax.String())
		}
	}
	sys := regexp.MustCompile(`^(deployment|daemonset)/[a-z-]+:[a-z-]+=([0-9]+m)$`)
	ws := strings.Fields(mustLane(t, "small", `echo "$KIND_SMALL_SYSTEM"`))
	if len(ws) == 0 {
		t.Error("KIND_SMALL_SYSTEM is empty")
	}
	for _, w := range ws {
		m := sys.FindStringSubmatch(w)
		if m == nil {
			t.Errorf("KIND_SMALL_SYSTEM entry %q: want kind/name:container=<n>m", w)
		} else if mustQ(m[2]).Cmp(smallCPUMax) > 0 {
			t.Errorf("KIND_SMALL_SYSTEM entry %q over %s", w, smallCPUMax.String())
		}
	}
	_ = root
}

// noPodCharts render no pods, so the profile has nothing to lower in them: a lane script may name their values-kind.yaml directly.
// (qv-policy lives under deploy/policy, not deploy/helm, and has no pods either.)
var noPodCharts = map[string]bool{"qv-certs": true}

// Every helm install of a chart with pods names its values-kind file through kind_values, and every raw manifest with pods goes through kind_requests,
// so a new install line cannot skip the profile.
func TestKindProfileWiring(t *testing.T) {
	root := repoRoot(t)
	var scripts []string
	for _, g := range []string{"ci/kind/*.sh", "ci/kind/smoke/*.sh"} {
		m, _ := filepath.Glob(filepath.Join(root, g))
		scripts = append(scripts, m...)
	}
	direct := regexp.MustCompile(`deploy/helm/([^/ "']+)/values-kind\.yaml`)
	raw := regexp.MustCompile(`deps/[A-Za-z0-9$@_{}-]+\.yaml|pg_cluster "`)
	n := 0
	for _, f := range scripts {
		rel, _ := filepath.Rel(root, f)
		if strings.HasSuffix(rel, "_test.sh") || rel == "ci/kind/lib.sh" {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "#") {
				continue
			}
			for _, m := range direct.FindAllStringSubmatch(code, -1) {
				if noPodCharts[m[1]] {
					continue
				}
				t.Errorf("%s:%d names %s's values-kind.yaml directly (use lib.sh kind_values): %s", rel, i+1, m[1], code)
			}
			if raw.MatchString(code) && strings.Contains(code, "apply") {
				n++
				if !strings.Contains(code, "kind_requests") {
					t.Errorf("%s:%d applies a raw manifest without kind_requests: %s", rel, i+1, code)
				}
			}
		}
	}
	if n < 4 {
		t.Errorf("found only %d raw-manifest apply lines: the pattern no longer matches the scripts", n)
	}
}

func mustQ(s string) *resource.Quantity { q := resource.MustParse(s); return &q }
