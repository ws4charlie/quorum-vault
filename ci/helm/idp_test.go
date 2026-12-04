package helmcheck

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// V11: the worker's IdP adapter and k8s_secret delivery. Dev and test only; the Role of the delivery lets the worker touch ONE named Secret (plus create in Gate's namespace,
// which Kubernetes cannot limit by name); the pod token is mounted only for it; the egress rules name the IdP and the API server, never "everywhere".

// values-kind.yaml turns the adapter and the delivery on: these tests state each setting they depend on
var idpOn = []string{"--set", "idp.keycloak.enabled=true", "--set", "idp.keycloak.url=https://keycloak.qv.svc:8443", "--set", "idp.delivery.k8sSecret.enabled=false"}
var idpOff = []string{"--set", "idp.keycloak.enabled=false", "--set", "idp.delivery.k8sSecret.enabled=false"}
var deliveryOn = append(append([]string{}, idpOn...), "--set", "idp.delivery.k8sSecret.enabled=true", "--set", "idp.delivery.k8sSecret.namespace=agentgate",
	"--set", "idp.delivery.k8sSecret.name=gate-credentials", "--set-json", `network.kubeApi.peers=[{"ipBlock":{"cidr":"172.16.0.0/12"}}]`)

func TestIDPAdapterIsOffByDefaultAndDevOnly(t *testing.T) {
	if text := idpRender(t, "values-kind.yaml", idpOff...); strings.Contains(text, "QV_IDP_") || strings.Contains(text, "gate-secret") {
		t.Error("the IdP adapter renders with idp.keycloak.enabled=false")
	}
	if _, err := Render("values-kind.yaml", append(append([]string{}, idpOn...), "--set", "worker.env=")...); err == nil || !strings.Contains(err.Error(), "dev and test only") {
		t.Errorf("the adapter in production (worker.env empty): %v", err)
	}
	if _, err := Render("values-kind.yaml", "--set", "idp.keycloak.enabled=true", "--set", "idp.keycloak.url="); err == nil || !strings.Contains(err.Error(), "idp.keycloak.url is required") {
		t.Errorf("no url: %v", err)
	}
	if _, err := Render("values-kind.yaml", "--set", "idp.keycloak.enabled=false", "--set", "idp.delivery.k8sSecret.enabled=true"); err == nil {
		t.Error("k8s_secret delivery without the adapter rendered")
	}
}

func TestIDPAdapterWorkerSettings(t *testing.T) {
	text := idpRender(t, "values-kind.yaml", idpOn...)
	for _, want := range []string{`QV_IDP_KEYCLOAK_URL: "https://keycloak.qv.svc:8443"`, `QV_IDP_REALM: "quorumvault"`, `QV_IDP_CREDENTIALS_DIR: /etc/qv/idp`, `QV_IDP_AUDIENCE: "qv-core"`} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s", want)
		}
	}
	// the admin credential is a mounted Secret, never an env value or an argument
	for _, bad := range []string{"QV_IDP_CLIENT_SECRET", "QV_IDP_ADMIN", "client_secret:"} {
		if strings.Contains(text, bad) {
			t.Errorf("the credential is passed by value (%s)", bad)
		}
	}
	objs, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range objs {
		if o.Component() != "worker" || o.Kind != "Deployment" {
			continue
		}
		if !strings.Contains(o.Raw, "mountPath: /etc/qv/idp") || !strings.Contains(o.Raw, "secretName: qv-idp-admin") {
			t.Error("the worker does not mount the adapter's credential Secret")
		}
		if strings.Contains(o.Raw, "automountServiceAccountToken: true") {
			t.Error("the worker has the pod token without k8s_secret delivery")
		}
	}
}

// Guard: the worker's Role in Gate's namespace: create of Secrets, get and update of the one named Secret, nothing else; bound to the worker's service account only; the pod
// token is mounted; the egress rules name the API server's peers.
func TestK8sSecretDeliveryRoleTouchesOnlyTheNamedSecret(t *testing.T) {
	text := idpRender(t, "values-kind.yaml", deliveryOn...)
	objs, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	var roles, bindings int
	for _, o := range objs {
		switch o.Kind {
		case "Role", "ClusterRole":
			if o.Kind == "ClusterRole" {
				t.Errorf("a ClusterRole %s", o.Metadata.Name)
			}
			roles++
			var r struct {
				Rules []struct {
					APIGroups     []string `yaml:"apiGroups"`
					Resources     []string `yaml:"resources"`
					ResourceNames []string `yaml:"resourceNames"`
					Verbs         []string `yaml:"verbs"`
				} `yaml:"rules"`
				Metadata struct{ Namespace string } `yaml:"metadata"`
			}
			if err := yaml.Unmarshal([]byte(o.Raw), &r); err != nil {
				t.Fatal(err)
			}
			if r.Metadata.Namespace != "agentgate" {
				t.Errorf("the Role is in namespace %q, not Gate's", r.Metadata.Namespace)
			}
			var named bool
			for _, rule := range r.Rules {
				if len(rule.APIGroups) != 1 || rule.APIGroups[0] != "" || len(rule.Resources) != 1 || rule.Resources[0] != "secrets" {
					t.Errorf("a rule over %v %v", rule.APIGroups, rule.Resources)
				}
				switch {
				case len(rule.ResourceNames) == 1 && rule.ResourceNames[0] == "gate-credentials" && strings.Join(rule.Verbs, ",") == "get,update":
					named = true
				default:
					t.Errorf("an unexpected rule: names %v verbs %v", rule.ResourceNames, rule.Verbs)
				}
			}
			if !named || len(r.Rules) != 1 {
				t.Errorf("rules: named=%v, %d rules (get and update of the one Secret, and no create)", named, len(r.Rules))
			}
		case "RoleBinding", "ClusterRoleBinding":
			bindings++
			if o.Kind == "ClusterRoleBinding" {
				t.Errorf("a ClusterRoleBinding %s", o.Metadata.Name)
			}
			if !strings.Contains(o.Raw, "name: release-name-worker") && !strings.Contains(o.Raw, "-worker") {
				t.Errorf("the binding is not for the worker's service account: %s", o.Raw)
			}
			if n := strings.Count(o.Raw, "kind: ServiceAccount"); n != 1 {
				t.Errorf("the binding has %d subjects", n)
			}
		}
	}
	if roles != 1 || bindings != 1 {
		t.Fatalf("%d roles, %d bindings", roles, bindings)
	}
	// the chart pre-creates the Secret: Opaque, empty, named as configured, in Gate's namespace
	var secrets int
	for _, o := range objs {
		if o.Kind != "Secret" {
			continue
		}
		secrets++
		if !strings.Contains(o.Raw, "type: Opaque") || strings.Contains(o.Raw, "\ndata:") || o.Metadata.Name != "gate-credentials" || !strings.Contains(o.Raw, "namespace: \"agentgate\"") {
			t.Errorf("the delivery Secret: %s", o.Raw)
		}
	}
	if secrets != 1 {
		t.Errorf("%d Secrets rendered, want the one empty delivery Secret", secrets)
	}
	for _, o := range objs {
		if o.Component() == "worker" && o.Kind == "Deployment" && !strings.Contains(o.Raw, "automountServiceAccountToken: true") {
			t.Error("the worker has no pod token to write the Secret with")
		}
		if o.Kind == "Deployment" && o.Component() != "worker" && strings.Contains(o.Raw, "automountServiceAccountToken: true") {
			t.Errorf("%s has the pod token", o.Component())
		}
	}
	for _, want := range []string{`QV_IDP_K8S_NAMESPACE: "agentgate"`, `QV_IDP_K8S_TARGET: "gate-credentials"`, "172.16.0.0/12"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %s", want)
		}
	}
	// the worker has no create right: Kubernetes could not limit it by name
	if strings.Contains(text, `"create"`) {
		t.Error("the delivery Role has a create verb")
	}
	// without an API server address the egress would allow every destination: the chart refuses
	if _, err := Render("values-kind.yaml", append(append([]string{}, idpOn...), "--set", "idp.delivery.k8sSecret.enabled=true", "--set", "idp.delivery.k8sSecret.namespace=agentgate", "--set-json", "network.kubeApi.peers=[]")...); err == nil || !strings.Contains(err.Error(), "network.kubeApi.peers") {
		t.Errorf("k8s_secret delivery with no API server peers: %v", err)
	}
}

func idpRender(t *testing.T, values string, args ...string) string {
	t.Helper()
	text, err := Render(values, args...)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// Guard (V11 fix1): the policy gives the worker the pod token only for a Role of exactly the delivery shape. A worker-labelled Role with more verbs, more resources, no resourceNames
// or a ClusterRole-like wildcard fails; so does a chart Secret that holds data or is not Opaque.
func TestPolicyHoldsTheWorkerRoleToTheDeliveryShape(t *testing.T) {
	text := idpRender(t, "values-kind.yaml", deliveryOn...)
	objs, err := Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	// (kind's values are dev: the policy has other things to say about them; only the delivery's are looked at)
	delivery := func(m []string) []string {
		var out []string
		for _, l := range m {
			if strings.Contains(l, "Secret-delivery Role") || strings.Contains(l, "automountServiceAccountToken") || strings.Contains(l, "must not render a Secret") {
				out = append(out, l)
			}
		}
		return out
	}
	if m := delivery(CheckPolicy(objs, PolicyOptions{})); len(m) > 0 {
		t.Fatalf("the real chart fails the policy on the delivery: %v", m)
	}
	const rule = `verbs: ["get", "update"]`
	if !strings.Contains(text, rule) {
		t.Fatalf("stale: %q is not in the rendered Role", rule)
	}
	for name, mut := range map[string]func(string) string{
		"create":           func(s string) string { return strings.Replace(s, rule, `verbs: ["get", "update", "create"]`, 1) },
		"delete":           func(s string) string { return strings.Replace(s, rule, `verbs: ["get", "update", "delete"]`, 1) },
		"list":             func(s string) string { return strings.Replace(s, rule, `verbs: ["get", "list"]`, 1) },
		"no resourceNames": func(s string) string { return strings.Replace(s, `resourceNames: ["gate-credentials"]`, ``, 1) },
		"two names": func(s string) string {
			return strings.Replace(s, `resourceNames: ["gate-credentials"]`, `resourceNames: ["gate-credentials", "other"]`, 1)
		},
		"other resources": func(s string) string {
			return strings.Replace(s, `resources: ["secrets"]`, `resources: ["secrets", "configmaps"]`, 1)
		},
		"a wildcard resource": func(s string) string { return strings.Replace(s, `resources: ["secrets"]`, `resources: ["*"]`, 1) },
		"another api group":   func(s string) string { return strings.Replace(s, `apiGroups: [""]`, `apiGroups: ["apps"]`, 1) },
		"a Secret with data": func(s string) string {
			return strings.Replace(s, "type: Opaque", "type: Opaque\ndata: { client_secret: eA== }", 1)
		},
		"a token Secret": func(s string) string {
			return strings.Replace(s, "type: Opaque", "type: kubernetes.io/service-account-token", 1)
		},
	} {
		bad := mut(text)
		if bad == text {
			t.Errorf("%s: the mutation changed nothing", name)
			continue
		}
		objs, err := Parse(bad)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if m := delivery(CheckPolicy(objs, PolicyOptions{})); len(m) == 0 {
			t.Errorf("%s: the policy passes a worker Role or Secret outside the delivery shape", name)
		}
	}
}

// V11 fix2: the kind lane's second business release (gate-sepolia) does not render the IdP adapter or its delivery Secret, so it cannot collide with release qv-business's Secret
// (Helm refuses to adopt a Secret owned by another release). The chart itself says so when a release finds that Secret owned by another (lookup, live clusters only: the
// kind case checks it).
func TestSecondReleaseDoesNotRenderTheDeliverySecret(t *testing.T) {
	sh, err := os.ReadFile("../kind/gate-sepolia.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sh), "idp: { keycloak: { enabled: false }, delivery: { k8sSecret: { enabled: false } } }") {
		t.Fatal("gate-sepolia.sh's second release overlay does not turn the IdP adapter off")
	}
	text := idpRender(t, "values-kind.yaml", "--set", "idp.keycloak.enabled=false", "--set", "idp.delivery.k8sSecret.enabled=false", "--set", "agentgate.enabled=true", "--set", "migration.enabled=false")
	if strings.Contains(text, "gate-credentials") || strings.Contains(text, "QV_IDP_") {
		t.Error("a release with the adapter off still renders the delivery Secret")
	}
}
