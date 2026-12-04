package helmcheck

import (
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
			var create, named bool
			for _, rule := range r.Rules {
				if len(rule.APIGroups) != 1 || rule.APIGroups[0] != "" || len(rule.Resources) != 1 || rule.Resources[0] != "secrets" {
					t.Errorf("a rule over %v %v", rule.APIGroups, rule.Resources)
				}
				switch {
				case len(rule.ResourceNames) == 0 && len(rule.Verbs) == 1 && rule.Verbs[0] == "create":
					create = true
				case len(rule.ResourceNames) == 1 && rule.ResourceNames[0] == "gate-credentials" && strings.Join(rule.Verbs, ",") == "get,update":
					named = true
				default:
					t.Errorf("an unexpected rule: names %v verbs %v", rule.ResourceNames, rule.Verbs)
				}
			}
			if !create || !named {
				t.Errorf("rules: create=%v named=%v", create, named)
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
