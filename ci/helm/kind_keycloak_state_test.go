package helmcheck

// Guard of the kind lane's Keycloak state (ci/kind/deps/keycloak.yaml, ci/kind/README.md "Keycloak keeps its state"), with no cluster:
//   - the lane's manifest makes a PersistentVolumeClaim, and install.sh applies that manifest;
//   - the keycloak Deployment mounts that claim at the data dir of start-dev's H2 database (/opt/keycloak/data/h2), so the realm, the clients
//     kind-gate makes at runtime (agentgate and its secret), users and passkeys survive a pod or node restart;
//   - Keycloak runs start-dev with the dev-file database (no other KC_DB), so the mount is where it writes;
//   - the strategy is Recreate and there is one replica, so two Keycloak pods never open one H2 file.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const keycloakH2Dir = "/opt/keycloak/data/h2"

func TestKindKeycloakKeepsState(t *testing.T) {
	root := repoRoot(t)
	const rel = "ci/kind/deps/keycloak.yaml"
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	objs, err := Parse(string(raw))
	if err != nil {
		t.Fatal(err)
	}
	claims := map[string]bool{}
	var dep *Obj
	for i, o := range objs {
		switch {
		case o.Kind == "PersistentVolumeClaim":
			claims[o.Metadata.Name] = true
		case o.Kind == "Deployment" && o.Metadata.Name == "keycloak":
			dep = &objs[i]
		}
	}
	if dep == nil {
		t.Fatalf("%s has no Deployment keycloak", rel)
	}
	var spec struct {
		Replicas *int `yaml:"replicas"`
		Strategy struct {
			Type string `yaml:"type"`
		} `yaml:"strategy"`
		Template struct {
			Spec struct {
				Containers []struct {
					Name         string   `yaml:"name"`
					Command      []string `yaml:"command"`
					Args         []string `yaml:"args"`
					Env          []EnvVar `yaml:"env"`
					VolumeMounts []struct {
						Name      string `yaml:"name"`
						MountPath string `yaml:"mountPath"`
						SubPath   string `yaml:"subPath"`
						ReadOnly  bool   `yaml:"readOnly"`
					} `yaml:"volumeMounts"`
				} `yaml:"containers"`
				Volumes []struct {
					Name string `yaml:"name"`
					PVC  *struct {
						ClaimName string `yaml:"claimName"`
					} `yaml:"persistentVolumeClaim"`
				} `yaml:"volumes"`
			} `yaml:"spec"`
		} `yaml:"template"`
	}
	if err := dep.Spec.Decode(&spec); err != nil {
		t.Fatal(err)
	}
	if spec.Strategy.Type != "Recreate" {
		t.Errorf("keycloak strategy is %q, want Recreate (a rolling update would run two Keycloak pods on one H2 file)", spec.Strategy.Type)
	}
	if spec.Replicas == nil || *spec.Replicas != 1 {
		t.Errorf("keycloak replicas must be exactly 1 (one H2 file), got %v", spec.Replicas)
	}
	pvcVol := map[string]string{} // volume name -> claim name
	for _, v := range spec.Template.Spec.Volumes {
		if v.PVC != nil {
			pvcVol[v.Name] = v.PVC.ClaimName
		}
	}
	var kc bool
	for _, c := range spec.Template.Spec.Containers {
		if c.Name != "keycloak" {
			continue
		}
		kc = true
		cmd := strings.Join(append(append([]string{}, c.Command...), c.Args...), " ")
		if !regexp.MustCompile(`kc\.sh start-dev\b`).MatchString(cmd) {
			t.Errorf("keycloak does not run kc.sh start-dev (its H2 database is the data dir this guard checks): %s", cmd)
		}
		for _, e := range c.Env {
			if e.Name == "KC_DB" && e.Value != "dev-file" {
				t.Errorf("keycloak sets KC_DB=%q: the PVC holds only the dev-file H2 database", e.Value)
			}
		}
		var mounted bool
		for _, m := range c.VolumeMounts {
			if m.MountPath != keycloakH2Dir && m.MountPath != "/opt/keycloak/data" {
				continue
			}
			claim, ok := pvcVol[m.Name]
			switch {
			case !ok:
				t.Errorf("keycloak mounts volume %q at %s, which is not a PersistentVolumeClaim", m.Name, m.MountPath)
			case m.SubPath != "" || m.ReadOnly:
				t.Errorf("keycloak's data mount %q must be the whole claim, writable (subPath %q, readOnly %v)", m.Name, m.SubPath, m.ReadOnly)
			case !claims[claim]:
				t.Errorf("keycloak mounts claim %q, which %s does not create (the lane must make it, so kind-down removes it)", claim, rel)
			default:
				mounted = true
			}
		}
		if !mounted {
			t.Errorf("keycloak mounts no PersistentVolumeClaim at %s: its realm, the runtime agentgate client and its secret, users and passkeys are lost on every pod restart", keycloakH2Dir)
		}
	}
	if !kc {
		t.Fatalf("Deployment keycloak has no container keycloak")
	}
	// install.sh applies the manifest (the claim with it)
	inst, err := os.ReadFile(filepath.Join(root, "ci", "kind", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^\s*for f in [^;]*\bkeycloak\b[^;]*; do kind_requests < "\$KDIR/deps/\$f\.yaml" \| k apply -f -`).Match(inst) {
		t.Errorf("ci/kind/install.sh no longer applies deps/keycloak.yaml (with its PersistentVolumeClaim) in the deps loop")
	}
}
