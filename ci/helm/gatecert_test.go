package helmcheck

import (
	"strings"
	"testing"
)

// V12: the worker's Gate certificate issuer. The token is a mounted file (never an env value), the egress rule names OpenBao's peers (an empty list is refused), and it needs the
// console (the Gate registry is read for console.org).
func TestGateCertWorkerSettings(t *testing.T) {
	off := idpRender(t, "values-kind.yaml", "--set", "gateCert.enabled=false")
	if strings.Contains(off, "QV_GATE_CERT") || strings.Contains(off, "gate-cert-token") {
		t.Error("gateCert renders with gateCert.enabled=false")
	}
	on := idpRender(t, "values-kind.yaml")
	for _, want := range []string{`QV_GATE_CERT_OPENBAO_URL: "https://openbao.qv-openbao.svc:8200"`, `QV_GATE_CERT_TOKEN_FILE: /etc/qv/gate-cert/token`, `QV_GATE_CERT_CA_FILE: /etc/qv/gate-cert-ca/ca.crt`, "-gate-cert-ttl", `"720h"`,
		"secretName: qv-gate-cert-signer", "mountPath: /etc/qv/gate-cert"} {
		if !strings.Contains(on, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, bad := range []string{"QV_GATE_CERT_TOKEN:", "QV_GATE_CERT_TOKEN\"", "gate-cert-token-value"} {
		if strings.Contains(on, bad) {
			t.Errorf("the OpenBao token is passed by value (%s)", bad)
		}
	}
	if _, err := Render("values-kind.yaml", "--set", "console.enabled=false"); err == nil || !strings.Contains(err.Error(), "needs console.enabled") {
		t.Errorf("gateCert without the console: %v", err)
	}
	if _, err := Render("values-kind.yaml", "--set-json", "network.openbao.peers=[]"); err == nil || !strings.Contains(err.Error(), "network.openbao.peers") {
		t.Errorf("no OpenBao peers: %v", err)
	}
	if _, err := Render("values-kind.yaml", "--set", "gateCert.openbao="); err == nil || !strings.Contains(err.Error(), "gateCert.openbao is required") {
		t.Errorf("no OpenBao address: %v", err)
	}
}
