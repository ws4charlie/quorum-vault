package idp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Secret delivery (C8). Two modes, chosen by the flow's params:
//
//	k8s_secret  the worker fills ONE named Secret in Gate's namespace (dev and kind by default). The chart pre-creates it, empty and Opaque; the worker's service account may
//	            only get and update that one Secret (resourceNames) and can create nothing: an unbounded create would let it mint a service-account-token Secret for any
//	            service account of that namespace. The worker refuses a Secret that is missing, not Opaque, or holds another client.
//	sealed      the secret is sealed to a public key Gate gave at flow start; only the ciphertext is kept (in the step's result) and Gate opens it with its private key.
//
// The plaintext reaches exactly two places: the Secret of Gate's namespace, or the sealed box. Not the flow record, audit, logs, errors or console responses.
const (
	ModeK8sSecret = "k8s_secret"
	ModeSealed    = "sealed"
)

// DeliveryRequest says how one secret is delivered.
type DeliveryRequest struct {
	Mode    string
	SealKey [32]byte // ModeSealed: Gate's public key
}

// Delivered is what the flow may record about a delivery: never the secret.
type Delivered struct {
	Mode   string
	Target string // k8s:<namespace>/<name>, or sealed:x25519
	Sealed string // ModeSealed: the ciphertext
	At     time.Time
}

// Deliverer hands a secret to Gate.
type Deliverer interface {
	Deliver(ctx context.Context, clientID string, s Secret, req DeliveryRequest) (Delivered, error)
	// Tag names where a request would send the secret (mode and sealing key, or the Secret): the adapter records it on a client it creates and refuses to hand the secret of that
	// client to another tag. It holds no secret.
	Tag(req DeliveryRequest) string
}

// Deliveries is the Deliverer of a worker: sealed always; k8s_secret when a K8s writer is configured.
type Deliveries struct {
	K8s *K8sSecret
	Now func() time.Time
}

// Deliver implements Deliverer.
func (d Deliveries) Deliver(ctx context.Context, clientID string, s Secret, req DeliveryRequest) (Delivered, error) {
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	switch req.Mode {
	case ModeSealed:
		blob, err := Seal(req.SealKey, clientID, s)
		if err != nil {
			return Delivered{}, err
		}
		return Delivered{Mode: ModeSealed, Target: "sealed:x25519", Sealed: blob, At: now().UTC()}, nil
	case ModeK8sSecret:
		if d.K8s == nil {
			return Delivered{}, &RefusedError{Reason: "this worker has no Kubernetes Secret delivery configured (k8s_secret)"}
		}
		target, err := d.K8s.Write(ctx, clientID, s)
		if err != nil {
			return Delivered{}, err
		}
		return Delivered{Mode: ModeK8sSecret, Target: target, At: now().UTC()}, nil
	}
	return Delivered{}, fmt.Errorf("%w: delivery mode %q (k8s_secret or sealed)", ErrInvalid, req.Mode)
}

// Tag implements Deliverer.
func (d Deliveries) Tag(req DeliveryRequest) string {
	switch req.Mode {
	case ModeSealed:
		h := sha256.Sum256(req.SealKey[:])
		return "sealed:" + hex.EncodeToString(h[:])
	case ModeK8sSecret:
		if d.K8s != nil {
			return "k8s_secret:" + d.K8s.Namespace + "/" + d.K8s.Name
		}
		return "k8s_secret:"
	}
	return req.Mode
}

var reK8sName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)

// K8sSecret writes one named Secret through the Kubernetes API with the pod's service account token.
type K8sSecret struct {
	APIURL    string // https://kubernetes.default.svc
	Namespace string
	Name      string
	TokenFile string // the projected service account token, read on every call (it rotates)
	HTTP      *http.Client
}

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount"

// InClusterK8sSecret configures the writer from the pod's environment: the API at KUBERNETES_SERVICE_HOST:PORT, the service account token and CA of the pod.
func InClusterK8sSecret(namespace, name string) (*K8sSecret, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("idp: not running in a cluster (KUBERNETES_SERVICE_HOST is unset)")
	}
	ca, err := os.ReadFile(saDir + "/ca.crt")
	if err != nil {
		return nil, fmt.Errorf("idp: the pod's service account CA: %w (is automountServiceAccountToken on?)", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("idp: the pod's service account CA is not PEM")
	}
	return NewK8sSecret("https://"+host+":"+port, namespace, name, saDir+"/token", &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}, false)
}

// NewK8sSecret checks the settings; http is refused unless allowHTTP (dev and test).
func NewK8sSecret(apiURL, namespace, name, tokenFile string, hc *http.Client, allowHTTP bool) (*K8sSecret, error) {
	u, err := url.Parse(apiURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && allowHTTP)) {
		return nil, fmt.Errorf("%w: the Kubernetes API URL %q must be https", ErrInvalid, apiURL)
	}
	if !reK8sName.MatchString(namespace) || !reK8sName.MatchString(name) {
		return nil, fmt.Errorf("%w: namespace and Secret name must be Kubernetes names", ErrInvalid)
	}
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	return &K8sSecret{APIURL: strings.TrimRight(apiURL, "/"), Namespace: namespace, Name: name, TokenFile: tokenFile, HTTP: hc}, nil
}

func (k *K8sSecret) call(ctx context.Context, method, path string, in, out any) (int, error) {
	tok, err := os.ReadFile(k.TokenFile)
	if err != nil {
		return 0, &RefusedError{Reason: "the worker has no service account token to write the Secret with (automountServiceAccountToken is off?)"}
	}
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, k.APIURL+path, body)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := k.HTTP.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%w: Kubernetes API: %s", ErrTransient, redactErr(err))
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return resp.StatusCode, fmt.Errorf("%w: Kubernetes API: HTTP %d", ErrTransient, resp.StatusCode)
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
		return resp.StatusCode, &RefusedError{Reason: fmt.Sprintf("the worker's service account may not %s the Secret %s/%s (HTTP %d): check the Role of the delivery", strings.ToLower(method), k.Namespace, k.Name, resp.StatusCode)}
	case resp.StatusCode >= 300:
		return resp.StatusCode, nil // the caller decides on 404 and 409
	}
	if out != nil && len(b) > 0 {
		_ = json.Unmarshal(b, out)
	}
	return resp.StatusCode, nil
}

// Write puts client_id and client_secret into the Secret the chart pre-created: the Secret must exist and be Opaque (the worker never creates one), be empty or hold the same
// client, and is updated. Another client's Secret is refused (one Secret per Gate). It returns the target for the audit event.
func (k *K8sSecret) Write(ctx context.Context, clientID string, s Secret) (string, error) {
	path := "/api/v1/namespaces/" + url.PathEscape(k.Namespace) + "/secrets/" + url.PathEscape(k.Name)
	var have map[string]any // the whole object: it is sent back with only its data changed, so its labels, annotations and owners (Helm's) stay as they are
	code, err := k.call(ctx, http.MethodGet, path, nil, &have)
	if err != nil {
		return "", err
	}
	typ, _ := have["type"].(string)
	switch {
	case code == http.StatusNotFound:
		return "", &RefusedError{Reason: fmt.Sprintf("the Secret %s/%s does not exist: the chart creates it (empty, Opaque); the worker never creates a Secret", k.Namespace, k.Name)}
	case code != http.StatusOK:
		return "", &APIError{Status: code, Op: "read Secret"}
	case typ != "Opaque":
		return "", &RefusedError{Reason: fmt.Sprintf("the Secret %s/%s is of type %q, not Opaque: refused", k.Namespace, k.Name, typ)}
	}
	data, _ := have["data"].(map[string]any)
	if cur, _ := data["client_id"].(string); cur != "" {
		if id, _ := base64.StdEncoding.DecodeString(cur); string(id) != clientID {
			return "", &RefusedError{Reason: fmt.Sprintf("the Secret %s/%s already holds another client's credentials: one Secret per Gate; configure another name", k.Namespace, k.Name)}
		}
	}
	have["data"] = map[string]string{"client_id": base64.StdEncoding.EncodeToString([]byte(clientID)), "client_secret": base64.StdEncoding.EncodeToString([]byte(s.Reveal()))}
	delete(have, "stringData")
	code, err = k.call(ctx, http.MethodPut, path, have, nil)
	if err != nil {
		return "", err
	}
	if code >= 300 {
		return "", &APIError{Status: code, Op: "update Secret"}
	}
	return "k8s:" + k.Namespace + "/" + k.Name, nil
}
