package idp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// KeycloakConfig is what the adapter is given.
//
// The adapter's own credential is a service-account client of the same realm (client credentials), NOT the realm admin's password. Its service account holds these roles of the
// realm-management client (deploy/keycloak/quorumvault-realm.json has it for the dev realm as qv-idp-admin):
//
//	manage-clients  create and update clients, read and regenerate any client's secret, set scope mappings and mappers
//	manage-users    read users and service-account users, change realm role mappings
//	view-realm      read the realm's roles
//
// THE REAL BLAST RADIUS: these are REALM-WIDE. With them the holder can create users and give them any realm role (console-admin, approver, ...), edit any client (the console's
// redirect URIs, mappers, secrets) and read every client's secret. The adapter's own code does none of that, but whoever steals the credential, or the worker, can. That is why the
// adapter is for dev and test only (the chart and the worker refuse it otherwise). Keycloak's fine-grained admin permissions (v2, in the repo's Keycloak 26.4.7) do not fit: they bind
// to named resources or to a whole resource type, with no pattern such as agentgate-*, and creating a client needs the type-wide permission (a client that does not exist yet has no
// permission of its own): see V11-r2. A production adapter needs a different design (V13 precondition).
type KeycloakConfig struct {
	BaseURL        string // https://keycloak.example:8443 (no path)
	Realm          string // the realm that holds the Gate clients and the adapter's own client
	CredentialsDir string // a mounted Secret: files client_id and client_secret (read on every token request, so a rotated Secret is picked up)
	HTTP           *http.Client
	Now            func() time.Time
	AllowHTTP      bool // an http:// Keycloak URL (dev and test only; the credential and the secrets would cross in clear)
}

// Keycloak is the Keycloak implementation of Adapter.
type Keycloak struct {
	cfg KeycloakConfig
	mu  sync.Mutex
	tok string
	exp time.Time
}

// NewKeycloak checks the configuration.
func NewKeycloak(cfg KeycloakConfig) (*Keycloak, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && cfg.AllowHTTP)) || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("%w: the Keycloak URL must be https://host[:port] (http only in dev and test), got %q", ErrInvalid, cfg.BaseURL)
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.Realm == "" || cfg.CredentialsDir == "" {
		return nil, fmt.Errorf("%w: realm and credentials directory are required", ErrInvalid)
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 20 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Keycloak{cfg: cfg}, nil
}

// The realm's default roles that a Gate's service account gets on creation and that are taken off it.
func defaultRoles(realm string) map[string]bool {
	return map[string]bool{"default-roles-" + realm: true, "offline_access": true, "uma_authorization": true}
}

// Attributes the adapter puts on a client it makes: the marker, the flow that made it, and where its secret was first delivered. A client without the marker is not the
// adapter's and is never adopted; the delivery tag is what stops a second flow from asking for a live client's secret to be sent to a key or Secret of its own.
const (
	attrManaged  = "qv.managed"
	attrFlow     = "qv.flow"
	attrDelivery = "qv.delivery"
)

// protocol mapper names the adapter owns on a Gate's client
const (
	mapperRoles    = "qv-gate-roles"
	mapperAudience = "qv-gate-audience"
)

// ---- HTTP ----

type kcRole struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

func (k *Keycloak) token(ctx context.Context, force bool) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !force && k.tok != "" && k.cfg.Now().Before(k.exp.Add(-30*time.Second)) {
		return k.tok, nil
	}
	id, err := os.ReadFile(filepath.Join(k.cfg.CredentialsDir, "client_id"))
	if err != nil {
		return "", &RefusedError{Reason: "the adapter's client credentials cannot be read from the mounted Secret (client_id)"}
	}
	sec, err := os.ReadFile(filepath.Join(k.cfg.CredentialsDir, "client_secret"))
	if err != nil {
		return "", &RefusedError{Reason: "the adapter's client credentials cannot be read from the mounted Secret (client_secret)"}
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {strings.TrimSpace(string(id))}, "client_secret": {strings.TrimSpace(string(sec))}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, k.cfg.BaseURL+"/realms/"+url.PathEscape(k.cfg.Realm)+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := k.cfg.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: token request: %v", ErrTransient, redactErr(err))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
		return "", fmt.Errorf("%w: token request: HTTP %d", ErrTransient, resp.StatusCode)
	default:
		return "", &RefusedError{Reason: fmt.Sprintf("Keycloak refused the adapter's own client credentials (HTTP %d): check the mounted Secret and that the client exists", resp.StatusCode)}
	}
	var t struct {
		Access string `json:"access_token"`
		Expiry int    `json:"expires_in"`
	}
	if json.Unmarshal(body, &t) != nil || t.Access == "" {
		return "", fmt.Errorf("%w: token request: no access token in the answer", ErrTransient)
	}
	k.tok, k.exp = t.Access, k.cfg.Now().Add(time.Duration(t.Expiry)*time.Second)
	return k.tok, nil
}

// redactErr keeps the cause of a transport error without a URL's query or userinfo (a url.Error prints the URL).
func redactErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Op + ": " + ue.Err.Error()
	}
	return err.Error()
}

// do calls the admin API. A 401 renews the token once. A transport error, 5xx or 429 is ErrTransient. Other non-2xx is an *APIError with the IdP's errorMessage only
// (never the body: the one call whose body holds a secret, the client-secret read, is decoded by its caller and its errors name no body).
func (k *Keycloak) do(ctx context.Context, op, method, path string, in, out any) (int, http.Header, error) {
	var payload []byte
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return 0, nil, err
		}
	}
	for attempt := 0; ; attempt++ {
		tok, err := k.token(ctx, attempt > 0)
		if err != nil {
			return 0, nil, err
		}
		req, _ := http.NewRequestWithContext(ctx, method, k.cfg.BaseURL+"/admin/realms/"+url.PathEscape(k.cfg.Realm)+path, bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+tok)
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := k.cfg.HTTP.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("%w: %s: %v", ErrTransient, op, redactErr(err))
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusUnauthorized && attempt == 0:
			continue
		case resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests:
			return resp.StatusCode, resp.Header, fmt.Errorf("%w: %s: HTTP %d", ErrTransient, op, resp.StatusCode)
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			if out != nil && len(body) > 0 {
				if err := json.Unmarshal(body, out); err != nil {
					return resp.StatusCode, resp.Header, fmt.Errorf("idp: %s: the answer is not the JSON expected", op)
				}
			}
			return resp.StatusCode, resp.Header, nil
		default:
			var e struct {
				Msg string `json:"errorMessage"`
			}
			_ = json.Unmarshal(body, &e)
			return resp.StatusCode, resp.Header, &APIError{Status: resp.StatusCode, Op: op, Msg: e.Msg}
		}
	}
}

func isStatus(err error, code int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == code
}

// ---- the client as the adapter wants it ----

type kcClient struct {
	ID                        string            `json:"id,omitempty"`
	ClientID                  string            `json:"clientId"`
	Name                      string            `json:"name,omitempty"`
	Enabled                   bool              `json:"enabled"`
	Protocol                  string            `json:"protocol,omitempty"`
	PublicClient              bool              `json:"publicClient"`
	BearerOnly                bool              `json:"bearerOnly"`
	ClientAuthenticatorType   string            `json:"clientAuthenticatorType,omitempty"`
	ServiceAccountsEnabled    bool              `json:"serviceAccountsEnabled"`
	StandardFlowEnabled       bool              `json:"standardFlowEnabled"`
	DirectAccessGrantsEnabled bool              `json:"directAccessGrantsEnabled"`
	ImplicitFlowEnabled       bool              `json:"implicitFlowEnabled"`
	FullScopeAllowed          bool              `json:"fullScopeAllowed"`
	DefaultClientScopes       []string          `json:"defaultClientScopes"`
	OptionalClientScopes      []string          `json:"optionalClientScopes"`
	ProtocolMappers           []kcMapper        `json:"protocolMappers,omitempty"`
	Attributes                map[string]string `json:"attributes,omitempty"`
	RedirectURIs              []string          `json:"redirectUris,omitempty"`
	AuthorizationServices     bool              `json:"authorizationServicesEnabled"`
}

type kcMapper struct {
	ID             string            `json:"id,omitempty"`
	Name           string            `json:"name"`
	Protocol       string            `json:"protocol"`
	ProtocolMapper string            `json:"protocolMapper"`
	Config         map[string]string `json:"config"`
}

func wantMappers(audience string) []kcMapper {
	return []kcMapper{
		{Name: mapperRoles, Protocol: "openid-connect", ProtocolMapper: "oidc-usermodel-realm-role-mapper", Config: map[string]string{
			"claim.name": "roles", "jsonType.label": "String", "multivalued": "true", "access.token.claim": "true", "id.token.claim": "false",
			"userinfo.token.claim": "false", "introspection.token.claim": "true"}},
		{Name: mapperAudience, Protocol: "openid-connect", ProtocolMapper: "oidc-audience-mapper", Config: map[string]string{
			"included.custom.audience": audience, "access.token.claim": "true", "id.token.claim": "false", "introspection.token.claim": "true"}},
	}
}

func sameConfig(have, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func sortedEq(a, b []string) bool {
	a, b = append([]string(nil), a...), append([]string(nil), b...)
	sort.Strings(a)
	sort.Strings(b)
	return strings.Join(a, "\x00") == strings.Join(b, "\x00")
}

func (k *Keycloak) findClient(ctx context.Context, clientID string) (*kcClient, error) {
	var list []kcClient
	if _, _, err := k.do(ctx, "find client", http.MethodGet, "/clients?clientId="+url.QueryEscape(clientID), nil, &list); err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ClientID == clientID {
			var full kcClient
			if _, _, err := k.do(ctx, "read client", http.MethodGet, "/clients/"+url.PathEscape(list[i].ID), nil, &full); err != nil {
				return nil, err
			}
			return &full, nil
		}
	}
	return nil, nil
}

// EnsureGateClient implements Adapter.
func (k *Keycloak) EnsureGateClient(ctx context.Context, spec GateClientSpec) (ClientRef, Secret, error) {
	if err := spec.Validate(); err != nil {
		return ClientRef{}, Secret{}, err
	}
	clientID, _ := spec.ClientID()
	ref := ClientRef{ClientID: clientID, Audience: spec.Audience}

	// the role must exist: the adapter cannot make roles (that needs manage-realm)
	var role kcRole
	if _, _, err := k.do(ctx, "read role gate", http.MethodGet, "/roles/"+GateRole, nil, &role); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return ref, Secret{}, &RefusedError{Reason: fmt.Sprintf("the realm has no role %q: create it once in realm %q (the adapter's client may not create roles)", GateRole, k.cfg.Realm)}
		}
		return ref, Secret{}, err
	}

	c, err := k.findClient(ctx, clientID)
	if err != nil {
		return ref, Secret{}, err
	}
	if c == nil {
		body := map[string]any{"clientId": clientID, "name": "Service identity: Gate " + strings.TrimPrefix(clientID, "agentgate-") + " (client credentials)", "enabled": true,
			"protocol": "openid-connect", "publicClient": false, "bearerOnly": false, "clientAuthenticatorType": "client-secret", "serviceAccountsEnabled": true,
			"standardFlowEnabled": false, "directAccessGrantsEnabled": false, "implicitFlowEnabled": false, "fullScopeAllowed": false,
			"defaultClientScopes": []string{"basic"}, "optionalClientScopes": []string{}, "protocolMappers": wantMappers(spec.Audience),
			"attributes": map[string]string{attrManaged: "true", attrFlow: spec.Owner, attrDelivery: spec.DeliveryTag}}
		if _, _, err := k.do(ctx, "create client", http.MethodPost, "/clients", body, nil); err != nil && !isStatus(err, http.StatusConflict) {
			return ref, Secret{}, err
		}
		if c, err = k.findClient(ctx, clientID); err != nil || c == nil {
			if err == nil {
				err = fmt.Errorf("%w: the client made is not found", ErrTransient)
			}
			return ref, Secret{}, err
		}
		ref.Created = true
		ref.Changed = append(ref.Changed, "client")
	} else {
		if c.Attributes[attrManaged] != "true" {
			return ref, Secret{}, &RefusedError{Reason: fmt.Sprintf("client %s already exists and was not made by this adapter (no %s marker): it is never adopted, so that no one can have the secret of a live client delivered to them; use another slug", clientID, attrManaged)}
		}
		if c.Attributes[attrDelivery] != spec.DeliveryTag {
			return ref, Secret{}, &RefusedError{Reason: fmt.Sprintf("client %s was made for another delivery target: its secret is not handed out again to a different Secret or key. To move it, rotate the secret (a console-admin's rotation), or use another slug", clientID)}
		}
		if err := k.refuseForeign(c); err != nil {
			return ref, Secret{}, err
		}
	}
	ref.InternalID = c.ID

	// the client's own settings: tightened to what the adapter wants, never loosened (every wanted value is the strictest)
	var drift []string
	if !c.Enabled {
		drift = append(drift, "enabled")
	}
	if c.PublicClient || c.BearerOnly || c.ClientAuthenticatorType != "client-secret" {
		drift = append(drift, "confidential client")
	}
	if !c.ServiceAccountsEnabled {
		drift = append(drift, "service account")
	}
	if c.StandardFlowEnabled || c.DirectAccessGrantsEnabled || c.ImplicitFlowEnabled {
		drift = append(drift, "client credentials only")
	}
	if c.FullScopeAllowed {
		drift = append(drift, "scope limited to the role gate")
	}
	if !ref.Created && len(drift) > 0 {
		var raw map[string]any
		if _, _, err := k.do(ctx, "read client", http.MethodGet, "/clients/"+url.PathEscape(c.ID), nil, &raw); err != nil {
			return ref, Secret{}, err
		}
		for key, v := range map[string]any{"enabled": true, "publicClient": false, "bearerOnly": false, "clientAuthenticatorType": "client-secret", "serviceAccountsEnabled": true,
			"standardFlowEnabled": false, "directAccessGrantsEnabled": false, "implicitFlowEnabled": false, "fullScopeAllowed": false} {
			raw[key] = v
		}
		if _, _, err := k.do(ctx, "update client", http.MethodPut, "/clients/"+url.PathEscape(c.ID), raw, nil); err != nil {
			return ref, Secret{}, err
		}
		ref.Changed = append(ref.Changed, drift...)
	}

	// the mappers: the roles claim and the audience
	have := map[string]kcMapper{}
	for _, m := range c.ProtocolMappers {
		have[m.Name] = m
	}
	for _, w := range wantMappers(spec.Audience) {
		h, ok := have[w.Name]
		switch {
		case !ok:
			if ref.Created {
				continue // made with the client
			}
			if _, _, err := k.do(ctx, "add mapper "+w.Name, http.MethodPost, "/clients/"+url.PathEscape(c.ID)+"/protocol-mappers/models", w, nil); err != nil {
				return ref, Secret{}, err
			}
			ref.Changed = append(ref.Changed, "mapper "+w.Name)
		case h.ProtocolMapper != w.ProtocolMapper || !sameConfig(h.Config, w.Config):
			w.ID = h.ID
			if _, _, err := k.do(ctx, "update mapper "+w.Name, http.MethodPut, "/clients/"+url.PathEscape(c.ID)+"/protocol-mappers/models/"+url.PathEscape(h.ID), w, nil); err != nil {
				return ref, Secret{}, err
			}
			ref.Changed = append(ref.Changed, "mapper "+w.Name)
		}
	}

	// scope mapping: with fullScopeAllowed off the token can carry only the realm roles mapped here, which is gate alone
	var scoped []kcRole
	if _, _, err := k.do(ctx, "read scope mappings", http.MethodGet, "/clients/"+url.PathEscape(c.ID)+"/scope-mappings/realm", nil, &scoped); err != nil {
		return ref, Secret{}, err
	}
	hasGate, extra := false, []kcRole{}
	for _, r := range scoped {
		if r.Name == GateRole {
			hasGate = true
		} else {
			extra = append(extra, r)
		}
	}
	if !hasGate {
		if _, _, err := k.do(ctx, "map scope", http.MethodPost, "/clients/"+url.PathEscape(c.ID)+"/scope-mappings/realm", []kcRole{role}, nil); err != nil {
			return ref, Secret{}, err
		}
		ref.Changed = append(ref.Changed, "scope gate")
	}
	if len(extra) > 0 {
		if _, _, err := k.do(ctx, "unmap scope", http.MethodDelete, "/clients/"+url.PathEscape(c.ID)+"/scope-mappings/realm", extra, nil); err != nil {
			return ref, Secret{}, err
		}
		ref.Changed = append(ref.Changed, "scope extra roles removed")
	}

	// the service account's roles: gate, nothing else
	var sa struct {
		ID string `json:"id"`
	}
	if _, _, err := k.do(ctx, "read service account", http.MethodGet, "/clients/"+url.PathEscape(c.ID)+"/service-account-user", nil, &sa); err != nil {
		return ref, Secret{}, err
	}
	var maps struct {
		Realm   []kcRole                   `json:"realmMappings"`
		Clients map[string]json.RawMessage `json:"clientMappings"`
	}
	if _, _, err := k.do(ctx, "read role mappings", http.MethodGet, "/users/"+url.PathEscape(sa.ID)+"/role-mappings", nil, &maps); err != nil {
		return ref, Secret{}, err
	}
	if len(maps.Clients) > 0 {
		return ref, Secret{}, &RefusedError{Reason: fmt.Sprintf("client %s's service account holds client roles (%s): a Gate's client may hold the realm role %q only; remove them or use another slug", clientID, keys(maps.Clients), GateRole)}
	}
	defaults := defaultRoles(k.cfg.Realm)
	var strip []kcRole
	var foreign []string
	gateMapped := false
	for _, r := range maps.Realm {
		switch {
		case r.Name == GateRole:
			gateMapped = true
		case defaults[r.Name]:
			strip = append(strip, r)
		default:
			foreign = append(foreign, r.Name)
		}
	}
	if len(foreign) > 0 {
		sort.Strings(foreign)
		return ref, Secret{}, &RefusedError{Reason: fmt.Sprintf("client %s already exists and its service account holds other roles (%s): a Gate's client may hold the realm role %q only; remove them or use another slug", clientID, strings.Join(foreign, ", "), GateRole)}
	}
	if !gateMapped {
		if _, _, err := k.do(ctx, "map role gate", http.MethodPost, "/users/"+url.PathEscape(sa.ID)+"/role-mappings/realm", []kcRole{role}, nil); err != nil {
			return ref, Secret{}, err
		}
		ref.Changed = append(ref.Changed, "role gate")
	}
	if len(strip) > 0 {
		if _, _, err := k.do(ctx, "strip default roles", http.MethodDelete, "/users/"+url.PathEscape(sa.ID)+"/role-mappings/realm", strip, nil); err != nil {
			return ref, Secret{}, err
		}
		ref.Changed = append(ref.Changed, "default roles stripped")
	}
	// the end state, read back: the service account's effective realm roles are exactly {gate}
	var eff []kcRole
	if _, _, err := k.do(ctx, "read effective roles", http.MethodGet, "/users/"+url.PathEscape(sa.ID)+"/role-mappings/realm/composite", nil, &eff); err != nil {
		return ref, Secret{}, err
	}
	names := make([]string, 0, len(eff))
	for _, r := range eff {
		names = append(names, r.Name)
	}
	if !sortedEq(names, []string{GateRole}) {
		return ref, Secret{}, &RefusedError{Reason: fmt.Sprintf("client %s's service account would carry the roles %v, not only %q", clientID, names, GateRole)}
	}
	ref.Roles = []string{GateRole}

	sec, err := k.secret(ctx, c.ID, false)
	if err != nil {
		return ref, Secret{}, err
	}
	return ref, sec, nil
}

func keys(m map[string]json.RawMessage) string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// refuseForeign refuses an existing client that has scopes or mappers the adapter did not put there: they could put other roles or claims into the token.
func (k *Keycloak) refuseForeign(c *kcClient) error {
	var extra []string
	for _, s := range c.DefaultClientScopes {
		if s != "basic" && s != "service_account" { // service_account: Keycloak adds it to every client with a service account (it only adds client_id, clientHost, clientAddress)
			extra = append(extra, "default scope "+s)
		}
	}
	for _, s := range c.OptionalClientScopes {
		extra = append(extra, "optional scope "+s)
	}
	if c.AuthorizationServices {
		extra = append(extra, "authorization services")
	}
	if len(c.RedirectURIs) > 0 {
		extra = append(extra, "redirect URIs")
	}
	for _, m := range c.ProtocolMappers {
		if m.Name != mapperRoles && m.Name != mapperAudience {
			extra = append(extra, "mapper "+m.Name)
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		return &RefusedError{Reason: fmt.Sprintf("client %s already exists with settings the adapter will not take over (%s): they can add roles or claims to its token; remove them or use another slug", c.ClientID, strings.Join(extra, ", "))}
	}
	return nil
}

// secret reads the client's secret; regenerate makes a new one. A client without a secret yet gets one.
func (k *Keycloak) secret(ctx context.Context, id string, regenerate bool) (Secret, error) {
	var out struct {
		Value string `json:"value"`
	}
	method := http.MethodGet
	if regenerate {
		method = http.MethodPost
	}
	if _, _, err := k.do(ctx, "client secret", method, "/clients/"+url.PathEscape(id)+"/client-secret", nil, &out); err != nil {
		return Secret{}, err
	}
	if out.Value == "" && !regenerate {
		return k.secret(ctx, id, true)
	}
	if out.Value == "" {
		return Secret{}, fmt.Errorf("%w: Keycloak gave no client secret", ErrTransient)
	}
	return NewSecret(out.Value), nil
}

// RotateGateSecret implements Adapter. Only a client whose id is agentgate-<slug> and that carries the adapter's marker (one it made) is rotated. The caller decides who may ask for a
// rotation (a console-admin; there is no flow for it yet) and where the new secret goes.
func (k *Keycloak) RotateGateSecret(ctx context.Context, clientID string) (Secret, error) {
	slug, ok := strings.CutPrefix(clientID, "agentgate-")
	if !ok || !reSlug.MatchString(slug) {
		return Secret{}, fmt.Errorf("%w: %q is not a Gate client id", ErrInvalid, clientID)
	}
	c, err := k.findClient(ctx, clientID)
	if err != nil {
		return Secret{}, err
	}
	if c == nil {
		return Secret{}, &RefusedError{Reason: fmt.Sprintf("client %s does not exist", clientID)}
	}
	if c.Attributes[attrManaged] != "true" {
		return Secret{}, &RefusedError{Reason: fmt.Sprintf("client %s was not made by this adapter: its secret is not rotated here", clientID)}
	}
	if err := k.refuseForeign(c); err != nil {
		return Secret{}, err
	}
	return k.secret(ctx, c.ID, true)
}

var _ Adapter = (*Keycloak)(nil)
