// Package idp is the identity-provider adapter of the operator console's onboarding flows: it makes the OAuth client of a Gate (client credentials, the one role
// `gate`) in the IdP and hands the client's secret to Gate. The Keycloak adapter (keycloak.go) is the first implementation; delivery (deliver.go, seal.go) is
// separate, because how a secret reaches Gate does not depend on which IdP made it.
//
// The rules of the package:
//   - The secret is a Secret everywhere: it prints, marshals and logs as [redacted]; the only way to the value is Reveal, which delivery calls.
//   - The adapter holds nothing but what it is given: the IdP's URL and the path of a mounted file with the adapter's own client credentials.
//   - Everything it does is idempotent: a second call converges and changes nothing.
package idp

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
)

// Secret is an OAuth client secret. Its String, GoString, Format, MarshalJSON, MarshalText and LogValue all say [redacted], so a Secret that reaches a log line, an
// error, a JSON document or a %v by mistake shows nothing.
type Secret struct{ v string }

// NewSecret wraps a value.
func NewSecret(v string) Secret { return Secret{v: v} }

// Reveal returns the value. Call it only where the secret is handed to its recipient.
func (s Secret) Reveal() string { return s.v }

// Empty reports whether there is no value.
func (s Secret) Empty() bool { return s.v == "" }

const redacted = "[redacted]"

func (Secret) String() string               { return redacted }
func (Secret) GoString() string             { return redacted }
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Secret) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }

// GateRole is the one realm role a Gate's token carries.
const GateRole = "gate"

var reSlug = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// GateClientSpec says which client to ensure.
type GateClientSpec struct {
	Slug     string // 1-32 of [a-z0-9-], the slug of the Gate's certificate name business/agentgate-<slug> (custody.GateClientName): the client id is agentgate-<slug>
	Audience string // what the core expects in the token's aud (its -oidc-audience / QV_OIDC_AUDIENCE)
	// Owner is the id of the flow that asks (recorded on a client it creates). DeliveryTag names where the secret goes (Deliverer.Tag: the mode and the sealing key or the
	// Secret): a client the adapter made may have its secret handed out again only to the same tag. Both are required.
	Owner       string
	DeliveryTag string
}

// ClientID is agentgate-<slug>.
func (s GateClientSpec) ClientID() (string, error) {
	if !reSlug.MatchString(s.Slug) {
		return "", fmt.Errorf("%w: a Gate client slug is 1-32 characters of [a-z0-9-], got %q", ErrInvalid, s.Slug)
	}
	return "agentgate-" + s.Slug, nil
}

// Validate checks the spec.
func (s GateClientSpec) Validate() error {
	if _, err := s.ClientID(); err != nil {
		return err
	}
	if strings.TrimSpace(s.Audience) == "" {
		return fmt.Errorf("%w: the audience the core expects is required", ErrInvalid)
	}
	if s.Owner == "" || s.DeliveryTag == "" {
		return fmt.Errorf("%w: the owning flow and the delivery tag are required", ErrInvalid)
	}
	return nil
}

// ClientRef describes the client as it is now. It carries no secret.
type ClientRef struct {
	ClientID   string
	InternalID string   // the IdP's own id of the client
	Roles      []string // the roles of its service account: exactly {gate}
	Audience   string
	Created    bool     // this call made the client
	Changed    []string // what this call changed in an existing or new client (empty on a converged client)
}

// Adapter is what the onboarding flows need from an IdP.
type Adapter interface {
	// EnsureGateClient makes the client of the spec: client credentials only, the one role gate, the audience, no other role, scope or claim. It converges (a second
	// call changes nothing) and returns the client's secret. A client of that id that holds other roles or scopes is refused (*RefusedError), never changed.
	EnsureGateClient(ctx context.Context, spec GateClientSpec) (ClientRef, Secret, error)
	// RotateGateSecret makes a new secret for a client that EnsureGateClient made, and returns it. The old one stops working at once.
	RotateGateSecret(ctx context.Context, clientID string) (Secret, error)
}

var (
	// ErrInvalid is a spec that is wrong.
	ErrInvalid = errors.New("idp: invalid request")
	// ErrTransient wraps a failure that may pass: the IdP could not be reached, answered 5xx or 429, or refused the adapter's token while it was being renewed. A caller
	// waits and tries again.
	ErrTransient = errors.New("idp: the identity provider could not be reached or is busy")
)

// RefusedError is a refusal that retrying cannot change: the client exists and holds what this adapter will not take over (other roles, other scopes), or the
// realm lacks what it needs. Its text is fit for the console; it never has a secret in it.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "idp: refused: " + e.Reason }

// APIError is an unexpected answer of the IdP (a status that is neither success nor transient).
type APIError struct {
	Status int
	Op     string
	Msg    string // the IdP's errorMessage, when it gave one
}

func (e *APIError) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("idp: %s: HTTP %d: %s", e.Op, e.Status, e.Msg)
	}
	return fmt.Sprintf("idp: %s: HTTP %d", e.Op, e.Status)
}
