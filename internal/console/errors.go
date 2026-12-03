package console

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/ws4charlie/quorum-vault/internal/auth"
)

// The stable error codes of /console/v1. A body is flat: {"error": "<code>", "message": "..."}, and a 400 adds "field". A client branches on the
// code; the message is for people and may change.
const (
	CodeInvalidRequest      = "invalid_request"      // 400; "field" names the query parameter or body field
	CodeUnauthorized        = "unauthenticated"      // 401, with WWW-Authenticate
	CodeForbidden           = "forbidden"            // 403: the token's roles do not allow the route
	CodeOrgMismatch         = "org_mismatch"         // 403: the token's org is missing or is not this Vault's org
	CodeNotFound            = "not_found"            // 404
	CodeIdempotencyConflict = "idempotency_conflict" // 409: the Idempotency-Key was used with another request
	CodeRateLimited         = "rate_limited"         // 429, with Retry-After
	CodeInternal            = "internal"             // 500
	CodeUnavailable         = "unavailable"          // 503
)

// Error is a refusal in the console's shape.
type Error struct {
	Status  int
	Code    string
	Message string
	Field   string // 400 only
	// Header is added to the response (WWW-Authenticate, Retry-After).
	Header http.Header
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// BadRequest is a 400 that names the field.
func BadRequest(field, msg string) *Error {
	return &Error{Status: http.StatusBadRequest, Code: CodeInvalidRequest, Message: msg, Field: field}
}

// WriteError sends e. Nothing about the server's insides goes into a 500: the cause is logged, the client sees "internal error".
func WriteError(w http.ResponseWriter, e *Error) {
	for k, v := range e.Header {
		for _, x := range v {
			w.Header().Add(k, x)
		}
	}
	body := map[string]string{"error": e.Code, "message": e.Message}
	if e.Field != "" {
		body["field"] = e.Field
	}
	WriteJSON(w, e.Status, body)
}

// WriteJSON sends v as JSON.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// fromFailure turns the authenticator's refusal into the console's shape. The challenge names this API's realm, not the core's.
func fromFailure(f *auth.Failure) *Error {
	e := &Error{Status: f.Status, Message: f.Message}
	switch f.Status {
	case http.StatusUnauthorized:
		e.Code = CodeUnauthorized
	case http.StatusForbidden:
		e.Code = CodeForbidden
	default:
		e.Code = CodeInternal
	}
	if f.Challenge != "" {
		e.Header = http.Header{"Www-Authenticate": {strings.ReplaceAll(f.Challenge, `realm="qv-core"`, `realm="qv-console"`)}}
	}
	return e
}
