package console

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
)

// Paging of every list: ?limit= (default 50, at most 200) and ?cursor= (opaque). The answer is {"<plural>": [...], "next_cursor": string|null}.
// There are no offsets and no total counts. A cursor holds where the last row was (a key, not a position), so rows added or removed while a
// client pages never make it skip or repeat one.
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

// Query checks the query of r: only the names in allowed (and limit and cursor, when paged is true) may be present, each at most once. An unknown or
// repeated name is a 400 that names it, so a typo in a filter is never ignored. It returns the values.
func Query(r *http.Request, paged bool, allowed ...string) (map[string]string, *Error) {
	ok := map[string]bool{}
	for _, a := range allowed {
		ok[a] = true
	}
	if paged {
		ok["limit"], ok["cursor"] = true, true
	}
	out := map[string]string{}
	for k, v := range r.URL.Query() {
		if !ok[k] {
			return nil, BadRequest(k, "unknown query parameter "+strconv.Quote(k))
		}
		if len(v) != 1 {
			return nil, BadRequest(k, "query parameter "+strconv.Quote(k)+" may appear once")
		}
		out[k] = v[0]
	}
	return out, nil
}

// Page is the paging of one request.
type Page struct {
	Limit  int
	Cursor string // the opaque cursor as sent; empty for the first page
}

// ParsePage reads limit and cursor from q (the map Query returned).
func ParsePage(q map[string]string) (Page, *Error) {
	p := Page{Limit: DefaultLimit, Cursor: q["cursor"]}
	if s, ok := q["limit"]; ok {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > MaxLimit {
			return Page{}, BadRequest("limit", "limit must be a whole number from 1 to "+strconv.Itoa(MaxLimit))
		}
		p.Limit = n
	}
	if len(p.Cursor) > 1024 {
		return Page{}, BadRequest("cursor", "cursor is not one this API gave")
	}
	return p, nil
}

// EncodeCursor makes the opaque cursor for a position (any JSON value).
func EncodeCursor(pos any) (string, error) {
	b, err := json.Marshal(pos)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// DecodeCursor reads a cursor into pos. A cursor that does not decode, or has fields that are not pos's, is a 400 on "cursor": a client never
// builds one itself, and a handler uses the decoded values only as bound query parameters.
func DecodeCursor(c string, pos any) *Error {
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		err = dec.Decode(pos)
	}
	if err != nil {
		return BadRequest("cursor", "cursor is not one this API gave")
	}
	return nil
}
