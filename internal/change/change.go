// Package change is what a change request is made of: the kinds registry (which payloads exist, how each is checked and put into words) and the canonical
// bytes approvers sign. It has no database and no HTTP; internal/custody stores and approves, internal/console proposes and lists.
//
// # Canonical bytes
//
// The statement an approver signs over is
//
//	"qv-change-v1\n" then seven fields in this order, each a 4-byte big-endian length followed by the bytes:
//	id, org, kind, requested_by, created_at, expires_at, payload
//
// id is the change's UUID in its lower-case dashed form. created_at and expires_at are decimal Unix seconds. payload is the payload as compact JSON with the
// object keys sorted at every level, numbers as they were written, and no HTML escaping (see CanonicalJSON). The hash is the SHA-256 of these bytes. The
// domain prefix keeps a change's hash from ever being a withdrawal intent's hash ("qv-intent-v2\n").
//
// The id is in the bytes (the spec of the design lists org, kind, requested_by, created_at, expires_at and payload): without it two identical requests in
// the same second would have the same hash, and an approval of one would be an approval of the other.
package change

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"time"
)

// Domain is the prefix of the canonical bytes.
const Domain = "qv-change-v1\n"

// Header is the fields a canonical statement binds.
type Header struct {
	ID          string // UUID, lower case, dashed
	Org         string
	Kind        string
	RequestedBy string
	CreatedAt   time.Time // whole seconds (Canonical uses Unix seconds)
	ExpiresAt   time.Time
}

// Canonical returns the bytes approvers sign over for h and the payload (valid JSON). The payload is written in its canonical form.
func Canonical(h Header, payload []byte) ([]byte, error) {
	pj, err := CanonicalJSON(payload)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString(Domain)
	for _, f := range [][]byte{[]byte(h.ID), []byte(h.Org), []byte(h.Kind), []byte(h.RequestedBy),
		[]byte(strconv.FormatInt(h.CreatedAt.Unix(), 10)), []byte(strconv.FormatInt(h.ExpiresAt.Unix(), 10)), pj} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(f)))
		b.Write(n[:])
		b.Write(f)
	}
	return b.Bytes(), nil
}

// Hash is the SHA-256 of the canonical bytes: what an approver's passkey signs as its challenge.
func Hash(canonical []byte) [32]byte { return sha256.Sum256(canonical) }

// Fields is a change read back from its canonical bytes: what the approval page shows, so what is shown is what is signed. It throws away nothing and
// trusts nothing outside the bytes.
type Fields struct {
	Header
	Payload json.RawMessage
}

// Parse reads canonical bytes. It refuses anything that is not exactly one canonical v1 statement (wrong prefix, missing or extra bytes, a number that is
// not a number, a payload that is not in canonical form).
func Parse(canonical []byte) (Fields, error) {
	var f Fields
	if !bytes.HasPrefix(canonical, []byte(Domain)) {
		return f, errors.New("change: not a change statement of this version")
	}
	rest := canonical[len(Domain):]
	var parts [7][]byte
	for i := range parts {
		if len(rest) < 4 {
			return f, errors.New("change: statement is cut short")
		}
		n := binary.BigEndian.Uint32(rest)
		rest = rest[4:]
		if uint64(n) > uint64(len(rest)) {
			return f, errors.New("change: statement is cut short")
		}
		parts[i], rest = rest[:n], rest[n:]
	}
	if len(rest) != 0 {
		return f, errors.New("change: statement has extra bytes")
	}
	created, err1 := strconv.ParseInt(string(parts[4]), 10, 64)
	expires, err2 := strconv.ParseInt(string(parts[5]), 10, 64)
	if err1 != nil || err2 != nil {
		return f, errors.New("change: a time in the statement is not a number")
	}
	f.Header = Header{ID: string(parts[0]), Org: string(parts[1]), Kind: string(parts[2]), RequestedBy: string(parts[3]),
		CreatedAt: time.Unix(created, 0).UTC(), ExpiresAt: time.Unix(expires, 0).UTC()}
	if again, err := CanonicalJSON(parts[6]); err != nil || !bytes.Equal(again, parts[6]) {
		return f, errors.New("change: the payload is not in canonical form")
	}
	f.Payload = json.RawMessage(parts[6])
	return f, nil
}

// CanonicalJSON writes valid JSON compactly with the keys of every object sorted (bytewise) and nothing escaped beyond what JSON requires (no < for <).
// Numbers keep the digits they were written with. Duplicate keys, trailing data and invalid JSON are errors.
func CanonicalJSON(in []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(in))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("change: payload is not JSON: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("change: payload has data after the JSON value")
	}
	if err := noDuplicateKeys(in); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := writeCanonical(&out, v); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func writeCanonical(b *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case json.Number:
		b.WriteString(x.String())
	case string:
		var s bytes.Buffer
		enc := json.NewEncoder(&s)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(x); err != nil {
			return err
		}
		b.Write(bytes.TrimRight(s.Bytes(), "\n"))
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, k); err != nil {
				return err
			}
			b.WriteByte(':')
			if err := writeCanonical(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("change: unexpected %T in a payload", v)
	}
	return nil
}

// noDuplicateKeys refuses an object with the same key twice (encoding/json keeps the last, which would let two readers see two payloads).
func noDuplicateKeys(in []byte) error {
	dec := json.NewDecoder(bytes.NewReader(in))
	var walk func() error
	walk = func() error {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		switch d {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k := kt.(string)
				if seen[k] {
					return fmt.Errorf("change: payload repeats the key %q", k)
				}
				seen[k] = true
				if err := walk(); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token() // the closing delimiter
		return err
	}
	return walk()
}
