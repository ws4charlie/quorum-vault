package approvecli

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/ws4charlie/quorum-vault/internal/change"
)

// CheckedChange is a change request's statement that this CLI has checked: the hash recomputed from the canonical bytes, the fields read from them.
type CheckedChange struct {
	Fields   change.Fields
	Hash     [32]byte
	Summary  change.Summary
	Required int
	Status   string
}

// CheckChange recomputes the hash of a change's canonical bytes (standard base64, as GET /v2/changes/{id}/intent gives them), compares it with the core's,
// and reads the statement. Everything printed comes from these bytes, never from the JSON beside them.
func CheckChange(canonicalB64, hashHex, wantedID string) (*CheckedChange, error) {
	canon, err := base64.StdEncoding.DecodeString(canonicalB64)
	if err != nil {
		return nil, errors.New("the core's canonical statement is not base64")
	}
	h := change.Hash(canon)
	if hex.EncodeToString(h[:]) != strings.ToLower(hashHex) {
		return nil, errors.New("the hash the core sent is not the hash of the statement")
	}
	f, err := change.Parse(canon)
	if err != nil {
		return nil, fmt.Errorf("the statement does not read: %w", err)
	}
	if f.ID != wantedID {
		return nil, fmt.Errorf("the statement is for change %s, not %s", f.ID, wantedID)
	}
	return &CheckedChange{Fields: f, Hash: h, Summary: change.Summarize(f.Kind, f.Payload)}, nil
}

// fetchChange gets the statement of a change and checks it.
func (c *cli) fetchChange(ctx context.Context, id string) (*CheckedChange, error) {
	code, hdr, b, err := c.core(ctx, http.MethodGet, "/v2/changes/"+url.PathEscape(id)+"/intent", nil)
	if err != nil {
		return nil, err
	}
	if code == http.StatusUnauthorized && strings.Contains(hdr.Get("WWW-Authenticate"), "insufficient_user_authentication") {
		return nil, errors.New("the core wants a fresher sign-in: run the command again and sign in when asked")
	}
	if code != 200 {
		return nil, fmt.Errorf("the core answered %d: %s", code, changeErrText(b))
	}
	var r struct {
		Hash      string `json:"hash"`
		Canonical string `json:"canonical"`
		Required  int    `json:"approvals_required"`
		Status    string `json:"status"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("the core's answer is not JSON: %w", err)
	}
	ch, err := CheckChange(r.Canonical, r.Hash, id)
	if err != nil {
		return nil, fmt.Errorf("REFUSED. %w. Nothing was signed", err)
	}
	ch.Required, ch.Status = r.Required, r.Status
	return ch, nil
}

// changeErrText reads a change route's refusal: {"error": "<code>", "message": "..."}, or the older {"error": "..."}.
func changeErrText(b []byte) string {
	var e struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	_ = json.Unmarshal(b, &e)
	if e.Message != "" {
		return e.Error + ": " + e.Message
	}
	return e.Error
}

// writeoffOrder is the order a btc_writeoff's fields are printed in: what the approver must compare first.
var writeoffOrder = []struct{ key, label string }{
	{"outpoint", "Output"}, {"value", "Value"}, {"account", "Account"}, {"incident", "Incident"}, {"reason", "Reason"},
	{"holding", "Held in"}, {"record", "Record"}, {"chain", "Chain"},
}

func (c *cli) printChange(ch *CheckedChange) {
	f := ch.Fields
	c.out("\n%s\n\n", ch.Summary.Text)
	row := func(k, v string) { c.out("  %-16s %s\n", k, v) }
	row("Change", f.ID)
	row("Kind", f.Kind)
	shown := map[string]bool{}
	if f.Kind == change.KindBTCWriteoff {
		for _, o := range writeoffOrder {
			row(o.label, ch.Summary.Fields[o.key])
			shown[o.key] = true
		}
		shown["requested_by"] = true
	}
	var rest []string
	for k := range ch.Summary.Fields {
		if !shown[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	for _, k := range rest {
		row(k, ch.Summary.Fields[k])
	}
	row("Org", f.Org)
	row("Requested by", f.RequestedBy)
	row("Valid until", f.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"))
	if ch.Status != "" {
		row("Status", ch.Status)
	}
	if ch.Required > 0 {
		row("Approvals needed", strconv.Itoa(ch.Required))
	}
	row("Hash you sign", hex.EncodeToString(ch.Hash[:]))
	c.out("\nThe hash was computed here from the statement above and equals the hash the core sent.\n")
	if f.Kind == change.KindBTCWriteoff {
		c.out("Compare the output, value and incident with the incident record you received through another channel. Approving books this loss in the ledger.\n")
	}
}

func (c *cli) showOrApproveChange(ctx context.Context, id string) error {
	var rpID, origin string
	var credID []byte
	var err error
	if c.cmd == "approve-change" {
		if rpID, origin, credID, err = c.where(true); err != nil {
			return err
		}
	}
	ch, err := c.fetchChange(ctx, id)
	if err != nil {
		return err
	}
	c.printChange(ch)
	if c.cmd == "show-change" {
		return nil
	}
	tok, err := c.token(ctx)
	if err != nil {
		return err
	}
	actor, err := subjectOf(tok)
	if err != nil {
		return err
	}
	if ch.Fields.RequestedBy == actor {
		return errors.New("you requested this change: you cannot approve it")
	}
	if !c.o.yes {
		short := hex.EncodeToString(ch.Hash[:])[:8]
		c.out("\nTo approve, type the first 8 characters of the hash (%s): ", short)
		line, _ := bufio.NewReader(c.env.Stdin).ReadString('\n')
		if strings.TrimSpace(line) != short {
			return errors.New("not approved: the confirmation did not match")
		}
	}
	wa, err := c.assert(ctx, ch.Hash, rpID, origin, credID)
	if err != nil {
		return err
	}
	code, hdr, b, err := c.core(ctx, http.MethodPost, "/v2/changes/"+url.PathEscape(id)+"/approvals", map[string]any{"actor": actor, "webauthn": wa})
	if err != nil {
		return err
	}
	switch {
	case code == http.StatusUnauthorized && strings.Contains(hdr.Get("WWW-Authenticate"), "insufficient_user_authentication"):
		return errors.New("the core wants a fresher sign-in: run the command again and sign in when asked")
	case code != 200:
		return fmt.Errorf("not approved: the core answered %d: %s", code, changeErrText(b))
	}
	var ok struct {
		Status    string `json:"status"`
		Approvals int    `json:"approvals"`
		Required  int    `json:"approvals_required"`
	}
	_ = json.Unmarshal(b, &ok)
	c.out("\nApproval accepted by the core (approvals so far: %d of %d; the change is %s).\n", ok.Approvals, ok.Required, ok.Status)
	return nil
}
