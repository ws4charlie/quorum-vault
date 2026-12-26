package main

// The pause of Gate's wallet (ci/kind/pause.sh, README "Stop and resume"): a gate setting that keeps every governed wallet governed, so nothing pays from its shard
// without a credential, and leaves no key that can sign one: its only Gate key is a public key nobody has the private half of, and no wallet has a fast-lane limit
// (an asset not listed has all three limits at 0). It is an ordinary signed version, so resume is one more version; `retired` is not used, it is for good.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/ws4charlie/quorum-vault/internal/gateway"
	"github.com/ws4charlie/quorum-vault/internal/partition"
)

const pausedKID = "kind-gate-paused"

// pausedKey is a hash, not a generated key: no private key for it was ever made.
func pausedKey() string {
	h := sha256.Sum256([]byte("quorumvault kind lane: Gate is paused, no private key exists for this value"))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// shownSetting is one line of `qv-approvers gate-show` (gateway.GateSetting.Describe).
type shownSetting struct {
	DB      string
	Version int64
	Keys    []string
	Wallets map[string]string // wallet id -> partition
}

func (s shownSetting) paused() bool { return len(s.Keys) == 1 && s.Keys[0] == pausedKID }

var (
	reShown  = regexp.MustCompile(`^(\S+)\s+version (\d+), audience "[^"]*", keys (\S*), wallets (.*) \(next version \d+\)$`)
	reWallet = regexp.MustCompile(`^(\S+) \(([^()]+)\)$`)
)

func parseShown(text string) ([]shownSetting, error) {
	var out []shownSetting
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "WARNING:") || strings.Contains(l, "no signed version:") {
			continue
		}
		m := reShown.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("gate-show line not understood: %q", l)
		}
		s := shownSetting{DB: m[1], Keys: strings.Split(m[3], ","), Wallets: map[string]string{}}
		s.Version, _ = strconv.ParseInt(m[2], 10, 64)
		for _, w := range strings.Split(m[4], ", ") {
			if w == "" {
				continue
			}
			wm := reWallet.FindStringSubmatch(w)
			if wm == nil {
				return nil, fmt.Errorf("gate-show wallet not understood: %q", w)
			}
			s.Wallets[wm[1]] = wm[2]
		}
		out = append(out, s)
	}
	return out, nil
}

// pauseSetting is the pause of setting in: the same audience, clocks and retired kids, every wallet of in and of the databases, none with a limit, and the dead key.
// A stop never fails on a disagreement: when the databases put one wallet on two partitions, or two wallets on one hot shard (the zone refuses such a setting), the
// database with the highest version wins, and notes says what lost.
func pauseSetting(in gateway.GateSettingFile, shown []shownSetting) (out gateway.GateSettingFile, notes []string, err error) {
	out = in
	out.Keys = []gateway.GateKeyFile{{KID: pausedKID, PublicKey: pausedKey()}}
	wallets, shards := map[string]string{}, map[string]string{} // wallet -> partition, hot shard -> wallet
	add := func(from, id, part string) {
		if p, ok := wallets[id]; ok {
			if p != part {
				notes = append(notes, fmt.Sprintf("%s has wallet %s on %s: the pause keeps it on %s, so %s is no longer Gate-governed there", from, id, part, p, part))
			}
			return
		}
		if other, ok := shards[shardOf(part)]; ok {
			notes = append(notes, fmt.Sprintf("%s has wallet %s on %s, which is wallet %s's shard: the pause keeps only wallet %s", from, id, part, other, other))
			return
		}
		wallets[id], shards[shardOf(part)] = part, id
	}
	dbs := append([]shownSetting(nil), shown...)
	sort.SliceStable(dbs, func(i, j int) bool { return dbs[i].Version > dbs[j].Version })
	for _, s := range dbs {
		ids := make([]string, 0, len(s.Wallets))
		for id := range s.Wallets {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			add(s.DB, id, s.Wallets[id])
		}
	}
	for _, w := range in.Wallets { // a wallet the databases know keeps the partition they have
		add("kind-gate's setting", w.WalletID, w.Partition)
	}
	if len(wallets) == 0 {
		return out, notes, errors.New("no Gate wallet: nothing to pause")
	}
	ids := make([]string, 0, len(wallets))
	for id := range wallets {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out.Wallets = nil
	for _, id := range ids {
		out.Wallets = append(out.Wallets, gateway.GateWalletFile{WalletID: id, Partition: wallets[id]})
	}
	return out, notes, nil
}

// shardOf is what the zone allows one wallet per: the hot shard of a partition, whatever its asset.
func shardOf(part string) string {
	if k, err := partition.Parse(part); err == nil {
		return string(k.ShardID())
	}
	return part
}

var guardNames = []string{"gateway", "cosigner-b", "cosigner-c"}

// exitNotPaused is the exit code of -check any-paused for a sure "no": a failure of any kind (1, a crash, a missing tool) is never read as one.
const exitNotPaused = 3

// anyPaused says whether a database shows the pause. It fails when it cannot tell: a line it does not understand, or a database with no line.
func anyPaused(text string) (bool, error) {
	shown, err := parseShown(text)
	if err != nil {
		return false, err
	}
	for _, n := range guardNames {
		if !regexp.MustCompile(`(?m)^` + n + `\s`).MatchString(text) {
			return false, fmt.Errorf("%s: not shown", n)
		}
	}
	for _, s := range shown {
		if s.paused() {
			return true, nil
		}
	}
	return false, nil
}

// checkShown fails unless each of the three databases is shown once and every one is paused (paused true) or none is.
func checkShown(shown []shownSetting, paused bool) error {
	state := map[string]bool{}
	for _, s := range shown {
		state[s.DB] = s.paused()
	}
	var bad []string
	for _, n := range guardNames {
		if p, ok := state[n]; !ok || p != paused {
			bad = append(bad, n)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("%s: not shown as %s", strings.Join(bad, ", "), map[bool]string{true: "paused", false: "resumed"}[paused])
	}
	return nil
}

// pastSetting is one row of a guard database's append-only gate_setting_changes: a whole signed setting, limits included. Envelope: it came as a console change.
type pastSetting struct {
	Version  int64           `json:"version"`
	Setting  json.RawMessage `json:"setting"`
	Envelope bool            `json:"envelope"`
}

// canonSetting is a setting in one form, to compare two: what is empty or in another order means the same.
func canonSetting(b []byte) (string, error) {
	var f gateway.GateSettingFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return "", err
	}
	return canonFile(f), nil
}

func canonFile(f gateway.GateSettingFile) string {
	f.Keys = append([]gateway.GateKeyFile(nil), f.Keys...)
	f.Retired = append([]string(nil), f.Retired...)
	f.Wallets = append([]gateway.GateWalletFile{}, f.Wallets...)
	sort.Slice(f.Keys, func(i, j int) bool { return f.Keys[i].KID < f.Keys[j].KID })
	sort.Strings(f.Retired)
	sort.Slice(f.Wallets, func(i, j int) bool { return f.Wallets[i].WalletID < f.Wallets[j].WalletID })
	j, _ := json.Marshal(f)
	return string(j)
}

// onlyOurs is the rule of resume: walking back from the newest row, a database has only pauses of kind-gate's own settings until one of those settings itself (or
// the start: a cluster restored while paused). Anything else is a change somebody signed, before the pause or during it, and putting kind-gate's setting back would undo it.
// own are the settings kind-gate has put in force on this cluster and the one it would put back. A pause of a wallet kind-gate did not make is not a pause of these.
// What is not is returned, as database:version, every one down to the newest setting of kind-gate's.
func onlyOurs(hist map[string][]pastSetting, own []gateway.GateSettingFile) (foreign []string, err error) {
	live, paused := map[string]bool{}, map[string]bool{}
	for _, f := range own {
		live[canonFile(f)] = true
		p, _, err := pauseSetting(f, nil)
		if err != nil {
			return nil, err
		}
		paused[canonFile(p)] = true
	}
	for _, n := range guardNames {
		rows, ok := hist[n]
		if !ok {
			return nil, fmt.Errorf("%s: its settings were not read", n)
		}
		for i := len(rows) - 1; i >= 0; i-- {
			c, err := canonSetting(rows[i].Setting)
			if err == nil && live[c] && !rows[i].Envelope {
				break
			}
			if err != nil || !paused[c] || rows[i].Envelope {
				foreign = append(foreign, fmt.Sprintf("%s:%d", n, rows[i].Version))
			}
		}
	}
	return foreign, nil
}

// checkDrop lets a resume go ahead: nothing foreign and nothing named to drop, or drop names exactly the foreign changes. An old value, or a change made after
// the operator looked, is another set and refuses.
func checkDrop(foreign []string, drop string) error {
	named := map[string]bool{}
	for _, d := range strings.FieldsFunc(drop, func(r rune) bool { return r == ',' || r == ' ' }) {
		named[d] = true
	}
	same := true
	set := map[string]bool{}
	for _, f := range foreign {
		set[f] = true
		same = same && named[f]
	}
	switch {
	case same && len(set) == len(named):
		return nil
	case len(foreign) == 0:
		return fmt.Errorf("QV_KIND_RESUME_DROP=%q names changes to drop, and there are none: unset it", drop)
	case len(named) > 0:
		return fmt.Errorf("QV_KIND_RESUME_DROP=%q is not the set of changes made by something other than kind-gate and kind-gate-pause: %s", drop, strings.Join(foreign, ","))
	}
	return fmt.Errorf("the Gate setting was changed by something other than kind-gate and kind-gate-pause: %s", strings.Join(foreign, ","))
}

// inForce fails unless the newest row of every database is exactly in.
func inForce(hist map[string][]pastSetting, in gateway.GateSettingFile) error {
	var bad []string
	for _, n := range guardNames {
		rows := hist[n]
		if len(rows) > 0 {
			if c, err := canonSetting(rows[len(rows)-1].Setting); err == nil && c == canonFile(in) {
				continue
			}
		}
		bad = append(bad, n)
	}
	if len(bad) > 0 {
		return fmt.Errorf("%s: kind-gate's setting is not the newest one", strings.Join(bad, ", "))
	}
	return nil
}

type dsnFlags []string

func (d *dsnFlags) String() string     { return "" }
func (d *dsnFlags) Set(s string) error { *d = append(*d, s); return nil }

// gateHistory prints every signed Gate setting of the guard databases, as JSON by database name. Read only.
func gateHistory(args []string) error {
	fs := flag.NewFlagSet("gate-history", flag.ExitOnError)
	var guards dsnFlags
	fs.Var(&guards, "guard-dsn", "name=DSN of a guard database (repeat)")
	fs.String("config", "", "ignored (qv-approvers takes it)")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out := map[string][]pastSetting{}
	for _, g := range guards {
		name, dsn, _ := strings.Cut(g, "=")
		rows, err := readHistory(ctx, dsn)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		out[name] = rows
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}

func readHistory(ctx context.Context, dsn string) ([]pastSetting, error) {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	rows, err := conn.Query(ctx, `SELECT version, setting, envelope IS NOT NULL FROM gate_setting_changes ORDER BY version, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []pastSetting{}
	for rows.Next() {
		var p pastSetting
		var b []byte
		if err := rows.Scan(&p.Version, &b, &p.Envelope); err != nil {
			return nil, err
		}
		p.Setting = b
		out = append(out, p)
	}
	return out, rows.Err()
}

// readOwn reads -own (one setting per line; a missing file is none) and adds in.
func readOwn(path string, in gateway.GateSettingFile) ([]gateway.GateSettingFile, error) {
	own := []gateway.GateSettingFile{in}
	if path == "" {
		return own, nil
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return own, nil
	}
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		var f gateway.GateSettingFile
		if err := json.Unmarshal([]byte(l), &f); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		own = append(own, f)
	}
	return own, nil
}

// pauseCmd: pause -show FILE -setting S -out F writes the pause of S; -check paused|resumed fails unless all three databases show it;
// -check any-paused exits 0 when one does, exitNotPaused when all three were read and none does, and 1 when it cannot tell;
// -history H -setting S -only-ours [-drop LIST] is the rule of resume, -history H -setting S -in-force fails unless S is the newest setting everywhere.
func pauseCmd(args []string) error {
	fs := flag.NewFlagSet("pause", flag.ExitOnError)
	show := fs.String("show", "", "output of qv-approvers gate-show")
	history := fs.String("history", "", "output of kindgate gate-history")
	setting := fs.String("setting", "", "the setting kind-gate made (setting.json)")
	own := fs.String("own", "", "the settings kind-gate put in force on this cluster, one per line")
	out := fs.String("out", "", "write the pause of -setting here")
	check := fs.String("check", "", "paused, resumed or any-paused: what the databases must show")
	ours := fs.Bool("only-ours", false, "fail when -history has a change that is neither kind-gate's setting nor its pause")
	drop := fs.String("drop", "", "with -only-ours: exactly the changes to undo, database:version,...")
	force := fs.Bool("in-force", false, "fail unless -setting is the newest setting of every database in -history")
	fs.Parse(args)
	var shown []shownSetting
	if *show != "" {
		b, err := os.ReadFile(*show)
		if err != nil {
			return err
		}
		if shown, err = parseShown(string(b)); err != nil {
			return err
		}
	}
	switch *check {
	case "":
	case "paused", "resumed":
		return checkShown(shown, *check == "paused")
	case "any-paused":
		b, err := os.ReadFile(*show)
		if err != nil {
			return err
		}
		yes, err := anyPaused(string(b))
		if err == nil && !yes {
			os.Exit(exitNotPaused)
		}
		return err
	default:
		return fmt.Errorf("-check %q: want paused, resumed or any-paused", *check)
	}
	var in gateway.GateSettingFile
	if err := readJSON(*setting, &in); err != nil {
		return err
	}
	if *ours || *force {
		hist := map[string][]pastSetting{}
		if err := readJSON(*history, &hist); err != nil {
			return err
		}
		if *force {
			return inForce(hist, in)
		}
		all, err := readOwn(*own, in)
		if err != nil {
			return err
		}
		foreign, err := onlyOurs(hist, all)
		if err != nil {
			return err
		}
		return checkDrop(foreign, *drop)
	}
	p, notes, err := pauseSetting(in, shown)
	for _, n := range notes {
		fmt.Fprintln(os.Stderr, "WARNING: the databases disagree:", n)
	}
	if err != nil {
		return err
	}
	return writeJSON(*out, p)
}
