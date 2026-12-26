package main

// The encrypted backup of a keep dir (ci/kind/backup.sh, README "Backup and restore"): one file with everything another machine needs to restore Gate's keyset
// into a new cluster. Inside: the three parties' shares (each already encrypted to the recovery key by `mpc-party backup export`), the recovery key pair, the
// keyset's public record, the wallet id and the chain mark. Together these ARE the signing key, so the file is sealed with a passphrase (scrypt, AES-256-GCM)
// that comes in on a file descriptor, never as an argument.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"golang.org/x/crypto/scrypt"
)

const (
	backupKind    = "qv-kind-gate-backup"
	backupVersion = 1
	scryptN       = 1 << 17
	scryptR       = 8
	scryptP       = 1
	minPassphrase = 12
	maxBackupSize = 4 << 20
)

// backupEnvelope is the file: only what decryption needs is readable.
type backupEnvelope struct {
	V     int    `json:"v"`
	Kind  string `json:"kind"`
	KDF   string `json:"kdf"`
	Salt  []byte `json:"salt"`
	Nonce []byte `json:"nonce"`
	CT    []byte `json:"ct"`
}

func (e backupEnvelope) aad() []byte {
	return []byte(fmt.Sprintf("%s|v%d|%s|%x", e.Kind, e.V, e.KDF, e.Salt))
}

var kdfName = fmt.Sprintf("scrypt-n%d-r%d-p%d", scryptN, scryptR, scryptP)

// backupContent is what is sealed.
type backupContent struct {
	Cluster string            `json:"cluster"`
	Chain   string            `json:"chain"`
	Keyset  string            `json:"keyset"`
	Address string            `json:"address"`
	Created string            `json:"created"`
	Files   map[string][]byte `json:"files"`
}

func backupNames(keyset string) []string {
	return []string{keyset + ".json", keyset + "-a.backup", keyset + "-b.backup", keyset + "-c.backup", "recovery.private", "recovery.public", "wallet_id", "chain"}
}

func sealGCM(pass, salt []byte) (cipher.AEAD, error) {
	k, err := scrypt.Key(pass, salt, scryptN, scryptR, scryptP, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func sealBackup(c backupContent, pass []byte) ([]byte, error) {
	if len(pass) < minPassphrase {
		return nil, fmt.Errorf("the passphrase is shorter than %d characters", minPassphrase)
	}
	pt, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	e := backupEnvelope{V: backupVersion, Kind: backupKind, KDF: kdfName, Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	if _, err := rand.Read(e.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(e.Nonce); err != nil {
		return nil, err
	}
	g, err := sealGCM(pass, e.Salt)
	if err != nil {
		return nil, err
	}
	e.CT = g.Seal(nil, e.Nonce, pt, e.aad())
	b, err := json.Marshal(e)
	return append(b, '\n'), err
}

func openBackup(raw, pass []byte) (*backupContent, error) {
	var e backupEnvelope
	if err := json.Unmarshal(raw, &e); err != nil || e.Kind != backupKind {
		return nil, errors.New("not a kind-gate backup file")
	}
	if e.V != backupVersion || e.KDF != kdfName || len(e.Salt) != 16 || len(e.Nonce) != 12 {
		return nil, fmt.Errorf("backup version %d (%s): this tool reads version %d (%s)", e.V, e.KDF, backupVersion, kdfName)
	}
	g, err := sealGCM(pass, e.Salt)
	if err != nil {
		return nil, err
	}
	pt, err := g.Open(nil, e.Nonce, e.CT, e.aad())
	if err != nil {
		return nil, errors.New("the file does not decrypt: a wrong passphrase, or the file is damaged")
	}
	var c backupContent
	if err := json.Unmarshal(pt, &c); err != nil {
		return nil, errors.New("the decrypted content is not a backup") // not err: it could quote the content
	}
	return &c, nil
}

func keyAddress(pubHex string) (common.Address, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(pubHex, "0x"))
	if err != nil {
		return common.Address{}, errors.New("public key is not hex")
	}
	if len(b) == 33 {
		p, err := crypto.DecompressPubkey(b)
		if err != nil {
			return common.Address{}, err
		}
		return crypto.PubkeyToAddress(*p), nil
	}
	p, err := crypto.UnmarshalPubkey(b)
	if err != nil {
		return common.Address{}, err
	}
	return crypto.PubkeyToAddress(*p), nil
}

// check proves, with no cluster, that the content is one keyset's complete backup: the recorded address is the one of the public key; each party's share file is
// that party's, of this keyset and public key, all on one generation, under the recovery key in here; and the recovery PRIVATE key opens each share's envelope,
// whose authenticated header names the keyset, generation, party and public key. The share scalars themselves are proven by `mpc-party backup verify` (backup.sh).
func (c *backupContent) check() error {
	want := backupNames(c.Keyset)
	if c.Keyset == "" || len(c.Files) != len(want) {
		return fmt.Errorf("the backup holds %d files, want %d", len(c.Files), len(want))
	}
	for _, n := range want {
		if len(c.Files[n]) == 0 {
			return fmt.Errorf("%s is missing or empty", n)
		}
	}
	if got := strings.TrimSpace(string(c.Files["chain"])); got != c.Chain || got == "" {
		return fmt.Errorf("the chain mark is %q, the backup says %q", got, c.Chain)
	}
	var k keysetPub
	if err := json.Unmarshal(c.Files[c.Keyset+".json"], &k); err != nil || k.Keyset != c.Keyset {
		return fmt.Errorf("%s.json is not the record of keyset %s", c.Keyset, c.Keyset)
	}
	addr, err := keyAddress(k.PublicKey)
	if err != nil {
		return fmt.Errorf("%s.json: %w", c.Keyset, err)
	}
	if !common.IsHexAddress(k.Address) || common.HexToAddress(k.Address) != addr || common.HexToAddress(c.Address) != addr {
		return fmt.Errorf("the recorded address %s is not the public key's (%s)", k.Address, addr.Hex())
	}
	var pub struct {
		Kind        string `json:"kind"`
		PVEEk       []byte `json:"pve_ek"`
		RSAPublic   []byte `json:"rsa_public_pkix"`
		Fingerprint string `json:"fingerprint"`
	}
	var priv struct {
		Kind       string `json:"kind"`
		PVEEk      []byte `json:"pve_ek"`
		PVEDk      []byte `json:"pve_dk"`
		RSAPrivate []byte `json:"rsa_private_pkcs8"`
	}
	if json.Unmarshal(c.Files["recovery.public"], &pub) != nil || pub.Kind != "qv-recovery-public" ||
		json.Unmarshal(c.Files["recovery.private"], &priv) != nil || priv.Kind != "qv-recovery-private" || len(priv.PVEDk) == 0 {
		return errors.New("the recovery key files are not a recovery key pair")
	}
	kAny, err := x509.ParsePKCS8PrivateKey(priv.RSAPrivate)
	rk, ok := kAny.(*rsa.PrivateKey)
	if err != nil || !ok {
		return errors.New("recovery.private holds no RSA key")
	}
	der, err := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	if err != nil || !bytes.Equal(der, pub.RSAPublic) || !bytes.Equal(priv.PVEEk, pub.PVEEk) {
		return errors.New("recovery.private is not the key of recovery.public")
	}
	var gen uint64
	for _, r := range []string{"a", "b", "c"} {
		name := c.Keyset + "-" + r + ".backup"
		var f struct {
			V        int    `json:"v"`
			KeysetID string `json:"keyset_id"`
			Gen      uint64 `json:"generation"`
			Role     string `json:"role"`
			Alg      string `json:"alg"`
			Scheme   string `json:"scheme"`
			Root     string `json:"root_public_key"`
			Fpr      string `json:"recovery_key_fingerprint"`
			PVE      []byte `json:"pve"`
			Stripped struct {
				WrappedKey []byte `json:"wrapped_key"`
				IV         []byte `json:"iv"`
				CT         []byte `json:"ct"`
			} `json:"stripped"`
		}
		if err := json.Unmarshal(c.Files[name], &f); err != nil {
			return fmt.Errorf("%s is not a share backup", name)
		}
		if f.KeysetID != c.Keyset || f.Role != strings.ToUpper(r) || f.Scheme != "ecdsa-2of3" || len(f.PVE) == 0 {
			return fmt.Errorf("%s is keyset %q, party %q, scheme %q: want %s, %s, ecdsa-2of3", name, f.KeysetID, f.Role, f.Scheme, c.Keyset, strings.ToUpper(r))
		}
		if a, err := keyAddress(f.Root); err != nil || a != addr {
			return fmt.Errorf("%s is a share of another key than %s", name, addr.Hex())
		}
		if f.Fpr != pub.Fingerprint {
			return fmt.Errorf("%s was made for another recovery key", name)
		}
		if gen == 0 {
			gen = f.Gen
		}
		if f.Gen == 0 || f.Gen != gen {
			return fmt.Errorf("%s is generation %d, the others %d", name, f.Gen, gen)
		}
		// the header of mpc-party/internal/backup (File.header)
		h := []byte(fmt.Sprintf("qv-backup-v%d|%s|%d|%s|%s|%s|%s|%s", f.V, f.KeysetID, f.Gen, f.Role, f.Alg, f.Root, f.Fpr, f.Scheme))
		ak, err := rsa.DecryptOAEP(sha256.New(), nil, rk, f.Stripped.WrappedKey, h)
		if err != nil {
			return fmt.Errorf("%s does not open with the recovery key", name)
		}
		blk, err := aes.NewCipher(ak)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		g, err := cipher.NewGCM(blk)
		if err != nil {
			return err
		}
		if len(f.Stripped.IV) != g.NonceSize() {
			return fmt.Errorf("%s is malformed", name)
		}
		if _, err := g.Open(nil, f.Stripped.IV, f.Stripped.CT, h); err != nil {
			return fmt.Errorf("%s does not open with the recovery key", name)
		}
	}
	return nil
}

func readPass(fd int) ([]byte, error) {
	if fd < 3 {
		return nil, errors.New("-passphrase-fd is required (a descriptor of 3 or more)")
	}
	f := os.NewFile(uintptr(fd), "passphrase")
	if f == nil {
		return nil, errors.New("-passphrase-fd is not open")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return nil, err
	}
	return bytes.TrimRight(b, "\r\n"), nil
}

// writeNew writes b to path (0600), which must not exist: a complete file appears under the name, or none.
func writeNew(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".kind-gate-backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil {
		return fmt.Errorf("%s: not written (an existing file is never overwritten): %w", path, err)
	}
	return nil
}

// backupSeal writes the backup of keep dir -dir to -out.
func backupSeal(args []string) error {
	fs := flag.NewFlagSet("backup-seal", flag.ExitOnError)
	dir := fs.String("dir", "", "the keep dir")
	keyset := fs.String("keyset", "", "the keyset it holds")
	cluster := fs.String("cluster", "", "the cluster's name (recorded)")
	out := fs.String("out", "", "the file to write (must not exist)")
	fd := fs.Int("passphrase-fd", 0, "descriptor the passphrase is read from")
	fs.Parse(args)
	c := backupContent{Cluster: *cluster, Keyset: *keyset, Created: time.Now().UTC().Format(time.RFC3339), Files: map[string][]byte{}}
	for _, n := range backupNames(*keyset) {
		b, err := os.ReadFile(filepath.Join(*dir, n))
		if err != nil {
			return fmt.Errorf("the keep dir is not complete: %w", err)
		}
		c.Files[n] = b
	}
	c.Chain = strings.TrimSpace(string(c.Files["chain"]))
	k, err := readKeyset(filepath.Join(*dir, *keyset+".json"))
	if err != nil {
		return err
	}
	c.Address = k.Address
	if err := c.check(); err != nil {
		return fmt.Errorf("the keep dir does not check, nothing written: %w", err)
	}
	pass, err := readPass(*fd)
	if err != nil {
		return err
	}
	raw, err := sealBackup(c, pass)
	if err != nil {
		return err
	}
	return writeNew(*out, raw)
}

// backupOpen decrypts -in and checks it; with -dir it writes the files there (a directory that does not exist yet), with -public-dir only the parts
// `mpc-party backup verify` needs (no private key). Prints what the backup is.
func backupOpen(args []string) error {
	fs := flag.NewFlagSet("backup-open", flag.ExitOnError)
	in := fs.String("in", "", "the backup file")
	dir := fs.String("dir", "", "write the content into this new directory (restore)")
	pubDir := fs.String("public-dir", "", "write the three share files and recovery.public into this new directory")
	address := fs.String("address", "", "the wallet address the backup must be of (optional)")
	fd := fs.Int("passphrase-fd", 0, "descriptor the passphrase is read from")
	fs.Parse(args)
	st, err := os.Stat(*in)
	if err != nil {
		return err
	}
	if st.Size() > maxBackupSize {
		return errors.New("not a kind-gate backup file")
	}
	raw, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	pass, err := readPass(*fd)
	if err != nil {
		return err
	}
	c, err := openBackup(raw, pass)
	if err != nil {
		return err
	}
	if err := c.check(); err != nil {
		return err
	}
	if *address != "" && (!common.IsHexAddress(*address) || common.HexToAddress(*address) != common.HexToAddress(c.Address)) {
		return fmt.Errorf("the backup is of wallet %s, not %s", c.Address, *address)
	}
	write := func(d string, names []string) error {
		if err := os.Mkdir(d, 0o700); err != nil {
			return err
		}
		for _, n := range names {
			if err := os.WriteFile(filepath.Join(d, n), c.Files[n], 0o600); err != nil {
				return err
			}
		}
		return nil
	}
	if *pubDir != "" {
		if err := write(*pubDir, []string{c.Keyset + "-a.backup", c.Keyset + "-b.backup", c.Keyset + "-c.backup", "recovery.public"}); err != nil {
			return err
		}
	}
	if *dir != "" {
		if err := write(*dir, backupNames(c.Keyset)); err != nil {
			return err
		}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"address": c.Address, "keyset": c.Keyset, "chain": c.Chain, "cluster": c.Cluster, "created": c.Created})
}
