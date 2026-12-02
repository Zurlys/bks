// Package vault is the decrypted vault: entries, recipients and the unlock
// secret U. It knows nothing about files or gpg.
package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/Zurlys/bks/internal/otp"
)

// Format is the vault JSON format version. Any new field bumps it: an older
// bks then refuses the vault ("upgrade bks") instead of silently dropping
// what it does not know when it saves.
//
// 1: v0.1.0-alpha.1..3. 2: a list of previous unlock secrets; no settings.
const Format = 2

const secretLen = 32

// keepSecrets is how many previous unlock secrets a vault keeps, so a Mac
// that was offline through that many rotations can still accept the vault.
// Each one also lets an older copy of the vault be merged (see SECURITY.md).
const keepSecrets = 3

// KeepSecrets is how many previous unlock secrets a vault keeps.
const KeepSecrets = keepSecrets

// ErrNewerFormat: the vault was written by a newer bks.
var ErrNewerFormat = errors.New("this vault was written by a newer bks: upgrade bks to open it")

// Vault is the plaintext inside vault.gpg.
type Vault struct {
	Format int `json:"format"`
	// UnlockSecret is U: the random secret behind door 2 (Touch ID). It is
	// stored here so that after a GPG unlock bks can rewrite door 2.
	UnlockSecret []byte `json:"unlock_secret"`
	// PrevUnlockSecrets are the secrets before the last rotations, newest
	// first, at most keepSecrets.
	PrevUnlockSecrets [][]byte    `json:"prev_unlock_secrets,omitempty"`
	Recipients        []Recipient `json:"recipients"`
	Entries           []Entry     `json:"entries"`
	Tombstones        []Tombstone `json:"tombstones,omitempty"`
}

// Recipient is a GPG encryption subkey that opens door 1.
type Recipient struct {
	Label  string `json:"label"`
	Subkey string `json:"subkey"` // full fingerprint of the exact encryption subkey
	PubKey string `json:"pubkey"` // armored public key, imported into bks's own keyring
}

// Entry is one login.
type Entry struct {
	ID       string           `json:"id"`
	Title    string           `json:"title"`
	Username string           `json:"username,omitempty"`
	Password string           `json:"password,omitempty"`
	OTP      string           `json:"otp,omitempty"` // otpauth:// URI
	URLs     []string         `json:"urls,omitempty"`
	Tags     []string         `json:"tags,omitempty"`
	Notes    string           `json:"notes,omitempty"`
	Fields   []Field          `json:"fields,omitempty"`
	History  []PasswordChange `json:"history,omitempty"`
	Created  time.Time        `json:"created"`
	Updated  time.Time        `json:"updated"`
	// Source identifies where an imported entry came from, e.g.
	// "1password:<item uuid>", so a re-import does not duplicate it.
	Source string `json:"source,omitempty"`
}

// Field is a custom field.
type Field struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Secret bool   `json:"secret,omitempty"`
}

// PasswordChange is a previous password, valid until Until.
type PasswordChange struct {
	Password string    `json:"password"`
	Until    time.Time `json:"until"`
}

// Tombstone records a deletion so that sync merges don't resurrect it.
type Tombstone struct {
	ID      string    `json:"id"`
	Deleted time.Time `json:"deleted"`
}

// New creates an empty vault with a fresh unlock secret.
func New(recipients []Recipient, now time.Time) (*Vault, error) {
	u := make([]byte, secretLen)
	if _, err := rand.Read(u); err != nil {
		return nil, err
	}
	v := &Vault{
		Format:       Format,
		UnlockSecret: u,
		Recipients:   recipients,
		Entries:      []Entry{},
	}
	return v, v.Validate()
}

// Passphrase is the text form of U handed to gpg. gpg reads --passphrase-fd
// as one line, so raw bytes (which may contain '\n' or NUL) would be
// silently truncated; hex never is.
func (v *Vault) Passphrase() string { return PassphraseFor(v.UnlockSecret) }

// PassphraseFor returns the gpg passphrase for an unlock secret.
func PassphraseFor(u []byte) string { return hex.EncodeToString(u) }

// Pin is the per-Mac fingerprint of U: hex(sha256(U)).
func (v *Vault) Pin() string { return PinFor(v.UnlockSecret) }

// PinFor returns the pin for an unlock secret.
func PinFor(u []byte) string {
	sum := sha256.Sum256(u)
	return hex.EncodeToString(sum[:])
}

// Validate checks the invariants bks relies on.
func (v *Vault) Validate() error {
	if v.Format != Format {
		return fmt.Errorf("unsupported vault format %d", v.Format)
	}
	if len(v.UnlockSecret) != secretLen {
		return errors.New("vault has no valid unlock secret")
	}
	if len(v.PrevUnlockSecrets) > keepSecrets {
		return errors.New("vault keeps too many previous unlock secrets")
	}
	for _, p := range v.PrevUnlockSecrets {
		if len(p) != secretLen {
			return errors.New("vault has an invalid previous unlock secret")
		}
	}
	if len(v.Recipients) == 0 {
		return errors.New("vault has no recipients")
	}
	seen := map[string]bool{}
	for _, r := range v.Recipients {
		if len(r.Subkey) != 40 || strings.ToUpper(r.Subkey) != r.Subkey || r.PubKey == "" {
			return fmt.Errorf("invalid recipient %q", r.Label)
		}
		if seen[r.Subkey] {
			return fmt.Errorf("duplicate recipient %q", r.Subkey)
		}
		seen[r.Subkey] = true
	}
	ids := map[string]bool{}
	for _, e := range v.Entries {
		if e.ID == "" || ids[e.ID] {
			return fmt.Errorf("missing or duplicate entry id %q", e.ID)
		}
		ids[e.ID] = true
		if strings.TrimSpace(e.Title) == "" {
			return fmt.Errorf("entry %q has no title", e.ID)
		}
		if e.OTP != "" {
			if err := checkOTP(e.OTP); err != nil {
				return fmt.Errorf("entry %q: %w", e.Title, err)
			}
		}
	}
	return nil
}

func checkOTP(s string) error {
	if _, err := otp.Parse(s); err != nil {
		return fmt.Errorf("otp: %w", err)
	}
	return nil
}

// Parse decodes and validates vault JSON, upgrading format 1 (its synced
// settings are dropped: they are fixed now).
func Parse(b []byte) (*Vault, error) {
	var v Vault
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("vault is not valid JSON: %w", err)
	}
	switch {
	case v.Format > Format:
		return nil, fmt.Errorf("%w (format %d; this bks reads up to %d)", ErrNewerFormat, v.Format, Format)
	case v.Format == 1:
		var v1 struct {
			Prev []byte `json:"prev_unlock_secret"`
		}
		if err := json.Unmarshal(b, &v1); err != nil {
			return nil, fmt.Errorf("vault is not valid JSON: %w", err)
		}
		if len(v1.Prev) > 0 {
			v.PrevUnlockSecrets = [][]byte{v1.Prev}
		}
		v.Format = Format
	}
	if v.Entries == nil {
		v.Entries = []Entry{}
	}
	return &v, v.Validate()
}

// Head is what is checked of a decrypted vault before anything else in it
// is parsed, validated, trusted or shown: its unlock secrets.
type Head struct {
	UnlockSecret      []byte
	PrevUnlockSecrets [][]byte
}

// ParseHead reads only the unlock secrets of a decrypted vault, so they can
// be checked against this Mac's pin first: a file planted in the sync
// folder, which need not even be encrypted, then never gets to show its
// own error messages. Its errors never quote the vault.
func ParseHead(b []byte) (Head, error) {
	var h struct {
		Format       int      `json:"format"`
		UnlockSecret []byte   `json:"unlock_secret"`
		Prev         [][]byte `json:"prev_unlock_secrets"`
		PrevV1       []byte   `json:"prev_unlock_secret"` // format 1
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return Head{}, errors.New("vault is not valid JSON")
	}
	if len(h.UnlockSecret) != secretLen {
		return Head{}, errors.New("vault has no valid unlock secret")
	}
	prev := h.Prev
	if h.Format == 1 && len(h.PrevV1) > 0 {
		prev = [][]byte{h.PrevV1}
	}
	if len(prev) > keepSecrets {
		return Head{}, errors.New("vault keeps too many previous unlock secrets")
	}
	for _, p := range prev {
		if len(p) != secretLen {
			return Head{}, errors.New("vault has an invalid previous unlock secret")
		}
	}
	return Head{UnlockSecret: h.UnlockSecret, PrevUnlockSecrets: prev}, nil
}

// Rotate replaces the unlock secret with u, keeping the old one first in
// PrevUnlockSecrets (at most keepSecrets).
func (v *Vault) Rotate(u []byte) {
	prev := append([][]byte{v.UnlockSecret}, v.PrevUnlockSecrets...)
	if len(prev) > keepSecrets {
		prev = prev[:keepSecrets]
	}
	v.UnlockSecret, v.PrevUnlockSecrets = u, prev
}

// Marshal encodes the vault after validating it.
func (v *Vault) Marshal() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	// No HTML escaping: the JSON stays readable after a plain `gpg -d`.
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Add stores a new entry and returns it with ID and timestamps set.
func (v *Vault) Add(e Entry, now time.Time) (Entry, error) {
	e.ID = NewID(now)
	e.Created, e.Updated = now.UTC(), now.UTC()
	if strings.TrimSpace(e.Title) == "" {
		return Entry{}, errors.New("title is required")
	}
	if e.OTP != "" {
		if err := checkOTP(e.OTP); err != nil {
			return Entry{}, err
		}
	}
	v.Entries = append(v.Entries, e)
	return e, nil
}

// historyLen is how many previous passwords an entry keeps.
const historyLen = 5

// Get returns the entry with id, or nil.
func (v *Vault) Get(id string) *Entry {
	for i := range v.Entries {
		if v.Entries[i].ID == id {
			return &v.Entries[i]
		}
	}
	return nil
}

// Update replaces the entry with id by e, keeping its ID and creation time.
// A changed password moves the old one into the history (newest first,
// at most historyLen).
func (v *Vault) Update(id string, e Entry, now time.Time) (Entry, error) {
	old := v.Get(id)
	if old == nil {
		return Entry{}, fmt.Errorf("no entry %s", id)
	}
	if strings.TrimSpace(e.Title) == "" {
		return Entry{}, errors.New("title is required")
	}
	if e.OTP != "" {
		if err := checkOTP(e.OTP); err != nil {
			return Entry{}, err
		}
	}
	// Never older than what it replaces: on a Mac whose clock is behind,
	// a merge would otherwise keep the version this edit replaced.
	e.ID, e.Created, e.Updated = old.ID, old.Created, after(now, old.Updated)
	e.History = old.History
	if old.Password != "" && e.Password != old.Password {
		e.History = append([]PasswordChange{{Password: old.Password, Until: now.UTC()}}, e.History...)
		if len(e.History) > historyLen {
			e.History = e.History[:historyLen]
		}
	}
	*old = e
	return e, nil
}

// Delete removes the entry with id and records a tombstone, so a sync merge
// will not bring it back.
func (v *Vault) Delete(id string, now time.Time) error {
	for i := range v.Entries {
		if v.Entries[i].ID == id {
			deleted := after(now, v.Entries[i].Updated) // see Update
			v.Entries = append(v.Entries[:i:i], v.Entries[i+1:]...)
			v.Tombstones = append(v.Tombstones, Tombstone{ID: id, Deleted: deleted})
			return nil
		}
	}
	return fmt.Errorf("no entry %s", id)
}

// after returns now (UTC), or a moment after prev if now is not later: a
// change must sort after the version it replaces, whatever this Mac's clock.
func after(now, prev time.Time) time.Time {
	if now.After(prev) {
		return now.UTC()
	}
	return prev.Add(time.Millisecond).UTC()
}

// Field returns a named value of the entry: password (default), user, url,
// notes, title, or a custom field name.
func (e *Entry) Field(name string) (string, bool) {
	switch strings.ToLower(name) {
	case "", "password":
		return e.Password, true
	case "user":
		return e.Username, true
	case "url":
		if len(e.URLs) == 0 {
			return "", false
		}
		return e.URLs[0], true
	case "notes":
		return e.Notes, true
	case "title":
		return e.Title, true
	}
	for _, f := range e.Fields {
		if strings.EqualFold(f.Name, name) {
			return f.Value, true
		}
	}
	return "", false
}

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewID returns a ULID: 48-bit millisecond time + 80 random bits, Crockford
// base32, so IDs sort by creation time.
func NewID(now time.Time) string {
	var b [16]byte
	ms := uint64(now.UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	if _, err := rand.Read(b[6:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	n := new(big.Int).SetBytes(b[:])
	out := make([]byte, 26)
	mod := new(big.Int)
	for i := 25; i >= 0; i-- {
		n.DivMod(n, big.NewInt(32), mod)
		out[i] = crockford[mod.Int64()]
	}
	return string(out)
}
