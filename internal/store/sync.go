package store

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Zurlys/bks/internal/display"
	"github.com/Zurlys/bks/internal/vault"
)

// lastGoodPath is this Mac's copy of the last vault it opened or saved. It
// is merged into every unlock, so an older file arriving through sync (or
// planted) can never roll anything back. It is never synced.
func (s *Store) lastGoodPath() string { return filepath.Join(s.StateDir, "last-good.gpg") }

func (s *Store) writeLastGood(ct []byte) {
	if cur, err := os.ReadFile(s.lastGoodPath()); err == nil && bytes.Equal(cur, ct) {
		return
	}
	if err := os.MkdirAll(s.StateDir, 0o700); err != nil {
		s.warn("cannot keep this Mac's last good copy: %v", err)
		return
	}
	if err := writeFileAtomic(s.lastGoodPath(), ct); err != nil {
		s.warn("cannot keep this Mac's last good copy: %v", err)
	}
}

// conflictCopies lists copies that sync tools leave next to the vault:
// iCloud "vault 2.gpg", Syncthing "vault.sync-conflict-….gpg", Dropbox
// "vault (… conflicted copy …).gpg".
func (s *Store) conflictCopies() []string {
	dir, base := filepath.Dir(s.VaultPath), filepath.Base(s.VaultPath)
	ext := filepath.Ext(base)
	stem := globEscape(strings.TrimSuffix(base, ext))
	seen := map[string]bool{}
	var out []string
	for _, pat := range []string{stem + " *" + ext, stem + ".sync-conflict-*" + ext, stem + " (*conflicted copy*)" + ext} {
		matches, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, m := range matches {
			if !seen[m] && m != s.VaultPath {
				seen[m] = true
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out
}

func globEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`).Replace(s)
}

// openCopy decrypts another copy of this vault with its unlock secret, or a
// previous one after rotations, and checks it carries that secret. union
// says whether the copy's recipients may be merged in: not for a copy from
// before a rotation.
func (s *Store) openCopy(ctx context.Context, data []byte, v *vault.Vault) (*vault.Vault, bool, error) {
	for i, u := range append([][]byte{v.UnlockSecret}, v.PrevUnlockSecrets...) {
		if len(u) == 0 {
			continue
		}
		pass := vault.PassphraseFor(u)
		pt, err := s.BKS.DecryptWithPassphrase(ctx, data, pass)
		if err != nil {
			continue
		}
		// The secret first, as in open: a planted copy (it need not even
		// be encrypted) never gets to show its own error messages.
		head, err := vault.ParseHead(pt)
		if err != nil {
			return nil, false, err
		}
		if subtle.ConstantTimeCompare([]byte(vault.PassphraseFor(head.UnlockSecret)), []byte(pass)) != 1 {
			return nil, false, ErrForged
		}
		o, err := vault.Parse(pt)
		if err != nil {
			return nil, false, err
		}
		return o, i == 0, nil
	}
	return nil, false, errors.New("does not open with this vault's unlock secret")
}

// mergeCopies merges this Mac's last good copy and any sync-conflict copies
// into sess.Vault. It reports whether the result must be saved.
func (s *Store) mergeCopies(ctx context.Context, sess *Session, ct []byte) bool {
	changed := false
	if lg, err := os.ReadFile(s.lastGoodPath()); err == nil && !bytes.Equal(lg, ct) {
		if o, union, err := s.openCopy(ctx, lg, sess.Vault); err == nil {
			s.clampFuture(o, "this Mac's last good copy")
			if m, ch := vault.Merge(sess.Vault, o, union); ch {
				*sess.Vault = *m
				changed = true
				s.warn("the vault file lacked changes this Mac had saved; merged them back")
			}
		}
	}
	for _, p := range s.conflictCopies() {
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		o, union, err := s.openCopy(ctx, data, sess.Vault)
		if err != nil {
			s.warn("ignoring %s: %v", filepath.Base(p), err)
			continue
		}
		s.clampFuture(o, filepath.Base(p))
		m, ch := vault.Merge(sess.Vault, o, union)
		*sess.Vault = *m
		changed = changed || ch
		sess.conflicts = append(sess.conflicts, p)
		s.warn("merged the sync-conflict copy %s; it is removed after saving", filepath.Base(p))
		if ch && !union {
			// Made before the unlock secret last changed: whoever was
			// removed then may still have written it.
			s.warn("%s was made before the vault's unlock secret last changed (a recipient was removed since), "+
				"and it changed or deleted entries: check them if you did not expect that", filepath.Base(p))
		}
	}
	return changed || len(sess.conflicts) > 0
}

// Rotate gives the vault a new unlock secret, keeping the old one among the
// previous secrets so other Macs can accept the change (after asking).
// It reports whether Touch ID was enrolled on this Mac: it must be
// re-enrolled for the new secret.
func (s *Store) Rotate(ctx context.Context, sess *Session) (bool, error) {
	if sess.ReadOnly {
		return false, errors.New("read-only vault")
	}
	v := sess.Vault
	u, err := vault.NewSecret()
	if err != nil {
		return false, err
	}
	oldU, oldPrev := v.UnlockSecret, v.PrevUnlockSecrets
	v.Rotate(u)
	if err := s.Save(ctx, sess); err != nil {
		v.UnlockSecret, v.PrevUnlockSecrets = oldU, oldPrev
		return false, err
	}
	d, err := s.loadDevice()
	if err != nil {
		return false, err
	}
	hadTouchID := d.TouchID != nil
	d.Pin, d.TouchID = v.Pin(), nil
	return hadTouchID, s.saveDevice(d)
}

// RemoveRecipient removes a recipient (by subkey fingerprint, its last 16+
// hex digits, or label) and rotates the unlock secret, since the removed
// key's holder may know the old one.
func (s *Store) RemoveRecipient(ctx context.Context, sess *Session, which string) (vault.Recipient, bool, error) {
	v := sess.Vault
	w := strings.TrimPrefix(strings.ToUpper(strings.ReplaceAll(which, " ", "")), "0X")
	idx := -1
	for i, r := range v.Recipients {
		if r.Subkey == w || (len(w) >= 16 && strings.HasSuffix(r.Subkey, w)) || strings.EqualFold(r.Label, which) {
			if idx >= 0 {
				return vault.Recipient{}, false, fmt.Errorf("%q matches more than one recipient", which)
			}
			idx = i
		}
	}
	if idx < 0 {
		return vault.Recipient{}, false, fmt.Errorf("no recipient %q", which)
	}
	if len(v.Recipients) == 1 {
		return vault.Recipient{}, false, errors.New("cannot remove the only recipient")
	}
	removed, old := v.Recipients[idx], v.Recipients
	v.Recipients = append(v.Recipients[:idx:idx], v.Recipients[idx+1:]...)
	touch, err := s.Rotate(ctx, sess)
	if err != nil {
		v.Recipients = old
		return vault.Recipient{}, false, err
	}
	return removed, touch, nil
}

// stateFiles are a vault's per-Mac state files, as MoveState moves them.
var stateFiles = []string{"device.json", "last-good.gpg", "history", "gnupg"}

// MoveState moves a vault's per-Mac state from one directory to another
// (used once, to give the vault from before several vaults existed its own
// directory). It holds the old directory's lock, stops the old keyring's
// gpg-agent, never overwrites anything, and moves everything back if any
// step fails, so the old layout keeps working.
func MoveState(from, to string) error {
	for _, name := range stateFiles {
		if _, err := os.Lstat(filepath.Join(to, name)); err == nil {
			return fmt.Errorf("%s already holds %s", to, name)
		}
	}
	old := &Store{StateDir: from}
	unlock, err := old.lock()
	if err != nil {
		return err
	}
	defer unlock()
	home := filepath.Join(from, "gnupg")
	_ = exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
	sockets, _ := filepath.Glob(filepath.Join(home, "S.*"))
	for _, s := range sockets {
		os.Remove(s) // gpg-agent makes new ones in the new place
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return err
	}
	var moved []string
	undo := func(err error) error {
		for _, name := range moved {
			_ = os.Rename(filepath.Join(to, name), filepath.Join(from, name))
		}
		return err
	}
	for _, name := range stateFiles {
		src := filepath.Join(from, name)
		if _, err := os.Lstat(src); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err := os.Rename(src, filepath.Join(to, name)); err != nil {
			return undo(err)
		}
		moved = append(moved, name)
	}
	return nil
}

// clampFuture re-dates changes in v dated far in the future (see
// vault.MaxFuture) and says so. It reports whether any were.
func (s *Store) clampFuture(v *vault.Vault, what string) bool {
	n := v.ClampFuture(s.Now())
	if n > 0 {
		s.warn("%s had %d entries or deletions dated more than a day in the future; they are re-dated to now", what, n)
	}
	return n > 0
}

// describeRecipients lists who can open v, one line each: the user ID and
// subkey from the recipient's own public key (not the label, which is
// free text), and whether that key is the user's own or at least in their
// keyring.
func (s *Store) describeRecipients(ctx context.Context, rs []vault.Recipient) string {
	mine := map[string]bool{}
	if keys, err := s.User.SecretKeys(ctx); err == nil {
		for _, k := range keys {
			if k.SecretHere() {
				mine[k.Fingerprint] = true
			}
		}
	}
	var b strings.Builder
	for _, r := range rs {
		uid, found := r.Label, false
		if keys, err := s.BKS.ShowKeys(ctx, []byte(r.PubKey)); err == nil {
			for _, k := range keys {
				if k.Fingerprint == r.Subkey {
					uid, found = k.UID, true
				}
			}
		}
		where := "NOT in your GPG keyring: answer no unless you know this key"
		switch {
		case !found:
			where = "its public key does not contain this subkey: answer no"
		case mine[r.Subkey]:
			where = "your key (its secret part is on this Mac or its card)"
		default:
			if _, err := s.User.Key(ctx, r.Subkey); err == nil {
				where = "in your GPG keyring"
			}
		}
		fmt.Fprintf(&b, "    %s\n      subkey %s: %s\n", display.Line(uid), groupHex(r.Subkey), where)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// recipientChanges lists recipients added and removed compared with this
// Mac's last copy.
func recipientChanges(before, now []vault.Recipient) string {
	had, has := map[string]bool{}, map[string]bool{}
	for _, r := range before {
		had[r.Subkey] = true
	}
	for _, r := range now {
		has[r.Subkey] = true
	}
	var out string
	for _, r := range now {
		if !had[r.Subkey] {
			out += "\n  added since this Mac's last copy: subkey " + groupHex(r.Subkey)
		}
	}
	for _, r := range before {
		if !has[r.Subkey] {
			out += "\n  removed since this Mac's last copy: " + display.Line(r.Label) + ", subkey " + groupHex(r.Subkey)
		}
	}
	return out
}

// groupHex writes a fingerprint in groups of four, as gpg shows it.
func groupHex(fpr string) string {
	var b strings.Builder
	for i, r := range fpr {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return display.Line(b.String())
}
