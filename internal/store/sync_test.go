package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zurlys/bks/internal/gpg"
	"github.com/Zurlys/bks/internal/gpgtest"
	"github.com/Zurlys/bks/internal/vault"
)

// secondMac is another Mac: its own state dir, same vault file and key. It
// trusts the vault on first use.
func secondMac(t *testing.T, e env) *Store {
	t.Helper()
	b := newStore(t, e.dir, "s2", e.userHome)
	b.Confirm = func(string) bool { return true }
	return b
}

func titlesOf(v *vault.Vault) string {
	var s []string
	for _, e := range v.Entries {
		s = append(s, e.Title)
	}
	return strings.Join(s, ",")
}

func addEntry(t *testing.T, v *vault.Vault, title string) {
	t.Helper()
	if _, err := v.Add(vault.Entry{Title: title}, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestSaveMergesWhenAnotherMacSaved(t *testing.T) {
	e := newEnv(t)
	e.init(t)
	b := secondMac(t, e)
	onA, err := e.s.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	onB, err := b.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	addEntry(t, onA.Vault, "from A")
	if err := e.s.Save(ctx, onA); err != nil {
		t.Fatal(err)
	}
	addEntry(t, onB.Vault, "from B")
	if err := b.Save(ctx, onB); err != nil {
		t.Fatalf("B's save after A's: %v", err)
	}
	if titlesOf(onB.Vault) != "from B,from A" {
		t.Fatalf("B's session after merge: %s", titlesOf(onB.Vault))
	}
	again, err := e.s.UnlockGPG(ctx)
	if err != nil || len(again.Vault.Entries) != 2 {
		t.Fatalf("A sees %v, %v", again, err)
	}
}

// An older genuine file arriving via sync cannot roll back what this Mac
// saved: the last good copy is merged back in and saved.
func TestRollbackIsUndone(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	old, _ := os.ReadFile(e.s.VaultPath)
	add(t, e.s, sess, "newer")
	if err := os.WriteFile(e.s.VaultPath, old, 0o600); err != nil {
		t.Fatal(err)
	}
	var warned []string
	e.s.Warn = func(m string) { warned = append(warned, m) }
	got, err := e.s.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if titlesOf(got.Vault) != "newer" {
		t.Fatalf("after rollback: %q", titlesOf(got.Vault))
	}
	if now, _ := os.ReadFile(e.s.VaultPath); bytes.Equal(now, old) {
		t.Fatal("restored state was not saved back to the vault file")
	}
	if len(warned) == 0 || !strings.Contains(warned[0], "lacked changes") {
		t.Fatalf("no warning: %v", warned)
	}
}

func TestConflictCopyMergedAndRemoved(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	add(t, e.s, sess, "base")
	base, _ := os.ReadFile(e.s.VaultPath)
	// another Mac's save ended up as a conflict copy next to the vault
	b := secondMac(t, e)
	onB, err := b.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	add(t, b, onB, "only in the conflict copy")
	conflict := filepath.Join(e.dir, "vault 2.gpg")
	if err := os.Rename(e.s.VaultPath, conflict); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(e.s.VaultPath, base, 0o600)
	// and a stranger's file that happens to match the pattern
	stranger := filepath.Join(e.dir, "vault.sync-conflict-20261127-120000-ABC.gpg")
	os.WriteFile(stranger, []byte("not a vault"), 0o600)

	got, err := e.s.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if titlesOf(got.Vault) != "base,only in the conflict copy" {
		t.Fatalf("merged: %q", titlesOf(got.Vault))
	}
	if _, err := os.Stat(conflict); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("merged conflict copy was not removed after saving")
	}
	if _, err := os.Stat(stranger); err != nil {
		t.Fatal("a file that is not this vault was removed")
	}
}

func TestReadOnlyWhenVaultUnreadable(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	add(t, e.s, sess, "kept on this Mac")
	os.Remove(e.s.VaultPath)
	got, err := e.s.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !got.ReadOnly || titlesOf(got.Vault) != "kept on this Mac" {
		t.Fatalf("read-only fallback: %+v", got)
	}
	if err := e.s.Save(ctx, got); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("save of read-only copy: %v", err)
	}
}

func TestRotationAcceptedOnOtherMac(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	b := secondMac(t, e)
	if _, err := b.UnlockGPG(ctx); err != nil { // B pins the original secret
		t.Fatal(err)
	}
	if err := b.EnrollTouchID(ctx, mustUnlock(t, b), &fakeSealer{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Rotate(ctx, sess); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UnlockGPG(ctx); err != nil {
		t.Fatalf("rotating Mac cannot unlock: %v", err)
	}
	asked := ""
	b.Confirm = func(q string) bool { asked = q; return false }
	if _, err := b.UnlockGPG(ctx); !errors.Is(err, ErrNotTrusted) || !strings.Contains(asked, "rotated") {
		t.Fatalf("declined rotation: %v (asked %q)", err, asked)
	}
	b.Confirm = func(string) bool { return true }
	if _, err := b.UnlockGPG(ctx); err != nil {
		t.Fatal(err)
	}
	if b.TouchIDEnrolled() {
		t.Fatal("Touch ID for the old secret still enrolled")
	}
	b.Confirm = nil
	if _, err := b.UnlockGPG(ctx); err != nil {
		t.Fatal("asked again after accepting")
	}
}

// A vault whose prev secret is not the pinned one is still a forgery.
func TestFakeRotationRefused(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	forged, _ := vault.New(sess.Vault.Recipients, time.Now())
	other, _ := vault.NewSecret()
	forged.PrevUnlockSecrets = [][]byte{other}
	pt, _ := forged.Marshal()
	ct, _ := e.s.BKS.Encrypt(ctx, pt, []string{e.key.Subkey}, forged.Passphrase())
	os.WriteFile(e.s.VaultPath, ct, 0o600)
	e.s.Confirm = func(string) bool { t.Error("asked about a fake rotation"); return true }
	if _, err := e.s.UnlockGPG(ctx); !errors.Is(err, ErrForged) {
		t.Fatalf("got %v, want ErrForged", err)
	}
}

func TestRemoveRecipientRotatesAndStaysRemoved(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	backupHome := gpgtest.Home(t)
	backup := gpgtest.NewKey(t, backupHome, "backup@test.invalid", "")
	gpgtest.CopyPublic(t, backupHome, e.userHome, backup.Primary)
	if _, err := e.s.AddRecipient(ctx, sess, backup.Primary); err != nil {
		t.Fatal(err)
	}
	b := secondMac(t, e)
	if _, err := b.UnlockGPG(ctx); err != nil { // B's last good copy has both recipients
		t.Fatal(err)
	}
	oldSecret := append([]byte(nil), sess.Vault.UnlockSecret...)
	if _, _, err := e.s.RemoveRecipient(ctx, sess, "backup@test.invalid"); err == nil {
		t.Fatal("removing by partial label should not match") // label is "test <backup@test.invalid>"
	}
	removed, _, err := e.s.RemoveRecipient(ctx, sess, backup.Subkey[24:])
	if err != nil || removed.Subkey != backup.Subkey {
		t.Fatalf("remove: %+v %v", removed, err)
	}
	if bytes.Equal(sess.Vault.UnlockSecret, oldSecret) || len(sess.Vault.PrevUnlockSecrets) == 0 || !bytes.Equal(sess.Vault.PrevUnlockSecrets[0], oldSecret) {
		t.Fatal("removing a recipient did not rotate the unlock secret")
	}
	// the backup key no longer opens the new file
	if _, err := (gpgHome{backupHome}).decrypt(e.s.VaultPath); err == nil {
		t.Fatal("removed key still decrypts the vault")
	}
	// B accepts the rotation; its old last good copy must not re-add the key
	onB, err := b.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(onB.Vault.Recipients) != 1 {
		t.Fatalf("removed recipient came back through B's old copy: %d recipients", len(onB.Vault.Recipients))
	}
	if _, _, err := e.s.RemoveRecipient(ctx, mustUnlock(t, e.s), e.key.Subkey); err == nil {
		t.Fatal("removed the only recipient")
	}
}

func TestSaveAfterRotationElsewhereAsksToUnlockAgain(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	b := secondMac(t, e)
	onB, err := b.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Rotate(ctx, sess); err != nil {
		t.Fatal(err)
	}
	addEntry(t, onB.Vault, "late")
	if err := b.Save(ctx, onB); !errors.Is(err, ErrChanged) {
		t.Fatalf("got %v, want ErrChanged", err)
	}
}

func mustUnlock(t *testing.T, s *Store) *Session {
	t.Helper()
	sess, err := s.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

type gpgHome struct{ dir string }

func (g gpgHome) decrypt(path string) ([]byte, error) {
	return execGPG(g.dir, "--decrypt", path)
}

// A Mac that was away through two rotations, with an edit the shared file
// never got, accepts the vault after asking and keeps its edit.
func TestTwoRotationsWhileAway(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	b := secondMac(t, e)
	bs, err := b.UnlockGPG(ctx) // B pins the original secret
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(e.s.VaultPath)
	addEntry(t, bs.Vault, "made on B")
	if err := b.Save(ctx, bs); err != nil {
		t.Fatal(err)
	}
	// B's edit reached only B (its last good copy): the shared file goes
	// back to what A has.
	if err := os.WriteFile(e.s.VaultPath, before, 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := e.s.Rotate(ctx, sess); err != nil {
			t.Fatal(err)
		}
	}
	asked := ""
	b.Confirm = func(q string) bool { asked = q; return true }
	got, err := b.UnlockGPG(ctx)
	if err != nil {
		t.Fatalf("after two rotations: %v", err)
	}
	if !strings.Contains(asked, "rotated") {
		t.Fatalf("not asked about the rotation: %q", asked)
	}
	if !strings.Contains(titlesOf(got.Vault), "made on B") {
		t.Fatalf("B's edit lost: %q", titlesOf(got.Vault))
	}
	if again, err := e.s.UnlockGPG(ctx); err != nil || !strings.Contains(titlesOf(again.Vault), "made on B") {
		t.Fatalf("A does not see B's edit: %v", err)
	}
}

// A forged vault's error says how to re-trust a file that is really yours.
func TestForgedSaysHowToRetrust(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	add(t, e.s, sess, "GitLab")
	forged, _ := vault.New(sess.Vault.Recipients, time.Now())
	pt, _ := forged.Marshal()
	ct, _ := e.s.BKS.Encrypt(ctx, pt, []string{e.key.Subkey}, forged.Passphrase())
	os.WriteFile(e.s.VaultPath, ct, 0o600)
	_, err := e.s.UnlockGPG(ctx)
	if !errors.Is(err, ErrForged) {
		t.Fatalf("got %v", err)
	}
	// The safe way first: put the last good copy back. Re-trusting comes
	// last, with what to check.
	msg := err.Error()
	restore, retrust := strings.Index(msg, "cp "), strings.Index(msg, "device.json")
	if restore < 0 || retrust < 0 || restore > retrust || !strings.Contains(msg, "answer no unless you know every one") {
		t.Fatalf("message: %s", msg)
	}
	// Following it works: the last good copy opens with the existing pin.
	lg, _ := os.ReadFile(e.s.lastGoodPath())
	os.WriteFile(e.s.VaultPath, lg, 0o600)
	got, err := e.s.UnlockGPG(ctx)
	if err != nil || len(got.Vault.Entries) != 1 {
		t.Fatalf("after restoring the last good copy: %v", err)
	}
}

// stranger makes a key in a keyring of its own and returns it as a
// recipient whose label pretends to be someone else.
func stranger(t *testing.T, label string) vault.Recipient {
	t.Helper()
	home := gpgtest.Home(t)
	k := gpgtest.NewKey(t, home, "stranger@test.invalid", "")
	pub, err := (gpg.GPG{Home: home}).ExportPublic(ctx, k.Primary)
	if err != nil {
		t.Fatal(err)
	}
	return vault.Recipient{Label: label, Subkey: k.Subkey, PubKey: string(pub)}
}

// The trust question shows each recipient's own key, not the label a forger
// chose, and says which keys the user does not have.
func TestTrustQuestionShowsRealKeys(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	sess.Vault.Recipients = append(sess.Vault.Recipients, stranger(t, "me@test.invalid (backup)"))
	if err := e.s.Save(ctx, sess); err != nil {
		t.Fatal(err)
	}
	b := secondMac(t, e)
	asked := ""
	b.Confirm = func(q string) bool { asked = q; return false }
	if _, err := b.UnlockGPG(ctx); !errors.Is(err, ErrNotTrusted) {
		t.Fatal(err)
	}
	for _, want := range []string{"stranger@test.invalid", "NOT in your GPG keyring", "your key", groupHex(e.key.Subkey)} {
		if !strings.Contains(asked, want) {
			t.Fatalf("question lacks %q:\n%s", want, asked)
		}
	}
	if strings.Contains(asked, "(backup)") {
		t.Fatalf("question shows the label instead of the key's user ID:\n%s", asked)
	}
}

// Re-trusting after removing device.json warns when the file is not the
// vault this Mac had.
func TestRetrustWarnsWhenLastGoodDiffers(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	forged, _ := vault.New(sess.Vault.Recipients, time.Now())
	pt, _ := forged.Marshal()
	ct, _ := e.s.BKS.Encrypt(ctx, pt, []string{e.key.Subkey}, forged.Passphrase())
	os.WriteFile(e.s.VaultPath, ct, 0o600)
	os.Remove(e.s.devicePath())
	asked := ""
	e.s.Confirm = func(q string) bool { asked = q; return false }
	if _, err := e.s.UnlockGPG(ctx); !errors.Is(err, ErrNotTrusted) {
		t.Fatal(err)
	}
	if !strings.Contains(asked, "WARNING: this Mac's last good copy") {
		t.Fatalf("no warning:\n%s", asked)
	}
}

// The rotation question lists recipients added since this Mac's copy.
func TestRotationQuestionShowsChanges(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	b := secondMac(t, e)
	mustUnlock(t, b)
	sess.Vault.Recipients = append(sess.Vault.Recipients, stranger(t, "looks harmless"))
	if _, err := e.s.Rotate(ctx, sess); err != nil {
		t.Fatal(err)
	}
	asked := ""
	b.Confirm = func(q string) bool { asked = q; return false }
	if _, err := b.UnlockGPG(ctx); !errors.Is(err, ErrNotTrusted) {
		t.Fatal(err)
	}
	for _, want := range []string{"added since this Mac's last copy", "stranger@test.invalid", "NOT in your GPG keyring", "entries: 0 (this Mac's last copy: 0)"} {
		if !strings.Contains(asked, want) {
			t.Fatalf("question lacks %q:\n%s", want, asked)
		}
	}
}

// A copy dated far in the future is re-dated, so it cannot outrank later
// edits for years, and editing that entry still saves.
func TestFutureDatedCopyRedated(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	add(t, e.s, sess, "Bank")
	id := sess.Vault.Entries[0].ID
	evil := *sess.Vault
	evil.Entries = []vault.Entry{sess.Vault.Entries[0]}
	planted, _ := vault.NewSecret()
	evil.Entries[0].Password = vault.PassphraseFor(planted) // random: no fixed password in tests
	evil.Entries[0].Updated = time.Date(9999, 12, 31, 23, 59, 59, 999000000, time.UTC)
	evil.Tombstones = []vault.Tombstone{{ID: "01OTHER", Deleted: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)}}
	pt, _ := evil.Marshal()
	ct, err := e.s.BKS.Encrypt(ctx, pt, []string{e.key.Subkey}, evil.Passphrase())
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(e.dir, "vault 2.gpg"), ct, 0o600)
	var warnings []string
	e.s.Warn = func(m string) { warnings = append(warnings, m) }
	got, err := e.s.UnlockWithSecret(ctx, sess.Vault.UnlockSecret)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "2 entries or deletions dated more than a day in the future") {
		t.Fatalf("warnings: %q", warnings)
	}
	if u := got.Vault.Get(id).Updated; u.After(time.Now().Add(time.Minute)) {
		t.Fatalf("still dated %v", u)
	}
	mine, _ := vault.NewSecret()
	if _, err := got.Vault.Update(id, vault.Entry{Title: "Bank", Password: vault.PassphraseFor(mine)}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Save(ctx, got); err != nil {
		t.Fatalf("saving after the edit: %v", err)
	}
	if again := mustUnlock(t, e.s); again.Vault.Get(id).Password != vault.PassphraseFor(mine) {
		t.Fatalf("the edit did not win: %q", again.Vault.Get(id).Password)
	}
}

// A planted conflict copy that is not even encrypted is ignored as forged,
// never shown as "written by a newer bks".
func TestPlantedConflictCopyIgnored(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	add(t, e.s, sess, "GitLab")
	planted := filepath.Join(e.dir, "vault 2.gpg")
	other := strings.Repeat("A", 43) + "="
	if err := os.WriteFile(planted, plainMessage(t, e.userHome, `{"format":99,"unlock_secret":"`+other+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var warnings []string
	e.s.Warn = func(m string) { warnings = append(warnings, m) }
	got, err := e.s.UnlockWithSecret(ctx, sess.Vault.UnlockSecret)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Vault.Entries) != 1 {
		t.Fatalf("entries: %d, want 1", len(got.Vault.Entries))
	}
	w := strings.Join(warnings, "\n")
	if !strings.Contains(w, "ignoring vault 2.gpg") || strings.Contains(w, "newer bks") {
		t.Fatalf("warnings: %q", w)
	}
	if _, err := os.Stat(planted); err != nil {
		t.Fatalf("the ignored file must stay: %v", err)
	}
}
