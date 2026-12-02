package store

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Zurlys/bks/internal/gpg"
	"github.com/Zurlys/bks/internal/gpgtest"
	"github.com/Zurlys/bks/internal/vault"
)

var ctx = context.Background()

type env struct {
	s        *Store
	key      gpgtest.Key
	userHome string
	dir      string
}

// newEnv builds a store on throwaway homes only. GNUPGHOME points at an
// empty temp home, so nothing can fall through to the real ~/.gnupg.
func newEnv(t *testing.T) env {
	t.Helper()
	gpgtest.Isolate(t)
	userHome := gpgtest.Home(t)
	key := gpgtest.NewKey(t, userHome, "me@test.invalid", "")
	dir := gpgtest.Home(t) // short temp dir for vault + state
	s := newStore(t, dir, "st", userHome)
	return env{s: s, key: key, userHome: userHome, dir: dir}
}

func newStore(t *testing.T, dir, state, userHome string) *Store {
	t.Helper()
	s := New(filepath.Join(dir, "vault.gpg"), filepath.Join(dir, state), gpg.GPG{Home: userHome})
	if n := len(filepath.Join(s.BKS.Home, "S.gpg-agent.browser")); n > maxSocketPath {
		t.Fatalf("socket path too long: %d", n)
	}
	t.Cleanup(func() { _ = exec.Command("gpgconf", "--homedir", s.BKS.Home, "--kill", "all").Run() })
	s.Confirm = func(q string) bool { t.Errorf("unexpected trust question: %s", q); return false }
	s.Warn = func(m string) { t.Logf("warn: %s", m) }
	return s
}

func (e env) init(t *testing.T) *Session {
	t.Helper()
	sess, err := e.s.Init(ctx, []string{e.key.Primary})
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func add(t *testing.T, s *Store, sess *Session, title string) {
	t.Helper()
	if _, err := sess.Vault.Add(vault.Entry{Title: title, Username: "u", Password: "pw-" + title}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(ctx, sess); err != nil {
		t.Fatal(err)
	}
}

func TestInitUnlockSave(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	if got := sess.Vault.Recipients[0].Subkey; got != e.key.Subkey {
		t.Fatalf("pinned %s, want encryption subkey %s", got, e.key.Subkey)
	}
	add(t, e.s, sess, "GitLab")

	for name, unlock := range map[string]func() (*Session, error){
		"door 1 (GPG)":           func() (*Session, error) { return e.s.UnlockGPG(ctx) },
		"door 2 (unlock secret)": func() (*Session, error) { return e.s.UnlockWithSecret(ctx, sess.Vault.UnlockSecret) },
	} {
		got, err := unlock()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got.Vault.Entries) != 1 || got.Vault.Entries[0].Password != "pw-GitLab" {
			t.Fatalf("%s: entries %+v", name, got.Vault.Entries)
		}
	}
	if _, err := os.Stat(e.s.VaultPath + ".bak"); err == nil {
		t.Fatal("a .bak file next to the vault")
	}
	if h, _ := filepath.Glob(filepath.Join(e.s.StateDir, "history", "*.gpg")); len(h) != 1 {
		t.Fatalf("history after saves on one day: %v", h)
	}
	// plain gpg can always read the vault (disaster recovery)
	out, err := exec.Command("gpg", "--homedir", e.userHome, "--batch", "--quiet", "--decrypt", e.s.VaultPath).Output()
	if err != nil || !bytes.Contains(out, []byte("pw-GitLab")) {
		t.Fatalf("plain gpg -d failed: %v", err)
	}
}

func TestBKSKeyringHasNoSecretKeys(t *testing.T) {
	e := newEnv(t)
	e.init(t)
	out, err := exec.Command("gpg", "--homedir", e.s.BKS.Home, "--batch", "--with-colons", "--list-secret-keys").Output()
	if err != nil && len(out) > 0 || strings.Contains(string(out), "sec:") || strings.Contains(string(out), "ssb:") {
		t.Fatalf("bks keyring must hold public keys only:\n%s", out)
	}
}

func TestInitRefusesExistingVault(t *testing.T) {
	e := newEnv(t)
	e.init(t)
	if _, err := e.s.Init(ctx, []string{e.key.Primary}); !errors.Is(err, ErrExists) {
		t.Fatalf("got %v, want ErrExists", err)
	}
}

// Anyone who can write to the synced folder can build a vault that the GPG
// key opens. Its unlock secret differs from the pinned one, so bks refuses.
func TestForgedVaultRefused(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	forged, err := vault.New(sess.Vault.Recipients, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pt, _ := forged.Marshal()
	ct, err := e.s.BKS.Encrypt(ctx, pt, []string{e.key.Subkey}, forged.Passphrase())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.s.VaultPath, ct, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UnlockGPG(ctx); !errors.Is(err, ErrForged) {
		t.Fatalf("door 1: got %v, want ErrForged", err)
	}
	if _, err := e.s.UnlockWithSecret(ctx, forged.UnlockSecret); !errors.Is(err, ErrForged) {
		t.Fatalf("door 2: got %v, want ErrForged", err)
	}
}

// plainMessage is an OpenPGP literal packet holding body, not encrypted at
// all: gpg --decrypt outputs it whatever passphrase or key it is given.
// Anyone who can write to the sync folder can plant one.
func plainMessage(t *testing.T, home, body string) []byte {
	t.Helper()
	cmd := exec.Command("gpg", "--homedir", home, "--batch", "--store", "--output", "-")
	cmd.Stdin = strings.NewReader(body)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A planted file is refused for its unlock secret before anything else in
// it is looked at: it cannot claim to need a newer bks, nor get its own text
// (escape sequences) into an error message.
func TestPlantedVaultRefusedBeforeParsing(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	u := append([]byte(nil), sess.Vault.UnlockSecret...)
	other := strings.Repeat("A", 43) + "=" // base64 of 32 zero bytes, not this vault's secret
	for name, body := range map[string]string{
		"newer format": `{"format":99,"unlock_secret":"` + other + `"}`,
		"escape in an error": `{"format":2,"unlock_secret":"` + other + `","recipients":[{"label":"x",` +
			`"subkey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","pubkey":"x"}],` +
			`"entries":[{"id":"\u001b]0;title\u0007\u001b[2J","title":""}]}`,
	} {
		if err := os.WriteFile(e.s.VaultPath, plainMessage(t, e.userHome, body), 0o600); err != nil {
			t.Fatal(err)
		}
		for door, unlock := range map[string]func() (*Session, error){
			"gpg":    func() (*Session, error) { return e.s.UnlockGPG(ctx) },
			"secret": func() (*Session, error) { return e.s.UnlockWithSecret(ctx, u) },
		} {
			_, err := unlock()
			if !errors.Is(err, ErrForged) {
				t.Errorf("%s, door %s: got %v, want ErrForged", name, door, err)
			}
			if err != nil && strings.Contains(err.Error(), "\x1b") {
				t.Errorf("%s, door %s: the error carries the file's escape sequence: %q", name, door, err)
			}
		}
	}
	// No unlock secret at all: refused without quoting the file.
	if err := os.WriteFile(e.s.VaultPath, plainMessage(t, e.userHome, `{"format":99}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UnlockWithSecret(ctx, u); err == nil || errors.Is(err, vault.ErrNewerFormat) {
		t.Errorf("no unlock secret: got %v, want a refusal that is not ErrNewerFormat", err)
	}
}

// A genuine vault from a newer bks (this vault's own unlock secret) still
// says so, through both doors.
func TestNewerFormatStillReported(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	u := sess.Vault.UnlockSecret
	body := fmt.Sprintf(`{"format":99,"unlock_secret":%q}`, base64.StdEncoding.EncodeToString(u))
	ct, err := e.s.BKS.Encrypt(ctx, []byte(body), []string{e.key.Subkey}, sess.Vault.Passphrase())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.s.VaultPath, ct, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UnlockGPG(ctx); !errors.Is(err, vault.ErrNewerFormat) {
		t.Errorf("door 1: got %v, want ErrNewerFormat", err)
	}
	if _, err := e.s.UnlockWithSecret(ctx, u); !errors.Is(err, vault.ErrNewerFormat) {
		t.Errorf("door 2: got %v, want ErrNewerFormat", err)
	}
}

func TestTrustOnFirstUse(t *testing.T) {
	e := newEnv(t)
	e.init(t)
	other := newStore(t, e.dir, "s2", e.userHome) // same vault, another "Mac"
	asked := 0
	other.Confirm = func(q string) bool { asked++; return false }
	if _, err := other.UnlockGPG(ctx); !errors.Is(err, ErrNotTrusted) {
		t.Fatalf("declined: got %v, want ErrNotTrusted", err)
	}
	other.Confirm = func(q string) bool {
		asked++
		if !strings.Contains(q, "entries: 0") || !strings.Contains(q, "me@test.invalid") || !strings.Contains(q, "your key") {
			t.Errorf("question lacks details: %s", q)
		}
		return true
	}
	if _, err := other.UnlockGPG(ctx); err != nil {
		t.Fatal(err)
	}
	other.Confirm = nil // pinned now: no more questions
	if _, err := other.UnlockGPG(ctx); err != nil {
		t.Fatal(err)
	}
	if asked != 2 {
		t.Fatalf("asked %d times, want 2", asked)
	}
}

func TestVerifyBeforeReplace(t *testing.T) {
	for name, tamper := range map[string]func(t *testing.T, e env, sess *Session, tmp string){
		"corrupted file": func(t *testing.T, e env, sess *Session, tmp string) {
			if err := os.WriteFile(tmp, []byte("garbage"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		// opens with U but lost the GPG recipient packet: would lock out
		// every GPG-only unlock, and door 2 alone would not notice
		"no GPG recipient": func(t *testing.T, e env, sess *Session, tmp string) {
			pt, err := sess.Vault.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("gpg", "--homedir", e.s.BKS.Home, "--batch", "--quiet", "--yes",
				"--pinentry-mode", "loopback", "--passphrase-fd", "3", "--no-symkey-cache",
				"--s2k-cipher-algo", "AES256", "--output", tmp, "--symmetric")
			r, w, _ := os.Pipe()
			cmd.ExtraFiles = []*os.File{r}
			cmd.Stdin = bytes.NewReader(pt)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			r.Close()
			w.WriteString(sess.Vault.Passphrase())
			w.Close()
			if err := cmd.Wait(); err != nil {
				t.Fatalf("building symmetric-only file: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			sess := e.init(t)
			before, _ := os.ReadFile(e.s.VaultPath)
			e.s.afterWrite = func(tmp string) { tamper(t, e, sess, tmp) }
			if _, err := sess.Vault.Add(vault.Entry{Title: "x"}, time.Now()); err != nil {
				t.Fatal(err)
			}
			err := e.s.Save(ctx, sess)
			if err == nil || !strings.Contains(err.Error(), "verification") {
				t.Fatalf("got %v, want verification failure", err)
			}
			t.Logf("refused: %v", err)
			after, _ := os.ReadFile(e.s.VaultPath)
			if !bytes.Equal(before, after) {
				t.Fatal("vault changed despite failed verification")
			}
			if left, _ := filepath.Glob(filepath.Join(e.dir, ".vault.gpg.*.tmp")); len(left) != 0 {
				t.Fatalf("temp files left behind: %v", left)
			}
		})
	}
}

func TestAddRecipient(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	backupHome := gpgtest.Home(t)
	backup := gpgtest.NewKey(t, backupHome, "backup@test.invalid", "")
	gpgtest.CopyPublic(t, backupHome, e.userHome, backup.Primary) // public only, like an offline key

	r, err := e.s.AddRecipient(ctx, sess, backup.Primary)
	if err != nil {
		t.Fatal(err)
	}
	if r.Subkey != backup.Subkey {
		t.Fatalf("pinned %s, want %s", r.Subkey, backup.Subkey)
	}
	ct, _ := os.ReadFile(e.s.VaultPath)
	ids, _, err := e.s.BKS.Packets(ctx, ct)
	if err != nil || len(ids) != 2 {
		t.Fatalf("packets %v %v", ids, err)
	}
	// the backup key alone opens the vault
	out, err := exec.Command("gpg", "--homedir", backupHome, "--batch", "--quiet", "--decrypt", e.s.VaultPath).Output()
	if err != nil || !bytes.Contains(out, []byte(backup.Subkey)) {
		t.Fatalf("backup key cannot decrypt: %v", err)
	}
	if _, err := e.s.AddRecipient(ctx, sess, backup.Primary); err == nil {
		t.Fatal("duplicate recipient accepted")
	}
	// still opens through door 1 and door 2
	if _, err := e.s.UnlockGPG(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UnlockWithSecret(ctx, sess.Vault.UnlockSecret); err != nil {
		t.Fatal(err)
	}
}

func TestNoVault(t *testing.T) {
	e := newEnv(t)
	if _, err := e.s.UnlockGPG(ctx); !errors.Is(err, ErrNoVault) {
		t.Fatalf("got %v, want ErrNoVault", err)
	}
}

// fakeSealer stands in for bks-mac: "sealing" keeps the secret in memory.
type fakeSealer struct {
	secret []byte
	err    error
}

func (f *fakeSealer) Enroll(_ context.Context, secret []byte) (string, string, error) {
	f.secret = append([]byte(nil), secret...)
	return "key-blob", "sealed-blob", nil
}

func (f *fakeSealer) Unseal(_ context.Context, key, sealed string) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	if key != "key-blob" || sealed != "sealed-blob" {
		return nil, errors.New("wrong blobs")
	}
	return f.secret, nil
}

func TestTouchIDEnrolUnlockRemove(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	add(t, e.s, sess, "GitLab")
	f := &fakeSealer{}
	if e.s.TouchIDEnrolled() {
		t.Fatal("enrolled before enrolment")
	}
	if _, err := e.s.UnlockTouchID(ctx, f); !errors.Is(err, ErrNoTouchID) {
		t.Fatalf("got %v, want ErrNoTouchID", err)
	}
	if err := e.s.EnrollTouchID(ctx, sess, f); err != nil {
		t.Fatal(err)
	}
	if !e.s.TouchIDEnrolled() {
		t.Fatal("not enrolled")
	}
	got, err := e.s.UnlockTouchID(ctx, f)
	if err != nil || len(got.Vault.Entries) != 1 {
		t.Fatalf("unlock: %v", err)
	}
	f.err = errors.New("cancelled")
	if _, err := e.s.UnlockTouchID(ctx, f); err == nil {
		t.Fatal("sealer error ignored")
	}
	if err := e.s.RemoveTouchID(); err != nil || e.s.TouchIDEnrolled() {
		t.Fatalf("remove: %v", err)
	}
	// the pin survives removal
	if _, err := e.s.UnlockGPG(ctx); err != nil {
		t.Fatal(err)
	}
}

// Touch ID releases the secret it sealed; if the vault file is replaced
// by one with another secret, the unlock fails instead of opening it.
func TestTouchIDRefusesSwappedVault(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	f := &fakeSealer{}
	if err := e.s.EnrollTouchID(ctx, sess, f); err != nil {
		t.Fatal(err)
	}
	forged, _ := vault.New(sess.Vault.Recipients, time.Now())
	pt, _ := forged.Marshal()
	ct, err := e.s.BKS.Encrypt(ctx, pt, []string{e.key.Subkey}, forged.Passphrase())
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(e.s.VaultPath, ct, 0o600)
	if _, err := e.s.UnlockTouchID(ctx, f); err == nil {
		t.Fatal("Touch ID opened a vault with a different unlock secret")
	}
	f.secret = forged.UnlockSecret // even if the sealed secret matched the forgery, the pin refuses it
	if _, err := e.s.UnlockTouchID(ctx, f); !errors.Is(err, ErrForged) {
		t.Fatalf("got %v, want ErrForged", err)
	}
}

func TestEnrollRequiresPinnedVault(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	other := newStore(t, e.dir, "s2", e.userHome) // a Mac that never trusted this vault
	if err := other.EnrollTouchID(ctx, sess, &fakeSealer{}); !errors.Is(err, ErrNotTrusted) {
		t.Fatalf("got %v, want ErrNotTrusted", err)
	}
}

func execGPG(home string, args ...string) ([]byte, error) {
	return exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--quiet"}, args...)...).Output()
}

func TestCopyToThenOpenThere(t *testing.T) {
	e := newEnv(t)
	sess := e.init(t)
	add(t, e.s, sess, "kept")
	before, err := os.ReadFile(e.s.VaultPath)
	if err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(e.dir, "Mobile Documents", "bks", "personal", "vault.gpg")
	if err := e.s.CopyTo(dest); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(e.s.VaultPath); !bytes.Equal(after, before) {
		t.Fatal("the original changed")
	}
	if err := e.s.CopyTo(dest); !errors.Is(err, ErrExists) {
		t.Fatalf("copy over an existing file: %v", err)
	}

	// The same per-Mac state opens the copy: same pin, same keyring.
	moved := New(dest, e.s.StateDir, e.s.User)
	moved.Confirm, moved.Warn = e.s.Confirm, e.s.Warn
	s2, err := moved.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.Vault.Entries) != 1 || s2.Vault.Entries[0].Title != "kept" {
		t.Fatalf("entries after the move: %+v", s2.Vault.Entries)
	}
	add(t, moved, s2, "after move")
	if h, _ := filepath.Glob(filepath.Join(moved.StateDir, "history", "*.gpg")); len(h) == 0 {
		t.Fatal("no history copy after saving the moved vault")
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(dest), ".*.tmp"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

// newExpiringKey makes a passphrase-less key in home whose primary key and
// encryption subkey expire after expire (e.g. "2d").
func newExpiringKey(t *testing.T, home, email, expire string) (primary, subkey string) {
	t.Helper()
	gpgtest.UsePinentry(t, home, "")
	if out, err := execGPG(home, "--pinentry-mode", "loopback", "--passphrase", "",
		"--quick-gen-key", "test <"+email+">", "future-default", "default", expire); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err := execGPG(home, "--with-colons", "--fixed-list-mode", "--list-keys", email)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Split(line, ":"); f[0] == "fpr" {
			if primary == "" {
				primary = f[9]
			} else if subkey == "" {
				subkey = f[9]
			}
		}
	}
	return primary, subkey
}

// A key that really expired (gpg itself refuses it) blocks saving, with the
// exact commands. Once extended in the user's keyring, the next unlock takes
// the extended key and saving works again: no dead end.
func TestExpiredKeyExtendedThenSaves(t *testing.T) {
	gpgtest.Isolate(t)
	userHome, dir := gpgtest.Home(t), gpgtest.Home(t)
	primary, subkey := newExpiringKey(t, userHome, "exp@test.invalid", "2d")
	s := newStore(t, dir, "st", userHome)
	sess, err := s.Init(ctx, []string{primary})
	if err != nil {
		t.Fatal(err)
	}
	add(t, s, sess, "before")

	// Three days later, for bks and for bks's gpg alike.
	future := time.Now().Add(72 * time.Hour)
	wrapper := filepath.Join(dir, "gpg-later")
	script := fmt.Sprintf("#!/bin/sh\nexec gpg --faked-system-time %d \"$@\"\n", future.Unix())
	if err := os.WriteFile(wrapper, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	s.BKS.Bin, s.Now = wrapper, func() time.Time { return future }
	var warned []string
	s.Warn = func(m string) { warned = append(warned, m) }

	sess, err = s.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(warned, "\n"); !strings.Contains(w, "has expired") || !strings.Contains(w, "--quick-set-expire "+primary) {
		t.Fatalf("no expiry warning at unlock: %q", w)
	}
	if _, err := sess.Vault.Add(vault.Entry{Title: "blocked"}, future); err != nil {
		t.Fatal(err)
	}
	err = s.Save(ctx, sess)
	if err == nil || !strings.Contains(err.Error(), "gpg --quick-set-expire "+primary+" 2y "+subkey) {
		t.Fatalf("save with an expired key: %v", err)
	}

	// The person extends the key in GnuPG, as the message says.
	for _, args := range [][]string{{primary, "1y"}, {primary, "1y", subkey}} {
		if out, err := execGPG(userHome, append([]string{"--pinentry-mode", "loopback", "--passphrase", "", "--quick-set-expire"}, args...)...); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	warned = nil
	sess, err = s.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(warned, "\n"); !strings.Contains(w, "took its updated key") || strings.Contains(w, "has expired") {
		t.Fatalf("after extending: %q", w)
	}
	add(t, s, sess, "after") // saves through gpg's own (later) clock
	if got := mustUnlock(t, s); len(got.Vault.Entries) != 2 {
		t.Fatalf("entries: %d", len(got.Vault.Entries))
	}
}

// The passphrase drill: only with Touch ID, the first check starts the
// clock, it is due after the interval, and a GPG unlock resets it.
func TestPassphraseDrillClock(t *testing.T) {
	e := newEnv(t)
	e.init(t)
	now := time.Now()
	e.s.Now = func() time.Time { return now }
	if _, due := e.s.PassphraseDue(30 * 24 * time.Hour); due {
		t.Fatal("due without Touch ID")
	}
	sealer := &fakeSealer{}
	if err := e.s.EnrollTouchID(ctx, mustUnlock(t, e.s), sealer); err != nil {
		t.Fatal(err)
	}
	// mustUnlock was a GPG unlock: the clock runs from it
	now = now.Add(29 * 24 * time.Hour)
	if _, due := e.s.PassphraseDue(30 * 24 * time.Hour); due {
		t.Fatal("due after 29 days")
	}
	now = now.Add(2 * 24 * time.Hour)
	if days, due := e.s.PassphraseDue(30 * 24 * time.Hour); !due || days != 31 {
		t.Fatalf("after 31 days: %d %v", days, due)
	}
	if _, err := e.s.UnlockTouchID(ctx, sealer); err != nil {
		t.Fatal(err)
	}
	if _, due := e.s.PassphraseDue(30 * 24 * time.Hour); !due {
		t.Fatal("a Touch ID unlock reset the drill")
	}
	mustUnlock(t, e.s)
	if _, due := e.s.PassphraseDue(30 * 24 * time.Hour); due {
		t.Fatal("a GPG unlock did not reset the drill")
	}
}

// A vault whose key advertises AEAD (GnuPG 2.3+ keys) is written with OCB.
// After the setpref fix bks suggests, the next unlock takes the changed key
// and the vault goes back to the format every GnuPG reads.
func TestAEADKeyFixedBySetpref(t *testing.T) {
	e := newEnv(t)
	if aead, err := e.s.User.AdvertisesAEAD(ctx, e.key.Primary); err != nil || !aead {
		t.Skipf("this GnuPG does not give new keys AEAD (%v)", err)
	}
	sess := e.init(t)
	add(t, e.s, sess, "one")
	isOCB := func() bool {
		ct, _ := os.ReadFile(e.s.VaultPath)
		cmd := exec.Command("gpg", "--homedir", e.s.BKS.Home, "--batch", "--pinentry-mode", "error", "--list-only", "--list-packets")
		cmd.Stdin = bytes.NewReader(ct)
		out, _ := cmd.CombinedOutput()
		return strings.Contains(string(out), "ocb encrypted packet") || strings.Contains(string(out), "aead encrypted packet")
	}
	if !isOCB() {
		t.Fatal("expected OCB for a key that advertises AEAD")
	}
	gpgtest.SetPrefs(t, e.userHome, e.key.Primary, gpg.PreferencesWithoutAEAD)
	var warned []string
	e.s.Warn = func(m string) { warned = append(warned, m) }
	sess = mustUnlock(t, e.s)
	if !strings.Contains(strings.Join(warned, "\n"), "took its updated key") {
		t.Fatalf("the changed key was not taken: %q", warned)
	}
	if isOCB() {
		t.Fatal("still OCB after setpref and an unlock")
	}
	if len(sess.Vault.Entries) != 1 {
		t.Fatalf("entries: %d", len(sess.Vault.Entries))
	}
}

// One dated copy per day, the version before that day's first save; the
// newest historyDays are kept; a copy opened by path shows the old content.
func TestHistoryKeepsDailyCopies(t *testing.T) {
	e := newEnv(t)
	day := time.Date(2026, 3, 1, 12, 0, 0, 0, time.Local)
	e.s.Now = func() time.Time { return day }
	sess := e.init(t)
	add(t, e.s, sess, "day0") // first save of the day: keeps the empty vault
	before, _ := os.ReadFile(e.s.VaultPath)
	add(t, e.s, sess, "day0-later") // same day: the first copy stays
	hist := filepath.Join(e.s.StateDir, "history")
	first := filepath.Join(hist, "2026-03-01.gpg")
	if b, _ := os.ReadFile(first); bytes.Equal(b, before) || len(b) == 0 {
		t.Fatal("the day's copy was replaced by a later save, or is missing")
	}
	for i := 1; i <= historyDays+4; i++ {
		day = day.AddDate(0, 0, 1)
		add(t, e.s, sess, fmt.Sprintf("day%d", i))
	}
	files, _ := filepath.Glob(filepath.Join(hist, "*.gpg"))
	if len(files) != historyDays {
		t.Fatalf("kept %d copies, want %d", len(files), historyDays)
	}
	if _, err := os.Stat(first); err == nil {
		t.Fatal("the oldest copy was not dropped")
	}
	// the copy from 3 days ago, opened by path, has the entries of that time
	old := filepath.Join(e.dir, "old.gpg")
	b, _ := os.ReadFile(filepath.Join(hist, day.AddDate(0, 0, -2).Format("2006-01-02")+".gpg"))
	os.WriteFile(old, b, 0o600)
	o := New(old, filepath.Join(e.dir, "s-old"), e.s.User)
	t.Cleanup(func() { _ = exec.Command("gpgconf", "--homedir", o.BKS.Home, "--kill", "all").Run() })
	o.Confirm = func(string) bool { return true }
	got, err := o.UnlockGPG(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(got.Vault.Entries); n != 2+historyDays+4-3 {
		t.Fatalf("old copy has %d entries", n)
	}
	if cur := mustUnlock(t, e.s); len(cur.Vault.Entries) != 2+historyDays+4 {
		t.Fatalf("the vault itself changed: %d entries", len(cur.Vault.Entries))
	}
}
