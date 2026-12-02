package vault

import (
	"strings"
	"testing"
	"time"
)

// twoCopies returns a vault and an identical copy (same secret), as two
// Macs would hold after a sync.
func twoCopies(t *testing.T) (*Vault, *Vault) {
	t.Helper()
	a, _ := New(recips(), now)
	if _, err := a.Add(Entry{Title: "shared"}, now); err != nil {
		t.Fatal(err)
	}
	b, err := Parse(mustMarshal(t, a))
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

func mustMarshal(t *testing.T, v *Vault) []byte {
	b, err := v.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func titles(v *Vault) string {
	var s []string
	for _, e := range v.Entries {
		s = append(s, e.Title)
	}
	return strings.Join(s, ",")
}

func TestMergeIdenticalIsUnchanged(t *testing.T) {
	a, b := twoCopies(t)
	if _, changed := Merge(a, b, true); changed {
		t.Fatal("merging identical copies reported a change")
	}
}

func TestMergeAddsBothSides(t *testing.T) {
	a, b := twoCopies(t)
	a.Add(Entry{Title: "from A"}, now.Add(time.Minute))
	b.Add(Entry{Title: "from B"}, now.Add(2*time.Minute))
	m, changed := Merge(a, b, true)
	if !changed || titles(m) != "shared,from A,from B" {
		t.Fatalf("merge = %s (changed %v)", titles(m), changed)
	}
	// and the other way round reaches the same set
	m2, _ := Merge(b, a, true)
	if len(m2.Entries) != 3 {
		t.Fatalf("reverse merge = %s", titles(m2))
	}
}

func TestMergeNewerEditWins(t *testing.T) {
	a, b := twoCopies(t)
	id := a.Entries[0].ID
	a.Update(id, Entry{Title: "edited on A"}, now.Add(time.Minute))
	b.Update(id, Entry{Title: "edited on B later"}, now.Add(2*time.Minute))
	if m, _ := Merge(a, b, true); titles(m) != "edited on B later" {
		t.Fatalf("got %s", titles(m))
	}
	if m, _ := Merge(b, a, true); titles(m) != "edited on B later" {
		t.Fatalf("order changed the winner: %s", titles(m))
	}
}

func TestMergeTombstones(t *testing.T) {
	// deleted on A, older edit on B: stays deleted
	a, b := twoCopies(t)
	id := a.Entries[0].ID
	b.Update(id, Entry{Title: "edited before the delete"}, now.Add(time.Minute))
	a.Delete(id, now.Add(2*time.Minute))
	m, _ := Merge(b, a, true)
	if len(m.Entries) != 0 || len(m.Tombstones) != 1 {
		t.Fatalf("deleted entry came back: %s", titles(m))
	}
	// deleted on A, edited on B after the delete: the edit wins
	a, b = twoCopies(t)
	id = a.Entries[0].ID
	a.Delete(id, now.Add(time.Minute))
	b.Update(id, Entry{Title: "edited after the delete"}, now.Add(2*time.Minute))
	if m, _ := Merge(a, b, true); titles(m) != "edited after the delete" {
		t.Fatalf("newer edit lost to an older delete: %s", titles(m))
	}
	// an old copy without the delete cannot resurrect it (rollback)
	a, b = twoCopies(t)
	a.Delete(a.Entries[0].ID, now.Add(time.Minute))
	if m, changed := Merge(a, b, true); len(m.Entries) != 0 || changed {
		t.Fatalf("old copy resurrected a deleted entry: %s", titles(m))
	}
}

func TestMergeRollbackKeepsNewer(t *testing.T) {
	a, b := twoCopies(t) // b is an old copy
	id := a.Entries[0].ID
	pw := randomSecret(t)
	a.Update(id, Entry{Title: "shared", Password: pw}, now.Add(time.Hour))
	m, changed := Merge(a, b, true)
	if changed || m.Entries[0].Password != pw {
		t.Fatal("an older copy rolled back a newer password")
	}
}

func TestMergeRecipients(t *testing.T) {
	a, b := twoCopies(t)
	b.Recipients = append(b.Recipients, Recipient{Label: "backup", Subkey: strings.Repeat("B", 40), PubKey: "k"})
	m, changed := Merge(a, b, true)
	if !changed || len(m.Recipients) != 2 || m.Recipients[0].Subkey != a.Recipients[0].Subkey {
		t.Fatalf("recipients %d", len(m.Recipients))
	}
	if m, _ := Merge(a, b, false); len(m.Recipients) != 1 {
		t.Fatal("recipients merged from a copy before a rotation")
	}
}

func TestMergeKeepsOwnSecret(t *testing.T) {
	a, b := twoCopies(t)
	b.UnlockSecret, _ = NewSecret()
	if m, _ := Merge(a, b, true); string(m.UnlockSecret) != string(a.UnlockSecret) {
		t.Fatal("merge took the other side's unlock secret")
	}
}

func TestMergeWithoutRecipientUnion(t *testing.T) {
	a, b := twoCopies(t)
	b.Recipients = append(b.Recipients, Recipient{Label: "removed", Subkey: strings.Repeat("C", 40), PubKey: "k"})
	if m, _ := Merge(a, b, false); len(m.Recipients) != 1 {
		t.Fatal("a pre-rotation copy brought back a removed recipient")
	}
}

// A Mac whose clock is behind the entry's last change must still win with
// its newer edit or deletion; merging the older copy must not undo it.
func TestClockBehindStillWins(t *testing.T) {
	a, b := twoCopies(t)
	id := a.Entries[0].ID
	ahead := now.Add(time.Hour) // the entry was last changed by a Mac an hour ahead
	for _, v := range []*Vault{a, b} {
		v.Entries[0].Updated = ahead
	}

	e := a.Entries[0]
	e.Title = "edited behind"
	got, err := a.Update(id, e, now) // this Mac's clock: an hour behind
	if err != nil {
		t.Fatal(err)
	}
	if !got.Updated.After(ahead) {
		t.Fatalf("edit stamped %v, not after %v", got.Updated, ahead)
	}
	if m, _ := Merge(b, a, false); titles(m) != "edited behind" {
		t.Fatalf("merge lost the edit: %q", titles(m))
	}

	c, d := twoCopies(t)
	for _, v := range []*Vault{c, d} {
		v.Entries[0].Updated = ahead
	}
	if err := c.Delete(c.Entries[0].ID, now); err != nil {
		t.Fatal(err)
	}
	if m, _ := Merge(d, c, false); len(m.Entries) != 0 {
		t.Fatalf("merge brought the deleted entry back: %q", titles(m))
	}
}

func TestClampFuture(t *testing.T) {
	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	far := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	soon := now.Add(MaxFuture - time.Minute) // a clock a little ahead: left alone
	v := &Vault{
		Entries: []Entry{
			{ID: "a", Created: far, Updated: far},
			{ID: "b", Created: now, Updated: soon},
		},
		Tombstones: []Tombstone{{ID: "c", Deleted: far}, {ID: "d", Deleted: soon}},
	}
	if n := v.ClampFuture(now); n != 2 {
		t.Fatalf("re-dated %d, want 2", n)
	}
	if !v.Entries[0].Updated.Equal(now) || !v.Entries[0].Created.Equal(now) || !v.Tombstones[0].Deleted.Equal(now) {
		t.Fatalf("not re-dated to now: %+v %+v", v.Entries[0], v.Tombstones[0])
	}
	if !v.Entries[1].Updated.Equal(soon) || !v.Tombstones[1].Deleted.Equal(soon) {
		t.Fatal("re-dated a change within MaxFuture")
	}
}
