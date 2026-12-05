package persistaudit

// Regression tests for the final review of PR #1914 (2026-12-05).

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An account rewriting its files with thousands of keys every scan is one
// summary per file, not thousands of records and log lines; a flagged key
// among them is still itemised.
func TestKeyFloodIsSummarised(t *testing.T) {
	f := newFixture(t, "bob")
	f.write("home/bob/.ssh/authorized_keys", "", 0o600)
	base := f.scan()
	var b strings.Builder
	for i := 0; i < 600; i++ {
		k, _ := keyLine(fmt.Sprint("flood", i), "x")
		b.WriteString(k + "\n")
	}
	bad, fpBad := keyLine("bad", "mdrfckr")
	b.WriteString(bad + "\n")
	f.write("home/bob/.ssh/authorized_keys", b.String(), 0o600)
	ch, _ := Diff(base, f.scan())
	if len(ch) > maxItemsPerFile+2 {
		t.Fatalf("%d changes for one file", len(ch))
	}
	if find(ch, ActionAdded, SubjectSSHKey, fpBad) == nil {
		t.Fatal("the flagged key was not itemised")
	}
	if c := find(ch, ActionModified, SubjectSSHFile, "551 more keys"); c == nil || !strings.Contains(c.Detail, "551 added") {
		t.Fatalf("no summary: %+v", ch[len(ch)-1])
	}
}

func TestCronFloodIsSummarised(t *testing.T) {
	f := newFixture(t)
	f.write("spool/bob", "", 0o600)
	base := f.scan()
	var b strings.Builder
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&b, "* * * * * true %d\n", i)
	}
	f.write("spool/bob", b.String(), 0o600)
	ch, _ := Diff(base, f.scan())
	if len(ch) != maxItemsPerFile+1 || find(ch, ActionModified, SubjectCronFile, "350 more lines") == nil {
		t.Fatalf("%d changes: %+v", len(ch), ch[len(ch)-1])
	}
}

// One account's churn evicts its own oldest records first, never another
// account's.
func TestTrimEvictsTheHeaviestAccount(t *testing.T) {
	var ch []Change
	ch = append(ch, Change{Account: "alice", Detail: "planted"})
	for i := 0; i < 20; i++ {
		ch = append(ch, Change{Account: "mallory", Detail: fmt.Sprint(i)})
	}
	out := trimChanges(ch, 10)
	if len(out) != 10 || out[0].Account != "alice" || out[1].Detail != "11" || out[9].Detail != "19" {
		t.Fatalf("%+v", out)
	}
}

// A blob type with control characters is not a key type (it would reach
// the terminal through `cfm audit keys`).
func TestControlCharacterTypeIsNotAKey(t *testing.T) {
	var blob []byte
	for _, s := range [][]byte{[]byte("ssh-\x1b[2J"), make([]byte, 32)} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		blob = append(append(blob, n[:]...), s...)
	}
	k, ok := parseKeyLine("ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " c")
	if !ok || k.Type != "" || !has(k.Flags, "unparsable") {
		t.Fatalf("%+v", k)
	}
}

// A latin-1 comment, or a long multibyte one cut by the clip, survives the
// round trip through state.json: a restart reports nothing.
func TestNonUTF8CommentSurvivesARestart(t *testing.T) {
	f := newFixture(t, "jose")
	k1, _ := keyLine("k1", "jos\xe9@host")
	k2, _ := keyLine("k2", strings.Repeat("ά", maxCommentLen))
	opts := `from="` + strings.Repeat("ή", maxOptionsLen) + `" `
	f.write("home/jose/.ssh/authorized_keys", k1+"\n"+opts+k2+"\n", 0o600)
	dir := filepath.Join(f.root, "state")
	mk := func() *auditor {
		a := newAuditor(f.sc, store{dir: dir})
		a.logf = func(string, ...any) {}
		return a
	}
	a := mk()
	f.clock = f.clock.Add(Interval)
	a.scanOnce()
	b := mk()
	f.clock = f.clock.Add(Interval)
	b.scanOnce()
	if len(b.changes) != 0 {
		t.Fatalf("restart invented changes: %+v", b.changes)
	}
}

// Past the hashed part a write still counts (size or mtime).
func TestPastTheHashCapAWriteCounts(t *testing.T) {
	t0 := time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC)
	big := int64(hashMax + 10)
	if _, ok := pastCapChange(true, "h", "h", big, big, t0, t0); ok {
		t.Fatal("unchanged file reported")
	}
	if _, ok := pastCapChange(true, "h", "h", big, big+400, t0, t0.Add(time.Second)); !ok {
		t.Fatal("append past the hash cap not reported")
	}
	if _, ok := pastCapChange(true, "h", "h", 1000, 1000, t0, t0.Add(time.Second)); ok {
		t.Fatal("a touch of a hashed file reported")
	}
}

// An unparsable line's last word is not logged (a hardlinked file can hold
// anything), and a file with several names is flagged.
func TestUnparsableLineTextNotLoggedAndHardlinkFlagged(t *testing.T) {
	d := describe(Change{Action: ActionAdded, Subject: SubjectSSHKey, Account: "a", Path: "/p", Fingerprint: "line:00", Comment: "hunter2"})
	if strings.Contains(d, "hunter2") {
		t.Fatal(d)
	}
	f := newFixture(t, "bob")
	f.write("secret", "password = hunter2\n", 0o600)
	if err := os.Link(filepath.Join(f.root, "secret"), filepath.Join(f.root, "home/bob/.ssh/authorized_keys")); err != nil {
		t.Fatal(err)
	}
	s := f.scan()
	if len(s.SSHFiles) != 1 || !has(s.SSHFiles[0].Flags, "hardlinked") {
		t.Fatalf("%+v", s.SSHFiles)
	}
}

// A corrupt state file costs the snapshot (a new baseline), never the
// change log.
func TestCorruptStateKeepsTheChangeLog(t *testing.T) {
	dir := t.TempDir()
	st := store{dir: dir}
	if err := st.saveChanges([]Change{{Account: "a", Detail: "kept"}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, stateFile), []byte("{trunc"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := newAuditor(&scanner{}, st)
	a.logf = func(string, ...any) {}
	if a.snap != nil || len(a.changes) != 1 || a.changes[0].Detail != "kept" {
		t.Fatalf("snap %v changes %+v", a.snap, a.changes)
	}
}

// A baseline taken with OpenSSH's default, then a working sshd -T without
// authorized_keys2: those files are "not read any more", not every key
// removed.
func TestKeysFileSettingChangeIsNotRemovals(t *testing.T) {
	f := newFixture(t, "bob")
	k1, _ := keyLine("k1", "bob")
	f.write("home/bob/.ssh/authorized_keys2", k1+"\n", 0o600)
	base := f.scan()
	base.AuthorizedKeysFiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}
	f.sc.keysFiles = func() ([]string, error) { return []string{".ssh/authorized_keys"}, nil }
	cur := f.scan()
	cur.AuthorizedKeysFiles = []string{".ssh/authorized_keys"}
	ch, _ := Diff(base, cur)
	if find(ch, ActionRemoved, SubjectSSHKey, "") != nil || find(ch, ActionRemoved, SubjectSSHFile, "not read any more") == nil {
		t.Fatalf("%+v", ch)
	}
}

// A system account's placeholder home (Debian's /nonexistent) is not a
// missing home: listed, every such node would warn for ever.
func TestPlaceholderHomeIsNotMissing(t *testing.T) {
	if _, err := os.Stat("/nonexistent"); err == nil {
		t.Skip("/nonexistent exists here")
	}
	f := newFixture(t, "bob")
	f.write("passwd", readFile(t, filepath.Join(f.root, "passwd"))+"nobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\nold:x:2000:2000::"+filepath.Join(f.root, "home2/old")+":/bin/bash\n", 0o644)
	s := f.scan()
	if len(s.MissingHomes) != 1 || !strings.HasSuffix(s.MissingHomes[0], "home2/old") {
		t.Fatalf("missing homes: %v", s.MissingHomes)
	}
}

func readFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
