package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeJournal puts a journalctl on PATH that prints the entries of file from
// the second --since names, as the real one does.
func fakeJournal(t *testing.T, file string) {
	t.Helper()
	dir := t.TempDir()
	script := `#!/bin/sh
since=0
for a in "$@"; do case "$a" in --since=@*) since="${a#--since=@}";; esac; done
awk -v s="$since" '{ if ($1+0 >= s+0) print }' "` + file + `"
`
	if err := os.WriteFile(filepath.Join(dir, "journalctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func readJournal(t *testing.T, j *JournalTailer) []string {
	t.Helper()
	if err := j.Open(); err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	var out []string
	for {
		l, err := j.ReadNext(context.Background())
		if err != nil {
			return out
		}
		out = append(out, l)
	}
}

// A line logged later in the second of the last one read is read by the next
// run, and nothing is read twice, lines of one microsecond included.
func TestJournalSameSecond(t *testing.T) {
	file := filepath.Join(t.TempDir(), "j")
	add := func(lines ...string) {
		f, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.WriteString(strings.Join(lines, "\n") + "\n")
	}
	fakeJournal(t, file)
	add("1800000100.100000 h sshd[1]: a", "1800000100.100000 h sshd[1]: b")
	j := NewJournalTailer("sshd.service")
	j.ApplyResume(0, 0, 1800000000)
	if got := readJournal(t, j); len(got) != 2 {
		t.Fatalf("first run: %q", got)
	}
	// the detector puts the saved position back before every run
	resume := func() { _, _, ts := j.Position(); j.ApplyResume(0, 0, ts) }
	resume()
	if got := readJournal(t, j); len(got) != 0 {
		t.Fatalf("read twice: %q", got)
	}
	add("1800000100.100000 h sshd[1]: c", "1800000100.900000 h sshd[1]: Accepted", "1800000103.000000 h sshd[1]: d")
	resume()
	got := readJournal(t, j)
	if strings.Join(got, "|") != "h sshd[1]: c|h sshd[1]: Accepted|h sshd[1]: d" {
		t.Fatalf("same second: %q", got)
	}
	if at := j.LineTime(); !at.Equal(time.Unix(1800000103, 0)) || !LineTime(j, time.Now()).Equal(at) {
		t.Fatalf("line time %s", at)
	}
	// a restart has whole seconds only: from the next one on, as before
	k := NewJournalTailer("sshd.service")
	k.ApplyResume(0, 0, 1800000100)
	if got := readJournal(t, k); strings.Join(got, "|") != "h sshd[1]: d" {
		t.Fatalf("after a restart: %q", got)
	}
	if now := time.Unix(5, 0); !LineTime(nil, now).Equal(now) {
		t.Fatal("no source: now")
	}
}
