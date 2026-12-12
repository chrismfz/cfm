package procstart

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
	"time"
)

func TestStartTime_ReadsOurOwnPid(t *testing.T) {
	if _, err := StartTime(0); err == nil {
		t.Fatal("expected an error for pid 0")
	}
	if _, err := StartTime(99999999); err == nil {
		t.Fatal("expected an error for a non-existent pid")
	}
	t0, err := StartTime(os.Getpid())
	if err != nil {
		t.Fatalf("reading our own pid: %v", err)
	}
	if d := time.Since(t0); d < 0 || d > 24*time.Hour {
		t.Fatalf("start time looks wrong: %v (now=%v)", t0, time.Now())
	}
}

// fakeProc writes a proc tree: btime, and one stat per pid with its ppid and
// starttime (ticks). The comm carries a ") (" to pin the last-paren split.
func fakeProc(t *testing.T, btime int64, procs map[int][2]int) string {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "stat"), []byte("cpu  1 2 3\nbtime "+fmtInt(btime)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for pid, v := range procs {
		dir := filepath.Join(root, fmtInt(int64(pid)))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		// state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt
		// utime stime cutime cstime priority nice threads itrealvalue starttime
		stat := fmtInt(int64(pid)) + " (nginx: a) (b) S " + fmtInt(int64(v[0])) +
			" 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 " + fmtInt(int64(v[1])) + " 0 0\n"
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func fmtInt(n int64) string { return strconv.FormatInt(n, 10) }

func TestStartTimeAndChildren_FakeProc(t *testing.T) {
	old := Root
	t.Cleanup(func() { Root = old })
	Root = fakeProc(t, 1_765_000_000, map[int][2]int{
		100: {1, 500},    // master, 5 s after boot
		101: {100, 1250}, // worker, 12.5 s
		102: {100, 900},
		200: {1, 700}, // unrelated
	})
	got, err := StartTime(101)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Unix(1_765_000_012, 500_000_000); !got.Equal(want) {
		t.Fatalf("StartTime(101) = %v, want %v", got, want)
	}
	kids, err := Children(100)
	if err != nil {
		t.Fatal(err)
	}
	sort.Ints(kids)
	if len(kids) != 2 || kids[0] != 101 || kids[1] != 102 {
		t.Fatalf("Children(100) = %v, want [101 102]", kids)
	}
	Root = filepath.Join(Root, "missing")
	if _, err := Children(100); err == nil {
		t.Fatal("an unreadable proc root must be an error, never an empty answer")
	}
}
