package lsm

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSuspicionOf(t *testing.T) {
	cases := []struct {
		name, cmdline, parent, want string
	}{
		// What attackers ran on the fleet.
		{"virgo, web shell", "find / -perm -4000 -type f", "sh -c find / -perm -4000 -type f", suspicionSUIDSearch},
		{"earth", "lsphp:y_1794939750/js/custom-file-2-1794939750.php", "", suspicionDropperPHP},
		{"rigel", "lsphp:7257/misc/front.page.template.1793827257.php", "", suspicionDropperPHP},
		{"rigel", "lsphp:ibs/UserAgent/comment_section_1793806058.php", "", suspicionDropperPHP},
		{"rigel", "lsphp:act_1794275434/templates/home-1794275434.php", "", suspicionDropperPHP},
		{"rigel", "lsphp:ad/class-utils-16f5a0-handler.php", "", suspicionDropperPHP},
		{"rigel", "lsphp:ludes/fields-3c7de5-functions.php", "", suspicionDropperPHP},
		{"rigel", "lsphp:plugins/seatosee/admin_4b6168.php", "", suspicionDropperPHP},
		// Other spellings of the same things.
		{"absolute find", "/usr/bin/find / -type f -perm /6000", "", suspicionSUIDSearch},
		{"suid with mode", "find / -perm 4755", "", suspicionSUIDSearch},
		{"old + form", "find / -perm +2000", "", suspicionSUIDSearch},
		{"symbolic", "find / -perm -u=s -type f", "", suspicionSUIDSearch},
		{"symbolic list", "find / ( -perm -o+w -o -perm /u+s,g+s )", "", suspicionSUIDSearch},
		{"symbolic, no who", "find / -perm +s", "", suspicionSUIDSearch},
		{"file capabilities", "getcap -r /", "", suspicionSUIDSearch},
		{"reverse shell itself", "bash -i", "", suspicionInteractive},
		{"command in a reverse shell", "cat /proc/1/environ", "/bin/sh -i", suspicionInteractive},

		// Tenants' own readers in the same logs, and near misses.
		{"site cron", "lsphp:/home/enoesis/public_html/wp-cron.php", "", ""},
		{"router", "lsphp:rogram.bet-prognostika.com/common/server.php", "", ""},
		{"admin page", "lsphp:airidoupanel/public_html/wp-admin/themes.php", "", ""},
		{"bare worker", "lsphp", "", ""},
		{"site runs killall", "/usr/bin/killall latex", "sh -c /usr/bin/killall latex", ""},
		{"process list", "w", "-bash", ""},
		{"redis", "/opt/cloudlinux/venv/bin/python3 -bb /usr/share/cloudlinux/wpos/redis_reloader.py polykarp 1 no", "", ""},
		{"login shell", "-bash", "sshd-session: user", ""},
		{"IDE environment probe", "/bin/bash -i -l -c env", "", ""},
		{"find, plain mode", "find . -perm 0644 -name x", "", ""},
		{"find, exec bit", "find . -perm -u+x", "", ""},
		{"find, no argument", "find / -perm", "", ""},
		{"getcap on a file", "getcap /usr/bin/ping", "", ""},
		{"six digits is a date", "lsphp:site/report_261227.php", "", ""},
		{"six letters is a word", "lsphp:site/page-facade.php", "", ""},
		{"long hash", "lsphp:cache/view_0a1b2c3d4e5f.php", "", ""},
		{"timestamp in a directory", "lsphp:up/1794275434/index.php", "", ""},
		{"not a worker title", "vim admin_4b6168.php", "", ""},
		{"caller gone", "", "", ""},
	}
	for _, c := range cases {
		if got := suspicionOf(callerCmdlines{own: c.cmdline, parent: c.parent}); got != c.want {
			t.Errorf("%s (%q): got %q, want %q", c.name, c.cmdline, got, c.want)
		}
	}
}

func TestEscalate(t *testing.T) {
	read := Event{PolicyID: PolicyPtraceAccess, Comm: "find", UID: 1131, Flags: EventFlagPtraceRead | EventFlagPtraceSameUid}
	quiet := dispositionFor(read)
	if got := quiet.escalate(""); got != quiet {
		t.Errorf("no suspicion must change nothing: %+v", got)
	}
	got := quiet.escalate(suspicionSUIDSearch)
	if got.mute || got.rateKey == quiet.rateKey || got.logSuffix != " suspicious=suid_search" || got.extraValue != "" {
		t.Errorf("escalated = %+v", got)
	}
	attach := read
	attach.Flags |= EventFlagPtraceAttach
	loud := dispositionFor(attach)
	if got := loud.escalate(suspicionSUIDSearch); got != loud {
		t.Errorf("an event that already notifies must not change: %+v", got)
	}
}

// An account's own reads fill the log-only bucket within seconds. A caller
// that looks like an attacker's must still get through, also when an lsphp
// worker that just ran an ordinary script runs it (same pid, same exe).
func TestSuspiciousCallerPassesAFullBucket(t *testing.T) {
	root := t.TempDir()
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
	dir := filepath.Join(root, "4711")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "status"), []byte("PPid:\t1\nUid:\t1148\t1148\t1148\t1148\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	title := func(s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ev := Event{PolicyID: PolicyPtraceAccess, Comm: "lsphp", UID: 1148, PID: 4711, Flags: EventFlagPtraceRead | EventFlagPtraceSameUid}
	sink := &eventSink{rate: map[PolicyID]*eventRateBucket{}}
	now := time.Now()
	admit := func() (detectDisposition, bool) {
		d := dispositionFor(ev).escalate(suspicionOf(readCallerCmdlines(ev.PID, ev.UID, ev.PPid)))
		ok, _ := sink.rateAllow(d.rateKey, 10, now)
		return d, ok
	}
	title("lsphp:/home/x/public_html/wp-cron.php")
	for i := 0; i < 11; i++ {
		admit()
	}
	if _, ok := admit(); ok {
		t.Fatal("the log-only bucket is not full")
	}
	title("lsphp:plugins/seatosee/admin_4b6168.php")
	if d, ok := admit(); !ok || d.mute {
		t.Fatalf("suspicious caller: admitted=%v, %+v", ok, d)
	}
}

// sh forks and then execs find: same pid, same start time, another exe. A
// cached snapshot of the shell would hide the search.
func TestCachedSnapshotFollowsAnExec(t *testing.T) {
	root := t.TempDir()
	old := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = old })
	const pid = 987654
	dir := filepath.Join(root, "987654")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	set := func(exe, cmdline string) {
		t.Helper()
		_ = os.Remove(filepath.Join(dir, "exe"))
		if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(strings.ReplaceAll(cmdline, " ", "\x00")), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stat := "987654 (sh) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4242 0 0"
	if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	set("/usr/bin/bash", "sh -c x")
	if s := cachedSnapshotProc(pid, 1131, 1, false, now); s.StartTime != 4242 || s.Cmdline != "sh -c x" {
		t.Fatalf("first snapshot = %+v", s)
	}
	set("/usr/bin/find", "find / -perm -4000")
	if s := cachedSnapshotProc(pid, 1131, 1, false, now); s.Cmdline != "find / -perm -4000" {
		t.Fatalf("after the exec the snapshot is still %q", s.Cmdline)
	}
}

// procEntry writes the /proc files readCallerCmdlines reads.
func procEntry(t *testing.T, root string, pid, ppid, uid int, cmdline string) {
	t.Helper()
	dir := filepath.Join(root, strconv.Itoa(pid))
	writeProcFile(t, filepath.Join(dir, "status"), fmt.Sprintf("Name:\tx\nPPid:\t%d\nUid:\t%d\t0\t0\t0\n", ppid, uid))
	writeProcFile(t, filepath.Join(dir, "cmdline"), strings.ReplaceAll(cmdline, " ", "\x00"))
}

// A pid read after the event may be another account's process by then: its
// command must never be mailed under this account.
func TestCallerCmdlinesAreTheAccountsOwn(t *testing.T) {
	root := fakeProc(t)
	const a, b = 1131, 1132
	procEntry(t, root, 10, 20, a, "php x.php") // live caller of A
	procEntry(t, root, 20, 1, a, "bash -i")    // its real parent
	procEntry(t, root, 11, 21, b, "find / -perm -4000")
	procEntry(t, root, 21, 1, b, "bash -i")
	procEntry(t, root, 12, 21, a, "ls /proc") // A's process, parent now B's
	for _, c := range []struct {
		name      string
		pid, hint uint32
		want      callerCmdlines
	}{
		{"live caller, its own parent, not the event's", 10, 21, callerCmdlines{"php x.php", "bash -i"}},
		{"pid reused by another account", 11, 21, callerCmdlines{}},
		{"caller gone, parent still the account's", 99, 20, callerCmdlines{"", "bash -i"}},
		{"caller gone, ppid reused by another account", 99, 21, callerCmdlines{}},
		{"parent of another account", 12, 20, callerCmdlines{"ls /proc", ""}},
		{"nothing known", 0, 0, callerCmdlines{}},
	} {
		if got := readCallerCmdlines(c.pid, a, c.hint); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// argv can be megabytes and the caller picks it: the read is bounded, not
// only the result.
func TestReadCmdlineStopsAtTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cmdline")
	writeProcFile(t, path, strings.Repeat("a", 4<<20))
	if got := readCmdline(path); len(got) != maxCmdlineBytes {
		t.Fatalf("read %d bytes, want %d", len(got), maxCmdlineBytes)
	}
	r := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			readCmdline(path)
		}
	})
	if r.AllocedBytesPerOp() > 64<<10 {
		t.Fatalf("%d bytes allocated for one bounded read", r.AllocedBytesPerOp())
	}
}

// A caller that exited and is not reaped keeps its start time in stat and
// has no exe: the events still queued must keep the snapshot taken alive.
func TestCachedSnapshotSurvivesAZombie(t *testing.T) {
	root := fakeProc(t)
	const pid = 987655
	dir := filepath.Join(root, strconv.Itoa(pid))
	procEntry(t, root, pid, 1, 1131, "find / -perm -4000")
	writeProcFile(t, filepath.Join(dir, "stat"), "987655 (find) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 4242 0 0")
	exe := filepath.Join(dir, "exe")
	if err := os.Symlink("/usr/bin/find", exe); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	live := cachedSnapshotProc(pid, 1131, 1, false, now)
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	writeProcFile(t, filepath.Join(dir, "cmdline"), "")
	if z := cachedSnapshotProc(pid, 1131, 1, false, now); live.Exe != "/usr/bin/find" || z != live {
		t.Fatalf("zombie = %+v, live = %+v", z, live)
	}
}
