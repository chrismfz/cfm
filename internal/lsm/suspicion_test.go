package lsm

import (
	"os"
	"path/filepath"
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
		d := dispositionFor(ev).escalate(suspicionOf(readCallerCmdlines(ev.PID, ev.PPid)))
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
