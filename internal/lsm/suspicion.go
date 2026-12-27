package lsm

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// A log-only event (disposition.go) that still sends mail: a same-uid
// CFML-OBS-004 read whose CALLER is one of the shapes below. The read
// itself says nothing (every process lister makes it); what the caller is
// running does. On virgo (2026-12-25) `find / -perm -4000` ran from a web
// shell, and OBS-004 logged it without telling anyone.
//
// Each shape was run over the OBS-004 lines the fleet had kept on
// 2026-12-27 (rigel, titan, orion, virgo, earth): it matches what the
// attackers ran and none of the tenants' own readers. A new shape gets the
// same check first. "A shell or a command started by PHP" is deliberately
// NOT one: on orion a site's PHP runs `killall latex` through bash, ~6 000
// events in six weeks.
//
// The caller's cmdline is its own to write, so a miss proves nothing; the
// event is in lsm.log either way.

const (
	suspicionSUIDSearch   = "suid_search"
	suspicionDropperPHP   = "dropper_named_php"
	suspicionInteractive  = "interactive_shell"
	lsphpTitlePrefix      = "lsphp:"
	setidModeBits         = 0o6000
	setidModeMaxOctalBits = 32
)

// droppedPHPName matches the script names droppers generate: a 10-digit
// unix time right before .php (front.page.template.1793827257.php,
// home-1794275434.php).
var droppedPHPName = regexp.MustCompile(`[._-]1[6-9][0-9]{8}\.php$`)

// hexTokenPHPName captures a 6-digit lowercase hex token standing alone in
// a script name (admin_4b6168.php, class-utils-16f5a0-handler.php). The
// token must hold both a digit and a letter: a date or a word is no match.
var hexTokenPHPName = regexp.MustCompile(`[_-]([0-9a-f]{6})(?:-[a-z]+)?\.php$`)

// callerCmdlines is what the shapes are read from.
type callerCmdlines struct{ own, parent string }

// readCallerCmdlines reads them fresh, never from the snapshot cache: an
// lsphp worker keeps its pid and exe from one script to the next.
//
// The event is read some time after it happened, and a pid can belong to
// another account's process by then: a process whose real uid is not the
// event's counts as gone, or the mail would name the wrong account. A live
// caller's parent is the one its own status names; the event's ppid is
// only for a caller that is gone (as in snapshotProc).
func readCallerCmdlines(pid, uid, ppidHint uint32) callerCmdlines {
	read := func(p uint32) (cmdline string, ppid uint32, ok bool) {
		if p == 0 {
			return "", 0, false
		}
		base := filepath.Join(procRoot, strconv.FormatUint(uint64(p), 10))
		ppid, owner, ok := readPPidAndUID(filepath.Join(base, "status"))
		if !ok || owner != uid {
			return "", 0, false
		}
		return readCmdline(filepath.Join(base, "cmdline")), ppid, true
	}
	var c callerCmdlines
	own, ppid, alive := read(pid)
	if alive {
		c.own = own
	} else {
		ppid = ppidHint
	}
	c.parent, _, _ = read(ppid)
	return c
}

// suspicionOf returns why the caller of a log-only event deserves a mail,
// "" when nothing about it does.
func suspicionOf(c callerCmdlines) string {
	switch {
	case isSetidSearch(c.own):
		return suspicionSUIDSearch
	case isDropperNamedPHP(c.own):
		return suspicionDropperPHP
	case isBareInteractiveShell(c.own), isBareInteractiveShell(c.parent):
		return suspicionInteractive
	}
	return ""
}

// isSetidSearch: a find for setuid / setgid files, or a recursive getcap.
// No search root is checked: only a walk through /proc reaches OBS-004.
func isSetidSearch(cmdline string) bool {
	f := strings.Fields(cmdline)
	if len(f) < 2 {
		return false
	}
	switch filepath.Base(f[0]) {
	case "find":
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "-perm" && modeHasSetid(f[i+1]) {
				return true
			}
		}
	case "getcap":
		for _, a := range f[1:] {
			if a == "-r" {
				return true
			}
		}
	}
	return false
}

// modeHasSetid reads find's -perm argument, octal (-4000, /6000, 4755) or
// symbolic (-u=s, /u+s,g+s, +s).
func modeHasSetid(mode string) bool {
	if n, err := strconv.ParseUint(strings.TrimLeft(mode, "-/+"), 8, setidModeMaxOctalBits); err == nil {
		return n&setidModeBits != 0
	}
	for _, clause := range strings.Split(mode, ",") {
		if i := strings.IndexAny(clause, "=+"); i >= 0 && strings.Contains(clause[i:], "s") {
			return true
		}
	}
	return false
}

// isDropperNamedPHP: an lsphp worker whose title names a script with a
// generated name. lsphp cuts a long path from the left, so the file name
// is always whole.
func isDropperNamedPHP(cmdline string) bool {
	script, ok := strings.CutPrefix(cmdline, lsphpTitlePrefix)
	if !ok {
		return false
	}
	script = filepath.Base(strings.TrimSpace(script))
	if droppedPHPName.MatchString(script) {
		return true
	}
	m := hexTokenPHPName.FindStringSubmatch(script)
	return m != nil && strings.ContainsAny(m[1], "0123456789") && strings.ContainsAny(m[1], "abcdef")
}

// isBareInteractiveShell: a shell whose only argument is -i, what a
// reverse shell starts (`bash -i >& /dev/tcp/…`). A login over ssh or a
// panel terminal is `-bash` / `bash -l`, and an IDE adds more arguments.
func isBareInteractiveShell(cmdline string) bool {
	f := strings.Fields(cmdline)
	if len(f) != 2 || f[1] != "-i" {
		return false
	}
	switch filepath.Base(f[0]) {
	case "sh", "bash", "dash", "zsh", "ksh":
		return true
	}
	return false
}
