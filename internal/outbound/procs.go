package outbound

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"cfm/internal/syslookup"
)

// procInfo is one process of the watched uid.
type procInfo struct {
	PID     int
	Comm    string
	CWD     string
	Cmdline string
}

// procSample is one lookup of who had a connection open: the process that
// holds its socket, or, when the connection was already gone, what ran as
// the user at that moment (which is only a hint, and is reported as one).
type procSample struct {
	at      time.Time
	opener  *procInfo
	running []procInfo
}

// Bounds per lookup: the processes read (a user can fork many) and how much
// of each command line is kept (one can be megabytes long).
const (
	maxRunning = 32
	maxCmdline = 512
)

// procRoot and lstat are vars for tests.
var (
	procRoot = "/proc"
	lstat    = os.Lstat
)

// sampleProc looks up who has ev's connection open.
func sampleProc(ev Event, src, dst net.IP) procSample {
	return sampleUID(ev.When, ev.UID, syslookup.SocketInode(ev.IPVer, src, ev.SPort, dst, ev.DPort))
}

// sampleUID finds the process that holds the socket inode: among the uid's
// own first, then among the others (one that opened it and changed uid since).
func sampleUID(at time.Time, uid uint32, inode string) procSample {
	s := procSample{at: at}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return s
	}
	want := ""
	if inode != "" && inode != "0" { // 0: a socket no process holds any more
		want = "socket:[" + inode + "]"
	}
	var others []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if !runsAs(pid, uid) {
			others = append(others, pid)
			continue
		}
		if want != "" && holdsSocket(pid, want) {
			p := readProc(pid)
			s.opener, s.running = &p, nil
			return s
		}
		if len(s.running) < maxRunning {
			s.running = append(s.running, readProc(pid))
		}
	}
	if want != "" {
		for _, pid := range others {
			if holdsSocket(pid, want) {
				p := readProc(pid)
				s.opener, s.running = &p, nil
				return s
			}
		}
	}
	return s
}

// runsAs: the process's effective or filesystem uid (the one NFLOG reports
// is the filesystem uid the socket was opened with).
func runsAs(pid int, uid uint32) bool {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		return false
	}
	want := strconv.FormatUint(uint64(uid), 10)
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		rest, ok := strings.CutPrefix(sc.Text(), "Uid:")
		if !ok {
			continue
		}
		f := strings.Fields(rest) // real, effective, saved, filesystem
		return len(f) == 4 && (f[1] == want || f[3] == want)
	}
	return false
}

func holdsSocket(pid int, want string) bool {
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
	fds, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, fd := range fds {
		if link, err := os.Readlink(filepath.Join(dir, fd.Name())); err == nil && link == want {
			return true
		}
	}
	return false
}

func readProc(pid int) procInfo {
	cmdline := readProcText(pid, "cmdline")
	if len(cmdline) > maxCmdline {
		cmdline = strings.Clone(cmdline[:maxCmdline]) // kept for the window: let the rest go
	}
	return procInfo{
		PID:     pid,
		Comm:    readProcText(pid, "comm"),
		CWD:     readProcLink(pid, "cwd"),
		Cmdline: cmdline,
	}
}

// label names what a process is doing: the PHP script when the title says
// it, else the program with its script, and where it runs. Never the whole
// command line: labels are mailed, and arguments can hold a password (the
// log's cmd= has the opener's).
func (p procInfo) label() string {
	if script, ok := strings.CutPrefix(p.Cmdline, "lsphp:"); ok {
		return printable(lsphpScript(script, p.CWD), 160)
	}
	s := command(p.Cmdline)
	if s == "" {
		s = p.Comm
	}
	if s != "" && p.CWD != "" && p.CWD != "/" && !strings.Contains(s, p.CWD) {
		s = printable(s, 160) + " in " + p.CWD
	}
	return printable(s, 240)
}

// command is a command line without its arguments, but for the script it runs
// ("php -q /home/u/x.php --key=…" is "php /home/u/x.php …") or a plain first
// word ("spamd child").
func command(cmdline string) string {
	f := strings.Fields(cmdline)
	if len(f) < 2 {
		return cmdline
	}
	keep := -1
	for i, arg := range f[1:] {
		if strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, ":=@") {
			continue
		}
		switch path.Ext(arg) {
		case ".php", ".pl", ".py", ".sh", ".cgi", ".js":
			keep = i + 1
		}
		if keep > 0 {
			break
		}
		if i == 0 && (len(f) == 2 || strings.HasPrefix(arg, "/")) {
			keep = 1
			break
		}
	}
	switch {
	case keep < 0:
		return f[0] + " …"
	case len(f) == 2:
		return f[0] + " " + f[keep]
	}
	return f[0] + " " + f[keep] + " …"
}

// lsphpScript completes the script path in LiteSpeed's process title, which
// may have lost its beginning ("ser/public_html/shop/wp-cron.php"), from the
// directory it runs in. When that does not match (PHP leaves the directory
// before its output filters run) the cut is shown.
func lsphpScript(script, cwd string) string {
	dir, file := path.Split(script)
	dir = strings.TrimSuffix(dir, "/")
	if dir != "" && strings.HasSuffix(cwd, dir) {
		return cwd + "/" + file
	}
	if strings.HasPrefix(script, "/") {
		// "/example.gr/index.php" can be a cut path too
		if _, err := lstat(script); err == nil {
			return script
		}
	}
	return "…" + script
}

// idle: a process that waits for work and says nothing about it.
func (p procInfo) idle() bool {
	return p.Cmdline == "" || p.Cmdline == "lsphp"
}

// openedBy sums up a verdict's lookups. exact: the text names processes that
// held the connections, top the one seen most; otherwise the text is what ran
// as the user meanwhile.
func openedBy(ps []procSample) (text, top string, exact bool) {
	opened, running := map[string]int{}, map[string]int{}
	for _, s := range ps {
		if s.opener != nil {
			opened[s.opener.label()]++
			continue
		}
		seen := map[string]bool{}
		for _, p := range s.running {
			if l := p.label(); !p.idle() && !seen[l] {
				seen[l] = true
				running[l]++
			}
		}
	}
	if len(opened) > 0 {
		return tally(opened, len(ps)), topKeys(opened, 1)[0], true
	}
	return tally(running, len(ps)), "", false
}

// tally renders the three most seen labels, "x (7 of 8 checks), y (…)".
func tally(m map[string]int, of int) string {
	out := make([]string, 0, 3)
	for _, k := range topKeys(m, 3) {
		out = append(out, fmt.Sprintf("%s (%d of %d checks)", k, m[k], of))
	}
	return strings.Join(out, ", ")
}

// topKeys returns up to n keys, the highest count first.
func topKeys(m map[string]int, n int) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool {
		if m[ks[i]] != m[ks[j]] {
			return m[ks[i]] > m[ks[j]]
		}
		return ks[i] < ks[j]
	})
	if len(ks) > n {
		ks = ks[:n]
	}
	return ks
}

// printable makes text a tenant or a visitor wrote (a process title, a URL,
// a User-Agent) safe for a log line and a mail: one line, no control or
// invisible characters, at most max characters.
func printable(s string, max int) string {
	r := []rune(s)
	cut := len(r) > max
	if cut {
		r = r[:max]
	}
	for i, c := range r {
		if !strconv.IsPrint(c) {
			r[i] = '?'
		}
	}
	if cut {
		return string(r) + "…"
	}
	return string(r)
}
