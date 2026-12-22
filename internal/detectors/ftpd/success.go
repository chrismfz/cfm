package ftpd

import (
	"regexp"
	"strings"
	"time"

	"cfm/internal/logins"
)

// The successful logins, as each daemon writes them (measured on the fleet,
// Dec 2026; vsftpd, which no node runs, is the "OK LOGIN" twin of the "FAIL
// LOGIN" line auth.go reads):
//
//	pure-ftpd[1]: (?@203.0.113.5) [INFO] dev@example.gr is now logged in
//	proftpd[1]: 2026-12-20 05:00:00,680 host proftpd[1] 192.0.2.1 (203.0.113.5[203.0.113.5]): USER shop: Login successful.
//	vsftpd[1]: [shop] OK LOGIN: Client "203.0.113.5"
//
// and pure-ftpd's upload, the only daemon that logs one here:
//
//	pure-ftpd[1]: (dev@example.gr@203.0.113.5) [NOTICE] /home/shop/www/x.php uploaded  (762 bytes, 136.19KB/sec)
//
// (the PID may be missing: a daemon can log without one).
//
// Each is anchored where the client's own text (a user name it tried, a file
// name) cannot stand in for it.
var (
	rePureLogin  = regexp.MustCompile(logins.LinePrefix + `pure-?ftpd(?:\[\d+\])?: \([^()\s]*@([0-9a-fA-F:.]+)\) \[INFO\] (\S+) is now logged in\s*$`)
	rePureUpload = regexp.MustCompile(logins.LinePrefix + `pure-?ftpd(?:\[\d+\])?: \(([^()\s]+)@([0-9a-fA-F:.]+)\) \[NOTICE\] (.*) uploaded  ?\(\d+ bytes`)
	reProLogin   = regexp.MustCompile(logins.LinePrefix + `proftpd\[\d+\]:? [^()]*\([^()\[\]\s]*\[([0-9a-fA-F:.]+)\]\): USER (\S+): Login successful\.?\s*$`)
	reVsLogin    = regexp.MustCompile(logins.LinePrefix + `vsftpd(?:\[\d+\])?: (?:\[pid \d+\] )?\[([^\[\]\s]+)\] OK LOGIN: Client "([0-9a-fA-F:.]+)"\s*$`)
)

// ParseSuccess reads a successful FTP login or a finished upload; ok=false
// for any other line.
func ParseSuccess(line string, now time.Time) (logins.Event, bool) {
	ev := logins.Event{Service: logins.FTP}
	// each pattern is tried on what the line holds, one after the other: a
	// path can hold another line's words ("/a is now logged in/x.php")
	if strings.Contains(line, " uploaded ") {
		if m := rePureUpload.FindStringSubmatch(line); m != nil {
			ev.User, ev.IP, ev.Upload = m[1], m[2], true
			name := m[3][strings.LastIndexByte(m[3], '/')+1:]
			if i := strings.LastIndexByte(name, '.'); i >= 0 {
				ev.Ext = strings.ToLower(name[i+1:])
			}
		}
	}
	if ev.User == "" && strings.Contains(line, " is now logged in") {
		if m := rePureLogin.FindStringSubmatch(line); m != nil {
			ev.IP, ev.User = m[1], m[2]
		}
	}
	if ev.User == "" && strings.Contains(line, ": Login successful") {
		if m := reProLogin.FindStringSubmatch(line); m != nil {
			ev.IP, ev.User = m[1], m[2]
		}
	}
	if ev.User == "" && strings.Contains(line, "] OK LOGIN: ") {
		if m := reVsLogin.FindStringSubmatch(line); m != nil {
			ev.User, ev.IP = m[1], m[2]
		}
	}
	if ev.User == "" {
		return ev, false
	}
	if ev.IP = normalizeIP(ev.IP); ev.IP == "" {
		return ev, false
	}
	ev.At = logins.SyslogTime(line, now)
	return ev, true
}
