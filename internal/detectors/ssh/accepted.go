package ssh

import (
	"net"
	"regexp"
	"strings"
	"time"

	"cfm/internal/logins"
)

// reAccepted is sshd's successful login (OpenSSH 9.8+ logs it as
// sshd-session), read from the line's start: what comes after "]: " is
// partly chosen by the client ("Invalid user <anything> from …"), so
// "Accepted" counts only right after the program's own tag.
//
//	Dec 22 01:50:20 host sshd[1]: Accepted publickey for root from 203.0.113.5 port 51032 ssh2: ED25519 SHA256:…
//	host sshd-session[1]: Accepted password for deploy from 203.0.113.5 port 40742 ssh2
var reAccepted = regexp.MustCompile(logins.LinePrefix + `sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port \d+ ssh2(?:: \S+ (\S+))?`)

// ParseAccepted reads a successful ssh login; ok=false for any other line.
// A line from the journal carries no time: now is its time then.
func ParseAccepted(line string, now time.Time) (logins.Event, bool) {
	if !strings.Contains(line, "]: Accepted ") {
		return logins.Event{}, false
	}
	m := reAccepted.FindStringSubmatch(line)
	if m == nil {
		return logins.Event{}, false
	}
	ip := net.ParseIP(m[3])
	if ip == nil {
		return logins.Event{}, false
	}
	method := m[1]
	if i := strings.IndexByte(method, '/'); i > 0 {
		method = method[:i] // keyboard-interactive/pam
	}
	return logins.Event{At: logins.SyslogTime(line, now), Service: logins.SSH, User: m[2], IP: ip.String(), Method: method, Key: m[4]}, true
}
