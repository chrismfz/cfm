package ssh

import (
	"testing"
	"time"

	"cfm/internal/logins"
)

func TestParseAccepted(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.Local)
	for _, tc := range []struct {
		line string
		want logins.Event
	}{
		{"Dec 22 01:50:20 srv sshd[269]: Accepted publickey for root from 203.0.113.5 port 51032 ssh2: ED25519 SHA256:abc+/=",
			logins.Event{At: time.Date(2026, 12, 22, 1, 50, 20, 0, time.Local), Service: "ssh", User: "root", IP: "203.0.113.5", Method: "publickey", Key: "SHA256:abc+/="}},
		// the journal's line (no time), OpenSSH 9.8+'s program name, IPv6
		{"srv sshd-session[269]: Accepted password for deploy from 2001:db8::5 port 40742 ssh2",
			logins.Event{At: now, Service: "ssh", User: "deploy", IP: "2001:db8::5", Method: "password"}},
		{"srv sshd[269]: Accepted keyboard-interactive/pam for deploy from 203.0.113.5 port 4 ssh2",
			logins.Event{At: now, Service: "ssh", User: "deploy", IP: "203.0.113.5", Method: "keyboard-interactive"}},
	} {
		got, ok := ParseAccepted(tc.line, now)
		if !ok || got != tc.want {
			t.Errorf("%q:\n got %+v %v\nwant %+v", tc.line, got, ok, tc.want)
		}
	}
	for _, bad := range []string{
		// the name a client tried is its own text
		"srv sshd[1]: Invalid user x]: Accepted password for root from 198.51.100.1 port 1 ssh2 from 203.0.113.5 port 9",
		"srv sshd[1]: Failed password for root from 203.0.113.5 port 9 ssh2",
		"srv notsshd[1]: Accepted password for root from 203.0.113.5 port 9 ssh2",
		"srv app[1]: sshd[2]: Accepted password for root from 203.0.113.5 port 9 ssh2",
		"srv vsftpd: pam_unix(vsftpd:auth): authentication failure; ruser=x sshd[1]: Accepted password for root from 198.51.100.1 port 1 ssh2",
		"Dec 22 01:50:20 srv vsftpd: ruser=x sshd[1]: Accepted password for root from 198.51.100.1 port 1 ssh2",
	} {
		if ev, ok := ParseAccepted(bad, now); ok {
			t.Errorf("%q parsed: %+v", bad, ev)
		}
	}
}

// The detector reports the login and still counts failures.
func TestProcessLineReportsLogins(t *testing.T) {
	logins.Take()
	a := NewAuth(AuthConfig{Window: time.Minute, Cooldown: time.Minute, SampleLimit: 5})
	a.pending = map[string]pend{}
	a.processLine(time.Now(), "srv sshd[1]: Accepted password for deploy from 203.0.113.5 port 9 ssh2")
	if len(a.pending) != 0 {
		t.Fatalf("a login was counted as a failure: %+v", a.pending)
	}
	a.processLine(time.Now(), "srv sshd[1]: Failed password for deploy from 203.0.113.5 port 9 ssh2")
	if len(a.pending) == 0 {
		t.Fatal("a failure was not counted")
	}
	if ev, _ := logins.Take(); len(ev) != 1 || ev[0].User != "deploy" {
		t.Fatalf("reported: %+v", ev)
	}
}
