// Package logins is the one place a successful login is reported, whatever
// it logged in to. The reader that already parses a service's log reports
// it: the ssh_auth and ftpd detectors (next to the failures they count) and
// internal/mailtraffic (IMAP, POP3, SMTP AUTH), and the webdetector for
// WordPress (wp_admin_feed.go). The account_takeover detector
// takes them (docs/account-takeover.md). No log is parsed twice for it.
//
// Report never blocks and never fails: events wait in bounded buffers, the
// oldest go first when nobody takes them (the detector off, or building its
// history), and Take says how many were lost.
package logins

import (
	"strings"
	"sync"
	"time"

	"cfm/internal/ipkey"
)

// Services.
const (
	SSH  = "ssh"
	FTP  = "ftp"
	Mail = "mail"
	// WordPress: a login to a site's wp-login.php. The edge sees no user
	// name, so User is the site (its host name).
	WordPress = "wordpress"
)

// Event.Action values, WordPress only: what a logged-in client did there.
const (
	WPAdmin     = "admin"      // an admin page was served to it (reported once per login)
	WPUpload    = "wp_upload"  // a plugin or theme zip uploaded
	WPInstall   = "wp_install" // a plugin or theme installed from wordpress.org
	WPSnippet   = "wp_snippet" // a WPCode snippet saved: PHP that runs on the site
	WPEditor    = "wp_editor"  // a file saved in the plugin or theme editor
	WPNewUser   = "wp_user"    // a user added
	maxPendingW = 5000
)

// Event is one successful login, one file uploaded over FTP by a logged-in
// user, or one thing a logged-in WordPress client did (Action).
type Event struct {
	At      time.Time
	Service string
	User    string // the login name, as the service logs it
	IP      string
	// Method: how it authenticated (ssh: password, publickey …; mail: imap,
	// pop3, smtp).
	Method string
	// Key is an ssh key's fingerprint ("SHA256:…"), "" for none logged.
	Key string
	// Upload: not a login but a file upload; Ext is the file's extension,
	// lowercased, without the dot.
	Upload bool
	Ext    string
	// Action: WordPress, not a login but what the client did after one
	// (WPAdmin …); "" = the login. Login is when that login was: the taker
	// may have started after it.
	Action string
	Login  time.Time
}

// LinePrefix is what stands before the program's tag in a syslog line: its
// time and the host, or the host alone in a line read from the journal. A
// login line's pattern starts with it, so nothing a client wrote further on
// (a user name it tried) can stand in for the tag.
const LinePrefix = `^(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d |\d{4}-\d\d-\d\dT\S+ )?\S+ `

const (
	maxPending = 20000
	// maxPendingMail: mail is by far the most and the least needed (it is
	// only correlated), so it never pushes out an ssh or FTP login.
	maxPendingMail = 5000
	// mailRepeat: a mail client logs in every few minutes all day; one
	// report per mailbox and client in this long is all a history needs.
	mailRepeat  = 30 * time.Minute
	maxMailSeen = 50000
)

var (
	mu       sync.Mutex
	pending  []Event // ssh, FTP
	wp       []Event // WordPress, bounded apart: a busy shop's logins never push out an ssh one
	mail     []Event
	dropped  int // of pending
	mailSeen = map[string]time.Time{}
)

// Report hands over one event.
func Report(e Event) {
	if e.User == "" || e.IP == "" {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	if e.Service == Mail {
		k := e.User + "|" + ipkey.Client(e.IP)
		if last, ok := mailSeen[k]; ok && e.At.Sub(last) < mailRepeat && !e.At.Before(last) {
			return
		}
		if len(mailSeen) >= maxMailSeen {
			for x, at := range mailSeen {
				if e.At.Sub(at) >= mailRepeat {
					delete(mailSeen, x)
				}
			}
			if len(mailSeen) >= maxMailSeen {
				mailSeen = map[string]time.Time{} // worst case: some are reported again
			}
		}
		mailSeen[k] = e.At
	}
	q, limit := &pending, maxPending
	if e.Service == Mail {
		q, limit = &mail, maxPendingMail
	} else if e.Service == WordPress {
		q, limit = &wp, maxPendingW
	}
	if len(*q) >= limit {
		// drop a tenth at once, not one per event
		n := limit / 10
		*q = append((*q)[:0], (*q)[n:]...)
		if e.Service != Mail && e.Service != WordPress {
			dropped += n
		}
	}
	*q = append(*q, e)
}

// Take returns what was reported since the last call, the mail logins first,
// then WordPress, and how many ssh and FTP events were lost to the bound.
func Take() (events []Event, lost int) {
	mu.Lock()
	defer mu.Unlock()
	events, lost = append(append(mail, wp...), pending...), dropped
	pending, mail, wp, dropped = nil, nil, nil, 0
	return events, lost
}

// SyslogTime is a syslog line's own time: `Dec 19 18:16:43 host …` (the
// year is now's, or the one before for a December line read in January) or
// RFC 3339 (`2026-12-19T18:16:43.123+02:00 host …`); now when neither (a
// line read from the journal carries none).
func SyslogTime(line string, now time.Time) time.Time {
	if len(line) >= 15 && line[3] == ' ' && line[6] == ' ' {
		if t, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], time.Local); err == nil {
			t = t.AddDate(now.Year()-t.Year(), 0, 0)
			if t.After(now.Add(24 * time.Hour)) {
				t = t.AddDate(-1, 0, 0)
			}
			return t
		}
	}
	if i := strings.IndexByte(line, ' '); i >= 19 {
		if t, err := time.Parse(time.RFC3339Nano, line[:i]); err == nil {
			return t
		}
	}
	return now
}
