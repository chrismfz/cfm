package takeover

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"cfm/internal/logins"
)

const (
	ipCI  = "203.0.113.200" // US, AS8075: a build service
	ipVPN = "203.0.113.50"  // AL, AS212238
	ipVP2 = "203.0.113.51"  // AL, the same VPN's next address
)

func init() {
	type g = struct {
		cc  string
		asn uint
	}
	testGeo[ipCI], testGeo[ipVPN], testGeo[ipVP2] = g{"US", 8075}, g{"AL", 212238}, g{"AL", 212238}
}

func loginEngine(t *testing.T, cfg Config) (*Engine, *recorder) {
	t.Helper()
	cfg.SSH, cfg.FTP, cfg.Mail = true, true, true
	return testEngine(t, cfg, day0.AddDate(0, 0, -30))
}

func sshIn(at time.Time, user, ip, key string) logins.Event {
	ev := logins.Event{At: at, Service: logins.SSH, User: user, IP: ip, Method: "password", Key: key}
	if key != "" {
		ev.Method = "publickey"
	}
	return ev
}

// one feeds one login and judges it a minute later.
func one(e *Engine, evs ...logins.Event) {
	e.OnLogins(evs)
	e.Tick(evs[len(evs)-1].At.Add(time.Minute))
}

func sshDays(e *Engine, user, ip, key string, n int) {
	for i := n; i >= 1; i-- {
		at := day0.AddDate(0, 0, -i)
		one(e, sshIn(at, user, ip, key))
		e.Tick(at.Add(3 * time.Hour))
	}
}

func TestSSH(t *testing.T) {
	for _, tc := range []struct {
		name, user, key string // key: what the login is made with
		ip              string
		want            string
		text            string
	}{
		{"password from a new country", "deploy", "", ipThief, "warning", "with password authentication"},
		{"root password from a new country", "root", "", ipThief, "critical", "ssh login"},
		{"new key from a new country", "deploy", "SHA256:new", ipThief, "warning", "with a key it never used (SHA256:new)"},
		{"known key from a new country", "deploy", "SHA256:home", ipThief, "", ""},
		{"root's known key from a new country", "root", "SHA256:home", ipThief, "warning", "with a key it used before"},
		{"new key from home", "deploy", "SHA256:new", ipHome2, "", ""},
		{"password from home", "root", "", ipHome2, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// root and deploy are any system users: no cPanel is involved
			e, rec := loginEngine(t, Config{})
			sshDays(e, tc.user, ipHome, "SHA256:home", 5)
			one(e, sshIn(day0, tc.user, tc.ip, tc.key))
			e.Tick(day0.Add(time.Hour))
			if tc.want == "" {
				if len(rec.got) != 0 {
					t.Fatalf("published %+v", rec.got)
				}
				return
			}
			if len(rec.got) != 1 || rec.got[0].Severity != tc.want || !strings.Contains(rec.got[0].Message, tc.text) || rec.got[0].Service != "ssh" {
				t.Fatalf("want one %s with %q, got %+v", tc.want, tc.text, rec.got)
			}
		})
	}
}

// A deploy key run from the US teaches the US to the key only: the
// account's password from the US is still news, on ssh and on cPanel.
func TestKeyPlacesAreNotThePasswords(t *testing.T) {
	e, rec := loginEngine(t, Config{})
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	sshDays(e, "shopacct", ipCI, "SHA256:ci", 8)
	if n := len(rec.got); n != 1 { // the key's first use, from a new country
		t.Fatalf("the build key's first days: %d findings %+v", n, rec.got)
	}
	v := e.hist.all("shopacct")
	if v.CCDays["US"] != 0 {
		t.Fatalf("the key taught the password a country: %+v", v)
	}
	one(e, sshIn(day0, "shopacct", ipThief, ""))
	if len(rec.got) != 2 || rec.got[1].Severity != "warning" || !strings.Contains(rec.got[1].Message, "password") {
		t.Fatalf("the password from the key's country: %+v", rec.got)
	}
}

// ssh and FTP start with no history: their first LEARN_DAYS are only
// learned, so a deploy key already in use is not "a key it never used".
func TestLearnDays(t *testing.T) {
	e, rec := loginEngine(t, Config{LearnDays: 14})
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	sshDays(e, "shopacct", ipCI, "SHA256:ci", 8)
	if len(rec.got) != 0 {
		t.Fatalf("published while learning: %+v", rec.got)
	}
	one(e, sshIn(day0.AddDate(0, 0, 10), "shopacct", ipCI, "SHA256:ci"))
	one(e, sshIn(day0.AddDate(0, 0, 10), "shopacct", ipVPN, "SHA256:other"))
	if len(rec.got) != 1 || rec.got[0].Country != "AL" {
		t.Fatalf("after learning: %+v", rec.got)
	}
}

// An owner behind a foreign VPN is one alert, not one per address it gives
// them; a month later, or when it is worse, it is news again.
func TestOneIncidentPerAccountAndPlace(t *testing.T) {
	e, rec := loginEngine(t, Config{})
	sshDays(e, "deploy", ipHome, "", 5)
	for i, ip := range []string{ipVPN, ipVP2, ipVPN, ipVP2, ipVPN, ipVP2, ipVPN, ipVP2} {
		at := day0.AddDate(0, 0, 3*i)
		one(e, sshIn(at, "deploy", ip, ""))
		e.Tick(at.Add(3 * time.Hour))
	}
	if len(rec.got) != 1 {
		t.Fatalf("want one alert in 21 days, got %d", len(rec.got))
	}
	if e.hist.all("deploy").CCDays["AL"] != 0 {
		t.Fatal("the place of a finding was learned")
	}
	for i := 8; i <= 11; i++ {
		at := day0.AddDate(0, 0, 3*i)
		one(e, sshIn(at, "deploy", ipVPN, ""))
		e.Tick(at.Add(3 * time.Hour))
	}
	if len(rec.got) != 2 {
		t.Fatalf("want it to be news again after a month, got %d", len(rec.got))
	}
}

func ftpIn(at time.Time, user, ip string) logins.Event {
	return logins.Event{At: at, Service: logins.FTP, User: user, IP: ip}
}

func ftpUp(at time.Time, user, ip, ext string) logins.Event {
	return logins.Event{At: at, Service: logins.FTP, User: user, IP: ip, Upload: true, Ext: ext}
}

func TestFTP(t *testing.T) {
	const dev = "dev@shop.example.gr"
	for _, tc := range []struct {
		name, ip, ext string
		want          int
	}{
		{"php from a new country", ipThief, "php", 1},
		{"an image from a new country", ipThief, "jpg", 0},
		{"php from home", ipHome2, "php", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, rec := loginEngine(t, Config{})
			for i := 5; i >= 1; i-- {
				one(e, ftpIn(day0.AddDate(0, 0, -i), dev, ipHome))
				e.Tick(day0.AddDate(0, 0, -i).Add(3 * time.Hour))
			}
			one(e, ftpIn(day0, dev, tc.ip), ftpUp(day0.Add(time.Minute), dev, tc.ip, tc.ext))
			e.Tick(day0.Add(time.Hour))
			if len(rec.got) != tc.want {
				t.Fatalf("got %+v", rec.got)
			}
			if tc.want == 1 {
				f := rec.got[0]
				if f.Severity != "critical" || f.Account != "shopacct" || f.User != dev || !strings.Contains(f.Message, "FTP login as "+dev) || !strings.Contains(f.Message, "1 executable file(s): .php") {
					t.Fatalf("%+v", f)
				}
			} else if tc.ip == ipThief && e.hist.all("ftp:" + dev).CCDays["US"] != 1 {
				t.Fatal("a quiet new place was not learned")
			}
			// a virtual user never teaches its owner's account a place
			if v := e.hist.all("shopacct"); len(v.CCDays) != 0 {
				t.Fatalf("the owner's history: %+v", v)
			}
		})
	}
}

// Mail logins teach the account nothing, days included: five days of mail
// and one cPanel login are no "usual place" (independent review). A
// finding names what the same client did elsewhere, and the open hijack.
func TestMailIsCorrelatedNotTaught(t *testing.T) {
	e, rec := loginEngine(t, Config{})
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 1)
	homeDays(e, "other", day0.Add(-2*time.Hour), 5)
	const box = "info@shop.example.gr"
	for i := 5; i >= 1; i-- {
		one(e, logins.Event{At: day0.AddDate(0, 0, -i), Service: logins.Mail, User: box, IP: ipHome, Method: "imap"})
	}
	one(e, logins.Event{At: day0.Add(-time.Minute), Service: logins.Mail, User: box, IP: ipThief, Method: "smtp"})
	if v := e.hist.all("shopacct"); v.CCDays["US"] != 0 || v.PwDays != 1 {
		t.Fatalf("mail and the history: %+v", v)
	}
	one(e, sshIn(day0.Add(-30*time.Second), "shopacct", ipVPN, ""))
	if len(rec.got) != 0 {
		t.Fatalf("judged on one login day: %+v", rec.got)
	}
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 5)
	e.hijacked = func() []string { return []string{box, "x@other.example.gr"} }
	one(e, sshIn(day0, "shopacct", ipThief, ""))
	if len(rec.got) != 1 {
		t.Fatalf("got %+v", rec.got)
	}
	m := rec.got[0].Message
	if !strings.Contains(m, "the same client also: mail "+box) || !strings.Contains(m, "open mail_hijack on "+box+" —") {
		t.Fatalf("message: %s", m)
	}
}

// The same incident seen on a second service is published again only when
// it is worse.
func TestIncidentAcrossServices(t *testing.T) {
	e, rec := loginEngine(t, Config{})
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	one(e, sshIn(day0, "shopacct", ipThief, "")) // warning
	tok := "cpsess4444444441"
	e.OnAccessLine(edge(day0.Add(2*time.Minute), ipThief, "shopacct", "GET", "/"+tok+"/websocket/Shell"))
	e.Tick(day0.Add(30 * time.Minute)) // a warning too: the same incident
	if len(rec.got) != 1 {
		t.Fatalf("want one alert, got %+v", rec.got)
	}
	up := day0.Add(40 * time.Minute)
	one(e, ftpIn(up, "shopacct", ipThief), ftpUp(up.Add(time.Minute), "shopacct", ipThief, "php"))
	if len(rec.got) != 2 || rec.got[1].Severity != "critical" || !strings.Contains(rec.got[1].Message, "the same client also: cpanel shopacct, ssh shopacct") {
		t.Fatalf("want a second, critical one, got %+v", rec.got)
	}
}

// The host's own logins (webmail, a panel's client) and switched-off
// services are not taken.
func TestLoginsNotTaken(t *testing.T) {
	e, rec := testEngine(t, Config{Mail: true}, day0.AddDate(0, 0, -30))
	one(e, sshIn(day0, "deploy", ipHome, ""), ftpIn(day0, "deploy", ipHome),
		logins.Event{At: day0, Service: logins.Mail, User: "info@shop.example.gr", IP: "127.0.0.1"},
		logins.Event{At: day0, Service: logins.Mail, User: "info@shop.example.gr", IP: "::1"})
	if len(e.hist.Accounts) != 0 || len(rec.got) != 0 {
		t.Fatalf("%+v", e.hist.Accounts)
	}
}

// ---- the independent review's findings (Dec 2026), each as it was shown ----

const usTok, usTok2 = "cpsess4400000001", "cpsess4400000002"

func page(at time.Time, ip, tok, uri string) string {
	return edge(at, ip, "shopacct", "GET", "/"+tok+uri)
}

func upload1(e *Engine, at time.Time, ip, tok string) {
	e.OnAccessLine(edge(at, ip, "shopacct", "POST", "/"+tok+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(at, ip, tok, phpPart))
}

func homeEngine(t *testing.T) (*Engine, *recorder) {
	e, rec := loginEngine(t, Config{})
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	return e, rec
}

func wantUSUnknown(t *testing.T, e *Engine) {
	t.Helper()
	if e.hist.all("shopacct").CCDays["US"] != 0 {
		t.Fatal("the thief's country was learned")
	}
}

// An idle session's window closes while another one's finding is on its way:
// it must not teach the country first.
func TestQuietSessionDoesNotTeachASuspectPlace(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	e.OnAccessLine(page(day0.Add(3*time.Minute), ipThief, usTok2, "/frontend/jupiter/index.html"))
	e.OnAccessLine(edge(day0.Add(4*time.Minute), ipThief, "shopacct", "POST", "/"+usTok2+"/execute/Email/passwd_pop"))
	for m := 5; m < 40; m++ {
		e.Tick(day0.Add(time.Duration(m) * time.Minute))
	}
	if len(rec.got) != 1 {
		t.Fatalf("%+v", rec.got)
	}
	wantUSUnknown(t, e)
}

// During the keys' learn-only days a password is judged all the same, and an
// FTP login while a finding is fresh teaches nothing.
func TestLearnDaysAreForKeysOnly(t *testing.T) {
	e, rec := loginEngine(t, Config{LearnDays: 14})
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	one(e, ftpIn(day0, "shopacct", ipThief))
	upload := day0.Add(2 * time.Minute)
	e.OnAccessLine(page(upload, ipThief, usTok, "/frontend/jupiter/index.html"))
	upload1(e, upload.Add(time.Second), ipThief, usTok)
	e.Tick(upload.Add(time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" {
		t.Fatalf("%+v", rec.got)
	}
	e.Tick(day0.Add(30 * time.Minute))
	one(e, ftpIn(day0.Add(3*time.Hour), "shopacct", ipThief))
	e.Tick(day0.Add(5 * time.Hour))
	wantUSUnknown(t, e)
}

// reload is a save and a new engine on the saved store, as a restart or a
// detectors.conf change makes.
func reload(t *testing.T, e *Engine, rec *recorder, now time.Time) *Engine {
	t.Helper()
	e.snapshot()
	if err := e.hist.save(HistoryPath, now); err != nil {
		t.Fatal(err)
	}
	h, ok, err := loadHistory(HistoryPath, now)
	if !ok || err != nil {
		t.Fatal("not loaded")
	}
	n := newEngine(e.cfg, h, time.Time{})
	n.geo, n.ownersOf, n.publish, n.record = e.geo, e.ownersOf, rec.publish, rec.record
	n.resume()
	return n
}

// An open session survives a reload: what it did before, its start, its
// uploads.
func TestOpenSessionSurvivesAReload(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	e.OnAccessLine(edge(day0.Add(time.Minute), ipThief, "shopacct", "POST", "/"+usTok+"/execute/Email/passwd_pop"))
	e.Tick(day0.Add(2 * time.Minute))
	e = reload(t, e, rec, day0.Add(3*time.Minute))
	e.OnAccessLine(page(day0.Add(5*time.Minute), ipThief, usTok, "/frontend/jupiter/index.html"))
	e.Tick(day0.Add(20 * time.Minute))
	if len(rec.got) != 1 || !strings.Contains(rec.got[0].Message, "changed a mailbox password") {
		t.Fatalf("%+v", rec.got)
	}
	wantUSUnknown(t, e)

	// the facts were read before the reload, the access line after it
	e, rec = homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	e.OnBodyLine(bodyLine(day0.Add(time.Minute), ipThief, usTok, phpPart))
	e.Tick(day0.Add(time.Minute))
	e = reload(t, e, rec, day0.Add(time.Minute))
	e.OnAccessLine(edge(day0.Add(time.Minute), ipThief, "shopacct", "POST", "/"+usTok+"/execute/Fileman/upload_files"))
	e.Tick(day0.Add(2 * time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" {
		t.Fatalf("%+v", rec.got)
	}
}

// Root's own WHM transfer stays root's after a pause and after a reload.
func TestRootTransferStaysExempt(t *testing.T) {
	e, rec := loginEngine(t, Config{SkipRootTransfer: true})
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	e.OnSessionLine(sessionLine(day0, "shopacct:AbCdEfGh12345679 address=127.0.0.1,app=cpaneld,creator=root,method=handle_auth_transfer,path=xfercpanel"))
	e.OnAccessLine(page(day0, ipThief, usTok, "/login/?session=shopacct:AbCdEfGh12345679,ff"))
	e.Tick(day0.Add(3 * time.Hour)) // forgotten in memory
	upload1(e, day0.Add(3*time.Hour+time.Minute), ipThief, usTok)
	e.Tick(day0.Add(4 * time.Hour))
	e = reload(t, e, rec, day0.Add(4*time.Hour))
	upload1(e, day0.Add(4*time.Hour+time.Minute), ipThief, usTok)
	e.Tick(day0.Add(7 * time.Hour))
	if len(rec.got) != 0 {
		t.Fatalf("the operator was flagged: %+v", rec.got)
	}
	wantUSUnknown(t, e)
}

// The old logs do not say who opened a session WHM handed over: it teaches
// nothing, or root's own transfers would make the operator's country the
// account's usual place.
func TestSeedDoesNotLearnTransfers(t *testing.T) {
	e, rec := testEngine(t, Config{SkipRootTransfer: true}, day0)
	for i := 5; i >= 1; i-- {
		at := day0.AddDate(0, 0, -i)
		tok := "cpsess550000000" + string(rune('0'+i))
		e.OnAccessLine(page(at, ipHome, tok, "/login/?session=shopacct:AbCdEfGh1234567"+string(rune('0'+i))+",ff"))
		e.Tick(at.Add(3 * time.Hour))
		e.OnAccessLine(page(at.Add(4*time.Hour), ipHome, tok, "/frontend/jupiter/index.html"))
		e.Tick(at.Add(8 * time.Hour))
	}
	if v := e.hist.all("shopacct"); len(v.CCDays) != 0 {
		t.Fatalf("learned from transfers: %+v", v)
	}
	// a billing panel's link is the owner's
	e.OnAccessLine(page(day0.AddDate(0, 0, -1), ipHome, "cpsess5500000009", "/login/?session=shopacct:AbCdEfGh12345679:create_user_session,ff"))
	if v := e.hist.all("shopacct"); v.CCDays["GR"] != 1 || len(rec.got) != 0 {
		t.Fatalf("%+v", v)
	}
}

// An FTP client logs in again for every few files: an upload long after the
// first login still counts.
func TestLateFTPUpload(t *testing.T) {
	e, rec := homeEngine(t)
	one(e, ftpIn(day0, "shopacct", ipThief))
	at := day0.Add(14 * time.Minute)
	one(e, ftpIn(at, "shopacct", ipThief))
	at = at.Add(10 * time.Minute)
	one(e, ftpUp(at, "shopacct", ipThief, "php"))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" {
		t.Fatalf("%+v", rec.got)
	}
}

// A client that syncs every few minutes is learned within a day.
func TestBusyFTPClientIsLearned(t *testing.T) {
	e, rec := homeEngine(t)
	for m := 0; m < 25*60; m += 10 {
		one(e, ftpIn(day0.Add(time.Duration(m)*time.Minute), "shopacct", ipVPN))
	}
	if e.hist.all("shopacct").CCDays["AL"] == 0 || len(rec.got) != 0 {
		t.Fatalf("%+v %+v", e.hist.all("shopacct"), rec.got)
	}
}

// A refused upload is no upload; one from another address of the session's
// client is.
func TestUploadFactsNeedAnAnsweredUpload(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	e.OnAccessLine(accessLine(day0.Add(time.Minute), "127.0.0.1", "shopacct", "POST", "/"+usTok+"/execute/Fileman/upload_files", 403, ipThief, 2083))
	e.OnBodyLine(bodyLine(day0.Add(time.Minute), ipThief, usTok, phpPart))
	e.OnAccessLine(edge(day0.Add(2*time.Minute), ipThief, "shopacct", "POST", "/"+usTok+"/execute/Email/passwd_pop"))
	e.Tick(day0.Add(30 * time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "warning" {
		t.Fatalf("refused upload: %+v", rec.got)
	}
	e, rec = homeEngine(t)
	e.OnAccessLine(page(day0, ipThief6, usTok, "/frontend/jupiter/index.html"))
	e.OnAccessLine(edge(day0.Add(time.Minute), "2001:db8:1:2::9", "shopacct", "POST", "/"+usTok+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(day0.Add(time.Minute), "2001:db8:1:2::9", usTok, phpPart))
	e.Tick(day0.Add(2 * time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" {
		t.Fatalf("a rotating IPv6 client: %+v", rec.got)
	}
}

// An incident that goes on is not forgotten while it does.
func TestOngoingIncidentStaysFresh(t *testing.T) {
	e, rec := loginEngine(t, Config{})
	sshDays(e, "deploy", ipHome, "", 5)
	for h := 0; h < 9*24; h++ {
		one(e, sshIn(day0.Add(time.Duration(h)*time.Hour), "deploy", ipVPN, ""))
	}
	one(e, sshIn(day0.Add(9*24*time.Hour), "deploy", ipVP2, ""))
	if len(rec.got) != 1 {
		t.Fatalf("want one alert, got %d", len(rec.got))
	}
}

// A refused request opens no session, and root has no cPanel (WHM through
// its proxy subdomain).
func TestNoSessionFromRefusedOrRoot(t *testing.T) {
	e, _ := homeEngine(t)
	e.OnAccessLine(accessLine(day0, "127.0.0.1", "shopacct", "GET", "/"+usTok+"/frontend/jupiter/index.html", 401, ipThief, 2083))
	e.OnAccessLine(accessLine(day0, ipThief, "root", "GET", "/"+usTok2+"/scripts/x", 200, ipThief, 443))
	if e.sessions[usTok+"|shopacct"] != nil || e.sessions[usTok2+"|root"] != nil {
		t.Fatalf("%+v", e.sessions)
	}
}

func TestSessionsAreBounded(t *testing.T) {
	e, _ := loginEngine(t, Config{})
	start := time.Now()
	for i := 0; i < 2*maxSessions; i++ {
		e.OnAccessLine(page(day0.Add(time.Duration(i)*time.Second), ipHome, fmt.Sprintf("cpsess%010d", i), "/"))
	}
	if n := len(e.sessions); n > maxSessions || e.sessions[fmt.Sprintf("cpsess%010d|shopacct", 2*maxSessions-1)] == nil {
		t.Fatalf("%d sessions", n)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %s", d)
	}
}
