package takeover

import (
	"strings"
	"testing"
	"time"

	"cfm/internal/logins"
)

const wpSite = "shop.example.gr" // of the account shopacct (testEngine)

func wpEngine(t *testing.T) (*Engine, *recorder) {
	return testEngine(t, Config{WordPress: true, WPHome: map[string]bool{"GR": true, "CY": true}}, day0)
}

func wpEv(at time.Time, ip, action string) logins.Event {
	return logins.Event{At: at, Service: logins.WordPress, User: wpSite, IP: ip, Action: action}
}

// after: an action carries its login's time, as the feed sends it.
func after(ev logins.Event, login time.Time) logins.Event {
	ev.Login = login
	return ev
}

// ownerDays: the owner's logins from home, on n days from day0.
func ownerDays(e *Engine, n int) time.Time {
	at := day0
	for i := 0; i < n; i++ {
		at = day0.AddDate(0, 0, i).Add(9 * time.Hour)
		e.OnLogins([]logins.Event{wpEv(at, ipHome, ""), wpEv(at.Add(time.Minute), ipHome, logins.WPAdmin), wpEv(at.Add(2*time.Minute), ipHome, logins.WPUpload)})
		e.Tick(at.Add(3 * time.Hour))
	}
	return at
}

func TestWordPressStolenLogin(t *testing.T) {
	e, rec := wpEngine(t)
	// one day of history, as asfalisis had: MIN_HISTORY_DAYS does not apply
	at := ownerDays(e, 1).AddDate(0, 0, 2)
	if len(rec.got) != 0 {
		t.Fatalf("the owner at home is a finding: %+v", rec.got)
	}
	e.OnLogins([]logins.Event{wpEv(at, ipThief, ""), wpEv(at.Add(time.Minute), ipThief, logins.WPInstall), wpEv(at.Add(2*time.Minute), ipThief, logins.WPSnippet)})
	e.Tick(at.Add(3 * time.Minute))
	if len(rec.got) != 1 {
		t.Fatalf("%d findings", len(rec.got))
	}
	f := rec.got[0]
	if f.Severity != "critical" || f.Account != "shopacct" || f.User != wpSite || f.Key != "takeover:shopacct:US:wordpress" || f.Service != "wordpress" {
		t.Errorf("%+v", f)
	}
	for _, want := range []string{"WordPress login on " + wpSite, "it was from GR 1d", "installed a plugin or theme", "saved a WPCode snippet", "nothing was blocked"} {
		if !strings.Contains(f.Message, want) {
			t.Errorf("no %q in %s", want, f.Message)
		}
	}
	// again within the week: the same incident; and its country is never learned
	e.OnLogins([]logins.Event{wpEv(at.AddDate(0, 0, 3), ipThief, ""), wpEv(at.AddDate(0, 0, 3), ipThief, logins.WPUpload)})
	e.Tick(at.AddDate(0, 0, 3).Add(time.Minute))
	if len(rec.got) != 1 || e.hist.all("wp:" + wpSite).CCDays["US"] != 0 {
		t.Errorf("findings %d, places %v", len(rec.got), e.hist.all("wp:"+wpSite).CCDays)
	}
}

func TestWordPressSeverity(t *testing.T) {
	for _, c := range []struct {
		name  string
		days  int
		acts  []string
		wait  time.Duration
		sev   string
		found int
	}{
		{"no history, code: at once, a warning", 0, []string{logins.WPUpload}, time.Minute, "warning", 1},
		{"a plugin installed waits for the window", 2, []string{logins.WPInstall}, time.Minute, "", 0},
		{"a plugin installed", 2, []string{logins.WPInstall}, time.Hour, "warning", 1},
		{"a user added", 2, []string{logins.WPNewUser}, time.Hour, "warning", 1},
		{"the editor", 2, []string{logins.WPEditor}, time.Minute, "critical", 1},
		{"only a look", 2, []string{logins.WPAdmin}, time.Hour, "", 0},
	} {
		e, rec := wpEngine(t)
		at := ownerDays(e, c.days).AddDate(0, 0, 2)
		e.OnLogins([]logins.Event{wpEv(at, ipThief, "")})
		for _, a := range c.acts {
			e.OnLogins([]logins.Event{wpEv(at.Add(time.Second), ipThief, a)})
		}
		e.Tick(at.Add(c.wait))
		if len(rec.got) != c.found || (c.found > 0 && rec.got[0].Severity != c.sev) {
			t.Errorf("%s: %+v", c.name, rec.got)
		}
		if c.days == 0 && len(rec.got) == 1 && !strings.Contains(rec.got[0].Message, "no earlier admin login is known here") {
			t.Errorf("%s: %s", c.name, rec.got[0].Message)
		}
	}
}

// A developer abroad who only looked around is known from the next day; a
// shop's customer, who never reached an admin page, teaches nothing.
func TestWordPressWhoTeaches(t *testing.T) {
	e, rec := wpEngine(t)
	at := ownerDays(e, 2).AddDate(0, 0, 1)
	e.unsaved = false
	e.OnLogins([]logins.Event{wpEv(at, ipThief, "")}) // a customer from abroad
	e.Tick(at.Add(time.Hour))
	if e.hist.all("wp:" + wpSite).CCDays["US"] != 0 || e.unsaved {
		t.Fatalf("a customer's login taught a place, or asked for a save (%t)", e.unsaved)
	}
	e.snapshot()
	if len(e.hist.Open) != 0 {
		t.Errorf("a customer's login is kept over a restart: %+v", e.hist.Open)
	}
	e.Tick(at.Add(4 * time.Hour))
	at = at.AddDate(0, 0, 1)
	e.OnLogins([]logins.Event{wpEv(at, ipThief, ""), wpEv(at.Add(time.Minute), ipThief, logins.WPAdmin)})
	e.Tick(at.Add(time.Hour))
	e.Tick(at.Add(4 * time.Hour))
	at = at.AddDate(0, 0, 2)
	e.OnLogins([]logins.Event{wpEv(at, ipThief, ""), wpEv(at.Add(time.Minute), ipThief, logins.WPUpload)})
	e.Tick(at.Add(time.Hour))
	if len(rec.got) != 0 {
		t.Errorf("the developer abroad is a finding: %+v", rec.got)
	}
}

func TestWordPressHomeAndSwitch(t *testing.T) {
	e, rec := wpEngine(t) // no history, from home
	e.OnLogins([]logins.Event{wpEv(day0, ipHome, ""), wpEv(day0, ipHome, logins.WPUpload)})
	e.Tick(day0.Add(time.Hour))
	e.OnLogins([]logins.Event{wpEv(day0, ipThief, logins.WPUpload)}) // no login seen
	e.Tick(day0.Add(time.Hour))
	if len(rec.got) != 0 {
		t.Errorf("%+v", rec.got)
	}
	e, _ = testEngine(t, Config{}, day0) // WATCH_WORDPRESS = 0
	e.OnLogins([]logins.Event{wpEv(day0, ipThief, "")})
	if len(e.sessions) != 0 {
		t.Error("taken while off")
	}
}

// A restart between the login and the upload loses nothing the login had.
func TestWordPressSurvivesARestart(t *testing.T) {
	e, rec := wpEngine(t)
	at := ownerDays(e, 2).AddDate(0, 0, 2)
	e.OnLogins([]logins.Event{wpEv(at, ipThief, ""), wpEv(at.Add(time.Minute), ipThief, logins.WPInstall)})
	e.Tick(at.Add(2 * time.Minute))
	e.snapshot()
	path := t.TempDir() + "/h.json"
	if err := e.hist.save(path, at); err != nil {
		t.Fatal(err)
	}
	h, _, err := loadHistory(path, at)
	if err != nil {
		t.Fatal(err)
	}
	e2 := newEngine(e.cfg, h, time.Time{})
	e2.geo, e2.ownersOf, e2.publish, e2.record = e.geo, e.ownersOf, rec.publish, rec.record
	e2.resume()
	e2.OnLogins([]logins.Event{wpEv(at.Add(5*time.Minute), ipThief, logins.WPUpload)})
	e2.Tick(at.Add(6 * time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" || len(rec.got[0].Samples) != 2 {
		t.Fatalf("%+v", rec.got)
	}
}

// WPCode installed, the warning sent, then the snippet: worse, so sent again.
func TestWordPressWorseAfterTheWarning(t *testing.T) {
	e, rec := wpEngine(t)
	at := ownerDays(e, 2).AddDate(0, 0, 2)
	e.OnLogins([]logins.Event{wpEv(at, ipThief, ""), wpEv(at.Add(time.Minute), ipThief, logins.WPInstall)})
	e.Tick(at.Add(18 * time.Minute))
	e.OnLogins([]logins.Event{wpEv(at.Add(25*time.Minute), ipThief, logins.WPSnippet)})
	for i := 0; i < 3; i++ {
		e.Tick(at.Add(26 * time.Minute))
	}
	if len(rec.got) != 2 || rec.got[0].Severity != "warning" || rec.got[1].Severity != "critical" {
		t.Fatalf("%+v", rec.got)
	}
}

// The feed outlives a detector reload: an action finds its login again.
func TestWordPressReloadBetweenLoginAndAction(t *testing.T) {
	for _, c := range []struct {
		name         string
		quiet, plain bool
	}{{"the login only", false, true}, {"learned as quiet", true, false}} {
		e, rec := wpEngine(t)
		at := ownerDays(e, 2).AddDate(0, 0, 2)
		e.OnLogins([]logins.Event{wpEv(at, ipThief, "")})
		if !c.plain {
			e.OnLogins([]logins.Event{after(wpEv(at.Add(time.Minute), ipThief, logins.WPAdmin), at)})
		}
		now := at.Add(5 * time.Second)
		if c.quiet {
			now = at.Add(19 * time.Minute)
		}
		e.Tick(now)
		e = reload(t, e, rec, now)
		e.OnLogins([]logins.Event{after(wpEv(at.Add(25*time.Minute), ipThief, logins.WPUpload), at)})
		e.Tick(at.Add(26 * time.Minute))
		if len(rec.got) != 1 || rec.got[0].Severity != "critical" || !rec.got[0].When.Equal(at) {
			t.Errorf("%s: %+v", c.name, rec.got)
		}
	}
}

// The switch and WORDPRESS_HOME apply to the sessions already open.
func TestWordPressReloadWithNewKeys(t *testing.T) {
	for _, cfg := range []Config{{}, {WordPress: true, WPHome: map[string]bool{"US": true}}} {
		e, rec := wpEngine(t)
		at := ownerDays(e, 2).AddDate(0, 0, 2)
		e.OnLogins([]logins.Event{wpEv(at, ipThief, ""), wpEv(at, ipThief, logins.WPInstall)})
		cfg.defaults()
		e.cfg = cfg
		e = reload(t, e, rec, at.Add(time.Minute))
		e.Tick(at.Add(time.Hour))
		if len(rec.got) != 0 {
			t.Errorf("%+v: %+v", cfg, rec.got)
		}
	}
}

// A site is judged on its own logins, not on its cPanel account's.
func TestWordPressHistoryIsTheSites(t *testing.T) {
	e, rec := wpEngine(t)
	for i := 0; i < 5; i++ {
		e.hist.learn("shopacct", "", "US", 1, day0.AddDate(0, 0, i))
	}
	at := day0.AddDate(0, 0, 10)
	e.OnLogins([]logins.Event{wpEv(at, ipThief, ""), wpEv(at, ipThief, logins.WPUpload)})
	e.Tick(at.Add(time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "warning" || !strings.Contains(rec.got[0].Message, "no earlier admin login") {
		t.Fatalf("%+v", rec.got)
	}
}

// www. is the same site of the same account.
func TestWordPressWWW(t *testing.T) {
	e, rec := wpEngine(t)
	at := ownerDays(e, 2).AddDate(0, 0, 2)
	in, act := wpEv(at, ipThief, ""), wpEv(at, ipThief, logins.WPUpload)
	in.User, act.User = "www."+wpSite, "www."+wpSite
	e.OnLogins([]logins.Event{in, act, wpEv(at, ipThief, ""), wpEv(at, ipThief, logins.WPUpload)})
	e.Tick(at.Add(time.Minute))
	if len(rec.got) != 1 || rec.got[0].Account != "shopacct" || rec.got[0].Severity != "critical" {
		t.Fatalf("%+v", rec.got)
	}
}

// A shop's customers do not fill the account's table of other logins.
func TestWordPressCustomersAreNotNoted(t *testing.T) {
	e, _ := wpEngine(t)
	e.OnLogins([]logins.Event{wpEv(day0, ipThief, "")})
	if len(e.recent["shopacct"]) != 0 {
		t.Errorf("%v", e.recent)
	}
	e.OnLogins([]logins.Event{wpEv(day0, ipThief, logins.WPAdmin)})
	if len(e.recent["shopacct"]) != 1 {
		t.Errorf("%v", e.recent)
	}
}
