package wpsweep

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	af "cfm/internal/acctforensics"
)

var t0 = time.Date(2027, 1, 3, 5, 10, 0, 0, time.UTC)

func site(path string, admins ...af.Admin) *af.SweepInstall {
	return &af.SweepInstall{Path: path, DB: "acme_wp", Prefix: "wp_", SiteURL: "https://acme.example", WPVersion: "6.9",
		AdminsRead: true, DuplicatesRead: true, ActiveRead: true, PluginsRead: true, Admins: admins,
		Plugins: []af.SweepPlugin{{Slug: "wp-rocket", Version: "3.23.5", Active: true}}}
}

func read(at time.Time, code []af.DBCode, codeErr error, sites ...*af.SweepInstall) nodeRead {
	return nodeRead{started: at, finished: at.Add(time.Minute), code: code, codeErr: codeErr,
		accounts: []accountRead{{user: "acme", rep: &af.SweepReport{User: "acme", Installs: sites, Databases: []string{"acme_wp", "acme_old"}}}}}
}

func texts(st *State) string {
	var out []string
	for _, f := range st.Findings {
		out = append(out, f.Severity+":"+f.Account+":"+f.Key)
	}
	return strings.Join(out, " ")
}

var (
	owner   = af.Admin{ID: 1, Login: "owner", Email: "o@example.gr"}
	oldRole = af.Admin{ID: 2, Login: "legacy", Email: "l@example.gr", Flags: []string{"caps_not_written_by_wordpress"}}
	planted = af.Admin{ID: 9, Login: "cmsuser", Flags: []string{"no_email", "caps_not_written_by_wordpress", "registered_in_window"}}
	trigger = af.DBCode{Severity: "critical", Kind: "trigger", DB: "acme_old", Name: "after_insert_comment", Created: "2026-08-30", Why: "writes to a WordPress usermeta table"}
)

func TestMerge_BaselineAndNew(t *testing.T) {
	// The first sweep: a trigger is told, an old odd role is not.
	s1 := merge(nil, read(t0, []af.DBCode{trigger}, nil, site("/home/acme/public_html", owner, oldRole)))
	if got := texts(s1); got != "critical:acme:code|trigger|acme_old|after_insert_comment|2026-08-30" {
		t.Fatalf("baseline: %s", got)
	}
	if !s1.Findings[0].Baseline {
		t.Error("not marked as baseline")
	}
	for _, in := range s1.Installs {
		if strings.Contains(strings.Join(in.Admins[0].Flags, ","), "@") {
			t.Error("an e-mail address is stored")
		}
	}
	// The next: the trigger is gone, and an administrator is new.
	newOdd := af.Admin{ID: 10, Login: "dev", Email: "d@example.gr", Flags: []string{"caps_not_written_by_wordpress"}}
	plain := af.Admin{ID: 11, Login: "colleague", Email: "c@example.gr"}
	s2 := merge(s1, read(t0.AddDate(0, 0, 1), nil, nil, site("/home/acme/public_html", owner, oldRole, planted, newOdd, plain)))
	if got := texts(s2); got != "critical:acme:admin|acme_wp|wp_|9|cmsuser warning:acme:admin|acme_wp|wp_|10|dev" {
		t.Fatalf("second: %s", got)
	}
	if g := gone(s1, s2); len(g) != 1 || g[0].Part != partCode {
		t.Fatalf("gone: %+v", g)
	}
	// The third: still there, no longer new, as severe as before and told once.
	s2.Findings[0].Alerted, s2.Findings[0].Written = true, true
	s3 := merge(s2, read(t0.AddDate(0, 0, 2), nil, nil, site("/home/acme/public_html", owner, oldRole, planted, newOdd, plain)))
	if texts(s3) != texts(s2) || !s3.Findings[0].Alerted || !s3.Findings[0].Written || !s3.Findings[0].FirstSeen.Equal(s2.Findings[0].FirstSeen) || s3.Findings[0].Baseline {
		t.Fatalf("third: %+v", s3.Findings)
	}
	// Put back after a cleanup: a new finding, by its creation time.
	again := trigger
	again.Created = "2027-01-06"
	s4 := merge(s1, read(t0.AddDate(0, 0, 3), []af.DBCode{again}, nil, site("/home/acme/public_html", owner)))
	if len(s4.Findings) != 1 || s4.Findings[0].Baseline || s4.Findings[0].Alerted {
		t.Fatalf("put back: %+v", s4.Findings)
	}
}

// A read that fails keeps what was known, and closes nothing.
func TestMerge_UnknownIsNeverClean(t *testing.T) {
	impl := site("/home/acme/public_html", owner, planted)
	impl.Implants = []af.IOCHit{{Path: "/home/acme/public_html/wp-content/mu-plugins/ea_1.php", Why: "implant"}}
	second := site("/home/acme/shop", owner)
	second.DB = "acme_shop"
	s1 := merge(nil, read(t0, []af.DBCode{trigger}, nil, impl, second))
	if len(s1.Findings) != 3 || len(s1.Installs) != 2 {
		t.Fatalf("setup: %s", texts(s1))
	}
	next := t0.AddDate(0, 0, 1)

	t.Run("account error and code error", func(t *testing.T) {
		s := merge(s1, nodeRead{started: next, finished: next, codeErr: errors.New("gone away"),
			accounts: []accountRead{{user: "acme", err: errors.New("home missing")}}})
		if texts(s) != texts(s1) || len(s.Installs) != 2 || s.Partial["acme"] == "" || s.CodeError == "" {
			t.Fatalf("%s %+v", texts(s), s)
		}
	})
	t.Run("database and plugins of one site", func(t *testing.T) {
		cut := &af.SweepInstall{Path: "/home/acme/public_html", DB: "acme_wp", Prefix: "wp_", DBError: "down"}
		s := merge(s1, read(next, []af.DBCode{trigger}, nil, cut, second))
		if texts(s) != texts(s1) {
			t.Fatalf("%s", texts(s))
		}
		in := s.Installs[0]
		if len(in.Admins) != 2 || !in.AdminsAt.Equal(s1.FinishedAt) || len(in.Plugins) != 1 || !in.PluginsAt.Equal(s1.FinishedAt) || in.DBError != "down" || in.SiteURL == "" {
			t.Fatalf("%+v", in)
		}
	})
	t.Run("a cut walk keeps the site it did not reach", func(t *testing.T) {
		r := read(next, []af.DBCode{trigger}, nil, second)
		r.accounts[0].rep.Partial = "entry limit reached"
		s := merge(s1, r)
		if texts(s) != texts(s1) || len(s.Installs) != 2 {
			t.Fatalf("%s", texts(s))
		}
	})
	t.Run("a whole walk drops it", func(t *testing.T) {
		s := merge(s1, read(next, []af.DBCode{trigger}, nil, second))
		if len(s.Findings) != 1 || len(s.Installs) != 1 {
			t.Fatalf("%s", texts(s))
		}
	})
	t.Run("an unread config does not forget who was known", func(t *testing.T) {
		noConf := &af.SweepInstall{Path: "/home/acme/public_html", DBError: "no usable wp-config.php", PluginsRead: true}
		a := merge(nil, read(t0, nil, nil, site("/home/acme/public_html", owner)))
		b := merge(a, read(next, nil, nil, noConf))
		c := merge(b, read(next.AddDate(0, 0, 1), nil, nil, site("/home/acme/public_html", owner, planted)))
		if texts(c) != "critical:acme:admin|acme_wp|wp_|9|cmsuser" {
			t.Fatalf("%s", texts(c))
		}
	})
	t.Run("a duplicate login whose check failed stays open", func(t *testing.T) {
		dup := af.Admin{ID: 5, Login: "Owner", Email: "x@example.gr", Flags: []string{"duplicate_login"}}
		a := merge(nil, read(t0, nil, nil, site("/home/acme/public_html", owner, dup)))
		dup.Flags = nil
		cut := site("/home/acme/public_html", owner, dup)
		cut.DuplicatesRead = false
		if b := merge(a, read(next, nil, nil, cut)); texts(b) != texts(a) || len(b.Findings) != 1 {
			t.Fatalf("%s", texts(b))
		}
		if b := merge(a, read(next, nil, nil, site("/home/acme/public_html", owner, dup))); len(b.Findings) != 0 {
			t.Fatalf("%s", texts(b))
		}
	})
	t.Run("the first list of administrators has nothing new", func(t *testing.T) {
		unread := &af.SweepInstall{Path: "/home/acme/public_html", DB: "acme_wp", Prefix: "wp_", DBError: "down", PluginsRead: true}
		a := merge(nil, read(t0, nil, nil, unread))
		b := merge(a, read(next, nil, nil, site("/home/acme/public_html", owner, oldRole)))
		if len(b.Findings) != 0 {
			t.Fatalf("%s", texts(b))
		}
	})
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"3.23.5.1", "3.24.2", -1}, {"3.24.2", "3.24.2", 0}, {"3.24.10", "3.24.2", 1}, {"1.0", "1.0.0", -1},
		{"2.0-beta1", "2.0", -1}, {"2.0rc1", "2.0beta2", 1}, {"2.0.1", "2.0-rc1", 1}, {"1.25.1", "1.9", 1}, {"1.0pl1", "1.0", 1},
	} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := CompareVersions(c.b, c.a); got != -c.want {
			t.Errorf("CompareVersions(%s, %s) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestFindPlugin(t *testing.T) {
	st := &State{}
	for i, v := range []string{"3.24.1", "3.24.2", ""} {
		st.Installs = append(st.Installs, Install{Account: "a", Path: string(rune('a' + i)), Plugins: []Plugin{{Slug: "other", Version: "1"}, {Slug: "wp-rocket", Version: v}}})
	}
	if got := st.FindPlugin("wp-rocket", "3.24.2"); len(got) != 2 || got[0].Path != "a" || got[1].Version != "" {
		t.Errorf("below: %+v", got)
	}
	if got := st.FindPlugin("wp-rocket", ""); len(got) != 3 {
		t.Errorf("all: %+v", got)
	}
	if c := st.CountPlugins(); len(c) != 2 || c[1].Slug != "wp-rocket" || c[1].Versions["?"] != 1 {
		t.Errorf("counts: %+v", c)
	}
}

func testSweeper(t *testing.T, now *time.Time) *sweeper {
	t.Helper()
	w := &sweeper{dir: t.TempDir(), logf: t.Logf, now: func() time.Time { return *now }, host: "node", hour: 5,
		accounts: func() ([]string, error) { return []string{"acme"}, nil },
		account: func(context.Context, string) (*af.SweepReport, error) {
			return &af.SweepReport{User: "acme", Installs: []*af.SweepInstall{site("/home/acme/public_html", owner, planted)}}, nil
		},
		code: func(context.Context) ([]af.DBCode, error) { return []af.DBCode{trigger}, nil },
		rest: func(time.Duration) time.Duration { return 0 },
		kick: make(chan struct{}, 1), ended: make(chan struct{})}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	t.Cleanup(w.cancel)
	return w
}

func TestDue(t *testing.T) {
	now := time.Date(2027, 1, 3, 4, 59, 0, 0, time.Local)
	w := testSweeper(t, &now)
	start := w.startAt(now, 5)
	for _, c := range []struct {
		at   time.Time
		want bool
	}{{now, false}, {start, true}, {start.Add(nightWindow - time.Minute), true}, {start.Add(nightWindow), false}} {
		now = c.at
		if got := w.due(); got != c.want {
			t.Errorf("due at %s = %v", c.at, got)
		}
	}
	now = start
	w.sweepOnce(true)
	if w.state.FinishedAt.IsZero() || w.due() {
		t.Fatalf("due again after a sweep: %+v", w.state)
	}
	if now = start.AddDate(0, 0, 1); !w.due() {
		t.Error("not due the next night")
	}
	// A sweep that never ends is tried maxTries times a night, across restarts.
	w.accounts = func() ([]string, error) { return nil, errors.New("no list") }
	for i := 0; i < maxTries; i++ {
		if !w.due() {
			t.Fatalf("try %d not due", i)
		}
		w.sweepOnce(true)
		st, err := load(w.dir)
		if err != nil {
			t.Fatal(err)
		}
		w.state = st
	}
	if w.due() {
		t.Error("due past maxTries")
	}
	if len(w.state.Findings) != 2 || w.lastErr == "" {
		t.Errorf("a failed sweep changed the state: %+v %q", w.state, w.lastErr)
	}
	// A window that reaches past midnight.
	w.hour, w.state = 23, nil
	now = w.startAt(start, 23).Add(2 * time.Hour)
	if now.Day() == start.Day() || !w.due() {
		t.Errorf("not due at %s for a 23:00 start", now)
	}
}

func TestSweep_StoppedKeepsState(t *testing.T) {
	now := t0
	w := testSweeper(t, &now)
	w.account = func(context.Context, string) (*af.SweepReport, error) { w.cancel(); return nil, context.Canceled }
	w.sweepOnce(false)
	if w.state != nil || w.lastErr == "" {
		t.Fatalf("state %+v err %q", w.state, w.lastErr)
	}
}

func TestPublish_OnceAndRetried(t *testing.T) {
	now := t0
	w := testSweeper(t, &now)
	var got []Alert
	var rows []string
	ok := false
	SetNotifySink(func(a Alert) { got = append(got, a) })
	SetHistorySink(func(typ, sev, key, msg string, _ time.Time) bool {
		if ok {
			rows = append(rows, typ+" "+sev)
		}
		return ok
	})
	t.Cleanup(func() { SetNotifySink(nil); SetHistorySink(nil) })
	w.sweepOnce(false)
	if len(got) != 1 || got[0].Severity != "critical" || len(got[0].Samples) != 2 || len(rows) != 0 {
		t.Fatalf("alerts %+v rows %v", got, rows)
	}
	// The store comes back after a restart: the rows are written, and the
	// alert is not sent again.
	st, err := load(w.dir)
	if err != nil {
		t.Fatal(err)
	}
	w.state, ok = st, true
	w.publish()
	w.publish()
	w.sweepOnce(false)
	if len(got) != 1 || strings.Join(rows, ",") != "wp_backdoor critical,wp_admin_suspect warning" {
		t.Fatalf("alerts %d rows %v", len(got), rows)
	}
}

func TestAlerts_Bounded(t *testing.T) {
	var fs []Finding
	for i := 0; i < maxAlerts+3; i++ {
		fs = append(fs, Finding{Account: "u" + string(rune('a'+i)), Severity: "warning", Text: "login \"@channel\""})
	}
	a := alerts(fs)
	if len(a) != maxAlerts+1 || a[maxAlerts].Extra["accounts"] != "3" {
		t.Fatalf("%d alerts, last %+v", len(a), a[len(a)-1])
	}
	if strings.Contains(a[0].Reason, "@channel") {
		t.Error("an alert can mention a channel")
	}
}

func TestStateFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "s")
	if st, err := load(dir); st != nil || err != nil {
		t.Fatal(st, err)
	}
	if err := save(dir, &State{Version: 1}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, stateFile)); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if err := os.WriteFile(filepath.Join(dir, stateFile), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, err := load(dir); st != nil || err == nil {
		t.Fatal("a broken state read as good")
	}
	if _, err := os.Stat(filepath.Join(dir, stateFile+".bad")); err != nil {
		t.Error(err)
	}
}

func TestHostingAccounts(t *testing.T) {
	dir := t.TempDir()
	oldP, oldD := passwdPath, panelDirs
	t.Cleanup(func() { passwdPath, panelDirs = oldP, oldD })
	passwdPath, panelDirs = filepath.Join(dir, "passwd"), []string{filepath.Join(dir, "users")}
	if err := os.WriteFile(passwdPath, []byte("root:x:0:0::/root:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\nalice:x:1002:1002::/home2/alice:/bin/sh\ncfm:x:990:990::/var/lib/cfm:/bin/sh\nsvc:x:1003:1003::/opt/svc:/bin/sh\nnobody:x:65534:65534::/home/nobody:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := hostingAccounts(); err != nil || strings.Join(got, ",") != "alice,bob" {
		t.Errorf("no panel: %v %v", got, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "users", "bob"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := hostingAccounts(); err != nil || strings.Join(got, ",") != "bob" {
		t.Errorf("panel: %v %v", got, err)
	}
}

func TestState_UnreadIsNotABaseline(t *testing.T) {
	now := t0
	w := testSweeper(t, &now)
	// A directory in the file's place: there, and not readable as a file.
	p := filepath.Join(w.dir, stateFile)
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if w.loadState() || !w.unread || w.lastErr == "" {
		t.Fatal("an unreadable state read as none")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := save(w.dir, &State{Version: 1, BaselineAt: t0}); err != nil {
		t.Fatal(err)
	}
	if !w.loadState() || w.unread || w.lastErr != "" || w.state == nil {
		t.Fatal("not read again")
	}
}

func TestSummarize_StaleIsUnread(t *testing.T) {
	a := merge(nil, read(t0, nil, nil, site("/home/acme/public_html", owner)))
	if s := a.Summarize(); s.SitesAdminsUnread != 0 || s.SitesPluginsUnread != 0 {
		t.Fatalf("fresh: %+v", s)
	}
	cut := &af.SweepInstall{Path: "/home/acme/public_html", DBError: "not one of the account's databases"}
	b := merge(a, read(t0.AddDate(0, 0, 1), nil, nil, cut))
	if s := b.Summarize(); s.SitesAdminsUnread != 1 || s.SitesPluginsUnread != 1 || s.Admins != 1 {
		t.Fatalf("stale: %+v", s)
	}
}
