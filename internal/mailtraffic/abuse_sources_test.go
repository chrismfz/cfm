package mailtraffic

import (
	"cfm/internal/logins"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// earth, 19 Dec 2026, as the logs had it: apostolos@mantzidis.gr read from
// home (GR, two addresses, all day) while a proxy pool logged in once per
// address, about once an hour: RU 18:16, AR 18:25, US 18:38, BR 19:24 …
var mantzidisGeo = func(ip string) (string, uint) {
	cc := map[string]string{
		"94.67.24.155": "GR", "85.72.62.129": "GR",
		"89.109.36.193": "RU", "181.116.176.100": "AR", "73.21.27.142": "US", "45.187.29.202": "BR",
		"86.220.213.255": "FR", "102.0.3.84": "KE",
		// a phone roaming, and the Gmail fetcher
		"5.5.5.1": "IT", "5.5.5.2": "IT", "6.6.6.1": "FR", "7.7.7.1": "DE",
		"209.85.1.1": "US", "209.85.1.2": "IE", "209.85.1.3": "NL", "209.85.1.4": "SG", "209.85.1.5": "JP",
	}[ip]
	if strings.HasPrefix(ip, "209.85.") {
		return cc, 15169
	}
	if strings.HasPrefix(ip, "94.68.") {
		return "GR", 6799
	}
	return cc, 3329
}

// a tracker whose source book already covers a day
func dayTracker(t *testing.T, now time.Time) *tracker {
	t.Helper()
	tr := newTracker()
	tr.src.Since = now.Add(-25 * time.Hour)
	return tr
}

func TestHijackOneLoginEachFromFourCountriesIsCritical(t *testing.T) {
	stubGeo(t, mantzidisGeo)
	at := func(h, m int) time.Time { return time.Date(2026, 12, 19, h, m, 0, 0, time.Local) }
	tr := dayTracker(t, at(18, 0))
	u := "apostolos@mantzidis.gr"
	for _, h := range []int{8, 10, 12, 14, 16} { // home, all day
		dovecotLogin(tr, u, "imap", "94.67.24.155", at(h, 0))
		dovecotLogin(tr, u, "imap", "85.72.62.129", at(h, 30))
	}
	dovecotLogin(tr, u, "imap", "89.109.36.193", at(18, 16))
	dovecotLogin(tr, u, "imap", "181.116.176.100", at(18, 25))
	dovecotLogin(tr, u, "imap", "73.21.27.142", at(18, 38))
	st := openTemp(t)
	fs, _, _ := tr.evaluate(st, at(18, 40))
	f := onlyHijack(t, fs)
	if f.Severity != "warning" {
		t.Fatalf("three countries within the hour: the hour's warning, no day rule yet: %+v", f)
	}
	dovecotLogin(tr, u, "imap", "45.187.29.202", at(19, 24))
	fs, _, _ = tr.evaluate(st, at(19, 25))
	f = onlyHijack(t, fs)
	if f.Severity != "critical" || !strings.Contains(f.Message, "once each from 4 addresses in 4 countries within a day (AR, BR, RU, US), none of them its usual places") ||
		!strings.HasSuffix(f.Message, "— likely a stolen password") {
		t.Fatalf("a fourth country, one login each: critical: %+v", f)
	}
	// 20:35: the hour holds only FR and KE; the day rule alone keeps it critical
	dovecotLogin(tr, u, "imap", "86.220.213.255", at(20, 26))
	dovecotLogin(tr, u, "imap", "102.0.3.84", at(20, 35))
	fs, _, _ = tr.evaluate(st, at(20, 36))
	f = onlyHijack(t, fs)
	if f.Severity != "critical" || !strings.HasPrefix(f.Message, u+": logged in (imap) once each from 6 addresses in 6 countries within a day (AR, BR, FR, KE, RU, US)") {
		t.Fatalf("the day rule alone: %+v", f)
	}
	if strings.Join(f.Countries, ",") != "AR,BR,FR,KE,RU,US" {
		t.Fatalf("the episode's countries: %+v", f.Countries)
	}
}

// What the measurement found ordinary mailboxes do: a phone roaming (one-shot
// addresses in three countries), the Gmail fetcher in five, the owner's own
// country from many addresses, a foreign address that comes back. None is
// the day rule.
func TestHijackDayRuleIgnoresWhatOwnersDo(t *testing.T) {
	stubGeo(t, mantzidisGeo)
	now := time.Date(2026, 12, 19, 22, 0, 0, 0, time.Local)
	tr := dayTracker(t, now)
	u := "a@x.gr"
	for i := 0; i < 3; i++ {
		dovecotLogin(tr, u, "imap", "94.67.24.155", now.Add(-time.Duration(10+i)*time.Hour))
	}
	for i, ip := range []string{"5.5.5.1", "6.6.6.1", "7.7.7.1"} { // roaming: 3 countries
		dovecotLogin(tr, u, "imap", ip, now.Add(-time.Duration(i+1)*time.Hour))
	}
	for i, ip := range []string{"209.85.1.1", "209.85.1.2", "209.85.1.3", "209.85.1.4", "209.85.1.5"} { // Gmail
		dovecotLogin(tr, u, "pop3", ip, now.Add(-time.Duration(i+1)*time.Minute))
	}
	for i := 1; i <= 20; i++ { // home country, a new address each time
		dovecotLogin(tr, u, "imap", fmt.Sprintf("94.68.0.%d", i), now.Add(-time.Duration(i)*time.Minute))
	}
	if a := tr.src.away(now); len(a) != 0 {
		t.Fatalf("no day rule: %+v", a)
	}
	// a fourth country, but over more than a day
	dovecotLogin(tr, u, "imap", "102.0.3.84", now.Add(-30*time.Hour))
	if a := tr.src.away(now); len(a) != 0 {
		t.Fatalf("older than a day: %+v", a)
	}
	// a fourth country, but from an address that came back: a place of its own
	dovecotLogin(tr, u, "imap", "89.109.36.193", now.Add(-3*time.Hour))
	dovecotLogin(tr, u, "imap", "89.109.36.193", now.Add(-2*time.Hour))
	if a := tr.src.away(now); len(a) != 0 {
		t.Fatalf("an address that comes back is home: %+v", a)
	}
	// and a new one: four
	dovecotLogin(tr, u, "imap", "181.116.176.100", now.Add(-time.Hour))
	if a := tr.src.away(now); len(a) != 1 || strings.Join(a[u].countries, ",") != "AR,DE,FR,IT" {
		t.Fatalf("a fourth country within the day: %+v", a)
	}
}

// Nothing is judged before the book covers a day (the home is not known yet);
// the saved book survives a restart; an unreadable one starts over.
func TestSourceBookSurvivesARestart(t *testing.T) {
	stubGeo(t, mantzidisGeo)
	path := filepath.Join(t.TempDir(), "mail_abuse_published_sources.json")
	now := time.Date(2026, 12, 19, 20, 0, 0, 0, time.Local)
	b := newSourceBook(path, now)
	for i, ip := range []string{"89.109.36.193", "181.116.176.100", "73.21.27.142", "45.187.29.202"} {
		src, cc := authSource(ip)
		b.add("a@x.gr", src, cc, "imap", false, now.Add(time.Duration(i)*time.Minute))
	}
	if a := b.away(now.Add(time.Hour)); len(a) != 0 {
		t.Fatalf("a new book judges nothing: %+v", a)
	}
	b.Since = now.Add(-25 * time.Hour)
	b.save()
	b2 := newSourceBook(path, now.Add(time.Hour))
	if a := b2.away(now.Add(time.Hour)); len(a) != 1 || strings.Join(a["a@x.gr"].countries, ",") != "AR,BR,RU,US" {
		t.Fatalf("the saved book after a restart: %+v", a)
	}
	if err := os.WriteFile(path, []byte("{nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	b3 := newSourceBook(path, now.Add(time.Hour))
	if !b3.Since.Equal(now.Add(time.Hour)) || len(b3.Users) != 0 {
		t.Fatalf("an unreadable book starts over: %+v", b3)
	}
}

// One mailbox's memory is bounded; the oldest source goes first.
func TestSourceBookIsBounded(t *testing.T) {
	b := newSourceBook("", time.Unix(0, 0))
	at := time.Unix(1_700_000_000, 0)
	for i := 0; i < maxUserSources+10; i++ {
		b.add("a@x.gr", "src"+string(rune(i)), "GR", "imap", false, at.Add(time.Duration(i)*time.Second))
	}
	if n := len(b.Users["a@x.gr"]); n != maxUserSources {
		t.Fatalf("bounded: %d", n)
	}
	if _, ok := b.Users["a@x.gr"]["src"+string(rune(0))]; ok {
		t.Fatal("the oldest goes first")
	}
	b.prune(at.Add(sourcesKeep + time.Hour + time.Duration(maxUserSources+10)*time.Second))
	if len(b.Users) != 0 {
		t.Fatalf("a week after the last login nothing is kept: %d", len(b.Users))
	}
}

func TestSyslogTime(t *testing.T) {
	now := time.Date(2026, 12, 19, 22, 0, 0, 0, time.Local)
	cases := map[string]time.Time{
		"Dec 19 18:16:43 earth dovecot[1]: x":            time.Date(2026, 12, 19, 18, 16, 43, 0, time.Local),
		"Dec  9 08:01:02 earth dovecot[1]: x":            time.Date(2026, 12, 9, 8, 1, 2, 0, time.Local),
		"2026-12-19T18:16:43.123456+02:00 earth dovecot": time.Date(2026, 12, 19, 16, 16, 43, 123456000, time.UTC),
		"garbage": now,
	}
	for line, want := range cases {
		if got := logins.SyslogTime(line, now); !got.Equal(want) {
			t.Errorf("%q: got %v want %v", line, got, want)
		}
	}
	jan := time.Date(2027, 1, 1, 0, 5, 0, 0, time.Local)
	if got := logins.SyslogTime("Dec 31 23:59:00 h x", jan); got.Year() != 2026 {
		t.Errorf("a December line read in January is last year's: %v", got)
	}
}

// After a downtime the collector reads the backlog at once: the source book
// keeps each line's own time, so four countries over three days do not read
// as four within a day.
func TestSourceBookKeepsTheLinesTime(t *testing.T) {
	stubGeo(t, mantzidisGeo)
	now := time.Date(2026, 12, 19, 22, 0, 0, 0, time.Local)
	tr := dayTracker(t, now)
	for i, ip := range []string{"89.109.36.193", "181.116.176.100", "73.21.27.142", "45.187.29.202"} {
		line := now.Add(-time.Duration(i*20)*time.Hour).Format("Jan _2 15:04:05") +
			" earth dovecot[1]: imap-login: Logged in: user=<a@x.gr>, method=PLAIN, rip=" + ip + ", lip=9.9.9.9, mpid=1, TLS, session=<a>"
		tr.observeMaillog(line, now) // all read now
	}
	if a := tr.src.away(now); len(a) != 0 {
		t.Fatalf("a backlog over three days is no day: %+v", a)
	}
}
