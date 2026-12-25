package mailtraffic

import (
	"strings"
	"testing"
	"time"

	"cfm/internal/logins"
)

const (
	asnStarlink = 14593
	asnAiralo   = 209942
)

type geoRow struct {
	cc  string
	asn uint
}

func geoTable(m map[string]geoRow) func(string) (string, uint) {
	return func(ip string) (string, uint) { return m[ip].cc, m[ip].asn }
}

func hijacks(fs []abuseFinding) int {
	n := 0
	for _, f := range fs {
		if f.Type == TypeHijack {
			n++
		}
	}
	return n
}

// titan, 23 Dec 2026: one mailbox read from "GR, IS, US", all Starlink;
// another from a Greek line, an Airalo phone ("AT") and their
// own app on AWS Paris sending one-time codes. Neither is three countries.
func TestHijackStarlinkAndTravelESIMHaveNoCountry(t *testing.T) {
	stubGeo(t, geoTable(map[string]geoRow{
		"1.0.0.1": {"GR", asnStarlink}, "1.0.0.2": {"IS", asnStarlink}, "1.0.0.3": {"US", asnStarlink}, "1.0.0.4": {"GR", 6799},
		"2.0.0.1": {"AT", asnAiralo}, "2.0.0.2": {"GR", 3329}, "2.0.0.3": {"FR", 16509},
	}))
	T := time.Now()
	tr := newTracker()
	for _, ip := range []string{"1.0.0.1", "1.0.0.2", "1.0.0.3", "1.0.0.4"} {
		dovecotLogin(tr, "office@x.gr", "imap", ip, T)
	}
	dovecotLogin(tr, "app@y.gr", "imap", "2.0.0.1", T)
	dovecotLogin(tr, "app@y.gr", "imap", "2.0.0.2", T)
	smtpLogin(tr, "app@y.gr", "2.0.0.3", T)
	if fs, _, _ := tr.evaluate(openTemp(t), T); hijacks(fs) != 0 {
		t.Fatalf("no hijack: %+v", fs)
	}
}

// A pool with a Starlink exit is still found by its other countries, and the
// exit's country is not among those named.
func TestHijackWithAStarlinkExitIsStillFound(t *testing.T) {
	stubGeo(t, geoTable(map[string]geoRow{
		"1.0.0.1": {"DE", asnStarlink}, "3.0.0.1": {"RU", 12389}, "3.0.0.2": {"AR", 11664}, "3.0.0.3": {"BR", 269450},
	}))
	T := time.Now()
	tr := newTracker()
	for _, ip := range []string{"1.0.0.1", "3.0.0.1", "3.0.0.2", "3.0.0.3"} {
		smtpLogin(tr, "a@x.gr", ip, T)
	}
	fs, _, _ := tr.evaluate(openTemp(t), T)
	f := onlyHijack(t, fs)
	if f.Severity != "critical" || !strings.Contains(f.Message, "from 4 IPs in 3 countries (AR, BR, RU)") {
		t.Fatalf("want critical from the three real countries: %+v", f)
	}
}

// The day rule: a one-shot Starlink login is not one of the four countries.
func TestHijackDayRuleSkipsRoamingNetworks(t *testing.T) {
	stubGeo(t, geoTable(map[string]geoRow{
		"1.0.0.1": {"DE", asnStarlink}, "3.0.0.1": {"RU", 12389}, "3.0.0.2": {"AR", 11664}, "3.0.0.3": {"BR", 269450}, "3.0.0.4": {"KE", 36926},
	}))
	now := time.Date(2026, 12, 19, 22, 0, 0, 0, time.Local)
	tr := dayTracker(t, now)
	for i, ip := range []string{"1.0.0.1", "3.0.0.1", "3.0.0.2", "3.0.0.3"} {
		dovecotLogin(tr, "a@x.gr", "imap", ip, now.Add(-time.Duration(i+1)*time.Hour))
	}
	if a := tr.src.away(now); len(a) != 0 {
		t.Fatalf("three countries and Starlink are not four: %+v", a)
	}
	dovecotLogin(tr, "a@x.gr", "imap", "3.0.0.4", now.Add(-time.Minute))
	if a := tr.src.away(now); len(a) != 1 || strings.Join(a["a@x.gr"].countries, ",") != "AR,BR,KE,RU" {
		t.Fatalf("a fourth real country: %+v", a)
	}
}

// Mail sent over Starlink is not judged, but the warning must not claim the
// mailbox was only read, or that it sent from the other country alone.
func TestHijackSayingWhereItSentFromCountsNoCountrySources(t *testing.T) {
	stubGeo(t, func(ip string) (string, uint) {
		if ip == "1.0.0.1" {
			return "US", asnStarlink
		}
		return threeCountries(ip)
	})
	T := time.Now()
	tr := newTracker()
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		dovecotLogin(tr, "a@x.gr", "imap", ip, T)
	}
	smtpLogin(tr, "a@x.gr", "1.0.0.1", T)
	st := openTemp(t)
	fs, _, _ := tr.evaluate(st, T)
	if f := onlyHijack(t, fs); f.Severity != "warning" || strings.Contains(f.Message, "reading only") ||
		!strings.Contains(f.Message, "sent mail only from a network with no country") || !strings.HasSuffix(f.Message, "a stolen password") {
		t.Fatalf("want a warning that says it sent mail: %+v", f)
	}
	smtpLogin(tr, "a@x.gr", "1.1.1.1", T)
	fs, _, _ = tr.evaluate(st, T)
	if f := onlyHijack(t, fs); f.Severity != "warning" || !strings.Contains(f.Message, "sent mail from GR, where it is also read, and from a network with no country") ||
		!strings.HasSuffix(f.Message, "a stolen password") {
		t.Fatalf("want both named: %+v", f)
	}
}

// The rule only ever takes evidence away. An owner who reads at home over
// Starlink (GR) and sends from a Greek phone did not send from a country the
// mailbox is not read from.
func TestHijackReadOverStarlinkStillVouchesForTheOwner(t *testing.T) {
	stubGeo(t, geoTable(map[string]geoRow{
		"1.0.0.1": {"GR", asnStarlink}, "4.0.0.1": {"GR", 29247}, "4.0.0.2": {"DE", 3320}, "4.0.0.3": {"IT", 3269},
	}))
	T := time.Now()
	tr := newTracker()
	for _, ip := range []string{"1.0.0.1", "4.0.0.2", "4.0.0.3"} {
		dovecotLogin(tr, "a@x.gr", "imap", ip, T)
	}
	smtpLogin(tr, "a@x.gr", "4.0.0.1", T)
	fs, _, _ := tr.evaluate(openTemp(t), T)
	if f := onlyHijack(t, fs); f.Severity != "warning" || !strings.Contains(f.Message, "sent mail only from GR, where it is also read") {
		t.Fatalf("want a warning: %+v", f)
	}
}

// The same for the day rule: a home on Starlink is a home, so the owner's
// phone in that country is not a foreign one-shot.
func TestHijackDayRuleHomeOnStarlink(t *testing.T) {
	stubGeo(t, geoTable(map[string]geoRow{
		"1.0.0.1": {"GR", asnStarlink}, "4.0.0.1": {"GR", 29247}, "4.0.0.2": {"DE", 3320}, "4.0.0.3": {"IT", 3269}, "4.0.0.4": {"FR", 3215},
	}))
	now := time.Date(2026, 12, 19, 22, 0, 0, 0, time.Local)
	tr := dayTracker(t, now)
	for i, ip := range []string{"1.0.0.1", "1.0.0.1", "4.0.0.1", "4.0.0.2", "4.0.0.3", "4.0.0.4"} {
		dovecotLogin(tr, "a@x.gr", "imap", ip, now.Add(-time.Duration(i+1)*time.Hour))
	}
	if a := tr.src.away(now); len(a) != 0 {
		t.Fatalf("GR is home: three foreign countries, not four: %+v", a)
	}
}

// Only the hijack rules drop the country: the login is still reported to the
// login history, and authSource (the spike rules' home) still answers it.
func TestRoamingLoginKeepsItsCountryElsewhere(t *testing.T) {
	stubGeo(t, geoTable(map[string]geoRow{"1.0.0.1": {"GR", asnStarlink}}))
	if src, cc := authSource("1.0.0.1"); src != "1.0.0.1" || cc != "GR" {
		t.Fatalf("authSource: %q %q", src, cc)
	}
	logins.Take() // what other tests reported
	T := time.Now()
	dovecotLogin(newTracker(), "roam@x.gr", "imap", "1.0.0.1", T)
	evs, _ := logins.Take()
	if len(evs) != 1 || evs[0].User != "roam@x.gr" || evs[0].IP != "1.0.0.1" {
		t.Fatalf("the login is still reported: %+v", evs)
	}
}
