package webdetector

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// formLiftMemAttack: day one on a vhost whose readers are few (the farm's
// lift is known); later, the same farm on a day whose reader table has
// overflowed (its lift unknown). Returns the second attack's line.
func formLiftMemAttack(t *testing.T, l *formLedger, lines *[]string, host string, t0 time.Time, later time.Duration, farm string) string {
	t.Helper()
	formPost(l, "62.0.0.10", host, "/my-account/", "https://"+host+"/my-account/", formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	for i := 0; i < 20; i++ {
		ip := fmt.Sprintf("185.77.77.%d", 10+i%10)
		formPost(l, ip, host, "/my-account/", "https://"+host+"/my-account/", formRegOK, 302, t0.Add(time.Duration(20+i)*time.Minute))
	}
	if arms := l.tick(t0.Add(45 * time.Minute)); len(arms) != 1 || !strings.Contains((*lines)[len(*lines)-1], "why=lift_net,lift_asn,") {
		t.Fatalf("day one did not arm on a known lift: %v", *lines)
	}
	t1 := t0.Add(later)
	for n := 0; n < formReaderNetsPerHost+40; n++ {
		formGet(l, fmt.Sprintf("%d.%d.0.1", 70+n/200, n%200), host, "/", t1.Add(time.Duration(n)*time.Second)) // ASN 1000: no reader in the farm's ASN
	}
	for i := 0; i < 20; i++ {
		ip := fmt.Sprintf("%s.%d", farm, 10+i) // one registration per client: not the mark rule
		formPost(l, ip, host, "/my-account/", "https://"+host+"/my-account/", formRegOK, 302, t1.Add(time.Duration(10+i)*time.Minute))
	}
	n := len(*lines)
	l.tick(t1.Add(40 * time.Minute))
	if len(*lines) != n+1 {
		t.Fatalf("no line for the second attack: %v", *lines)
	}
	return (*lines)[n]
}

// The same farm, back on a day its lift is unknown, re-arms on the memory.
func TestFormAbuse_LiftMemRearms(t *testing.T) {
	l, _, lines := formTestLedger(t)
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	ln := formLiftMemAttack(t, l, lines, "big.example.gr", t0, 30*time.Hour, "185.77.77")
	for _, want := range []string{"lift_net=185.77.77.0/24:?:", "lift_asn=AS1077:?:", "would_arm=1", "rule=relative"} {
		if !strings.Contains(ln, want) {
			t.Fatalf("line lacks %q: %s", want, ln)
		}
	}
	if !formWhyHas(ln, "lift_mem") || formWhyHas(ln, "lift_net") || formWhyHas(ln, "lift_asn") {
		t.Fatalf("why: %s", ln)
	}
	// a reading lifted by the memory alone does not extend it
	ep := l.eps[formEPKeyForTest(l, "big.example.gr")]
	if ep == nil || ep.memUntil != t0.Add(45*time.Minute).Unix()+formLiftMemSec || ep.memNet != "185.77.77.0/24" || ep.memASN != "1077" {
		t.Fatalf("memory: %+v", ep)
	}
}

// Another network on that unknown day does not ride the memory.
func TestFormAbuse_LiftMemOtherNetwork(t *testing.T) {
	l, _, lines := formTestLedger(t)
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	ln := formLiftMemAttack(t, l, lines, "big.example.gr", t0, 30*time.Hour, "186.88.88")
	if formWhyHas(ln, "lift_mem") || strings.Contains(ln, "would_arm=1") {
		t.Fatalf("another network re-armed on the memory: %s", ln)
	}
}

// The memory ends formLiftMemSec after the arm a known lift carried.
func TestFormAbuse_LiftMemExpires(t *testing.T) {
	l, _, lines := formTestLedger(t)
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	ln := formLiftMemAttack(t, l, lines, "big.example.gr", t0, 8*24*time.Hour, "185.77.77")
	if formWhyHas(ln, "lift_mem") || strings.Contains(ln, "would_arm=1") {
		t.Fatalf("an expired memory re-armed: %s", ln)
	}
}

// A known lift is never overridden: a remembered network that now reads the
// site is not lifted by the memory.
func TestFormAbuse_LiftMemNeverOverridesAKnownLift(t *testing.T) {
	l, _, lines := formTestLedger(t)
	host := "big.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formLiftMemAttack(t, l, lines, host, t0, 30*time.Hour, "186.88.88") // sets the memory on 185.77.77
	t2 := t0.Add(60 * time.Hour)
	// a small day: the remembered network reads the site a lot, then posts
	formSeedReaders(l, host, t2)
	for i := 0; i < 30; i++ {
		formGet(l, fmt.Sprintf("185.77.77.%d", 10+i%10), host, "/product/x", t2.Add(time.Duration(i)*10*time.Second))
	}
	for i := 0; i < 20; i++ {
		ip := fmt.Sprintf("185.77.77.%d", 10+i%10)
		formPost(l, ip, host, "/my-account/", "https://"+host+"/my-account/", formRegOK, 302, t2.Add(time.Duration(20+i)*time.Minute))
	}
	n := len(*lines)
	l.tick(t2.Add(45 * time.Minute))
	if len(*lines) != n+1 {
		t.Fatalf("lines: %v", *lines)
	}
	ln := (*lines)[n]
	if strings.Contains(ln, "lift_net=185.77.77.0/24:?:") || formWhyHas(ln, "lift_mem") {
		t.Fatalf("a known lift was overridden by the memory: %s", ln)
	}
}

// The memory survives a restart, and a bad one does not load.
func TestFormAbuse_LiftMemPersists(t *testing.T) {
	l, _, lines := formTestLedger(t)
	host := "big.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formLiftMemAttack(t, l, lines, host, t0, 30*time.Hour, "186.88.88")
	path := filepath.Join(t.TempDir(), "form_abuse.json")
	at := t0.Add(31 * time.Hour)
	if err := l.saveTo(path, at); err != nil {
		t.Fatal(err)
	}
	l2 := newFormLedger()
	if _, err := l2.loadFrom(path, at); err != nil {
		t.Fatal(err)
	}
	ep := l2.eps[formEPKeyForTest(l2, host)]
	if ep == nil || ep.memNet != "185.77.77.0/24" || ep.memASN != "1077" || ep.memUntil != t0.Add(45*time.Minute).Unix()+formLiftMemSec {
		t.Fatalf("loaded memory: %+v", ep)
	}
	unix := at.Unix()
	for _, c := range []struct {
		net, asn string
		until    int64
		ok       bool
	}{
		{"185.77.77.0/24", "1077", unix + 3600, true},
		{"185.77.77.0/24", "", unix + 3600, true},
		{"2001:db8:1::/48", "", unix + 3600, true},
		{"185.77.77.0/24", "1077", unix, false},                     // lapsed
		{"185.77.77.0/24", "1077", unix + formLiftMemSec + 1, false}, // too far ahead
		{"185.77.77.7/24", "", unix + 3600, false},                   // not a network key
		{"185.77.0.0/16", "", unix + 3600, false},
		{"", "01077", unix + 3600, false},
		{"", "0", unix + 3600, false},
		{"x y", "AS1077", unix + 3600, false},
	} {
		n, a, u := formSnapMem(c.net, c.asn, c.until, unix)
		if got := u != 0; got != c.ok {
			t.Errorf("formSnapMem(%q, %q, %d) = %q %q %d, want ok=%v", c.net, c.asn, c.until-unix, n, a, u, c.ok)
		}
	}
}

func formEPKeyForTest(l *formLedger, host string) string {
	for k, ep := range l.eps {
		if ep.host == host && ep.key == "/my-account" {
			return k
		}
	}
	return ""
}

// Too few readers is no measurement: the remembered farm back on a quiet day
// (fewer than formReadersMin reads today and yesterday) does not arm on the
// memory.
func TestFormAbuse_LiftMemNotOnFewReaders(t *testing.T) {
	l, _, lines := formTestLedger(t)
	host := "big.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formLiftMemAttack(t, l, lines, host, t0, 30*time.Hour, "186.88.88") // the memory: 185.77.77 / AS1077
	t2 := t0.Add(80 * time.Hour)                                        // two days on: the readers rolled away
	for n := 0; n < 5; n++ {
		formGet(l, fmt.Sprintf("90.%d.0.1", n), host, "/", t2.Add(time.Duration(n)*time.Second))
	}
	for i := 0; i < 20; i++ {
		formPost(l, fmt.Sprintf("185.77.77.%d", 10+i), host, "/my-account/", "https://"+host+"/my-account/", formRegOK, 302, t2.Add(time.Duration(10+i)*time.Minute))
	}
	n := len(*lines)
	l.tick(t2.Add(40 * time.Minute))
	if len(*lines) != n+1 {
		t.Fatalf("lines: %v", *lines)
	}
	ln := (*lines)[n]
	if formWhyHas(ln, "lift_mem") || strings.Contains(ln, "would_arm=1") || !formWhyHas(ln, "readers_unknown") {
		t.Fatalf("the memory armed on too few readers: %s", ln)
	}
}

// A vhost profile's read (readings) never writes the memory; the tick's
// logged line does.
func TestFormAbuse_LiftMemOnlyFromTheTick(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/my-account/", "https://"+host+"/my-account/", formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	for i := 0; i < 20; i++ {
		formPost(l, fmt.Sprintf("185.77.77.%d", 10+i), host, "/my-account/", "https://"+host+"/my-account/", formRegOK, 302, t0.Add(time.Duration(20+i)*time.Minute))
	}
	l.mu.Lock()
	ep := l.eps[formEPKeyForTest(l, host)]
	l.mu.Unlock()
	rs := l.readings(host, t0.Add(45*time.Minute))
	if len(rs) == 0 || !rs[0].WouldArm || ep.memUntil != 0 {
		t.Fatalf("readings: %+v, memory %q %q %d", rs, ep.memNet, ep.memASN, ep.memUntil)
	}
	l.tick(t0.Add(45 * time.Minute))
	if ep.memNet != "185.77.77.0/24" || ep.memASN != "1077" || ep.memUntil != t0.Add(45*time.Minute).Unix()+formLiftMemSec {
		t.Fatalf("the tick did not write the memory: %q %q %d", ep.memNet, ep.memASN, ep.memUntil)
	}
}
