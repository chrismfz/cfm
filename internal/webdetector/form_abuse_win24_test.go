package webdetector

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// formReadingOf is host's reading of key (fails the test when there is none).
func formReadingOf(t *testing.T, l *formLedger, host, key string, now time.Time) FormAbuseReading {
	t.Helper()
	for _, r := range l.readings(host, now) {
		if r.Path == key {
			return r
		}
	}
	t.Fatalf("no reading of %s %s", host, key)
	return FormAbuseReading{}
}

// The 2026-12-10 read: every deploy restarted the 24 h windows, and an
// endpoint read posts24h=0 for up to a day after it (b2bnodo 114 -> 10).
// Saved and loaded, the windows, the clients and the readers come back.
func TestFormAbuse_WindowsSurviveARestart(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	for i := 0; i < 20; i++ {
		ip := fmt.Sprintf("185.77.77.%d", 10+i%10)
		formPost(l, ip, host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0.Add(time.Duration(20+i)*time.Minute))
	}
	before := formReadingOf(t, l, host, "/my-account", t0.Add(45*time.Minute))
	path := filepath.Join(t.TempDir(), "fa.json")
	if err := l.saveTo(path, t0.Add(46*time.Minute)); err != nil {
		t.Fatal(err)
	}
	l2, _, lines2 := formTestLedger(t)
	if n, err := l2.loadFrom(path, t0.Add(2*time.Hour)); err != nil || n != 1 {
		t.Fatalf("load: %d %v", n, err)
	}
	after := formReadingOf(t, l2, host, "/my-account", t0.Add(2*time.Hour))
	if after.Posts24h != 21 || after.OK24h != 21 || after.Clients != before.Clients || after.Nets != before.Nets ||
		after.ASNs != before.ASNs || after.Readers != before.Readers || after.WouldMark != before.WouldMark {
		t.Fatalf("restored reading differs:\nbefore %+v\nafter  %+v", before, after)
	}
	if !after.WouldArm || after.LiftNet != before.LiftNet || after.LiftASN != before.LiftASN {
		t.Fatalf("lift / verdict not restored: %+v", after)
	}
	// the ledger reads it again at once: a line, not silence until tomorrow
	l2.tick(t0.Add(2 * time.Hour))
	if len(*lines2) != 1 || !strings.Contains((*lines2)[0], "posts24h=21") {
		t.Fatalf("no line after the restart: %v", *lines2)
	}
	// the client rows still name real addresses
	for _, m := range l2.eps["shop.example.gr\x00/my-account"].clients {
		if m.cm == nil || !strings.HasPrefix(m.cm.ip, "185.77.77.") && !strings.HasPrefix(m.cm.ip, "62.0.0.") {
			t.Fatalf("client meta not restored: %+v", m.cm)
		}
	}
}

// What has left the 24 h by the load's own clock is not restored: a node
// down for a day starts empty, as before.
func TestFormAbuse_WindowsExpireAtLoad(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	for i := 0; i < 12; i++ {
		formPost(l, fmt.Sprintf("185.77.77.%d", 10+i), host, "/my-account/", "", formRegOK, 302, t0.Add(time.Duration(20+i)*time.Minute))
	}
	path := filepath.Join(t.TempDir(), "fa.json")
	if err := l.saveTo(path, t0.Add(46*time.Minute)); err != nil {
		t.Fatal(err)
	}
	l2, _, _ := formTestLedger(t)
	late := t0.Add(49 * time.Hour)
	if n, err := l2.loadFrom(path, late); err != nil || n != 1 {
		t.Fatalf("load: %d %v", n, err)
	}
	r := formReadingOf(t, l2, host, "/my-account", late)
	if r.Posts24h != 0 || r.Clients != 0 || r.Nets != 0 || r.Readers != 0 {
		t.Fatalf("stale windows restored: %+v", r)
	}
}

// A hand-edited or damaged file: a class count past the POSTs, a member
// whose second count passes its first, readers whose networks sum past the
// total, an hour in the future. Each is dropped, never trusted.
func TestFormAbuse_WindowsLoadRefusesWhatNoLedgerWrote(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	h, day := now.Unix()/3600, now.Unix()/86400
	var c [fcN]uint32
	c[fcPosts], c[fcOK] = 5, 9 // ok > posts
	bad := fmt.Sprintf(`{"version":1,"endpoints":[{"host":"shop.example.gr","key":"/register","kind":"register","day":%d,"last_seen":%d,"days":[],`+
		`"win":{"hours":[{"h":%d,"c":%s,"d":[[0,0,0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0,0,0]]},{"h":%d,"c":%s,"d":[[0,0,0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0,0,0]]}],`+
		`"clients":[{"k":"185.77.77.10","n":[[%d,2,5]],"last":%d}]}}],`+
		`"readers":[{"host":"shop.example.gr","day":%d,"cur":{"62.0.0.0/24":50},"cur_tot":10}]}`,
		day, now.Unix(), h, formJSONArr(c), h+3, formJSONArr(c), h, now.Unix(), day)
	path := filepath.Join(t.TempDir(), "fa.json")
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	l, _, _ := formTestLedger(t)
	if n, err := l.loadFrom(path, now); err != nil || n != 1 {
		t.Fatalf("load: %d %v", n, err)
	}
	r := formReadingOf(t, l, "shop.example.gr", "/register", now)
	if r.Posts24h != 0 || r.Clients != 0 || r.Readers != 0 {
		t.Fatalf("malformed windows trusted: %+v", r)
	}
}

func formJSONArr(c [fcN]uint32) string {
	parts := make([]string, len(c))
	for i, v := range c {
		parts[i] = fmt.Sprint(v)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// The 2026-12-10 read: AS219329 created 21 accounts on mak-xyl.gr in 22
// registrations, every client fetching /my-account/ once or twice before
// posting, and read lift_asn 3.9: on a small shop the pool's own form-page
// GETs were a quarter of the "readers". A GET of a known endpoint's page is
// no longer a read of the site.
func TestFormAbuse_TheFormsOwnPageIsNotARead(t *testing.T) {
	l, _, lines := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0)
	// a small shop: 30 reads of its pages from 10 networks
	for n := 0; n < 10; n++ {
		for i := 0; i < 3; i++ {
			formGet(l, fmt.Sprintf("62.%d.%d.%d", n, n, 10+i), host, "/product/"+fmt.Sprint(i), t0.Add(time.Duration(n*3+i)*7*time.Second))
		}
	}
	// the pool: 20 clients of one ASN (AS1077), each fetching the form
	// (and nothing else), then registering
	for i := 0; i < 20; i++ {
		ip := fmt.Sprintf("185.77.77.%d", 10+i)
		at := t0.Add(time.Duration(10+i) * time.Minute)
		formGet(l, ip, host, "/my-account/", at)
		formPost(l, ip, host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, at.Add(5*time.Second))
	}
	if rd := l.readers[host]; rd == nil || rd.total() != 30 || rd.of("185.77.77.0/24") != 0 {
		t.Fatalf("the form page was counted as a read: %+v", rd)
	}
	l.tick(t0.Add(45 * time.Minute))
	if len(*lines) != 1 || !strings.Contains((*lines)[0], "would_arm=1") || !strings.Contains((*lines)[0], "lift_asn=AS1077:") {
		t.Fatalf("the pool was not lifted: %v", *lines)
	}
	// a learned endpoint on "/" never takes the home page's reads away
	formPost(l, "62.5.5.10", host, "/?foo=1", "https://shop.example.gr/", "b=1;ac=0;aj=0;j=0;f=", 200, t0.Add(50*time.Minute))
	formGet(l, "62.5.5.11", host, "/", t0.Add(51*time.Minute))
	if rd := l.readers[host]; rd.total() != 31 {
		t.Fatalf("the home page's read was dropped: %d", rd.total())
	}
	// the page leaves with its endpoint
	for ek, ep := range l.eps {
		l.dropLocked(ek, ep)
	}
	if len(l.formPages) != 0 {
		t.Fatalf("formPages kept after the drop: %v", l.formPages)
	}
}

// Only a path-only endpoint's key is its form's page. A query-routed one
// (/index.php?route=information/contact) is on the shop's front controller,
// every page of a shop without friendly URLs; a line that matches any path
// (/?na=s) would let one POST to /shop/?na=s take /shop's readers away.
func TestFormAbuse_QueryRoutedEndpointsHaveNoPage(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/index.php?route=information/contact", "", "b=1;ac=0;aj=0;j=0;f=email,enquiry", 200, t0)
	formPost(l, "62.0.0.11", host, "/shop/?na=s", "", "b=1;ac=0;aj=0;j=0;f=ne", 200, t0.Add(time.Second))
	if len(l.eps) != 2 {
		t.Fatalf("endpoints: %d", len(l.eps))
	}
	if len(l.formPages) != 0 {
		t.Fatalf("a query-routed endpoint took a page: %v", l.formPages)
	}
	for n := 0; n < 10; n++ {
		formGet(l, fmt.Sprintf("62.%d.%d.10", n, n), host, "/index.php?route=product/product&product_id=4"+fmt.Sprint(n), t0.Add(time.Duration(n)*time.Minute))
		formGet(l, fmt.Sprintf("62.%d.%d.11", n, n), host, "/shop/", t0.Add(time.Duration(n)*time.Minute+time.Second))
	}
	if rd := l.readers[host]; rd == nil || rd.total() != 20 {
		t.Fatalf("the front controller's or /shop's reads were dropped: %+v", rd)
	}
}

// A restored endpoint's page is out of the readers at once, and a restored
// query-routed one still has none.
func TestFormAbuse_RestoredEndpointKeepsItsPage(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0)
	formPost(l, "62.0.0.11", host, "/index.php?route=information/contact", "", "b=1;ac=0;aj=0;j=0;f=email,enquiry", 200, t0)
	path := filepath.Join(t.TempDir(), "fa.json")
	if err := l.saveTo(path, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	l2, _, _ := formTestLedger(t)
	if n, err := l2.loadFrom(path, t0.Add(time.Hour)); err != nil || n != 2 {
		t.Fatalf("load: %d %v", n, err)
	}
	if len(l2.formPages) != 1 || l2.formPages[host+"\x00/my-account"] != 1 {
		t.Fatalf("restored pages: %v", l2.formPages)
	}
	formGet(l2, "62.1.1.10", host, "/my-account/", t0.Add(time.Hour))
	formGet(l2, "62.1.1.11", host, "/index.php?route=common/home", t0.Add(time.Hour))
	if rd := l2.readers[host]; rd == nil || rd.total() != 1 {
		t.Fatalf("readers after the load: %+v", rd)
	}
}

// An hour ahead of the load's clock, with counts a ledger could write, is
// not restored: put in the ring it would count once the clock got there.
func TestFormAbuse_WindowsFutureHourDropped(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	h, day := now.Unix()/3600, now.Unix()/86400
	var c [fcN]uint32
	c[fcPosts], c[fcOK] = 30, 30
	body := fmt.Sprintf(`{"version":1,"endpoints":[{"host":"shop.example.gr","key":"/register","kind":"register","day":%d,"last_seen":%d,"days":[],`+
		`"win":{"hours":[{"h":%d,"c":%s,"d":[[0,0,0,0,0,0,0,0,0,0],[0,0,0,0,0,0,0,0,0,0]]}]}}]}`,
		day, now.Unix(), h+2, formJSONArr(c))
	path := filepath.Join(t.TempDir(), "fa.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	l, _, _ := formTestLedger(t)
	if n, err := l.loadFrom(path, now); err != nil || n != 1 {
		t.Fatalf("load: %d %v", n, err)
	}
	for _, at := range []time.Time{now, now.Add(2 * time.Hour), now.Add(3 * time.Hour)} {
		if r := formReadingOf(t, l, "shop.example.gr", "/register", at); r.Posts24h != 0 {
			t.Fatalf("a future hour was restored (%s): %+v", at, r)
		}
	}
}

// A key with no query whose POST matched a query line (WHMCS
// /index.php?rp=/password/reset: rp is no routing key, the key is
// /index.php) has no page, live or restored: /index.php is the whole client
// area.
func TestFormAbuse_QueryLineWithAPathKeyHasNoPage(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "billing.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/index.php?rp=/password/reset", "", "b=1;ac=0;aj=0;j=0;f=email", 200, t0)
	if _, ok := l.eps[host+"\x00/index.php"]; !ok || len(l.formPages) != 0 {
		t.Fatalf("eps %v pages %v", len(l.eps), l.formPages)
	}
	formGet(l, "62.1.1.10", host, "/index.php?rp=/clientarea", t0.Add(time.Minute))
	path := filepath.Join(t.TempDir(), "fa.json")
	if err := l.saveTo(path, t0.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	l2, _, _ := formTestLedger(t)
	if n, err := l2.loadFrom(path, t0.Add(time.Hour)); err != nil || n != 1 || len(l2.formPages) != 0 {
		t.Fatalf("load: %d %v pages %v", n, err, l2.formPages)
	}
	formGet(l2, "62.2.2.10", host, "/index.php?rp=/clientarea", t0.Add(time.Hour))
	if rd := l2.readers[host]; rd == nil || rd.total() != 2 {
		t.Fatalf("the client area's reads were dropped: %+v", rd)
	}
}
