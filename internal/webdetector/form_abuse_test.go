package webdetector

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// formTestLedger is a fresh ledger with a fixed ASN table (the /24's third
// octet is the ASN) and the rows and lines captured.
func formTestLedger(t *testing.T) (*formLedger, *[]HistoryEvent, *[]string) {
	t.Helper()
	l := newFormLedger()
	var rows []HistoryEvent
	var lines []string
	l.configure(func(ip string) uint {
		var a, b, c, d int
		if n, _ := fmt.Sscanf(ip, "%d.%d.%d.%d", &a, &b, &c, &d); n == 4 {
			return uint(1000 + c)
		}
		return 0
	}, func(ev HistoryEvent) { rows = append(rows, ev) })
	old := formAbuseLogf
	formAbuseLogf = func(f string, a ...interface{}) { lines = append(lines, fmt.Sprintf(f, a...)) }
	oldNow := formNow
	formNow = func() time.Time { return time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { formAbuseLogf, formNow = old, oldNow })
	return l, &rows, &lines
}

const formUA = "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36"

func formGet(l *formLedger, ip, host, uri string, at time.Time) {
	l.observe(LogRec{IP: ip, Host: host, Method: "get", URI: uri, Status: 200, UA: formUA,
		UpstreamName: "cfm_apache", Upstream: true}, host, at, nil)
}

func formPost(l *formLedger, ip, host, uri, ref, form string, status int, at time.Time) {
	l.observe(LogRec{IP: ip, Host: host, Method: "post", URI: uri, Status: status, UA: formUA, Ref: ref,
		UpstreamName: "cfm_apache", Upstream: true, Form: form}, host, at, nil)
}

const formRegOK = "b=1;ac=1;aj=0;j=0;f=email,register,woocommerce-register-nonce"

// formSeedReaders gives a host its own readers: 40 networks reading pages,
// spread over the 15 minutes from at (the document memory then covers a
// whole generation).
func formSeedReaders(l *formLedger, host string, at time.Time) {
	for n := 0; n < 40; n++ {
		for i := 0; i < 3; i++ {
			formGet(l, fmt.Sprintf("62.%d.%d.%d", n, n, 10+i), host, "/product/"+fmt.Sprint(i), at.Add(time.Duration(n*3+i)*7*time.Second))
		}
	}
}

func TestFormAbuse_IncidentReadsWouldArm(t *testing.T) {
	l, _, lines := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	// The first POST makes the host tracked; its readers come after.
	formPost(l, "62.0.0.10", host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	// The drip: 20 registrations from 10 addresses of one /24 (AS1077),
	// no page read first, each logged in (an account was created).
	for i := 0; i < 20; i++ {
		ip := fmt.Sprintf("185.77.77.%d", 10+i%10)
		formPost(l, ip, host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0.Add(time.Duration(20+i)*time.Minute))
	}
	arms := l.tick(t0.Add(45 * time.Minute))
	if len(*lines) != 1 {
		t.Fatalf("lines = %d, want 1: %v", len(*lines), *lines)
	}
	// the automatic form arm's input: the would_arm reading (form_autoarm.go)
	if len(arms) != 1 || !arms[0].WouldArm || arms[0].Host != host || arms[0].Path != "/my-account" {
		t.Fatalf("tick's arms: %+v", arms)
	}
	ln := (*lines)[0]
	for _, want := range []string{"signal=form_abuse", "verdict=would_arm", "host=shop.example.gr", "path=/my-account", "kind=register",
		"posts24h=21", "ok24h=21", "would_arm=1", "rule=relative", "lift_net=185.77.77.0/24:", "lift_asn=AS1077:", "seq=", "would_mark=10"} {
		if !strings.Contains(ln, want) {
			t.Errorf("line lacks %q: %s", want, ln)
		}
	}
	if !strings.Contains(ln, "why=lift_net,lift_asn,seq,base_young,x_base") {
		t.Errorf("why: %s", ln)
	}
	// throttled: a second tick within 10 minutes writes nothing
	if arms := l.tick(t0.Add(50 * time.Minute)); len(arms) != 0 {
		t.Fatalf("a throttled tick armed: %+v", arms)
	}
	if len(*lines) != 1 {
		t.Fatalf("throttle: %d lines", len(*lines))
	}
}

func TestFormAbuse_PeoplesFormReadsZero(t *testing.T) {
	l, _, lines := formTestLedger(t)
	host := "plumber.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/contact/", "", "b=1;ac=0;aj=1;j=0;f=message,your-email,your-name", 200, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	// 12 people, each from a network that reads the site, each reading the
	// contact page 40 s before sending.
	for i := 0; i < 12; i++ {
		ip := fmt.Sprintf("62.%d.%d.%d", i, i, 10)
		at := t0.Add(time.Duration(10+i) * time.Minute)
		formGet(l, ip, host, "/contact/", at)
		formPost(l, ip, host, "/contact/", "https://plumber.example.gr/contact/", "b=1;ac=0;aj=1;j=0;f=message,your-email,your-name", 200, at.Add(40*time.Second))
	}
	l.tick(t0.Add(30 * time.Minute))
	if len(*lines) != 1 {
		t.Fatalf("lines = %d: %v", len(*lines), *lines)
	}
	ln := (*lines)[0]
	if !strings.Contains(ln, "would_arm=0") || !strings.Contains(ln, "kind=contact") || !strings.Contains(ln, "fast_p50=60000") {
		t.Errorf("a people's form: %s", ln)
	}
	if strings.Contains(ln, "rule=relative") || formWhyHas(ln, "fast") {
		t.Errorf("no rule: %s", ln)
	}
}

func TestFormAbuse_Guards(t *testing.T) {
	for _, tc := range []struct {
		name, ua, form, guard string
	}{
		{"json", formUA, "b=1;ac=1;aj=1;j=1;f=", "!json"},
		{"non-browser", "okhttp/4.9", formRegOK, "!non_browser"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, _, lines := formTestLedger(t)
			host := "app.example.gr"
			t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
			formPost(l, "62.0.0.10", host, "/register", "", formRegOK, 302, t0)
			formSeedReaders(l, host, t0.Add(time.Minute))
			for i := 0; i < 20; i++ {
				l.observe(LogRec{IP: fmt.Sprintf("185.77.77.%d", 10+i%10), Host: host, Method: "post", URI: "/register",
					Status: 302, UA: tc.ua, UpstreamName: "cfm_apache", Upstream: true, Form: tc.form}, host, t0.Add(time.Duration(5+i)*time.Minute), nil)
			}
			l.tick(t0.Add(30 * time.Minute))
			if len(*lines) != 1 || !strings.Contains((*lines)[0], "would_arm=0") || !strings.Contains((*lines)[0], tc.guard) {
				t.Fatalf("guard %s: %v", tc.guard, *lines)
			}
		})
	}
}

func TestFormAbuse_KindsAndOutcomes(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	// a login on the account page: not this signal's
	formPost(l, "62.0.0.10", host, "/my-account/", "", "b=1;ac=1;aj=0;j=0;f=login,password,username,woocommerce-login-nonce", 302, t0)
	if len(l.eps) != 0 {
		t.Fatalf("a login POST was counted: %d endpoints", len(l.eps))
	}
	// the lost-password form: reset
	formPost(l, "62.0.0.10", host, "/my-account/lost-password/", "", "b=1;ac=0;aj=0;j=0;f=user_login,woocommerce-lost-password-nonce", 302, t0)
	// facts unknown (b=0) on the account page: not counted (asserted below)
	formPost(l, "62.0.0.11", host, "/en/my-account/", "", "b=0;ac=0;aj=0;j=0;f=", 200, t0)
	// a comment and the checkout: excluded
	formPost(l, "62.0.0.10", host, "/wp-comments-post.php", "", "", 302, t0)
	formPost(l, "62.0.0.10", host, "/?wc-ajax=checkout", "", "", 200, t0)
	// a challenged registration (stored for replay): an attempt, never a success
	l.observe(LogRec{IP: "62.0.0.12", Host: host, Method: "post", URI: "/wp-login.php?action=register", Status: 303, UA: formUA,
		UpstreamName: "cfm_challenge_resume", Form: "b=1;ac=0;aj=0;j=0;f=user_email,user_login"}, host, t0, nil)
	got := map[string]string{}
	for _, ep := range l.eps {
		got[ep.key] = ep.kind
	}
	// b=0 on the account page: unknown (it carries the login form too),
	// never a registration
	want := map[string]string{
		"/my-account/lost-password":     "reset",
		"/wp-login.php?action=register": "register",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("endpoints %v, want %v", got, want)
	}
	r := l.readings(host, t0)
	for _, x := range r {
		if x.Path == "/wp-login.php?action=register" && (x.Posts24h != 1 || x.OK24h != 0 || !strings.Contains(x.Status, "chal:1")) {
			t.Errorf("challenged POST: %+v", x)
		}
	}
}

func TestFormAbuse_LearnedCapsAndNeverArms(t *testing.T) {
	l, rows, lines := formTestLedger(t)
	host := "site.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	// one /24 may create formMaxLearnedPerNet learned endpoints
	for i := 0; i < 10; i++ {
		formPost(l, "185.1.1.1", host, fmt.Sprintf("/form-%d", i), "", "", 200, t0)
	}
	if l.learned[host] != formMaxLearnedPerNet {
		t.Fatalf("learned from one /24 = %d, want %d", l.learned[host], formMaxLearnedPerNet)
	}
	// not learned: an admin call, a login, a 403, an edge answer
	formPost(l, "62.1.1.1", host, "/wp-admin/admin-ajax.php?action=heartbeat", "", "", 200, t0)
	formPost(l, "62.1.1.1", host, "/my-login", "", "", 200, t0)
	formPost(l, "62.1.1.1", host, "/other", "", "", 403, t0)
	// not forms (the first fleet read): a plugin's own script, an API, a
	// client that is not a browser
	formPost(l, "62.1.1.1", host, "/wp-content/plugins/litespeed-cache/guest.vary.php", "", "", 200, t0)
	formPost(l, "62.1.1.1", host, "/wp-content/plugins/translatepress-multilingual/includes/trp-ajax.php", "", "", 200, t0)
	formPost(l, "62.1.1.1", host, "/api/servers/send-dns-server-type", "", "", 200, t0)
	formPost(l, "62.1.1.1", host, "/v2/api", "", "", 200, t0)
	l.observe(LogRec{IP: "62.1.1.1", Host: host, Method: "post", URI: "/licensing/v1/check", Status: 200, UA: "curl/8.5.0",
		UpstreamName: "cfm_apache", Upstream: true}, host, t0, nil)
	l.observe(LogRec{IP: "62.1.1.1", Host: host, Method: "post", URI: "/data.php", Status: 200, UA: "",
		UpstreamName: "cfm_apache", Upstream: true}, host, t0, nil)
	if l.learned[host] != formMaxLearnedPerNet {
		t.Fatalf("learned = %d", l.learned[host])
	}
	// once a browser has created a learned endpoint, a script's POSTs to it
	// count too (a farm posting with curl is what the signal must see)
	l.observe(LogRec{IP: "185.1.1.1", Host: host, Method: "post", URI: "/form-1", Status: 200, UA: "python-requests/2.31",
		UpstreamName: "cfm_apache", Upstream: true}, host, t0, nil)
	if ep := l.eps[host+"\x00/form-1"]; ep == nil || len(ep.clients) == 0 {
		t.Fatalf("form-1: %+v", ep)
	}
	for _, x := range l.readings(host, t0) {
		if x.Path == "/form-1" && x.Posts24h != 2 {
			t.Errorf("script POST to a learned endpoint not counted: %+v", x)
		}
	}
	// per host
	for i := 0; i < 40; i++ {
		formPost(l, fmt.Sprintf("62.%d.9.1", i), host, fmt.Sprintf("/x-%d", i), "", "", 200, t0)
	}
	if l.learned[host] != formMaxLearnedPerHost {
		t.Fatalf("learned per host = %d, want %d", l.learned[host], formMaxLearnedPerHost)
	}
	// a learned endpoint never arms
	formSeedReaders(l, host, t0.Add(time.Minute))
	for i := 0; i < 20; i++ {
		formPost(l, fmt.Sprintf("185.1.1.%d", 10+i%10), host, "/form-0", "", "", 200, t0.Add(time.Duration(5+i)*time.Minute))
	}
	l.tick(t0.Add(30 * time.Minute))
	// it writes no line; its readings stay in the vhost profile
	if len(*lines) != 0 {
		t.Errorf("a learned endpoint wrote a line: %v", *lines)
	}
	found := false
	for _, r := range l.readings(host, t0.Add(30*time.Minute)) {
		if r.Path == "/form-0" {
			found = true
			if r.WouldArm || r.Kind != "learned" || r.Posts24h < 20 || !strings.Contains(r.Why, "!learned") {
				t.Errorf("learned: %+v", r)
			}
		}
	}
	if !found {
		t.Fatal("no reading for the learned endpoint")
	}
	// its daily row is kept (the fleet's way to find a form the table lacks)
	l.tick(time.Date(2026, 12, 10, 0, 5, 0, 0, time.UTC))
	found = false
	for _, ev := range *rows {
		if ev.Reason == "learned" && ev.Payload["path"] == "/form-0" {
			found = true
		}
		if ev.Type == "form_abuse_client" {
			t.Errorf("a learned endpoint wrote a client row: %+v", ev)
		}
	}
	if !found {
		t.Fatalf("no daily row for the learned endpoint: %+v", *rows)
	}
}

func TestFormAbuse_DayCloseBaselineAndPersist(t *testing.T) {
	l, rows, _ := formTestLedger(t)
	host := "shop.example.gr"
	day0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	// eight quiet days of 3 people's registrations, then the drip; the node
	// sees requests all day (coverage, formDay.Partial)
	alive := func(from, to time.Time) {
		for x := from; x.Before(to); x = x.Add(30 * time.Minute) {
			formGet(l, "62.200.0.1", "other.example", "/", x)
		}
	}
	for d := 0; d < 8; d++ {
		at := day0.Add(time.Duration(d) * 24 * time.Hour)
		// day 0's coverage starts at 06:00: partial
		from := at.Add(-12 * time.Hour)
		if d == 0 {
			from = at.Add(-6 * time.Hour)
		}
		alive(from, at.Add(12*time.Hour+time.Minute))
		for i := 0; i < 3; i++ {
			formPost(l, fmt.Sprintf("62.%d.1.1", i), host, "/register", "", formRegOK, 302, at.Add(time.Duration(i)*time.Minute))
		}
		l.tick(at.Add(12*time.Hour + time.Minute)) // the next day: closes this one
	}
	var ep *formEP
	for _, x := range l.eps {
		ep = x
	}
	if ep == nil || len(ep.days) != 8 {
		t.Fatalf("days: %+v", ep)
	}
	// the first day began before the first request this process saw: partial
	if !ep.days[0].Partial || ep.days[1].Partial {
		t.Fatalf("partial days: %+v", ep.days[:2])
	}
	if b, n := formBaseline(ep.days); b != 3 || n != 7 {
		t.Fatalf("baseline %d over %d days, want 3 over 7", b, n)
	}
	if len(*rows) != 0 {
		t.Fatalf("a quiet day wrote a row: %v", *rows)
	}
	// a day above the floor closes with a row
	at := day0.Add(8 * 24 * time.Hour)
	alive(at.Add(-12*time.Hour), at.Add(12*time.Hour+time.Minute))
	for i := 0; i < 12; i++ {
		formPost(l, fmt.Sprintf("62.%d.2.1", i), host, "/register", "", formRegOK, 302, at.Add(time.Duration(i)*time.Minute))
	}
	l.tick(at.Add(12*time.Hour + time.Minute))
	if len(*rows) != 1 || (*rows)[0].Type != "form_abuse" || (*rows)[0].Payload["posts"] != 12 || (*rows)[0].Payload["day"] != "2026-12-09" {
		t.Fatalf("row: %+v", *rows)
	}
	for _, k := range []string{"top_net", "top_asn", "lift_net", "lift_asn", "why", "thresholds", "path", "kind", "would_arm"} {
		if _, ok := (*rows)[0].Payload[k]; !ok {
			t.Errorf("row lacks %s", k)
		}
	}

	// a learned endpoint a browser created survives a save and a load
	formPost(l, "62.50.1.1", host, "/send-form", "", "", 200, at.Add(12*time.Hour+2*time.Minute))
	path := filepath.Join(t.TempDir(), "form_abuse.json")
	if err := l.saveTo(path, at.Add(13*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("saved file: %v %v", fi, err)
	}
	l2 := newFormLedger()
	n, err := l2.loadFrom(path, at.Add(13*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("load: %d %v", n, err)
	}
	if x := l2.eps[host+"\x00/send-form"]; x == nil || !x.learned {
		t.Fatalf("learned after a round trip: %+v", x)
	}
	for _, x := range l2.eps {
		if x.learned {
			continue
		}
		if len(x.days) != 9 || x.kind != "register" || !l2.isTracked(host) {
			t.Fatalf("restored: %+v", x)
		}
	}
	// an idle endpoint is not restored
	l3 := newFormLedger()
	if n, _ := l3.loadFrom(path, at.Add(20*24*time.Hour)); n != 0 {
		t.Fatalf("an idle endpoint was restored")
	}
	// a garbled file is refused, not half-loaded
	_ = os.WriteFile(path, []byte(`{"version":9}`), 0o600)
	if _, err := newFormLedger().loadFrom(path, at); err == nil {
		t.Fatal("a wrong version loaded")
	}
}

// Days missed (the daemon down, no tick): the close is stale, partial and
// writes no row; the next whole day counts again.
func TestFormAbuse_MissedDays(t *testing.T) {
	l, rows, _ := formTestLedger(t)
	host := "shop.example.gr"
	d0 := time.Date(2026, 12, 1, 0, 10, 0, 0, time.UTC)
	for i := 0; i < 12; i++ {
		formPost(l, fmt.Sprintf("62.%d.1.1", i), host, "/register", "", formRegOK, 302, d0.Add(time.Duration(i)*time.Minute))
	}
	l.tick(d0.Add(3*24*time.Hour + time.Hour)) // three days later
	var ep *formEP
	for _, x := range l.eps {
		ep = x
	}
	if len(ep.days) != 1 || !ep.days[0].Partial || len(*rows) != 0 {
		t.Fatalf("a stale close: %+v rows=%d", ep.days, len(*rows))
	}
	if ep.day != d0.Unix()/86400+3 {
		t.Fatalf("day not advanced: %d", ep.day)
	}
	if _, n := formBaseline(ep.days); n != 0 {
		t.Fatal("a partial day entered the baseline")
	}
}

func TestFormAbuse_DocMemoryCaps(t *testing.T) {
	var m formDocMem
	at := int64(1_000_000_000)
	for i := 0; i < formDocMaxPerNet+50; i++ {
		m.note(fmt.Sprintf("10.0.0.%d", i), "10.0.0.0/24", 1, 2, at)
	}
	if len(m.cur) != formDocMaxPerNet || m.dropped != 50 {
		t.Fatalf("per-net cap: %d kept, %d dropped", len(m.cur), m.dropped)
	}
	m.note("10.0.0.1", "10.0.0.0/24", 1, 3, at+1000)
	if s, found, _ := m.get("10.0.0.1", "10.0.0.0/24", at+2000); !found || s.docs != 2 || s.path != 3 {
		t.Fatalf("a second document: %+v %v", s, found)
	}
	// a capped network's absence is unknown; so is any absence before the
	// memory covers formDocMaxAge
	if _, found, known := m.get("10.0.0.0/x", "10.0.0.0/24", at+2000); found || known {
		t.Fatal("a capped network's absence read as known")
	}
	if _, _, known := m.get("10.9.9.9", "10.9.9.0/24", at+2000); known {
		t.Fatal("an absence read as known before the memory covered 10 minutes")
	}
	// a generation later the slot is in prev; past formDocMaxAge it is gone
	m.note("x", "x/24", 1, 2, at+formDocGen.Milliseconds())
	if _, found, _ := m.get("10.0.0.1", "10.0.0.0/24", at+formDocGen.Milliseconds()); !found {
		t.Fatal("prev generation not read")
	}
	m.note("y", "y/24", 1, 2, at+2*formDocGen.Milliseconds())
	if _, found, _ := m.get("10.0.0.1", "10.0.0.0/24", at+formDocMaxAge.Milliseconds()+5000); found {
		t.Fatal("an expired slot was read")
	}
	if _, found, known := m.get("10.9.9.9", "10.9.9.0/24", at+2*formDocGen.Milliseconds()+1000); found || !known {
		t.Fatal("a covered absence read as unknown")
	}
}

func TestFormAbuse_OffAndUntracked(t *testing.T) {
	l, _, _ := formTestLedger(t)
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	ConfigureFormAbuseShadow(false)
	t.Cleanup(func() { ConfigureFormAbuseShadow(true) })
	formPost(l, "62.0.0.10", "a.example", "/register", "", formRegOK, 302, t0)
	if len(l.readings("a.example", t0)) != 0 {
		t.Fatal("readings with the switch off")
	}
	ConfigureFormAbuseShadow(true)
	if len(l.eps) != 0 {
		t.Fatal("counted with the switch off")
	}
	// a GET on an untracked host costs no reader entry
	formGet(l, "62.0.0.10", "b.example", "/", t0)
	if len(l.readers) != 0 {
		t.Fatal("an untracked host's GET was counted")
	}
	// a bypass client is not counted
	l.observe(LogRec{IP: "62.0.0.10", Host: "a.example", Method: "post", URI: "/register", Status: 302, UA: formUA,
		UpstreamName: "cfm_apache", Upstream: true, Bypass: true}, "a.example", t0, nil)
	if len(l.eps) != 0 {
		t.Fatal("a bypass client was counted")
	}
}

func TestFormAbuse_RefPath(t *testing.T) {
	for _, tc := range []struct{ ref, host, want string }{
		{"https://shop.example.gr/my-account/?x=1", "shop.example.gr", "/my-account"},
		{"https://shop.example.gr", "shop.example.gr", "/"},
		{"http://shop.example.gr:8080/%ce%b5%ce%b3%ce%b3%cf%81%ce%b1%cf%86%ce%ae/", "shop.example.gr", "/εγγραφή"},
		{"https://other.example/my-account/", "shop.example.gr", ""},
		{"android-app://x", "shop.example.gr", ""},
	} {
		got, ok := formRefPath(tc.ref, tc.host)
		if (tc.want == "") == ok || got != tc.want {
			t.Errorf("formRefPath(%q) = %q %v, want %q", tc.ref, got, ok, tc.want)
		}
	}
}

func TestFormAbuse_ScopedRedaction(t *testing.T) {
	row := formHistoryRow(FormAbuseReading{Host: "shop.example.com", Path: "/register", Kind: "register", TopNet: "185.77.77.0/24",
		TopASN: "AS1", LiftNet: "185.77.77.0/24:40.0:90", LiftASN: "AS1:30.0:90", Why: "lift_net"}, 20000, true, time.Unix(20001*86400, 0))
	rows := []HistoryEvent{row}
	redactScopedHistoryRows(httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(scopedCtx("shop.example.com")), rows)
	for _, k := range []string{"top_net", "top_asn", "lift_net", "lift_asn", "why", "thresholds"} {
		if _, ok := rows[0].Payload[k]; ok {
			t.Errorf("scoped row keeps %s", k)
		}
	}
	for _, k := range []string{"path", "kind", "posts", "ok", "would_arm", "base", "clients"} {
		if _, ok := rows[0].Payload[k]; !ok {
			t.Errorf("scoped row lost %s", k)
		}
	}
}

// BenchmarkFormAbuse_ObserveGet is the per-request cost on a tracked host
// (the common case is an untracked host: one map lookup).
func BenchmarkFormAbuse_ObserveGet(b *testing.B) {
	l := newFormLedger()
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/register", "", formRegOK, 302, t0)
	recs := make([]LogRec, 1024)
	for i := range recs {
		recs[i] = LogRec{IP: fmt.Sprintf("62.%d.%d.%d", i%50, i%7, i%250), Host: host, Method: "get",
			URI: fmt.Sprintf("/product/%d?utm=x", i), Status: 200, UA: formUA}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.observe(recs[i%len(recs)], host, t0, nil)
	}
}

func BenchmarkFormAbuse_ObserveGetUntracked(b *testing.B) {
	l := newFormLedger()
	rec := LogRec{IP: "62.1.2.3", Host: "x.example", Method: "get", URI: "/p", Status: 200, UA: formUA}
	t0 := time.Now()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		l.observe(rec, "x.example", t0, nil)
	}
}

func BenchmarkFormAbuse_ObservePost(b *testing.B) {
	l := newFormLedger()
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		formPost(l, fmt.Sprintf("62.%d.1.1", i%200), host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0)
	}
}

// A real ingest line, parsed and ingested: the parsers lowercase the method,
// and the signal must see it (it once compared against "POST").
func TestFormAbuse_ParsedLineReachesTheLedger(t *testing.T) {
	old := formAbuse
	formAbuse = newFormLedger()
	t.Cleanup(func() { formAbuse = old })
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	line := "1765280000.0\t203.0.113.9\tshop.example.gr\tPOST\t/wp-login.php?action=register\tHTTP/2.0\t302\t0\t0.1\t0.1\t-\tMozilla/5.0 (X11; Linux x86_64) Chrome/131.0\tcfm_apache\t0\tWP_LOGIN;li=0;a=register;l=;c=\tb=1;ac=0;aj=0;j=0;f=user_email,user_login"
	rec, ok := parseSocketTSV(line)
	if !ok {
		t.Fatal("line not parsed")
	}
	e.ingest(rec, line)
	if len(formAbuse.eps) != 1 || !formAbuse.isTracked("shop.example.gr") {
		t.Fatalf("the parsed POST did not reach the ledger: %d endpoints", len(formAbuse.eps))
	}
	get := strings.Replace(strings.Replace(line, "\tPOST\t/wp-login.php?action=register", "\tGET\t/shop/", 1), "\t302\t", "\t200\t", 1)
	rec, _ = parseSocketTSV(get)
	e.ingest(rec, get)
	if rd := formAbuse.readers["shop.example.gr"]; rd == nil || rd.total() != 1 {
		t.Fatal("the parsed GET was not counted as a reader")
	}
}

// Past the per-vhost network cap, a network read as 0 is unknown: its lift
// is "?" and it never arms.
func TestFormAbuse_ReaderOverflowIsUnknown(t *testing.T) {
	l, _, lines := formTestLedger(t)
	host := "big.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/contact/", "", "b=1;ac=0;aj=1;j=0;f=message", 200, t0)
	for n := 0; n < formReaderNetsPerHost+40; n++ {
		formGet(l, fmt.Sprintf("70.%d.%d.1", 1+n/256, n%256), host, "/", t0.Add(time.Duration(n)*time.Second))
	}
	// a network that never read the site, on a vhost whose readers overflowed the cap: unknown
	for i := 0; i < 15; i++ {
		ip := fmt.Sprintf("71.9.9.%d", 10+i%5)
		formPost(l, ip, host, "/contact/", "", "b=1;ac=0;aj=1;j=0;f=message", 200, t0.Add(time.Duration(10+i)*time.Minute))
	}
	l.tick(t0.Add(30 * time.Minute))
	if len(*lines) != 1 {
		t.Fatalf("lines: %v", *lines)
	}
	ln := (*lines)[0]
	if !strings.Contains(ln, "lift_net=71.9.9.0/24:?:") || formWhyHas(ln, "lift_net") {
		t.Fatalf("an uncounted network read as lifted: %s", ln)
	}
}

// The day closes from its own counters: POSTs in its first hour count.
func TestFormAbuse_DayCloseKeepsHourZero(t *testing.T) {
	l, rows, _ := formTestLedger(t)
	host := "shop.example.gr"
	d := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 20; i++ {
		formPost(l, fmt.Sprintf("62.%d.1.1", i), host, "/register", "", formRegOK, 302, d.Add(time.Duration(30+i)*time.Second))
	}
	for x := d.Add(time.Hour); x.Before(d.Add(24*time.Hour + time.Minute)); x = x.Add(30 * time.Minute) {
		formGet(l, "62.200.0.1", "other.example", "/", x)
	}
	formPost(l, "62.99.1.1", host, "/register", "", formRegOK, 302, d.Add(24*time.Hour+10*time.Second)) // the new day's first
	l.tick(d.Add(24*time.Hour + time.Minute))
	var ep *formEP
	for _, x := range l.eps {
		ep = x
	}
	if len(ep.days) != 1 || ep.days[0].Posts != 20 || ep.days[0].OK != 20 || ep.days[0].Partial {
		t.Fatalf("the closed day: %+v", ep.days)
	}
	if len(*rows) != 1 || (*rows)[0].Payload["posts"] != 20 {
		t.Fatalf("row: %+v", *rows)
	}
}

// A restart: the baseline is restored, the day the daemon came back on is
// partial (its windows started mid-day), never a baseline day.
func TestFormAbuse_RestartDayIsPartial(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	d := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	formPost(l, "62.1.1.1", host, "/register", "", formRegOK, 302, d)
	path := filepath.Join(t.TempDir(), "fa.json")
	if err := l.saveTo(path, d); err != nil {
		t.Fatal(err)
	}
	l2, _, _ := formTestLedger(t)
	if n, err := l2.loadFrom(path, d.Add(5*time.Hour)); err != nil || n != 1 {
		t.Fatalf("load: %d %v", n, err)
	}
	formPost(l2, "62.1.1.2", host, "/register", "", formRegOK, 302, d.Add(5*time.Hour))
	for x := d.Add(5 * time.Hour); x.Before(d.Add(15*time.Hour + 2*time.Minute)); x = x.Add(30 * time.Minute) {
		formGet(l2, "62.200.0.1", "other.example", "/", x)
	}
	l2.tick(d.Add(15*time.Hour + time.Minute))
	for _, ep := range l2.eps {
		if len(ep.days) != 1 || !ep.days[0].Partial {
			t.Fatalf("the restart day: %+v", ep.days)
		}
	}
}

// Cheap POSTs to paths nobody serves take no slot; one network creates at
// most formMaxCreatePerNet endpoints on a vhost.
func TestFormAbuse_NoSlotSquatting(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 40; i++ {
		formPost(l, "185.5.5.5", host, fmt.Sprintf("/x%d/register", i), "", "", 404, t0)
	}
	if len(l.eps) != 0 {
		t.Fatalf("404s took %d slots", len(l.eps))
	}
	for i := 0; i < 40; i++ {
		formPost(l, "185.5.5.5", host, fmt.Sprintf("/x%d/register", i), "", "", 200, t0)
	}
	if len(l.eps) != formMaxCreatePerNet {
		t.Fatalf("one network created %d endpoints", len(l.eps))
	}
	// a routing value does not split a path-only form
	for i := 0; i < 10; i++ {
		formPost(l, "62.5.5.5", host, fmt.Sprintf("/register?action=x%d", i), "", formRegOK, 302, t0)
	}
	n := 0
	for _, ep := range l.eps {
		if ep.key == "/register" {
			n++
		}
	}
	if n != 1 || len(l.eps) != formMaxCreatePerNet+1 {
		t.Fatalf("/register?action=x*: %d keys, %d endpoints", n, len(l.eps))
	}
	// at the host cap an idle endpoint under the floor makes room
	l2, _, _ := formTestLedger(t)
	for i := 0; i < formMaxEndpointsPerHost; i++ {
		formPost(l2, fmt.Sprintf("62.%d.1.1", i), host, fmt.Sprintf("/a%d/register", i), "", "", 200, t0)
	}
	formPost(l2, "62.250.1.1", host, "/wp-login.php?action=register", "", "", 302, t0.Add(2*time.Hour))
	if l2.eps[host+"\x00/wp-login.php?action=register"] == nil || l2.perHost[host] != formMaxEndpointsPerHost {
		t.Fatalf("no room made at the cap: %d", l2.perHost[host])
	}
}

func TestFormAbuse_LineCannotAddFields(t *testing.T) {
	r := FormAbuseReading{Host: "shop.example.gr", Path: "/x\vhost=victim.example signal=bogus/register\u0085y", Kind: "register", Status: "2xx:0"}
	ln := formLine(r)
	f := strings.Fields(ln[strings.Index(ln, "]")+1:])
	hosts := 0
	for _, x := range f {
		if strings.HasPrefix(x, "host=") {
			hosts++
		}
		if strings.HasPrefix(x, "signal=") && x != "signal=form_abuse" {
			t.Fatalf("an injected field: %s", ln)
		}
	}
	if hosts != 1 {
		t.Fatalf("host fields: %d in %s", hosts, ln)
	}
}

// A late record (a log line read after the midnight tick rolled) counts
// into yesterday, never wipes the readers.
func TestFormAbuse_LateReadKeepsTheReaders(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	mid := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/register", "", formRegOK, 302, mid.Add(-time.Hour))
	formSeedReaders(l, host, mid.Add(-50*time.Minute))
	before := l.readers[host].total()
	l.tick(mid.Add(5 * time.Second))
	formGet(l, "62.90.0.1", host, "/late", mid.Add(-10*time.Second))
	formGet(l, "62.91.0.1", host, "/now", mid.Add(10*time.Second))
	r := l.readers[host]
	if r.total() != before+2 || r.of("62.90.0.0/24") != 1 || r.prevTot != uint32(before+1) {
		t.Fatalf("readers after a late GET: total %d (was %d), prev %d", r.total(), before, r.prevTot)
	}
	// a record from days before is dropped, not counted into today: one
	// two days back reaches the readers' own check, three the backlog's
	formGet(l, "62.93.0.1", host, "/old", mid.Add(-47*time.Hour))
	formGet(l, "62.92.0.1", host, "/old", mid.Add(-3*24*time.Hour))
	if r.total() != before+2 {
		t.Fatalf("an old GET was counted: %d", r.total())
	}
}

// A zero time handed to the ledger (the engine counts a line with no time
// at the time it is read) or one ahead of the clock changes nothing;
// a late one never moves an endpoint's last-seen back.
func TestFormAbuse_BadTimesChangeNothing(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/register", "", formRegOK, 302, t0)
	started := l.started.Load()
	formPost(l, "62.0.0.11", host, "/register", "", formRegOK, 302, time.Unix(0, 0))
	formPost(l, "62.0.0.12", host, "/register", "", formRegOK, 302, formNow().Add(48*time.Hour))
	formPost(l, "62.0.0.13", host, "/register", "", formRegOK, 302, t0.Add(-30*time.Minute))
	var ep *formEP
	for _, e := range l.eps {
		ep = e
	}
	if ep == nil || ep.lastSeen != t0.Unix() || l.lastAt.Load() != t0.Unix() || l.started.Load() != started {
		t.Fatalf("bad times moved the ledger: %+v lastAt=%d", ep, l.lastAt.Load())
	}
	if p := ep.hr.posts(t0.Unix() / 3600); p != 2 {
		t.Fatalf("posts = %d, want 2 (the on-time and the late one)", p)
	}
	l.tick(t0.Add(time.Minute))
	if len(l.eps) != 1 {
		t.Fatal("the endpoint was dropped as idle")
	}
}

// A vhost at its endpoint cap with nothing to evict is scanned at most once
// a minute; an endpoint that goes frees its creator's count.
func TestFormAbuse_FullHostAndCreatorCount(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	const contact = "b=1;ac=0;aj=0;j=0;f=email,message"
	for i := 0; i < formMaxEndpointsPerHost; i++ {
		ip := fmt.Sprintf("62.%d.0.1", i) // a network each: under the per-net cap
		n := formFloor24h
		if i == 0 {
			n = 1 // the one that can make room, once idle
		}
		for j := 0; j < n; j++ {
			formPost(l, ip, host, fmt.Sprintf("/contact-%d", i), "", contact, 200, t0)
		}
	}
	if l.perHost[host] != formMaxEndpointsPerHost {
		t.Fatalf("endpoints = %d", l.perHost[host])
	}
	// nothing to evict (the small one was posted to within the hour): full
	t1 := t0.Add(30 * time.Minute)
	formPost(l, "70.0.0.1", host, "/contact-x", "", contact, 200, t1)
	if until := l.fullUntil[host]; until != t1.Unix()+60 || l.eps[host+"\x00/contact-x"] != nil {
		t.Fatalf("fullUntil = %d, new endpoint %v", until, l.eps[host+"\x00/contact-x"] != nil)
	}
	// within the minute: no new scan (fullUntil stays)
	formPost(l, "70.0.0.2", host, "/contact-y", "", contact, 200, t1.Add(30*time.Second))
	if until := l.fullUntil[host]; until != t1.Unix()+60 {
		t.Fatalf("rescanned within the minute: fullUntil = %d", until)
	}
	// later, the small endpoint idle and under the floor makes room; its
	// creator's count is freed and the new one is counted to its own
	k0 := host + "\x00" + "62.0.0.0/24"
	if l.learnNet[k0] != 1 {
		t.Fatalf("learnNet %s = %d", k0, l.learnNet[k0])
	}
	formPost(l, "70.0.0.1", host, "/contact-x", "", contact, 200, t0.Add(2*time.Hour))
	if l.eps[host+"\x00/contact-x"] == nil || l.eps[host+"\x00/contact-0"] != nil || l.perHost[host] != formMaxEndpointsPerHost {
		t.Fatalf("eviction: endpoints %d", l.perHost[host])
	}
	if _, ok := l.learnNet[k0]; ok || l.learnNet[host+"\x00"+"70.0.0.0/24"] != 1 {
		t.Fatalf("creator counts: %v", l.learnNet)
	}
	if _, ok := l.fullUntil[host]; ok {
		t.Fatal("fullUntil kept after a successful eviction")
	}
}

// A clock that ran days ahead, then stepped back, does not blind the ledger.
func TestFormAbuse_ClockStepBack(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	ahead := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	real := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	formNow = func() time.Time { return ahead }
	formPost(l, "62.0.0.10", host, "/register", "", formRegOK, 302, ahead)
	formGet(l, "62.1.0.1", host, "/", ahead)
	formNow = func() time.Time { return real }
	l.tick(real)
	formPost(l, "62.0.0.11", host, "/register", "", formRegOK, 302, real)
	formGet(l, "62.2.0.1", host, "/", real)
	var ep *formEP
	for _, e := range l.eps {
		ep = e
	}
	if ep == nil || ep.hr.posts(real.Unix()/3600) != 1 || ep.lastSeen != real.Unix() || l.lastAt.Load() != real.Unix() {
		t.Fatalf("after the step back: %+v lastAt=%d", ep, l.lastAt.Load())
	}
	if r := l.readers[host]; r == nil || r.of("62.2.0.0/24") != 1 {
		t.Fatalf("readers after the step back: %+v", r)
	}
}

// The daily row's verdict, rule and terms are one reading's (the day's
// first would_arm), and the day counts and the armed rule survive a restart.
func TestFormAbuse_RowRuleAndDayCountsPersist(t *testing.T) {
	l, rows, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	formPost(l, "62.0.0.10", host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	for i := 0; i < 20; i++ {
		ip := fmt.Sprintf("185.77.77.%d", 10+i%10)
		formPost(l, ip, host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0.Add(time.Duration(20+i)*time.Minute))
	}
	l.tick(t0.Add(45 * time.Minute))
	path := filepath.Join(t.TempDir(), "fa.json")
	if err := l.saveTo(path, t0.Add(46*time.Minute)); err != nil {
		t.Fatal(err)
	}
	l2, rows2, _ := formTestLedger(t)
	if n, err := l2.loadFrom(path, t0.Add(50*time.Minute)); err != nil || n != 1 {
		t.Fatalf("load: %d %v", n, err)
	}
	var ep *formEP
	for _, e := range l2.eps {
		ep = e
	}
	if !ep.armToday || ep.armRule != "relative" || !strings.Contains(ep.armWhy, "lift_net") {
		t.Fatalf("armed rule not restored: %+v", ep)
	}
	if p, ok, _ := ep.dc.of(t0.Unix() / 86400); p != 21 || ok != 21 {
		t.Fatalf("day counts not restored: %d %d", p, ok)
	}
	l2.tick(t0.Add(14*time.Hour + 10*time.Minute))
	// the day row, then (the clients restored with the windows) the
	// form_abuse_client rows of the ten addresses that registered twice
	if len(*rows) != 0 || len(*rows2) != 11 {
		t.Fatalf("rows %d / %d", len(*rows), len(*rows2))
	}
	for _, r := range (*rows2)[1:] {
		if r.Type != "form_abuse_client" {
			t.Fatalf("client row: %+v", r)
		}
	}
	pl := (*rows2)[0].Payload
	if pl["would_arm"] != 1 || pl["rule"] != "relative" || pl["posts"] != 21 || !strings.Contains(fmt.Sprint(pl["why"]), "lift_net") {
		t.Fatalf("row: %v", pl)
	}
	// a hand-edited rule never reaches a row
	if formSnapWord("relative x") != "" || formSnapWord("lift_net,!json") != "lift_net,!json" {
		t.Fatal("formSnapWord")
	}
}

// A hand-edited file: days out of order, a duplicate and a huge count are
// put right or dropped on load.
func TestFormAbuse_LoadOrdersAndCapsDays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fa.json")
	body := `{"version":1,"endpoints":[{"host":"shop.example.gr","key":"/register","kind":"register","day":20796,"last_seen":1796778000,` +
		`"days":[{"day":20795,"posts":5,"ok":1,"clean":5},{"day":20793,"posts":3,"ok":0,"clean":3},{"day":20795,"posts":7,"ok":2,"clean":7},` +
		`{"day":20794,"posts":2000000000,"ok":0,"clean":2000000000}]},` +
		// learned by an older build: a plugin's script is dropped, a form kept
		`{"host":"shop.example.gr","key":"/wp-content/plugins/litespeed-cache/guest.vary.php","kind":"learned","learned":true,"day":20796,"last_seen":1796778000},` +
		`{"host":"shop.example.gr","key":"/v2/api?x=1","kind":"learned","learned":true,"day":20796,"last_seen":1796778000},` +
		`{"host":"shop.example.gr","key":"/send-form","kind":"learned","learned":true,"browser":true,"day":20796,"last_seen":1796778000},` +
		// learned by an older build from a client that is not a browser: dropped
		`{"host":"shop.example.gr","key":"/licensing/v1/check","kind":"learned","learned":true,"day":20796,"last_seen":1796778000}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	l, _, _ := formTestLedger(t)
	if n, err := l.loadFrom(path, time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)); err != nil || n != 2 {
		t.Fatalf("load: %d %v", n, err)
	}
	if l.eps["shop.example.gr\x00/send-form"] == nil || l.learned["shop.example.gr"] != 1 {
		t.Fatalf("learned after load: %d", l.learned["shop.example.gr"])
	}
	for _, ep := range l.eps {
		if ep.learned {
			continue
		}
		if len(ep.days) != 2 || ep.days[0].Day != 20793 || ep.days[1].Day != 20795 || ep.days[1].Posts != 7 {
			t.Fatalf("days: %+v", ep.days)
		}
	}
}

// A late POST from yesterday, read after today's first one but before the
// midnight tick, still counts in yesterday's closed day; a late document
// GET never moves a client's slot back.
func TestFormAbuse_LateRecordsBeforeTheClose(t *testing.T) {
	l, rows, _ := formTestLedger(t)
	host := "shop.example.gr"
	mid := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	for i := 0; i < formFloor24h; i++ {
		formPost(l, fmt.Sprintf("62.0.0.%d", 10+i), host, "/register", "", formRegOK, 302, mid.Add(-time.Hour))
	}
	formPost(l, "62.0.1.1", host, "/register", "", formRegOK, 302, mid.Add(5*time.Second))
	formPost(l, "62.0.1.2", host, "/register", "", formRegOK, 302, mid.Add(-5*time.Second)) // late, same /24
	l.tick(mid.Add(time.Minute))
	var ep *formEP
	for _, e := range l.eps {
		ep = e
	}
	if len(ep.days) != 1 || ep.days[0].Posts != formFloor24h+1 || ep.days[0].OK != formFloor24h+1 {
		t.Fatalf("closed day: %+v", ep.days)
	}
	if len(*rows) != 1 || (*rows)[0].Payload["posts"] != formFloor24h+1 {
		t.Fatalf("row: %v", *rows)
	}
	if m := ep.nets["62.0.1.0/24"]; m == nil || m.d.cur[0] != 1 || m.d.prev[0] != 1 {
		t.Fatalf("the late network's day count: %+v", m)
	}
	// the document memory: a newer read is kept against a late one
	at := mid.Add(10 * time.Minute)
	formGet(l, "62.5.0.1", host, "/new", at)
	formGet(l, "62.5.0.1", host, "/old", at.Add(-30*time.Second))
	slot, found, _ := l.docs.get("62.5.0.1", "62.5.0.0/24", at.UnixMilli())
	if !found || slot.at != at.UnixMilli() || slot.path != l.hash("/new") {
		t.Fatalf("slot moved back: %+v %v", slot, found)
	}
}

// formRegRefused is a registration the site refused (no account logged in).
const formRegRefused = "b=1;ac=0;aj=0;j=0;f=email,register,woocommerce-register-nonce"

func TestFormAbuse_ClientRows(t *testing.T) {
	l, rows, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	ref := "https://shop.example.gr/my-account/"
	formPost(l, "62.0.0.10", host, "/my-account/", ref, formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	// a drip from one /24 no reader came from: two each
	for i := 0; i < 20; i++ {
		formPost(l, fmt.Sprintf("185.77.77.%d", 10+i%10), host, "/my-account/", ref, formRegOK, 302, t0.Add(time.Duration(20+i)*time.Minute))
	}
	// a reader's network posting six times, every one refused: a row,
	// whatever the site answered
	for i := 0; i < 6; i++ {
		formPost(l, "62.5.5.50", host, "/my-account/", ref, formRegRefused, 200, t0.Add(time.Duration(50+i)*time.Minute))
	}
	// an IPv6 client: its row names the address, not the /64
	for i := 0; i < 5; i++ {
		formPost(l, "2a02:587:1:2::10", host, "/my-account/", ref, formRegRefused, 200, t0.Add(time.Duration(60+i)*time.Minute))
	}
	// one POST from a fresh network: no row
	formPost(l, "91.9.9.9", host, "/my-account/", ref, formRegOK, 302, t0.Add(70*time.Minute))
	l.tick(t0.Add(75 * time.Minute))
	*rows = nil
	l.tick(time.Date(2026, 12, 10, 0, 5, 0, 0, time.UTC))
	got := map[string]HistoryEvent{}
	endpointRows := 0
	for _, ev := range *rows {
		switch ev.Type {
		case "form_abuse_client":
			got[ev.IP] = ev
		case "form_abuse":
			endpointRows++
		}
	}
	if endpointRows != 1 {
		t.Fatalf("endpoint rows = %d: %+v", endpointRows, *rows)
	}
	if len(got) != 12 {
		t.Fatalf("client rows = %d: %+v", len(got), got)
	}
	for i := 10; i < 20; i++ {
		ev, ok := got[fmt.Sprintf("185.77.77.%d", i)]
		if !ok {
			t.Fatalf("no row for 185.77.77.%d", i)
		}
		p := ev.Payload
		if ev.Host != host || ev.Mode != "shadow" || ev.Reason != "register" || p["path"] != "/my-account" ||
			p["posts"] != 2 || p["ok"] != 2 || p["day"] != "2026-12-09" || p["asn"] != "AS1077" ||
			p["why"] != "lift_net,lift_asn,mark" || !strings.HasPrefix(p["lift_asn"].(string), "AS1077:") ||
			!strings.HasPrefix(p["lift_net"].(string), "185.77.77.0/24:") {
			t.Errorf("drip row: %+v", ev)
		}
	}
	if ev := got["62.5.5.50"]; ev.Payload["why"] != "posts" || ev.Payload["posts"] != 6 || ev.Payload["ok"] != 0 {
		t.Errorf("refused client row: %+v", ev)
	}
	if ev, ok := got["2a02:587:1:2::10"]; !ok || ev.Payload["posts"] != 5 {
		t.Errorf("IPv6 client row: %+v", got)
	}
	for _, ip := range []string{"62.0.0.10", "91.9.9.9"} {
		if _, ok := got[ip]; ok {
			t.Errorf("row for %s: %+v", ip, got[ip])
		}
	}
}

// One POST from a network no reader came from: the network did not
// dominate the endpoint (1 of 12 POSTs), so its client is not named.
func TestFormAbuse_ClientRowsOnePostIsNoPattern(t *testing.T) {
	l, rows, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	ref := "https://shop.example.gr/my-account/"
	formPost(l, "62.0.0.10", host, "/my-account/", ref, formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	for i := 1; i <= 10; i++ {
		formPost(l, fmt.Sprintf("62.%d.%d.10", i, i), host, "/my-account/", ref, formRegOK, 302, t0.Add(time.Duration(20+i)*time.Minute))
	}
	formPost(l, "91.9.9.9", host, "/my-account/", ref, formRegOK, 302, t0.Add(40*time.Minute))
	l.tick(t0.Add(45 * time.Minute))
	*rows = nil
	l.tick(time.Date(2026, 12, 10, 0, 5, 0, 0, time.UTC))
	n := 0
	for _, ev := range *rows {
		switch ev.Type {
		case "form_abuse":
			n++
			if ev.Payload["posts"] != 12 {
				t.Fatalf("endpoint row: %+v", ev)
			}
		case "form_abuse_client":
			t.Errorf("client row: %+v", ev)
		}
	}
	if n != 1 {
		t.Fatalf("endpoint rows = %d", n)
	}
}

// A drip spread over many networks, two clients each, and one ASN across
// separate /24s under half of the POSTs: no network or ASN dominated the
// endpoint, so no client is named for its network (a known limit: only the
// 5+ POSTs and 2+ registrations rules see a spread drip). Three unrelated
// visitors of one office /24, and an ordinary visitor posting twice, never
// get a row either.
func TestFormAbuse_ClientRowsSpreadDrip(t *testing.T) {
	l, rows, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	ref := "https://shop.example.gr/my-account/"
	formPost(l, "62.0.0.10", host, "/my-account/", ref, formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	formSeedReaders(l, host, t0.Add(16*time.Minute))
	at := t0.Add(35 * time.Minute)
	for i := 0; i < 2; i++ {
		for n := 0; n < 20; n++ {
			formPost(l, fmt.Sprintf("185.%d.%d.%d", 100+n, 100+n, 10+i), host, "/my-account/", ref, formRegRefused, 200, at)
			at = at.Add(10 * time.Second)
		}
	}
	for n := 0; n < 8; n++ {
		formPost(l, fmt.Sprintf("193.%d.77.10", n), host, "/my-account/", ref, formRegRefused, 200, at)
		at = at.Add(10 * time.Second)
	}
	// an office /24 no other reader comes from: three people, one each
	for i := 0; i < 3; i++ {
		formPost(l, fmt.Sprintf("94.66.201.%d", 10+i), host, "/my-account/", ref, formRegOK, 302, at)
		at = at.Add(time.Minute)
	}
	formPost(l, "62.7.7.50", host, "/my-account/", ref, formRegRefused, 200, at)
	formPost(l, "62.7.7.50", host, "/my-account/", ref, formRegOK, 302, at.Add(time.Minute))
	l.tick(at.Add(5 * time.Minute))
	*rows = nil
	l.tick(time.Date(2026, 12, 10, 0, 5, 0, 0, time.UTC))
	n := 0
	for _, ev := range *rows {
		switch ev.Type {
		case "form_abuse":
			n++
		case "form_abuse_client":
			t.Errorf("client row: %+v", ev)
		}
	}
	if n != 1 {
		t.Fatalf("endpoint rows = %d", n)
	}
}

// One person whose phone changed address inside its carrier's /24 between
// two submits: two clients of a network no reader came from, but 2 of 13
// POSTs is no network dominating the endpoint, so neither is named.
func TestFormAbuse_ClientRowsTwoAddressesOneNet(t *testing.T) {
	l, rows, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	ref := "https://shop.example.gr/my-account/"
	formPost(l, "62.0.0.10", host, "/my-account/", ref, formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	for i := 1; i <= 10; i++ {
		formPost(l, fmt.Sprintf("62.%d.%d.10", i, i), host, "/my-account/", ref, formRegOK, 302, t0.Add(time.Duration(20+i)*time.Minute))
	}
	formPost(l, "46.103.201.10", host, "/my-account/", ref, formRegRefused, 200, t0.Add(40*time.Minute))
	formPost(l, "46.103.201.77", host, "/my-account/", ref, formRegOK, 302, t0.Add(45*time.Minute))
	l.tick(t0.Add(50 * time.Minute))
	*rows = nil
	l.tick(time.Date(2026, 12, 10, 0, 5, 0, 0, time.UTC))
	for _, ev := range *rows {
		if ev.Type == "form_abuse_client" {
			t.Errorf("client row: %+v", ev)
		}
	}
}

// One ASN spread over separate /24s with most of the POSTs: its clients are
// named for the ASN, none for a network (each /24 is 2 of 13).
func TestFormAbuse_ClientRowsDominantASN(t *testing.T) {
	l, rows, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	ref := "https://shop.example.gr/my-account/"
	formPost(l, "62.0.0.10", host, "/my-account/", ref, formRegOK, 302, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	for i := 0; i < 2; i++ {
		for n := 0; n < 6; n++ {
			formPost(l, fmt.Sprintf("193.%d.77.10", n), host, "/my-account/", ref, formRegRefused, 200, t0.Add(time.Duration(20+i*6+n)*time.Minute))
		}
	}
	l.tick(t0.Add(45 * time.Minute))
	*rows = nil
	l.tick(time.Date(2026, 12, 10, 0, 5, 0, 0, time.UTC))
	n := 0
	for _, ev := range *rows {
		if ev.Type != "form_abuse_client" {
			continue
		}
		n++
		if ev.Payload["why"] != "lift_asn" || ev.Payload["lift_net"] != "-" || ev.Payload["posts"] != 2 {
			t.Errorf("ASN row: %+v", ev)
		}
	}
	if n != 6 {
		t.Fatalf("client rows = %d", n)
	}
}

// TestFormAbuse_FastBarCapped pins the `fast` bar: half the site's median,
// never above formFastBarMs. The medians are histogram bin bounds.
func TestFormAbuse_FastBarCapped(t *testing.T) {
	cases := []struct {
		name      string
		p50, site int
		want      bool
	}{
		{"no site reading, 3 s", 3000, -1, true},
		{"no site reading, 5 s", 5000, -1, false},
		{"unknown median", -1, 5000, false},
		{"site 5 s: bar 2.5 s, 2 s is fast", 2000, 5000, true},
		{"site 5 s: bar 2.5 s, 3 s is not", 3000, 5000, false},
		// tiefagasimero.com 2026-12-11 20:30: site median 30 s, posters'
		// median 10 s; uncapped the bar was 15 s and people read fast
		{"site 30 s: capped at 3 s, 10 s is not", 10000, 30000, false},
		{"site 30 s: capped at 3 s, 3 s is", 3000, 30000, true},
		// uncapped the bar would be 5 s: pins where the cap sits
		{"site 10 s: capped at 3 s, 5 s is not", 5000, 10000, false},
		{"site open bin: capped, 60 s is not", 60000, 300001, false},
		{"site 1 s: bar 0.5 s", 1000, 1000, false},
		{"site 1 s: 0.5 s is fast", 500, 1000, true},
	}
	for _, c := range cases {
		if got := formIsFast(c.p50, c.site); got != c.want {
			t.Errorf("%s: formIsFast(%d, %d) = %v, want %v (bar %d)", c.name, c.p50, c.site, got, c.want, formFastBar(c.site))
		}
	}
}

// formWhyHas reports whether a form_abuse line's why= list holds tag.
func formWhyHas(ln, tag string) bool {
	i := strings.Index(ln, " why=")
	if i < 0 {
		return false
	}
	why := ln[i+len(" why="):]
	if j := strings.IndexByte(why, ' '); j >= 0 {
		why = why[:j]
	}
	for _, w := range strings.Split(why, ",") {
		if w == tag {
			return true
		}
	}
	return false
}

// The 2026-12-11 shape through the ledger: the site's own people take 25 s
// on the form (site median bin 30 s), a lifted network takes 8 s (median
// bin 10 s); the people read a page before the form, so seq stays under
// its bar. Uncapped,
// the bar was 15 s, 10 s read fast and the endpoint armed; capped, it does
// not. The twin at 1 s still reads fast and arms.
func TestFormAbuse_FastCapThroughTheLedger(t *testing.T) {
	for _, tc := range []struct {
		name  string
		delay time.Duration
		fast  bool
	}{
		{"8 s: a person's pace under a slow site median", 8 * time.Second, false},
		{"1 s: fast whatever the site's median", time.Second, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l, _, lines := formTestLedger(t)
			host := "reset.example.gr"
			uri := "/my-account/lost-password/"
			ref := "https://reset.example.gr" + uri
			form := "b=1;ac=0;aj=0;j=0;f=user_login,woocommerce-lost-password-nonce"
			t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
			formPost(l, "62.0.0.10", host, uri, ref, form, 302, t0)
			formSeedReaders(l, host, t0.Add(time.Minute))
			at := t0.Add(20 * time.Minute)
			for i := 0; i < 10; i++ { // the site's own readers, 25 s on the form
				ip := fmt.Sprintf("62.%d.%d.10", i, i)
				formGet(l, ip, host, "/product/1", at.Add(time.Duration(i)*time.Minute-10*time.Second))
				formGet(l, ip, host, uri, at.Add(time.Duration(i)*time.Minute))
				formPost(l, ip, host, uri, ref, form, 302, at.Add(time.Duration(i)*time.Minute+25*time.Second))
			}
			for i := 0; i < 12; i++ { // one /24, faster (two of them read a page too)
				ip := fmt.Sprintf("185.77.77.%d", 10+i)
				if i < 2 {
					formGet(l, ip, host, "/product/0", at.Add(time.Duration(i)*time.Minute+20*time.Second))
				}
				formGet(l, ip, host, uri, at.Add(time.Duration(i)*time.Minute+30*time.Second))
				formPost(l, ip, host, uri, ref, form, 302, at.Add(time.Duration(i)*time.Minute+30*time.Second+tc.delay))
			}
			l.tick(t0.Add(45 * time.Minute))
			if len(*lines) != 1 {
				t.Fatalf("lines = %d: %v", len(*lines), *lines)
			}
			ln := (*lines)[0]
			if !strings.Contains(ln, "fast_site_p50=30000") {
				t.Fatalf("site median: %s", ln)
			}
			if got := formWhyHas(ln, "fast"); got != tc.fast {
				t.Errorf("fast = %v, want %v: %s", got, tc.fast, ln)
			}
			// the outcome that reaches the automatic form arm: with no seq,
			// the speed leg is fast alone
			if formWhyHas(ln, "seq") {
				t.Fatalf("seq: %s", ln)
			}
			// a reset form is never young: the speed leg decides alone
			want := "would_arm=0"
			if tc.fast {
				want = "would_arm=1"
			}
			if !strings.Contains(ln, want) {
				t.Errorf("want %s: %s", want, ln)
			}
		})
	}
}

// TestFormAbuse_ResetCountsTheRequestOnly: a reset flow is one person, one
// POST. The new-password step (WooCommerce's lost-password page or
// WordPress's rp / resetpass, a body carrying no form-field name) is not
// counted; a request carrying any form field is, and so is a POST with no
// facts (b=0).
func TestFormAbuse_ResetCountsTheRequestOnly(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "shop.example.gr"
	t0 := time.Date(2026, 12, 11, 18, 30, 0, 0, time.UTC)
	const req = "b=1;ac=0;aj=0;j=0;f=user_login,woocommerce-lost-password-nonce"
	const setPw = "b=1;ac=0;aj=0;j=0;f=" // reset_key, password_1, pass1, … are not facts
	for i := 0; i < 8; i++ {
		ip := fmt.Sprintf("62.1.%d.10", i)
		at := t0.Add(time.Duration(i) * 5 * time.Minute)
		formPost(l, ip, host, "/my-account/lost-password/", "", req, 302, at)
		formPost(l, ip, host, "/my-account/lost-password/?show-reset-form=true&action", "", setPw, 302, at.Add(90*time.Second))
	}
	// after a new account: action=newaccount, the same step
	formPost(l, "62.1.9.10", host, "/my-account/lost-password/?show-reset-form=true&action=newaccount", "", setPw, 302, t0.Add(time.Hour))
	// WordPress core's second step
	formPost(l, "62.1.8.10", host, "/wp-login.php?action=rp&key=abc&login=x", "", setPw, 200, t0)
	formPost(l, "62.1.8.10", host, "/wp-login.php?action=resetpass", "", setPw, 302, t0)
	at := t0.Add(2 * time.Hour)
	total := func() (n int) {
		for _, x := range l.readings(host, at) {
			n += x.Posts24h
		}
		return n
	}
	if got := total(); got != 8 {
		t.Fatalf("reset POSTs = %d, want 8 (one per person): %+v", got, l.readings(host, at))
	}
	for i, tc := range []struct{ uri, form string }{
		// facts unknown: counted, as before
		{"/my-account/lost-password/?show-reset-form=true&action", "b=0;ac=0;aj=0;j=0;f="},
		{"/wp-login.php?action=rp", "b=0;ac=0;aj=0;j=0;f="},
		// a request carrying either field counts
		{"/my-account/lost-password/", "b=1;ac=0;aj=0;j=0;f=user_login"},
		{"/my-account/lost-password/", "b=1;ac=0;aj=0;j=0;f=woocommerce-lost-password-nonce"},
		// a lostpassword request on wp-login's rp URL (action in the body)
		{"/wp-login.php?action=rp", "b=1;ac=0;aj=0;j=0;f=user_login"},
		// other mail-sending forms whose handlers run on any URL
		{"/my-account/lost-password/", "b=1;ac=0;aj=0;j=0;f=email,register,woocommerce-register-nonce"},
		{"/wp-login.php?action=rp", "b=1;ac=0;aj=0;j=0;f=your-email,your-message"},
		{"/wp-login.php?action=resetpass", "b=1;ac=0;aj=0;j=0;f=ne"},
		// a reset line that has no second step: an empty body still counts
		{"/wp-login.php?action=lostpassword", "b=1;ac=0;aj=0;j=0;f="},
	} {
		formPost(l, fmt.Sprintf("62.2.%d.10", i), host, tc.uri, "", tc.form, 302, at)
		if got := total(); got != 9+i {
			t.Fatalf("%s %s: total %d, want %d", tc.uri, tc.form, got, 9+i)
		}
	}
}

// The young rule (2026-12-14; formYoungOK 50 → 10 on 2026-12-16): a new
// endpoint's registration farm that reads the form page and waits (neither
// fast nor seq) arms on >= formYoungOK successes in 24 h from a lifted
// network; below it, nothing.
// dreamworld.gr's 12-14 farm: 6 addresses of one /24, a page read ~10 s
// before each POST, ~350 accounts in a day.
func TestFormAbuse_YoungRule(t *testing.T) {
	// one POST per address: the mark rule (formMarkArm) is out
	farm := func(i int) string { return fmt.Sprintf("31.59.168.%d", 10+i) }
	for _, tc := range []struct {
		name  string
		n     int // + the opening POST: ok24h = n+1
		seeds int // formSeedReaders rounds (120 document GETs each)
		ip    func(i int) string
		want  bool
	}{
		{"at the bar", formYoungOK - 1, 6, farm, true},
		{"below the bar", formYoungOK - 2, 6, farm, false},
		{"two clients", formYoungOK - 1, 6, func(int) string { return "31.59.168.10" }, false},
		// the farm posts from the audience's own networks: nothing lifted
		{"not lifted", formYoungOK - 1, 6, func(i int) string { return fmt.Sprintf("62.%d.%d.20", i%40, i%40) }, false},
		// readers/2 >= formAbsReadersDay: not a small audience
		{"a large audience", formYoungOK - 1, 9, farm, false},
	} {
		tc := tc
		l, _, lines := formTestLedger(t)
		host := "shop.example.gr"
		t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
		formPost(l, "62.0.0.10", host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0)
		for k := 0; k < tc.seeds; k++ { // an audience that outweighs the farm's own reads
			formSeedReaders(l, host, t0.Add(time.Duration(1+k*100)*time.Minute))
		}
		for i := 0; i < tc.n; i++ {
			ip := tc.ip(i)
			at := t0.Add(time.Duration(20+i*12) * time.Minute)
			formGet(l, ip, host, "/", at.Add(-time.Minute)) // a page first: neither fast nor seq
			formGet(l, ip, host, "/my-account/?action=register", at)
			formPost(l, ip, host, "/my-account/?action=register", "https://shop.example.gr/my-account/?action=register", formRegOK, 302, at.Add(10*time.Second))
		}
		arms := l.tick(t0.Add(time.Duration(30+tc.n*12) * time.Minute))
		if len(*lines) == 0 {
			if tc.want || tc.n+1 >= formFloor24h {
				t.Fatalf("%s: no line", tc.name)
			}
			continue // under the line's floor (formFloor24h): nothing armed
		}
		ln := (*lines)[len(*lines)-1]
		got := len(arms) == 1 && arms[0].WouldArm
		if got != tc.want || strings.Contains(ln, "rule=young") != tc.want {
			t.Errorf("%s: armed %v, want %v: %s", tc.name, got, tc.want, ln)
		}
		if formWhyHas(ln, "fast") || formWhyHas(ln, "seq") {
			t.Errorf("%s: the farm read fast / seq, the test does not test the young rule: %s", tc.name, ln)
		}
	}
}

// An endpoint with formBaseDaysYoung clean days is past the young rule: the
// same farm (neither fast nor seq, no yesterday above formAbsOK) arms
// nothing.
func TestFormAbuse_YoungRuleNotOnABaseline(t *testing.T) {
	l, _, lines := formTestLedger(t)
	host := "shop.example.gr"
	day0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	alive := func(from, to time.Time) {
		for x := from; x.Before(to); x = x.Add(30 * time.Minute) {
			formGet(l, "62.200.0.1", "other.example", "/", x)
		}
	}
	reg := "/my-account/?action=register"
	ref := "https://shop.example.gr" + reg
	for d := 0; d <= formBaseDaysYoung; d++ { // day 0 is partial: formBaseDaysYoung clean days
		at := day0.Add(time.Duration(d) * 24 * time.Hour)
		from := at.Add(-12 * time.Hour)
		if d == 0 {
			from = at.Add(-6 * time.Hour)
		}
		alive(from, at.Add(12*time.Hour+time.Minute))
		for i := 0; i < 3; i++ {
			formPost(l, fmt.Sprintf("62.%d.1.1", i), host, reg, ref, formRegOK, 302, at.Add(time.Duration(i)*time.Minute))
		}
		l.tick(at.Add(12*time.Hour + time.Minute))
	}
	t0 := day0.Add(time.Duration(formBaseDaysYoung+1)*24*time.Hour - 2*time.Hour)
	alive(t0.Add(-10*time.Hour), t0.Add(14*time.Hour))
	for k := 0; k < 6; k++ {
		formSeedReaders(l, host, t0.Add(time.Duration(1+k*100)*time.Minute))
	}
	for i := 0; i < formYoungOK; i++ {
		ip := fmt.Sprintf("31.59.168.%d", 10+i) // one POST each: no would_mark
		at := t0.Add(time.Duration(20+i*12) * time.Minute)
		formGet(l, ip, host, "/", at.Add(-time.Minute))
		formGet(l, ip, host, reg, at)
		formPost(l, ip, host, reg, ref, formRegOK, 302, at.Add(10*time.Second))
	}
	arms := l.tick(t0.Add(time.Duration(30+formYoungOK*12) * time.Minute))
	if len(*lines) == 0 {
		t.Fatal("no line")
	}
	ln := (*lines)[len(*lines)-1]
	if !strings.Contains(ln, fmt.Sprintf("base_days=%d ", formBaseDaysYoung)) {
		t.Fatalf("the fixture is not a %d-day baseline: %s", formBaseDaysYoung, ln)
	}
	if (len(arms) == 1 && arms[0].WouldArm) || strings.Contains(ln, "rule=young") {
		t.Errorf("a %d-day baseline armed the young rule: %s", formBaseDaysYoung, ln)
	}
}

// A partial yesterday counts for the absolute rule as what it saw (a lower
// bound): a restart day with >= formAbsOK successes meets it.
func TestFormAbuse_AbsoluteTakesAPartialYesterday(t *testing.T) {
	for _, tc := range []struct {
		yesterday int
		want      bool
	}{{formAbsOK, true}, {formAbsOK - 1, false}} {
		l, _, lines := formTestLedger(t)
		host := "shop.example.gr"
		day1 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC) // starts mid-day: partial
		formPost(l, "62.0.0.10", host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, day1)
		formSeedReaders(l, host, day1.Add(time.Minute))
		post := func(at time.Time, i int) {
			ip := fmt.Sprintf("31.59.168.%d", 10+i%6)
			formGet(l, ip, host, "/", at.Add(-time.Minute))
			formGet(l, ip, host, "/my-account/?action=register", at)
			formPost(l, ip, host, "/my-account/?action=register", "https://shop.example.gr/my-account/?action=register", formRegOK, 302, at.Add(10*time.Second))
		}
		for i := 0; i < tc.yesterday-1; i++ { // + the opening POST
			post(day1.Add(time.Duration(30+i*60)*time.Minute), i)
		}
		day2 := time.Date(2026, 12, 10, 0, 30, 0, 0, time.UTC)
		formSeedReaders(l, host, day2)
		for i := 0; i < 8; i++ {
			post(day2.Add(time.Duration(20+i*30)*time.Minute), i)
		}
		l.tick(day2.Add(5 * time.Hour))
		if len(*lines) == 0 {
			t.Fatal("no line")
		}
		ln := (*lines)[len(*lines)-1]
		for _, ep := range l.eps {
			if n := len(ep.days); n == 0 || !ep.days[n-1].Partial {
				t.Fatalf("the fixture's yesterday is not partial: %+v", ep.days)
			}
		}
		if strings.Contains(ln, "rule=absolute") != tc.want {
			t.Errorf("a partial yesterday with %d successes: want absolute %v: %s", tc.yesterday, tc.want, ln)
		}
	}
}

// h10: a farm with a browser UA over HTTP/1.0 is the site's audience
// (ikteorodopis.gr, 2026-12-16): its network reads as the readers (no lift)
// and its own delays are the site's median (no fast), yet a young endpoint
// arms on its HTTP/1.0. The same POSTs over HTTP/1.1 arm nothing.
func TestFormAbuse_YoungArmsOnH10(t *testing.T) {
	for _, proto := range []string{"http/1.0", "http/1.1"} {
		l, _, lines := formTestLedger(t)
		host := "ikteo.example.gr"
		uri := "/index.php/component/users/?task=registration.register&itemid=437"
		t0 := time.Date(2026, 12, 15, 4, 0, 0, 0, time.UTC)
		for i := 0; i < 30; i++ {
			ip := fmt.Sprintf("31.173.%d.%d", 80+i%5, 10+i)
			at := t0.Add(time.Duration(i*3) * time.Minute)
			// the farm reads the site's pages itself: it is the audience
			for k := 0; k < 2; k++ {
				l.observe(LogRec{IP: ip, Host: host, Method: "get", URI: fmt.Sprintf("/index.php/contact%d", k), Proto: proto, Status: 200, UA: formUA,
					UpstreamName: "cfm_apache", Upstream: true}, host, at.Add(time.Duration(k)*time.Second), nil)
			}
			l.observe(LogRec{IP: ip, Host: host, Method: "post", URI: uri, Proto: proto, Status: 303, UA: formUA,
				UpstreamName: "cfm_apache", Upstream: true}, host, at.Add(30*time.Second), nil)
		}
		l.tick(t0.Add(100 * time.Minute))
		if len(*lines) == 0 {
			t.Fatalf("%s: no line", proto)
		}
		ln := (*lines)[len(*lines)-1]
		if formWhyHas(ln, "lift_net") || formWhyHas(ln, "lift_asn") || formWhyHas(ln, "fast") {
			t.Fatalf("%s: the fixture is not a farm that is the site's audience: %s", proto, ln)
		}
		h10 := proto == "http/1.0"
		if formWhyHas(ln, "h10") != h10 || strings.Contains(ln, "rule=young") != h10 || strings.Contains(ln, "would_arm=1") != h10 {
			t.Errorf("%s: want h10 and the young arm = %v: %s", proto, h10, ln)
		}
	}
}

// The mark rule: formMarkArm clients with formMarkOK successful
// registrations each arm a registration endpoint whatever the lift and the
// baseline; formMarkArm-1 such clients do not.
func TestFormAbuse_MarkRule(t *testing.T) {
	for _, marked := range []int{formMarkArm, formMarkArm - 1} {
		l, _, lines := formTestLedger(t)
		host := "shop.example.gr"
		reg := "/my-account/?action=register"
		ref := "https://shop.example.gr" + reg
		t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
		formPost(l, "62.0.0.10", host, "/my-account/", "https://shop.example.gr/my-account/", formRegOK, 302, t0)
		for k := 0; k < 6; k++ { // a large audience: the young rule is out
			formSeedReaders(l, host, t0.Add(time.Duration(1+k*100)*time.Minute))
		}
		n := 0
		post := func(ip string) {
			at := t0.Add(time.Duration(20+n*12) * time.Minute)
			n++
			formGet(l, ip, host, "/", at.Add(-time.Minute))
			formGet(l, ip, host, reg, at)
			formPost(l, ip, host, reg, ref, formRegOK, 302, at.Add(10*time.Second))
		}
		// the audience's own networks: nothing lifted, nothing fast or seq
		for i := 0; i < marked; i++ {
			post(fmt.Sprintf("62.%d.%d.20", i, i))
			post(fmt.Sprintf("62.%d.%d.20", i, i))
		}
		for i := marked; i < 12; i++ {
			post(fmt.Sprintf("62.%d.%d.20", i, i))
		}
		arms := l.tick(t0.Add(time.Duration(30+n*12) * time.Minute))
		if len(*lines) == 0 {
			t.Fatalf("%d marked: no line", marked)
		}
		ln := (*lines)[len(*lines)-1]
		want := marked >= formMarkArm
		got := len(arms) == 1 && arms[0].WouldArm
		if got != want || strings.Contains(ln, "rule=mark") != want {
			t.Errorf("%d marked: armed %v, want %v: %s", marked, got, want, ln)
		}
	}
}

// The young rule's tells by kind (2026-12-16 review): a newsletter filled by
// autofill in ~2 s reads fast but never arms young without a lifted network
// or h10; a registration needs formMinClients timed POSTs before its fast
// counts.
func TestFormAbuse_YoungFastByKind(t *testing.T) {
	for _, tc := range []struct {
		name  string
		uri   string
		form  string
		timed int // POSTs whose page GET came first, 1 s before
		want  bool
	}{
		{"newsletter, autofill pace", "/?na=s", "b=1;ac=0;aj=0;j=0;f=ne", 12, false},
		{"registration, fast over enough timed POSTs", "/my-account/?action=register", formRegOK, 12, true},
		{"registration, one timed POST", "/my-account/?action=register", formRegOK, 1, false},
	} {
		l, _, lines := formTestLedger(t)
		host := "small.example.gr"
		t0 := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
		formPost(l, "62.0.0.10", host, tc.uri, "", tc.form, 302, t0) // tracks the host
		formSeedReaders(l, host, t0.Add(time.Minute))                // the posters are the site's own networks: nothing lifted
		for i := 0; i < 12; i++ {
			// networks with no other reads: the site's median stays unknown
			// (bar 3 s), and no one of them holds half the POSTs
			ip := fmt.Sprintf("63.%d.%d.10", i, i)
			at := t0.Add(time.Duration(20+i*3) * time.Minute)
			formGet(l, ip, host, "/product/1", at.Add(-time.Minute)) // two documents: not seq
			ref := "https://" + host + "/about"                      // not the page it read last: no delay
			if i < tc.timed {
				formGet(l, ip, host, tc.uri, at)
				ref = "https://" + host + tc.uri
			} else {
				formGet(l, ip, host, "/product/2", at)
			}
			formPost(l, ip, host, tc.uri, ref, tc.form, 302, at.Add(time.Second))
		}
		l.tick(t0.Add(70 * time.Minute))
		if len(*lines) == 0 {
			t.Fatalf("%s: no line", tc.name)
		}
		ln := (*lines)[len(*lines)-1]
		if formWhyHas(ln, "readers_unknown") || formWhyHas(ln, "lift_net") || formWhyHas(ln, "lift_asn") || formWhyHas(ln, "seq") || formWhyHas(ln, "h10") {
			t.Fatalf("%s: the fixture has another tell: %s", tc.name, ln)
		}
		if !formWhyHas(ln, "fast") || !strings.Contains(ln, fmt.Sprintf(" timed=%d ", tc.timed)) {
			t.Fatalf("%s: the fixture does not read fast over %d timed POSTs: %s", tc.name, tc.timed, ln)
		}
		if got := strings.Contains(ln, "rule=young"); got != tc.want {
			t.Errorf("%s: young = %v, want %v: %s", tc.name, got, tc.want, ln)
		}
	}
}

// AJAX-submitted forms (form-abuse.md §3 "AJAX forms"): the body's action
// (the edge's aa=) keys an admin-ajax POST per action, only on a URL whose
// query carries no action; anything else on admin-ajax mints no endpoint.
func TestFormAbuse_AjaxFormEndpoints(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "circles.example.gr"
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	ajax := "/wp-admin/admin-ajax.php"
	formPost(l, "62.0.0.10", host, ajax, "https://"+host+"/contact-us/", "b=1;ac=0;aj=1;j=0;aa=wpforms_submit;f=", 200, t0)
	formPost(l, "62.0.0.11", host, "/blog"+ajax, "", "b=1;ac=0;aj=1;j=0;aa=nf_ajax_submit;f=", 200, t0)
	formPost(l, "62.0.0.12", host, ajax, "", "b=1;ac=0;aj=1;j=0;aa=user_registration_user_form_submit;f=user_email", 200, t0)
	// not counted: an unlisted action (forged, or a newer edge's), no aa on
	// a plain admin-ajax POST, aa under a query action that is no form
	formPost(l, "62.0.0.13", host, ajax, "", "b=1;ac=0;aj=1;j=0;aa=evil_x;f=", 200, t0)
	formPost(l, "62.0.0.16", host, ajax, "", "b=1;ac=0;aj=1;j=0;f=", 200, t0)
	formPost(l, "62.0.0.19", host, ajax+"?action=heartbeat", "", "b=1;ac=0;aj=1;j=0;aa=wpforms_submit;f=", 200, t0)
	// A query action keeps the key, whatever the body says: a crafted body
	// field (`ACTION=wpforms_submit`, which the edge reads lowercased) must
	// not move the Newsletter's armable endpoint out of the ledger.
	formPost(l, "62.0.0.14", host, ajax+"?action=tnp&na=s", "", "b=1;ac=0;aj=1;j=0;f=ne", 200, t0)
	formPost(l, "62.0.0.15", host, ajax+"?action=tnp&na=s", "", "b=1;ac=0;aj=1;j=0;aa=wpforms_submit;f=ne", 200, t0)
	// an older edge (no aa) with the action in the query: keyed on the query
	formPost(l, "62.0.0.17", host, ajax+"?action=fluentform_submit", "", "b=1;ac=0;aj=1;j=0;f=", 200, t0)
	// aa off admin-ajax is ignored (the edge writes none there)
	formPost(l, "62.0.0.18", host, "/contact/", "", "b=1;ac=0;aj=0;j=0;aa=wpforms_submit;f=email", 200, t0)

	want := map[string]string{
		ajax + "?action=wpforms_submit":                     "contact",
		"/blog" + ajax + "?action=nf_ajax_submit":           "contact",
		ajax + "?action=user_registration_user_form_submit": "register",
		ajax + "?action=fluentform_submit":                  "contact",
		ajax + "?action=tnp&na=s":                           "newsletter",
		"/contact":                                          "contact",
	}
	l.mu.Lock()
	got := map[string]string{}
	posts := 0
	for _, ep := range l.eps {
		got[ep.key] = ep.kind
		if ep.key == ajax+"?action=tnp&na=s" {
			posts = ep.hr.posts(t0.Unix() / 3600)
		}
	}
	l.mu.Unlock()
	if posts != 2 {
		t.Errorf("the tnp endpoint counted %d POSTs, want 2 (a body aa never moves a query-routed POST)", posts)
	}
	if len(got) != len(want) {
		t.Fatalf("endpoints = %v, want %v", got, want)
	}
	for k, kind := range want {
		if got[k] != kind {
			t.Errorf("endpoint %s = %q, want %q (all: %v)", k, got[k], kind, got)
		}
	}
}

// A flood through an AJAX form reads would_arm like any endpoint: the
// reading is the measurement; the arm stays off (form_autoarm.go).
func TestFormAbuse_AjaxFormFloodReadsWouldArm(t *testing.T) {
	l, _, lines := formTestLedger(t)
	host := "circles.example.gr"
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	ajax := "/wp-admin/admin-ajax.php"
	const facts = "b=1;ac=0;aj=1;j=0;aa=wpforms_submit;f="
	formPost(l, "62.0.0.10", host, ajax, "https://"+host+"/contact-us/", facts, 200, t0)
	formSeedReaders(l, host, t0.Add(time.Minute))
	for i := 0; i < 40; i++ {
		ip := fmt.Sprintf("185.77.77.%d", 10+i%20)
		formPost(l, ip, host, ajax, "https://"+host+"/contact-us/", facts, 200, t0.Add(time.Duration(20+i/2)*time.Minute))
	}
	arms := l.tick(t0.Add(45 * time.Minute))
	if len(*lines) != 1 || !strings.Contains((*lines)[0], "path="+ajax+"?action=wpforms_submit") ||
		!strings.Contains((*lines)[0], "kind=contact") {
		t.Fatalf("lines: %v", *lines)
	}
	if len(arms) != 1 || arms[0].Path != ajax+"?action=wpforms_submit" {
		t.Fatalf("arms: %+v (line %v)", arms, *lines)
	}
	if !formArmBodyRouted(arms[0].Path) {
		t.Fatal("the reading's key must read as body-routed")
	}
	// A 200 JSON says nothing about the submit (the plugin answers a
	// rejected one the same way): no success is counted, and the line says
	// it is unknown rather than none.
	if arms[0].OK24h != 0 || arms[0].Rule != "relative" || !strings.Contains((*lines)[0], "ok24h=0") ||
		!strings.Contains((*lines)[0], "ok_unknown") {
		t.Fatalf("ok must be unknown: rule=%s ok24h=%d line %s", arms[0].Rule, arms[0].OK24h, (*lines)[0])
	}
}

// An AJAX form endpoint's 200 is no success, whether it was keyed from the
// body's aa= or the query; only a login cookie is (a registration that logs
// the user in). A classic contact form still counts its 200s.
func TestFormAbuse_AjaxFormOKUnknown(t *testing.T) {
	l, _, _ := formTestLedger(t)
	host := "circles.example.gr"
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	ajax := "/wp-admin/admin-ajax.php"
	for i := 0; i < 3; i++ {
		ip := fmt.Sprintf("62.0.%d.10", i)
		formPost(l, ip, host, ajax, "", "b=1;ac=0;aj=1;j=0;aa=wpforms_submit;f=", 200, t0)
		formPost(l, ip, host, ajax+"?action=fluentform_submit", "", "b=1;ac=0;aj=1;j=0;f=", 200, t0)
		formPost(l, ip, host, ajax, "", "b=1;ac=0;aj=1;j=0;aa=user_registration_user_form_submit;f=user_email", 200, t0)
		formPost(l, ip, host, "/blog"+ajax, "", "b=1;ac=1;aj=1;j=0;aa=user_registration_user_form_submit;f=user_email", 200, t0)
		formPost(l, ip, host, "/contact/", "", "b=1;ac=0;aj=0;j=0;f=email,message", 200, t0)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, ep := range l.eps {
		r := l.readLocked(ep, t0.Add(time.Minute), l.readerASNFn())
		if strings.HasPrefix(ep.key, "/blog/") {
			if r.OK24h != 3 || !strings.Contains(r.Why, "ok_unknown") {
				t.Errorf("%s (logged in): ok24h=%d why=%s, want 3 and ok_unknown", ep.key, r.OK24h, r.Why)
			}
		} else if formAjaxFormKey(ep.key) {
			if r.OK24h != 0 || !strings.Contains(r.Why, "ok_unknown") {
				t.Errorf("%s: ok24h=%d why=%s, want 0 and ok_unknown", ep.key, r.OK24h, r.Why)
			}
		} else if r.OK24h != 3 || strings.Contains(r.Why, "ok_unknown") {
			t.Errorf("%s (a page's form): ok24h=%d why=%s, want 3 and no ok_unknown", ep.key, r.OK24h, r.Why)
		}
	}
	if len(l.eps) != 5 {
		t.Fatalf("endpoints: %d", len(l.eps))
	}
}
