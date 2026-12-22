package takeover

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cfm-account-takeover-test")
	if err != nil {
		panic(err)
	}
	HistoryPath = filepath.Join(dir, "account_takeover.json")
	defaultGeo = func(string) (string, uint) { return "", 0 }
	defaultOwners = func([]string) map[string]string { return nil }
	defaultHijacked = func() []string { return nil }
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// The places of the test: a Greek ISP (the account's own), a second Greek
// ISP, a US residential ISP, and the operator's office.
const (
	ipHome   = "198.51.100.10"  // GR, AS6799
	ipHome2  = "198.51.100.11"  // GR, AS6799 (another address of the same line)
	ipOtherG = "198.51.100.200" // GR, AS3329 (another Greek network)
	ipThief  = "203.0.113.106"  // US, AS20001
	ipOffice = "192.0.2.149"    // GR, AS64500 (the operator's office)
	ipThief6 = "2001:db8:1:2::abcd"
)

var testGeo = map[string]struct {
	cc  string
	asn uint
}{
	ipHome: {"GR", 6799}, ipHome2: {"GR", 6799}, ipOtherG: {"GR", 3329},
	ipThief: {"US", 20001}, ipOffice: {"GR", 64500}, ipThief6: {"US", 20001},
}

type recorder struct {
	got  []Finding // the alerts
	rows []row
	fail bool // the history store takes nothing
}

func (r *recorder) publish(f Finding) { r.got = append(r.got, f) }

func (r *recorder) record(x row) bool {
	if r.fail {
		return false
	}
	r.rows = append(r.rows, x)
	return true
}

// all is what a login's history holds, places not settled yet included.
func (h *history) all(acct string) view { return h.view(acct, day0.AddDate(20, 0, 0)) }

func testEngine(t *testing.T, cfg Config, judgeFrom time.Time) (*Engine, *recorder) {
	t.Helper()
	e := newEngine(cfg, newHistory(judgeFrom.AddDate(0, 0, -90)), judgeFrom)
	e.geo = func(ip string) (string, uint) { g := testGeo[ip]; return g.cc, g.asn }
	e.ownersOf = func(d []string) map[string]string {
		out := map[string]string{}
		for _, x := range d {
			if x == "shop.example.gr" {
				out[x] = "shopacct"
			}
		}
		return out
	}
	rec := &recorder{}
	e.publish, e.record = rec.publish, rec.record
	return e, rec
}

func accessLine(at time.Time, peer, user, method, uri string, status int, xff string, port int) string {
	u := "-"
	if user != "" {
		u = strings.ReplaceAll(user, "@", "%40")
	}
	return fmt.Sprintf(`%s - %s [%s] "%s %s HTTP/1.1" %d 0 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" "s" "X-Forwarded-For: %s" %d`,
		peer, u, at.UTC().Format("01/02/2006:15:04:05 -0000"), method, uri, status, xff, port)
}

// edge is a request through the edge (peer 127.0.0.1, the client in
// X-Forwarded-For) to cPanel's port.
func edge(at time.Time, client, user, method, uri string) string {
	return accessLine(at, "127.0.0.1", user, method, uri, 200, client, 2083)
}

func sessionLine(at time.Time, rest string) string {
	return fmt.Sprintf("[%s] info [cpaneld] 127.0.0.1 NEW %s", at.In(time.FixedZone("EET", 2*3600)).Format("2006-01-02 15:04:05 -0700"), rest)
}

func bodyLine(at time.Time, client, token, parts string) string {
	return fmt.Sprintf("%s %s srv.example.net POST /%s/execute/Fileman/upload_files enc=mp bytes=23784 n=4 closed=1 past=0 f:get_disk_info:-:-:text:1 f:dir:-:-:text:27 %s f:overwrite:-:-:text:1 us=223",
		at.In(time.FixedZone("EET", 2*3600)).Format(time.RFC3339), client, token, parts)
}

const phpPart = "F:file-0:.php:application/octet-stream:php:23269~av!php_tag+sg_server+sg_get+b64_decode+fput_contents"

// homeDays gives the account sessions from home on n days before day0
// (password logins from Greece, nothing risky).
func homeDays(e *Engine, acct string, day0 time.Time, n int) {
	for i := 1; i <= n; i++ {
		at := day0.AddDate(0, 0, -i)
		ip := ipHome
		if i%2 == 0 {
			ip = ipHome2
		}
		tok := fmt.Sprintf("cpsess%010d", 1000+i)
		e.OnAccessLine(edge(at, ip, acct, "POST", "/login/?login_only=1"))
		e.OnAccessLine(edge(at.Add(time.Second), ip, acct, "GET", "/"+tok+"/frontend/jupiter/index.html?login=1"))
		e.OnAccessLine(edge(at.Add(time.Minute), ip, acct, "POST", "/"+tok+"/execute/Fileman/upload_files"))
		e.Tick(at.Add(3 * time.Hour))
	}
}

var day0 = time.Date(2026, 12, 21, 17, 31, 51, 0, time.UTC) // 19:31:51 EET

// The 2026-12-21 incident's shape: a WHM-API session (a billing panel's "log
// in to cPanel") from the US for an account only ever used from Greece, two
// mailbox password changes, a webmail session of that mailbox, then two PHP
// files through the File Manager. One critical finding, published at the
// first PHP upload.
func TestIncidentShape(t *testing.T) {
	e, rec := testEngine(t, Config{}, day0.Add(-time.Hour))
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 24)
	if len(rec.got) != 0 {
		t.Fatalf("history days published: %+v", rec.got)
	}
	tok := "cpsess1234567890"
	at := day0.Add(6 * time.Second) // 19:31:57
	e.OnSessionLine(sessionLine(at, "shopacct:AbCdEfGh12345671:create_user_session address=127.0.0.1,app=Whostmgr::API::1::Session,creator=root,method=create_user_session"))
	e.OnAccessLine(edge(at.Add(time.Second), ipThief, "shopacct", "GET", "/"+tok+"/login/?goto_uri=frontend%2fjupiter%2ffilemanager%2findex.html&session=shopacct%3aAbCdEfGh12345671%3acreate_user_session%2c00000000000000000000000000000000"))
	e.OnAccessLine(edge(at.Add(2*time.Second), ipThief, "shopacct", "GET", "/"+tok+"/frontend/jupiter/filemanager/index.html?login=1&post_login=1"))
	e.OnAccessLine(edge(at.Add(25*time.Second), ipThief, "shopacct", "POST", "/"+tok+"/execute/Email/passwd_pop"))
	e.Tick(at.Add(30 * time.Second))
	if len(rec.got) != 0 {
		t.Fatalf("published before the window closed or anything critical: %+v", rec.got)
	}
	e.OnAccessLine(edge(at.Add(3*time.Minute+18*time.Second), ipThief, "shopacct", "POST", "/"+tok+"/execute/Email/passwd_pop"))
	// the mailbox's webmail session: learned for the account, never judged
	e.OnAccessLine(accessLine(at.Add(3*time.Minute+20*time.Second), "127.0.0.1", "info@shop.example.gr", "POST", "/cpsess1234567899/login/", 307, ipThief, 2096))
	up1 := at.Add(4*time.Minute + 40*time.Second) // 19:36:37
	e.OnAccessLine(edge(up1, ipThief, "shopacct", "POST", "/"+tok+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(up1, ipThief, tok, phpPart))
	e.Tick(up1.Add(5 * time.Second))
	if len(rec.got) != 1 {
		t.Fatalf("want 1 finding at the PHP upload, got %d: %+v", len(rec.got), rec.got)
	}
	f := rec.got[0]
	if f.Severity != "critical" || f.Novelty != "country" || f.Origin != originAPI || f.Creator != "root" || f.Country != "US" || f.Account != "shopacct" {
		t.Fatalf("finding: %+v", f)
	}
	if f.Key != "takeover:shopacct:US" {
		t.Fatalf("key %q", f.Key)
	}
	for _, want := range []string{"203.0.113.106", "US, AS20001", "GR 24d", "create_user_session", "changed a mailbox password (2×)", "uploaded a file", ".php php", "php_tag", "shadow"} {
		if !strings.Contains(f.Message, want) {
			t.Errorf("message lacks %q: %s", want, f.Message)
		}
	}
	// the second upload and the window's close publish nothing more
	up2 := up1.Add(87 * time.Second)
	e.OnAccessLine(edge(up2, ipThief, "shopacct", "POST", "/"+tok+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(up2, ipThief, tok, phpPart))
	e.Tick(at.Add(30 * time.Minute))
	if len(rec.got) != 1 {
		t.Fatalf("published again: %+v", rec.got)
	}
	// a finding is never learned: the US is still new for the account
	if v := e.hist.all("shopacct"); v.CCDays["US"] != 0 {
		t.Fatalf("the thief's country was learned: %+v", v)
	}
}

// The same session from the account's own country uploads PHP: nothing.
func TestSameCountryUploadIsQuiet(t *testing.T) {
	e, rec := testEngine(t, Config{}, day0.Add(-time.Hour))
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	tok := "cpsess1111111111"
	e.OnAccessLine(edge(day0, ipOtherG, "shopacct", "POST", "/login/?login_only=1"))
	e.OnAccessLine(edge(day0.Add(time.Second), ipOtherG, "shopacct", "GET", "/"+tok+"/frontend/jupiter/index.html?login=1"))
	e.OnAccessLine(edge(day0.Add(time.Minute), ipOtherG, "shopacct", "POST", "/"+tok+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(day0.Add(time.Minute), ipOtherG, tok, phpPart))
	e.OnAccessLine(edge(day0.Add(2*time.Minute), ipOtherG, "shopacct", "POST", "/"+tok+"/execute/Email/passwd_pop"))
	e.Tick(day0.Add(time.Hour))
	if len(rec.got) != 0 {
		t.Fatalf("a home-country session was published: %+v", rec.got)
	}
}

// A new country with nothing risky is no finding, and is learned: the next
// day the same country uploading PHP is the owner abroad, not news.
func TestNewCountryWithoutRiskyActionIsLearned(t *testing.T) {
	e, rec := testEngine(t, Config{}, day0.Add(-time.Hour))
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	tok := "cpsess2222222222"
	e.OnAccessLine(edge(day0, ipThief, "shopacct", "POST", "/login/?login_only=1"))
	e.OnAccessLine(edge(day0.Add(time.Second), ipThief, "shopacct", "GET", "/"+tok+"/frontend/jupiter/index.html?login=1"))
	e.OnAccessLine(edge(day0.Add(time.Minute), ipThief, "shopacct", "GET", "/"+tok+"/execute/Fileman/list_files"))
	// a risky action after the window is not counted
	e.OnAccessLine(edge(day0.Add(40*time.Minute), ipThief, "shopacct", "POST", "/"+tok+"/execute/Email/passwd_pop"))
	e.Tick(day0.Add(time.Hour))
	if len(rec.got) != 0 {
		t.Fatalf("published: %+v", rec.got)
	}
	if e.hist.all("shopacct").CCDays["US"] != 1 {
		t.Fatalf("the quiet new country was not learned: %+v", e.hist.all("shopacct"))
	}
	next := day0.Add(24 * time.Hour)
	tok2 := "cpsess2222222223"
	e.OnAccessLine(edge(next, ipThief, "shopacct", "POST", "/login/?login_only=1"))
	e.OnAccessLine(edge(next.Add(time.Second), ipThief, "shopacct", "GET", "/"+tok2+"/frontend/jupiter/index.html?login=1"))
	e.OnAccessLine(edge(next.Add(time.Minute), ipThief, "shopacct", "POST", "/"+tok2+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(next.Add(time.Minute), ipThief, tok2, phpPart))
	e.Tick(next.Add(time.Hour))
	if len(rec.got) != 0 {
		t.Fatalf("a learned country was published: %+v", rec.got)
	}
}

// The operator's own "log in to cPanel" from WHM (xfercpanel, by root) is
// never judged, nor learned; nor is anything from ALLOW_NETS.
func TestOperatorLoginAsUserIsQuiet(t *testing.T) {
	office := netip.MustParsePrefix("192.0.2.0/24")
	for _, tc := range []struct {
		name   string
		cfg    Config
		client string
		link   string // session_log NEW rest
		uri    string
	}{
		{
			name: "root transfer", cfg: Config{SkipRootTransfer: true}, client: ipThief,
			link: "shopacct:AbCdEfGh12345672 address=127.0.0.1,app=cpaneld,creator=root,method=handle_auth_transfer,path=xfercpanel",
			uri:  "/login/?session=shopacct:AbCdEfGh12345672,fe0c2d",
		},
		{
			name: "office net", cfg: Config{AllowNets: []netip.Prefix{office}}, client: ipOffice,
			link: "shopacct:AbCdEfGh12345673:create_user_session address=127.0.0.1,app=Whostmgr::API::1::Session,creator=root,method=create_user_session",
			uri:  "/login/?session=shopacct%3aAbCdEfGh12345673%3acreate_user_session%2cabc",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, rec := testEngine(t, tc.cfg, day0.Add(-time.Hour))
			// the account is used only from a country the office is not in
			testGeo[ipOffice] = struct {
				cc  string
				asn uint
			}{"CY", 35432}
			t.Cleanup(func() {
				testGeo[ipOffice] = struct {
					cc  string
					asn uint
				}{"GR", 64500}
			})
			homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
			tok := "cpsess3333333333"
			e.OnSessionLine(sessionLine(day0, tc.link))
			e.OnAccessLine(edge(day0.Add(time.Second), tc.client, "shopacct", "GET", "/"+tok+tc.uri))
			e.OnAccessLine(edge(day0.Add(time.Minute), tc.client, "shopacct", "POST", "/"+tok+"/execute/Email/passwd_pop"))
			e.OnAccessLine(edge(day0.Add(2*time.Minute), tc.client, "shopacct", "GET", "/"+tok+"/json-api/cpanel?cpanel_jsonapi_version=2&cpanel_jsonapi_module=Cron&cpanel_jsonapi_func=edit_line&minute=0"))
			e.Tick(day0.Add(time.Hour))
			if len(rec.got) != 0 {
				t.Fatalf("the operator's session was published: %+v", rec.got)
			}
			v := e.hist.all("shopacct")
			if v.CCDays["US"] != 0 || v.CCDays["CY"] != 0 {
				t.Fatalf("the operator's session was learned: %+v", v)
			}
		})
	}
}

// A reseller's transfer is not the operator's: judged like any session.
func TestResellerTransferIsJudged(t *testing.T) {
	e, rec := testEngine(t, Config{SkipRootTransfer: true}, day0.Add(-time.Hour))
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	tok := "cpsess4444444444"
	e.OnSessionLine(sessionLine(day0, "shopacct:AbCdEfGh12345674 address=127.0.0.1,app=cpaneld,creator=resell1,method=handle_auth_transfer,path=xfercpanel"))
	e.OnAccessLine(edge(day0.Add(time.Second), ipThief, "shopacct", "GET", "/"+tok+"/login/?session=shopacct:AbCdEfGh12345674,2c"))
	e.OnAccessLine(edge(day0.Add(time.Minute), ipThief, "shopacct", "GET", "/"+tok+"/json-api/cpanel?cpanel_jsonapi_version=2&cpanel_jsonapi_module=SSH&cpanel_jsonapi_func=importkey&name=x"))
	e.Tick(day0.Add(time.Hour))
	if len(rec.got) != 1 || rec.got[0].Severity != "warning" || rec.got[0].Origin != originTransfer || rec.got[0].Creator != "resell1" {
		t.Fatalf("want one warning from a reseller transfer, got %+v", rec.got)
	}
	if !strings.Contains(rec.got[0].Message, "imported or authorized an SSH key") || strings.Contains(rec.got[0].Message, "name=x") {
		t.Fatalf("message: %s", rec.got[0].Message)
	}
}

// An account with too little history is not judged.
func TestTooLittleHistory(t *testing.T) {
	e, rec := testEngine(t, Config{MinHistoryDays: 3}, day0.Add(-time.Hour))
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 2)
	tok := "cpsess5555555555"
	e.OnAccessLine(edge(day0, ipThief, "shopacct", "GET", "/"+tok+"/frontend/jupiter/index.html"))
	e.OnAccessLine(edge(day0.Add(time.Minute), ipThief, "shopacct", "POST", "/"+tok+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(day0.Add(time.Minute), ipThief, tok, phpPart))
	e.Tick(day0.Add(time.Hour))
	if len(rec.got) != 0 {
		t.Fatalf("published with 2 days of history: %+v", rec.got)
	}
}

// A long single-network history makes another network novel, but only an
// executable upload from it is a finding (a warning); another risky action
// from a new network in a known country is nothing, and is learned. With
// ASN_MIN_DAYS = 0 nothing is novel about a network.
func TestNewNetwork(t *testing.T) {
	for _, tc := range []struct {
		minDays int
		php     bool
		want    string
	}{{0, true, ""}, {7, false, ""}, {7, true, "warning"}} {
		e, rec := testEngine(t, Config{ASNMinDays: tc.minDays}, day0.Add(-time.Hour))
		homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
		tok := "cpsess6666666666"
		e.OnAccessLine(edge(day0, ipOtherG, "shopacct", "GET", "/"+tok+"/frontend/jupiter/index.html"))
		e.OnAccessLine(edge(day0.Add(time.Minute), ipOtherG, "shopacct", "POST", "/"+tok+"/execute/Ftp/add_ftp"))
		if tc.php {
			e.OnAccessLine(edge(day0.Add(2*time.Minute), ipOtherG, "shopacct", "POST", "/"+tok+"/execute/Fileman/upload_files"))
			e.OnBodyLine(bodyLine(day0.Add(2*time.Minute), ipOtherG, tok, phpPart))
		}
		e.Tick(day0.Add(time.Hour))
		switch {
		case tc.want == "" && len(rec.got) != 0:
			t.Fatalf("%+v: published %+v", tc, rec.got)
		case tc.want != "" && (len(rec.got) != 1 || rec.got[0].Severity != tc.want || rec.got[0].Novelty != "asn"):
			t.Fatalf("%+v: want one %s ASN finding, got %+v", tc, tc.want, rec.got)
		}
		if tc.minDays > 0 && !tc.php && e.hist.all("shopacct").ASNs["AS3329"] != 1 {
			t.Fatalf("the quiet new network was not learned: %+v", e.hist.all("shopacct"))
		}
	}
}

// IPv6: a password login and its session from two addresses of one /64 are
// one client; the finding names the /64.
func TestIPv6ClientIsItsSlash64(t *testing.T) {
	e, rec := testEngine(t, Config{}, day0.Add(-time.Hour))
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	other := "2001:db8:1:2::1"
	testGeo[other] = testGeo[ipThief6]
	t.Cleanup(func() { delete(testGeo, other) })
	tok := "cpsess7777777777"
	e.OnAccessLine(edge(day0, other, "shopacct", "POST", "/login/?login_only=1"))
	e.OnAccessLine(edge(day0.Add(time.Second), ipThief6, "shopacct", "GET", "/"+tok+"/frontend/jupiter/index.html?login=1"))
	e.OnAccessLine(edge(day0.Add(time.Minute), ipThief6, "shopacct", "POST", "/"+tok+"/execute/Email/add_pop"))
	e.Tick(day0.Add(time.Hour))
	if len(rec.got) != 1 {
		t.Fatalf("want 1 finding, got %+v", rec.got)
	}
	f := rec.got[0]
	if f.Origin != originPassword || f.ClientKey != "2001:db8:1:2::/64" || !strings.Contains(f.Message, "(2001:db8:1:2::/64)") {
		t.Fatalf("finding: %+v", f)
	}
}

// The history store being off or failing never repeats an alert, and never
// teaches the thief's country: the row waits, the incident stands.
func TestHistoryStoreFailing(t *testing.T) {
	e, rec := testEngine(t, Config{}, day0.Add(-time.Hour))
	rec.fail = true
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	for i := 0; i < 6; i++ {
		at := day0.Add(time.Duration(i) * 3 * time.Hour)
		tok := fmt.Sprintf("cpsess88888888%02d", i)
		e.OnAccessLine(edge(at, ipThief, "shopacct", "GET", "/"+tok+"/frontend/jupiter/index.html"))
		e.OnAccessLine(edge(at.Add(time.Minute), ipThief, "shopacct", "POST", "/"+tok+"/execute/Email/passwd_pop"))
		e.Tick(at.Add(20 * time.Minute))
	}
	if len(rec.got) != 1 || len(rec.rows) != 0 || len(e.hist.Rows) != 1 {
		t.Fatalf("alerts %d, rows %d, waiting %d", len(rec.got), len(rec.rows), len(e.hist.Rows))
	}
	rec.fail = false
	e.Tick(day0.Add(48 * time.Hour))
	if len(rec.rows) != 1 || len(e.hist.Rows) != 0 || rec.rows[0].Key != "takeover:shopacct:US" {
		t.Fatalf("the waiting row: %+v", rec.rows)
	}
	if e.hist.all("shopacct").CCDays["US"] != 0 {
		t.Fatal("the thief's country was learned")
	}
}

// A restart (a new engine on the saved store) inside a published session's
// window: the same token's later actions publish nothing again.
func TestPublishedSurvivesARestart(t *testing.T) {
	e, rec := testEngine(t, Config{}, day0.Add(-time.Hour))
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	tok := "cpsess8888888899"
	e.OnAccessLine(edge(day0, ipThief, "shopacct", "GET", "/"+tok+"/frontend/jupiter/index.html"))
	e.OnAccessLine(edge(day0.Add(time.Minute), ipThief, "shopacct", "POST", "/"+tok+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(day0.Add(time.Minute), ipThief, tok, phpPart))
	e.Tick(day0.Add(2 * time.Minute))
	if len(rec.got) != 1 {
		t.Fatalf("want 1 finding, got %+v", rec.got)
	}
	e2 := newEngine(Config{}, e.hist, day0.Add(3*time.Minute))
	e2.geo, e2.publish, e2.record = e.geo, rec.publish, rec.record
	e2.OnAccessLine(edge(day0.Add(4*time.Minute), ipThief, "shopacct", "POST", "/"+tok+"/execute/Email/passwd_pop"))
	e2.Tick(day0.Add(time.Hour))
	if len(rec.got) != 1 {
		t.Fatalf("published again after a restart: %+v", rec.got)
	}
	if e.hist.all("shopacct").CCDays["US"] != 0 {
		t.Fatal("the published session was learned after the restart")
	}
}

// Sessions that started before the engine began judging (the history being
// built from the old log) are learned, never published.
func TestSeedIsLearnOnly(t *testing.T) {
	e, rec := testEngine(t, Config{}, day0.Add(time.Hour))
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	tok := "cpsess9999999999"
	e.OnAccessLine(edge(day0, ipThief, "shopacct", "GET", "/"+tok+"/frontend/jupiter/index.html"))
	e.OnAccessLine(edge(day0.Add(time.Minute), ipThief, "shopacct", "POST", "/"+tok+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(day0.Add(time.Minute), ipThief, tok, phpPart))
	e.Tick(day0.Add(2 * time.Hour))
	if len(rec.got) != 0 {
		t.Fatalf("a seeded session was published: %+v", rec.got)
	}
}

func TestParseAccess(t *testing.T) {
	at := time.Date(2026, 12, 21, 17, 31, 58, 0, time.UTC)
	for _, tc := range []struct {
		name, line, client, user, token, path string
		port                                  int
	}{
		{"edge", edge(at, ipThief, "shopacct", "GET", "/cpsess1234567890/frontend/jupiter/index.html?x=1"), ipThief, "shopacct", "cpsess1234567890", "/frontend/jupiter/index.html", 2083},
		// a client's own X-Forwarded-For entries come before the edge's
		{"spoofed xff", accessLine(at, "127.0.0.1", "shopacct", "GET", "/cpsess1234567890/", 200, "192.0.2.1, "+ipThief, 2083), ipThief, "shopacct", "cpsess1234567890", "/", 2083},
		{"proxy subdomain", accessLine(at, ipHome, "info@shop.example.gr", "POST", "/login/?login_only=1", 200, ipHome, 443), ipHome, "info@shop.example.gr", "", "/login/", 443},
		{"direct ignores xff", accessLine(at, ipHome, "shopacct", "GET", "/cpsess1/", 200, ipThief, 2083), ipHome, "shopacct", "", "/cpsess1/", 2083},
		{"local", accessLine(at, "127.0.0.1", "", "GET", "/.__cpanel__service__check__./serviceauth", 200, "-", 2086), "", "", "", "/.__cpanel__service__check__./serviceauth", 2086},
	} {
		r, ok := parseAccess(tc.line)
		if !ok {
			t.Fatalf("%s: unparsed %q", tc.name, tc.line)
		}
		if r.Client != tc.client || r.User != tc.user || r.Token != tc.token || r.Path != tc.path || r.Port != tc.port || !r.At.Equal(at) {
			t.Errorf("%s: %+v", tc.name, r)
		}
	}
	for _, bad := range []string{"", "garbage", `1.2.3.4 - u [bad] "GET / HTTP/1.1" 200 0`} {
		if _, ok := parseAccess(bad); ok {
			t.Errorf("parsed %q", bad)
		}
	}
}

func TestParseSessionNew(t *testing.T) {
	s, ok := parseSessionNew("[2026-12-21 16:39:00 +0200] info [cpaneld] 127.0.0.1 NEW shopacct:AbCdEfGh12345672 address=127.0.0.1,app=cpaneld,creator=resell1,method=handle_auth_transfer,path=xfercpanel")
	if !ok || s.User != "shopacct" || s.ID != "AbCdEfGh12345672" || s.Creator != "resell1" || s.Method != "handle_auth_transfer" || s.Path != "xfercpanel" || s.At.Hour() != 14 {
		t.Fatalf("%+v %v", s, ok)
	}
	if _, ok := parseSessionNew("[2026-12-21 19:31:58 +0200] info [cpaneld] 127.0.0.1 PURGE shopacct:x:create_user_session loadsession"); ok {
		t.Fatal("a PURGE line parsed")
	}
}

func TestParseBodyFacts(t *testing.T) {
	u, ok := parseBodyFacts(bodyLine(day0, ipThief, "cpsess1234567890", phpPart+" F:file-1:.jpg:image/jpeg:image:100 F:file-2:-:-:text:3!name:php_tag"))
	if !ok || u.Token != "cpsess1234567890" || len(u.Files) != 3 {
		t.Fatalf("%+v", u)
	}
	if f := u.Files[0]; f.Ext != "php" || f.Class != "php" || !f.executable() || strings.Join(f.Markers, " ") != "php_tag sg_server sg_get b64_decode fput_contents" {
		t.Fatalf("%+v", f)
	}
	if u.Files[1].executable() || u.Files[2].executable() || len(u.Files[2].Markers) != 0 {
		t.Fatalf("%+v", u.Files)
	}
}

func TestClassify(t *testing.T) {
	for uri, want := range map[string]string{
		"/execute/Fileman/upload_files": actUpload,
		"/execute/Fileman/list_files":   "",
		"/execute/Email/passwd_pop":     actMailPasswd,
		"/execute/Email/add_pop":        actMailAdd,
		"/execute/Ftp/add_ftp":          actFTPAdd,
		"/execute/SSH/import_key":       actSSHKey,
		"/websocket/Shell":              actTerminal,
		"/json-api/cpanel?cpanel_jsonapi_version=2&cpanel_jsonapi_module=Cron&cpanel_jsonapi_func=add_line&command=x": actCron,
		"/json-api/cpanel?cpanel_jsonapi_version=2&cpanel_jsonapi_module=Cron&cpanel_jsonapi_func=remove_line&line=1": "",
		"/json-api/cpanel": "",
	} {
		r, ok := parseAccess(edge(day0, ipThief, "shopacct", "POST", "/cpsess1234567/"+strings.TrimPrefix(uri, "/")))
		if !ok {
			t.Fatalf("unparsed %s", uri)
		}
		if got := classify(r); got != want {
			t.Errorf("%s: %q, want %q", uri, got, want)
		}
	}
	r, _ := parseAccess(accessLine(day0, "127.0.0.1", "shopacct", "POST", "/cpsess1234567/execute/Email/passwd_pop", 403, ipThief, 2083))
	if classify(r) != "" {
		t.Error("a refused request counted")
	}
}

func TestHistorySaveLoad(t *testing.T) {
	now := day0
	h := newHistory(now.AddDate(0, 0, -10))
	h.learn("shopacct", "", "GR", 6799, now.AddDate(0, 0, -2))
	h.learn("shopacct", "", "GR", 6799, now.AddDate(0, 0, -2))
	h.learn("shopacct", "", "GR", 6799, now.AddDate(0, 0, -1))
	h.learn("old", "", "DE", 3320, now.AddDate(0, 0, -100))
	h.Pos["/x"] = filePos{Inode: 7, Offset: 99}
	h.prune(now, 90)
	if err := h.save(HistoryPath, now); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(HistoryPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi, err)
	}
	g, ok, _ := loadHistory(HistoryPath, now)
	if !ok || g.Accounts["old"] != nil || g.Pos["/x"].Offset != 99 || !g.SavedAt.Equal(now) {
		t.Fatalf("%+v %v", g, ok)
	}
	v := g.all("shopacct")
	if v.PwDays != 2 || v.CCDays["GR"] != 2 || v.ASNs["AS6799"] != 2 || v.singleASN(2) != "AS6799" || v.singleASN(3) != "" {
		t.Fatalf("%+v", v)
	}
	// a store that does not parse is kept aside, never overwritten; one that
	// cannot be read is an error, not a first run
	for _, bad := range []string{"", "{"} {
		if err := os.WriteFile(HistoryPath, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok, err := loadHistory(HistoryPath, now); ok || err != nil {
			t.Fatalf("%q: ok=%v err=%v", bad, ok, err)
		}
		aside := fmt.Sprintf("%s.bad-%d", HistoryPath, now.Unix())
		if raw, err := os.ReadFile(aside); err != nil || string(raw) != bad {
			t.Fatalf("%q not kept: %q %v", bad, raw, err)
		}
		os.Remove(aside)
	}
	if _, ok, err := loadHistory(t.TempDir(), now); ok || err == nil {
		t.Fatalf("an unreadable store read as none: ok=%v err=%v", ok, err)
	}
	// a clock far ahead forgets nothing
	g.prune(now.AddDate(2, 0, 0), 90)
	if g.Accounts["shopacct"] == nil {
		t.Fatal("a wrong clock emptied the history")
	}
}
