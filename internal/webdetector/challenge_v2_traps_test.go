package webdetector

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func testTrapSig(ip, ua, cookie string) string { return trapSigOfToken(issueToken(ip, ua, cookie)) }

// captureTrapLog collects trap lines for the test.
func captureTrapLog(t *testing.T) func() []string {
	var mu sync.Mutex
	var lines []string
	old := trapLog
	trapLog = func(l string) { mu.Lock(); lines = append(lines, l); mu.Unlock() }
	t.Cleanup(func() { trapLog = old })
	return func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), lines...) }
}

// A trap hit is bound only to the client whose page carried it: the same IP,
// UA and cfm_chal value.
func TestTrapHit_Binding(t *testing.T) {
	const ip, cookie = "203.0.113.5", "c1"
	sig := testTrapSig(ip, pixelTestUA, cookie)
	if sig == testTrapSig(ip, pixelTestUA, "c2") || sig == testTrapSig("203.0.113.6", pixelTestUA, cookie) || sig == testTrapSig(ip, "other", cookie) {
		t.Fatal("the signature does not bind IP, UA and cookie")
	}
	for code, want := range trapKinds {
		if trapCode(want) != code {
			t.Fatalf("trapCode(%q) = %q", want, trapCode(want))
		}
		kind, bound, ok := trapHit(pixelReq(http.MethodGet, trapURL(want, sig), ip, cookie), ip)
		if !ok || !bound || kind != want {
			t.Errorf("%s: kind=%q ok=%v bound=%v", want, kind, ok, bound)
		}
	}
	long := strings.Repeat("x", pixelMaxCookieLen+1)
	cases := []struct {
		name, url, ip, cookie string
		ok, bound             bool
	}{
		{"another client's page", trapURL("comment", sig), "198.51.100.9", cookie, true, false},
		{"another cookie", trapURL("comment", sig), ip, "c2", true, false},
		{"no cookie", trapURL("comment", sig), ip, "", true, false},
		{"a cookie over the pixel's cap", trapURL("comment", testTrapSig(ip, pixelTestUA, long)), ip, long, true, false},
		{"forged signature", trapURL("comment", "AAAAAAAAAAAAAAAA"), ip, cookie, true, false},
		{"no signature", "/__cfm_verify?r=b", ip, cookie, true, false},
		{"unknown code", "/__cfm_verify?r=z&s=" + sig, ip, cookie, false, false},
		{"a readable name is not a code", "/__cfm_verify?r=comment&s=" + sig, ip, cookie, false, false},
	}
	for _, c := range cases {
		_, bound, ok := trapHit(pixelReq(http.MethodGet, c.url, c.ip, c.cookie), c.ip)
		if ok != c.ok || bound != c.bound {
			t.Errorf("%s: ok=%v bound=%v, want %v %v", c.name, ok, bound, c.ok, c.bound)
		}
	}
}

func TestServeTrap(t *testing.T) {
	trapRates.reset()
	resetTrapLogForTest()
	t.Cleanup(func() { trapRates.reset(); resetTrapLogForTest() })
	lines := captureTrapLog(t)
	r := pixelReq(http.MethodGet, trapURL("comment", testTrapSig("203.0.113.5", pixelTestUA, "c1")), "203.0.113.5", "c1")
	if !isTrapRequest(r) || isPixelRequest(r) {
		t.Fatal("a trap URL is not routed as a trap")
	}
	if isTrapRequest(pixelReq(http.MethodPost, "/__cfm_verify?r=b", "x", "")) ||
		isTrapRequest(pixelReq(http.MethodGet, "/__cfm_verify?m=1", "x", "")) {
		t.Fatal("isTrapRequest")
	}
	rec := httptest.NewRecorder()
	serveTrap(rec, r)
	if rec.Code != http.StatusNoContent || rec.Body.Len() != 0 ||
		!strings.Contains(rec.Header().Get("Cache-Control"), "no-store") ||
		rec.Header().Get("X-Robots-Tag") == "" {
		t.Fatalf("status %d, %d bytes, cache %q", rec.Code, rec.Body.Len(), rec.Header().Get("Cache-Control"))
	}
	if got := lines(); len(got) != 1 || !strings.HasPrefix(got[0], "[challenge] trap=comment bound=1 ip=203.0.113.5 ") {
		t.Fatalf("lines = %q", got)
	}
	// An unknown code is answered the same and logged nowhere.
	rec = httptest.NewRecorder()
	serveTrap(rec, pixelReq(http.MethodGet, "/__cfm_verify?r=zz", "203.0.113.5", "c1"))
	if rec.Code != http.StatusNoContent || len(lines()) != 1 {
		t.Fatalf("unknown code: status %d, lines %d", rec.Code, len(lines()))
	}
	// Its own per-client limit, the pixel's budget: past it a
	// 429; one line per client, kind and binding per window.
	trapRates.reset()
	resetTrapLogForTest()
	n := len(lines())
	burst := pixelRateBurst
	var last int
	for i := 0; i <= burst; i++ {
		rec = httptest.NewRecorder()
		serveTrap(rec, pixelReq(http.MethodGet, "/__cfm_verify?r=b", "203.0.113.7", ""))
		last = rec.Code
	}
	if last != http.StatusTooManyRequests || len(lines()) != n+1 {
		t.Fatalf("over the limit: status %d, %d new lines (want 1)", last, len(lines())-n)
	}
	// A forged unbound hit cannot swallow the client's real bound one.
	trapRates.reset()
	sig := testTrapSig("203.0.113.8", pixelTestUA, "c8")
	serveTrap(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?r=c&s=forged", "203.0.113.8", ""))
	serveTrap(httptest.NewRecorder(), pixelReq(http.MethodGet, trapURL("css_hidden", sig), "203.0.113.8", "c8"))
	got := lines()
	if len(got) != n+3 || !strings.Contains(got[len(got)-1], "trap=css_hidden bound=1 ip=203.0.113.8 ") {
		t.Fatalf("bound after unbound: %q", got[n:])
	}
	n = len(got)
	// Another kind from the same client is its own line.
	rec = httptest.NewRecorder()
	trapRates.reset()
	serveTrap(rec, pixelReq(http.MethodGet, "/__cfm_verify?r=a", "203.0.113.7", ""))
	if len(lines()) != n+1 {
		t.Fatalf("another kind: %d new lines", len(lines())-n)
	}
}

func TestTrapLine(t *testing.T) {
	got := trapLine("css_hidden", true, "203.0.113.5", "www.example.gr", "", `bot "x"`)
	want := `[challenge] trap=css_hidden bound=1 ip=203.0.113.5 host=www.example.gr tls_fp=- ua="bot \"x\""`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// The markup carries each link trap where only a scraper finds it, the hidden
// block that holds the field and the signature for the confirm step's decoy,
// no readable trap name, and nothing a person can reach.
func TestTrapPageHTML(t *testing.T) {
	sig := "SIGsig_-0"
	h := trapPageHTML(sig)
	for _, want := range []string{
		`<!-- <a href="/__cfm_verify?r=b&s=` + sig + `">`,
		`<script type="ignore"><a href="/__cfm_verify?r=a&s=` + sig + `">`,
		`<div id="cfm-hp" hidden style="display:none" aria-hidden="true" data-k="` + sig + `">`,
		`<a href="/__cfm_verify?r=c&s=` + sig + `" tabindex="-1">`,
		`<input type="text" name="website" id="cfm-hf" tabindex="-1" autocomplete="off" value="">`,
	} {
		if !strings.Contains(h, want) {
			t.Errorf("missing %s", want)
		}
	}
	page := challengeHTML()
	for _, word := range []string{"trap=", "?trap", "honeypot"} {
		if strings.Contains(h, word) || strings.Contains(page, "'/__cfm_verify?"+word) {
			t.Errorf("the page names its traps (%q)", word)
		}
	}
	// Right after the page's last script.
	if i := strings.LastIndex(page, "</script>"); i < 0 || i != strings.Index(page, "</script>\n  %s\n") {
		t.Fatal("the trap block is not placed after the page script")
	}
	// The decoy shares neither the real button's element, class nor text,
	// so a strict locator for the real one still matches once.
	if !strings.Contains(page, "var d = document.createElement('input');") || !strings.Contains(page, "d.type = 'submit';") ||
		!strings.Contains(page, "d.value = 'Next';") ||
		strings.Contains(page, "d.className") || strings.Contains(page, "d.textContent") {
		t.Fatal("the decoy shares the real button's element, class or text")
	}
	if strings.Index(page, "card.appendChild(d);") < strings.Index(page, "card.appendChild(b);") ||
		!strings.Contains(page, "d.hidden = true;") || !strings.Contains(page, "d.style.display = 'none';") || !strings.Contains(page, "d.tabIndex = -1;") ||
		!strings.Contains(page, "d.addEventListener('click', function (ev) { try { cfmClkSet(HS, {}); } catch (e) {} cfmConfirmClick(ev, cfmTrap, go); });") ||
		!strings.Contains(page, `b.addEventListener('click', function (ev) {
          try {
            cfmClkSet(HS, cfmClkFields(ck, ev, b.getBoundingClientRect(), Date.now()));
            if (ev.isTrusted !== false) document.removeEventListener('mousemove', ckMove, {passive: true});
          } catch (e) {}
          cfmConfirmClick(ev, null, go);
        });`) {
		t.Fatal("the decoy button is not after the real one, hidden and sharing its click")
	}
	if !strings.Contains(page, "function postVerify(sol, ctok, clicked) {\n    cfmCheckHF();") {
		t.Fatal("the hidden field is not checked at the POST")
	}
}

// The page's trap logic, run in node: the decoy reports itself whatever the
// click, an untrusted click goes nowhere on either button, a trusted one goes
// on; the hidden field reads filled only with a value.
func TestChallengePage_TrapLogic(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is required in CI for the challenge-page trap test")
		}
		t.Skip("node not installed")
	}
	page := challengeHTML()
	begin, end := strings.Index(page, "// BEGIN cfmTrapLogic"), strings.Index(page, "// END cfmTrapLogic")
	if begin < 0 || end < begin {
		t.Fatal("cfmTrapLogic markers not found")
	}
	script := page[begin:end] + `
const assert = require("assert");
let traps = [], gone = 0;
const trap = (c) => traps.push(c), go = () => { gone++; };
assert.strictEqual(cfmConfirmClick({isTrusted: false}, trap, go), false);
assert.deepStrictEqual(traps, ["d"]); assert.strictEqual(gone, 0);
assert.strictEqual(cfmConfirmClick({isTrusted: true}, trap, go), true);
assert.deepStrictEqual(traps, ["d", "d"]); assert.strictEqual(gone, 1);
assert.strictEqual(cfmConfirmClick({isTrusted: false}, null, go), false);
assert.strictEqual(cfmConfirmClick({isTrusted: true}, null, go), true);
assert.strictEqual(gone, 2); assert.deepStrictEqual(traps, ["d", "d"]);
assert.strictEqual(cfmHFFilled(null), false);
assert.strictEqual(cfmHFFilled({value: ""}), false);
assert.strictEqual(cfmHFFilled({value: "x"}), true);
`
	fn := filepath.Join(t.TempDir(), "traps.js")
	if err := os.WriteFile(fn, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, fn).CombinedOutput(); err != nil {
		t.Fatalf("trap logic: %v\n%s", err, out)
	}
}

// Through the real verify handler: a trap GET is answered 204 (not the
// verify's 405) and logged.
func TestVerify_TrapEndToEnd(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	lines := captureTrapLog(t)
	base, _ := startVerifyServer(t)
	sig := testTrapSig("203.0.113.44", pixelTestUA, "pagecookie")
	req, _ := http.NewRequest(http.MethodGet, base+trapURL("css_hidden", sig), nil)
	req.Header.Set("User-Agent", pixelTestUA)
	req.Header.Set("X-Real-IP", "203.0.113.44")
	req.AddCookie(&http.Cookie{Name: "cfm_chal", Value: "pagecookie"})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("trap through the verify handler: %d", resp.StatusCode)
	}
	if got := lines(); len(got) != 1 || !strings.HasPrefix(got[0], "[challenge] trap=css_hidden bound=1 ip=203.0.113.44 ") {
		t.Fatalf("lines = %q", got)
	}
}

// The edge's line of a trap answer is left out of the engine's counts, like
// the pixel's: only the daemon's own 204 on the exact path, from the socket.
func TestIsTrapLine(t *testing.T) {
	for _, c := range []struct {
		method, uri string
		status      int
		bytes       int64
		want        bool
	}{
		{"GET", "/__cfm_verify?r=b&s=x", 204, 0, true},
		{"GET", "/__cfm_verify?s=x&r=b", 204, 0, true},
		{"HEAD", "/__cfm_verify?r=b", 204, 0, false},
		{"GET", "/__cfm_verify?r=b", 429, 13, false},
		{"GET", "/__cfm_verify?r=b", 200, 0, false},
		{"GET", "/__CFM_VERIFY?r=b", 204, 0, false},
		{"GET", "/__cfm_verify?m=1", 204, 0, false},
		{"GET", "/__cfm_verify", 204, 0, false},
		{"get", "/__cfm_verify?r=b", 204, 0, false},
	} {
		if got := isTrapLine(c.method, c.uri, c.status, c.bytes); got != c.want {
			t.Errorf("isTrapLine(%q, %q, %d, %d) = %v", c.method, c.uri, c.status, c.bytes, got)
		}
	}
	rec, _ := parseSocketTSV(pixelLine("GET", "/__cfm_verify?r=c&s=x", "204", "0") + "\tcfm_apache\t-\t-")
	if !rec.Pixel {
		t.Fatal("the socket line of a trap answer is counted")
	}
	rec, _ = parseTSV(pixelLine("GET", "/__cfm_verify?r=c&s=x", "204", "0"))
	if rec.Pixel {
		t.Fatal("a file tailer's line was marked (it may be an origin's log)")
	}
}

// The trap lines are bounded overall: a flood across many clients (bound=0
// needs no signature) writes at most the throttle's keys a minute.
func TestTrapLog_GlobalBound(t *testing.T) {
	trapRates.reset()
	resetTrapLogForTest()
	t.Cleanup(func() { trapRates.reset(); resetTrapLogForTest() })
	lines := captureTrapLog(t)
	for i := 0; i < trapLogOnce.maxKeys+500; i++ {
		ip := "2001:db8:" + strconv.FormatInt(int64(i/65536), 16) + ":" + strconv.FormatInt(int64(i%65536), 16) + "::1"
		serveTrap(httptest.NewRecorder(), pixelReq(http.MethodGet, "/__cfm_verify?r=b", ip, ""))
	}
	if n := len(lines()); n != trapLogOnce.maxKeys {
		t.Fatalf("%d trap lines for %d clients (bound %d)", n, trapLogOnce.maxKeys+500, trapLogOnce.maxKeys)
	}
}
