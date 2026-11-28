package webdetector

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSecCHUAMajor(t *testing.T) {
	cases := []struct {
		h    string
		want int
	}{
		{`"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"`, 140},
		{`"Microsoft Edge";v="141", "Not?A_Brand";v="8", "Chromium";v="141"`, 141},
		{`"Google Chrome";v="139", "Not)A;Brand";v="99"`, 139}, // no Chromium brand: Google Chrome
		{`"Opera";v="125", "Chromium";v="141"`, 141},           // the vendor brand is never read
		{`"Brave";v="140"`, 0},                // neither brand
		{`"Chromium";v="140.0.7339.80"`, 140}, // a full version
		{`"Chromium";v="abc"`, 0},             // not a number
		{`"Chromium";v="9999"`, 0},            // out of bound
		{``, 0},
		{strings.Repeat("x", 600), 0},
	}
	for _, c := range cases {
		if got := secCHUAMajor(c.h); got != c.want {
			t.Errorf("secCHUAMajor(%q) = %d, want %d", c.h, got, c.want)
		}
	}
}

func TestAcceptLangFirst(t *testing.T) {
	cases := map[string]string{
		"el-GR,el;q=0.9,en-US;q=0.8,en;q=0.7": "el-gr",
		"en-US":                               "en-us",
		"de;q=0.9":                            "de",
		" fr-FR , fr":                         "fr-fr",
		"*":                                   "",
		"":                                    "",
		"e\"l":                                "",
	}
	for h, want := range cases {
		if got := acceptLangFirst(h); got != want {
			t.Errorf("acceptLangFirst(%q) = %q, want %q", h, got, want)
		}
	}
}

func TestTZCountryClass(t *testing.T) {
	cases := []struct{ zone, cc, want string }{
		{"Europe/Athens", "GR", "match"},
		{"Europe/Athens", "gr", "match"},
		{"Asia/Nicosia", "CY", "match"},
		{"Europe/Athens", "DE", "mismatch"},
		{"America/New_York", "CO", "mismatch"},
		{"Asia/Calcutta", "IN", "match"},     // an ICU link name, resolved through links.tab
		{"Europe/Kiev", "UA", "match"},       // the same
		{"Europe/Copenhagen", "DK", "match"}, // zone.tab's own row
		{"Europe/Berlin", "SE", "match"},     // zone1970.tab's shared row
		{"UTC", "US", "utc"},
		{"Etc/UTC", "GR", "utc"},
		{"Etc/Universal", "GR", "utc"}, // a link to Etc/UTC
		{"Etc/GMT+3", "BR", "unknown"},
		{"Mars/Olympus", "GR", "unknown"},
	}
	for _, c := range cases {
		if got := tzCountryClass(c.zone, c.cc); got != c.want {
			t.Errorf("tzCountryClass(%q, %q) = %q, want %q", c.zone, c.cc, got, c.want)
		}
	}
}

func TestUACHClass(t *testing.T) {
	i := func(n int) *int { return &n }
	cases := []struct {
		name    string
		family  string
		uaMajor int
		hdr     int
		uab     *int
		want    string
	}{
		{"header agrees", "Chrome", 140, 140, nil, "match"},
		{"page agrees, no header", "Chrome", 140, 0, i(140), "match"},
		{"the farm's spread UA", "Chrome", 133, 140, i(140), "mismatch:140"},
		{"header and page disagree", "Chrome", 140, 140, i(139), "split"},
		{"a Chrome UA with no hints", "Chrome", 140, 0, nil, "none"},
		{"CriOS has no hints", "CriOS", 140, 0, nil, ""},
		{"no Chrome major", "Firefox", 0, 140, nil, ""},
	}
	for _, c := range cases {
		sig := &humanitySignals{UAB: c.uab}
		if got := uaCHClass(c.family, c.uaMajor, c.hdr, sig); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The page strings are re-bounded and charset-checked at the parse choke
// point: no client string reaches a line as sent.
func TestSanitizeConsistency(t *testing.T) {
	sig := parseHumanityBody([]byte(`{"v":1,"tz":"Europe/Athens\" x=1","lng":"el-GR,en","uab":0,"sw":-1,"sh":200000,"saw":1920,"sah":1040}`))
	if sig == nil {
		t.Fatal("payload did not parse")
	}
	if sig.TZ != "" || sig.LNG != "" || sig.UAB != nil || sig.SW != nil || sig.SH != nil {
		t.Fatalf("not dropped: %+v", sig)
	}
	if sig.SAW == nil || *sig.SAW != 1920 {
		t.Fatalf("a valid size was dropped: %+v", sig)
	}
	ok := parseHumanityBody([]byte(`{"v":1,"tz":"America/Argentina/Buenos_Aires","lng":"pt-BR","uab":140}`))
	if ok.TZ != "America/Argentina/Buenos_Aires" || ok.LNG != "pt-BR" || ok.UAB == nil {
		t.Fatalf("valid readings dropped: %+v", ok)
	}
}

// The readings render in their fixed order, each only when known, after the
// corpus readings, and decide nothing.
func TestConsistencySuffix(t *testing.T) {
	sig := parseHumanityBody([]byte(`{"v":1,"wd":false,"ptr":0,"tch":0,"key":0,"ow":1936,"oh":1056,"tz":"America/New_York","lng":"en-US","uab":140,"sw":1920,"sh":1080,"saw":1920,"sah":1040}`))
	s := ChallengeSolve{
		UA:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
		UAFamily: "Chrome", UAMajor: 133, HumanityScored: true, CountryISO: "CO", IP: "198.51.100.7",
	}
	h := http.Header{}
	h.Set("Sec-CH-UA", `"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"`)
	h.Set("Accept-Language", "es-CO,es;q=0.9")
	s.setRequestHints(h)
	s.observeConsistency(sig)
	want := " ua_ch=mismatch:140 tz=America/New_York tz_cc=mismatch lang=en-US lang_hdr=mismatch scr=1920x1080,1920x1040,1936x1056"
	if got := s.ConsistencySuffix(); got != want {
		t.Fatalf("suffix:\n got %q\nwant %q", got, want)
	}
	if !strings.HasSuffix(s.CorpusSuffix(), want) {
		t.Fatalf("CorpusSuffix does not end with the readings: %q", s.CorpusSuffix())
	}
	if !strings.HasSuffix(s.RejectLine(), want) {
		t.Fatalf("reject line does not carry them last: %q", s.RejectLine())
	}

	// Unscored: nothing. No payload, a Chrome UA without hints: only ua_ch.
	if (ChallengeSolve{UACH: "none"}).ConsistencySuffix() != "" {
		t.Fatal("an unscored solve rendered readings")
	}
	bare := ChallengeSolve{UAFamily: "Chrome", UAMajor: 140, HumanityScored: true}
	bare.observeConsistency(nil)
	if got := bare.ConsistencySuffix(); got != " ua_ch=none" {
		t.Fatalf("no payload: %q", got)
	}
	// No country: tz without tz_cc; no header: lang without lang_hdr; no
	// screen: no scr.
	part := ChallengeSolve{HumanityScored: true}
	part.observeConsistency(parseHumanityBody([]byte(`{"v":1,"tz":"Europe/Athens","lng":"el"}`)))
	if got := part.ConsistencySuffix(); got != " tz=Europe/Athens lang=el" {
		t.Fatalf("partial: %q", got)
	}

	// Scored by nothing: the same report with and without the readings
	// scores the same.
	ua := s.UA
	base := `"v":1,"wd":false,"ow":0,"oh":0,"ptr":0,"tch":0,"key":0`
	hs1, t1 := scoreHumanity(parseHumanityBody([]byte(`{`+base+`}`)), ua)
	hs2, t2 := scoreHumanity(parseHumanityBody([]byte(`{`+base+`,"tz":"UTC","lng":"en-US","uab":99,"sw":800,"sh":600,"saw":800,"sah":600}`)), ua)
	if hs1 != hs2 || strings.Join(t1, ",") != strings.Join(t2, ",") {
		t.Fatalf("the readings moved the score: %d %v vs %d %v", hs1, t1, hs2, t2)
	}
}

// The page's probes, run for real under node with a stub browser: what they
// post, and that the daemon parses it.
func TestChallengePageConsistencyProbes(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is required in CI for the challenge-page collector test")
		}
		t.Skip("node not installed")
	}
	page := fmt.Sprintf(challengeHTML(), "h.example", `"t"`, `"p"`, `"/"`, 1)
	start := strings.Index(page, "  var HS = {")
	end := strings.Index(page, "  function b64urlToBytes")
	if start < 0 || end < start {
		t.Fatal("collector markers not found in the page")
	}
	collector := page[start:end]
	run := func(t *testing.T, prelude string) map[string]any {
		t.Helper()
		js := `
var window = { addEventListener: function () {}, outerWidth: 1366, outerHeight: 728, devicePixelRatio: 1 };
var navigator = { webdriver: false, maxTouchPoints: 0, hardwareConcurrency: 4 };
var document = { createElement: function () { return { getContext: function () { return null; } }; } };
function requestAnimationFrame() {}
` + prelude + "\n" + collector + "\nprocess.stdout.write(hsBody());\n"
		f := filepath.Join(t.TempDir(), "probes.js")
		if err := os.WriteFile(f, []byte(js), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(node, f).Output()
		if err != nil {
			t.Fatalf("node: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("hsBody is not JSON: %q", out)
		}
		if parseHumanityBody(out) == nil {
			t.Fatalf("the daemon cannot parse the page's body: %q", out)
		}
		return m
	}
	t.Run("a Chrome-like browser reports every reading", func(t *testing.T) {
		m := run(t, `
navigator.languages = ['el-GR', 'el', 'en'];
navigator.userAgentData = { brands: [{ brand: 'Not=A?Brand', version: '24' }, { brand: 'Google Chrome', version: '140' }, { brand: 'Chromium', version: '140' }] };
window.screen = { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040 };
Intl.DateTimeFormat = function () { return { resolvedOptions: function () { return { timeZone: 'Europe/Athens' }; } }; };
`)
		if m["tz"] != "Europe/Athens" || m["lng"] != "el-GR" || m["uab"] != float64(140) ||
			m["sw"] != float64(1920) || m["sh"] != float64(1080) || m["saw"] != float64(1920) || m["sah"] != float64(1040) {
			t.Fatalf("readings: %v", m)
		}
	})
	t.Run("a browser without them omits them", func(t *testing.T) {
		m := run(t, `Intl.DateTimeFormat = function () { throw new Error('no Intl'); };`)
		for _, k := range []string{"tz", "lng", "uab", "sw", "sh", "saw", "sah"} {
			if _, ok := m[k]; ok {
				t.Fatalf("%s reported without a source: %v", k, m)
			}
		}
	})
	t.Run("navigator.language is the fallback; a GREASE-only brand list is no reading", func(t *testing.T) {
		m := run(t, `
navigator.language = 'de-DE';
navigator.userAgentData = { brands: [{ brand: 'Not_A Brand', version: '8' }, { brand: 'Brave', version: '140' }] };
`)
		if m["lng"] != "de-DE" {
			t.Fatalf("lng: %v", m)
		}
		if _, ok := m["uab"]; ok {
			t.Fatalf("uab from a vendor brand: %v", m)
		}
	})
}

// End to end: the verify request's own Sec-CH-UA and Accept-Language reach
// the solve (setRequestHints at the call site), and the page's readings ride
// the solved event.
func TestVerify_ConsistencyReadingsFromTheRequest(t *testing.T) {
	base, capt := startVerifyServer(t)
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"
	hdr := map[string]string{
		"Sec-CH-UA":       `"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"`,
		"Accept-Language": "en-US,en;q=0.9",
	}
	n, _ := capt.counts()
	resp := postVerifyHdr(t, base, "203.0.113.42", "shop.example.com", ua, `{"v":1,"tz":"UTC","lng":"en-US","uab":140}`, hdr)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d, want the solved redirect", resp.StatusCode)
	}
	capt.mu.Lock()
	defer capt.mu.Unlock()
	if len(capt.solved) != n+1 {
		t.Fatalf("no solve recorded")
	}
	s := capt.solved[n]
	if s.UACH != "mismatch:140" || s.TZ != "UTC" || s.Lang != "en-US" || s.LangHdr != "match" {
		t.Fatalf("readings: ua_ch=%q tz=%q lang=%q lang_hdr=%q", s.UACH, s.TZ, s.Lang, s.LangHdr)
	}
	if !strings.Contains(s.HumanitySuffix(), " ua_ch=mismatch:140 tz=UTC") {
		t.Fatalf("suffix: %q", s.HumanitySuffix())
	}
}
