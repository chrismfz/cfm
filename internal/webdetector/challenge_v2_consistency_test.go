package webdetector

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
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
		{"Europe/Athens", "DE", "mismatch"}, // another Windows zone
		{"Europe/Istanbul", "GR", "mismatch"},
		{"America/New_York", "CO", "mismatch"},
		{"Asia/Calcutta", "IN", "match"},     // an ICU link name, resolved through links.tab
		{"Europe/Kiev", "UA", "match"},       // the same
		{"Europe/Copenhagen", "DK", "match"}, // zone.tab's own row
		{"Europe/Berlin", "SE", "match"},     // zone1970.tab's shared row
		{"UTC", "US", "utc"},
		{"Etc/UTC", "GR", "utc"},
		{"Etc/Universal", "GR", "utc"}, // a link to Etc/UTC
		{"Etc/GMT+3", "BR", "unknown"},
		{"America/Marigot", "MF", "match"},   // a link with its own zone.tab row
		{"Europe/Belgrade", "XK", "unknown"}, // a country the tables never list
		{"Europe/Belgrade", "RS", "match"},
		{"Mars/Olympus", "GR", "unknown"},
	}
	for _, c := range cases {
		if got := tzCountryClass(c.zone, c.cc); got != c.want {
			t.Errorf("tzCountryClass(%q, %q) = %q, want %q", c.zone, c.cc, got, c.want)
		}
	}
}

// Every row of both tables reads match for each of its own countries.
func TestTZCountryClass_EveryRowMatchesItsOwnCountries(t *testing.T) {
	for _, tab := range [][]byte{tzZoneTab, tzZone1970Tab} {
		for _, l := range strings.Split(string(tab), "\n") {
			if l == "" || l[0] == '#' {
				continue
			}
			f := strings.Split(l, "\t")
			if len(f) < 3 {
				continue
			}
			for _, cc := range strings.Split(f[0], ",") {
				if got := tzCountryClass(f[2], cc); got != "match" {
					t.Errorf("%s in %s: %q", f[2], cc, got)
				}
			}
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
		{"Firefox: no hints", "Firefox", 0, 0, nil, ""},
		// A WebKit / Gecko UA cannot send Client Hints: an engine lie.
		{"CriOS with the header", "CriOS", 144, 144, nil, "engine_lie"},
		{"Safari with the page reading", "Safari", 0, 0, i(140), "engine_lie"},
		{"Firefox with the header", "Firefox", 0, 140, nil, "engine_lie"},
		{"an unclassified UA with hints: not judged", "", 0, 140, nil, ""},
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
	if hi := parseHumanityBody([]byte(fmt.Sprintf(`{"v":1,"uab":%d}`, chromeMaxMajor))); hi.UAB != nil {
		t.Fatal("uab at chromeMaxMajor kept")
	}
	if top := parseHumanityBody([]byte(fmt.Sprintf(`{"v":1,"uab":%d}`, chromeMaxMajor-1))); top.UAB == nil {
		t.Fatal("uab below chromeMaxMajor dropped")
	}
	ok := parseHumanityBody([]byte(`{"v":1,"tz":"America/Argentina/Buenos_Aires","lng":"pt-BR","uab":140}`))
	if ok.TZ != "America/Argentina/Buenos_Aires" || ok.LNG != "pt-BR" || ok.UAB == nil {
		t.Fatalf("valid readings dropped: %+v", ok)
	}
}

// The readings render in their fixed order, each only when known, after the
// corpus readings, and decide nothing.
func TestConsistencySuffix(t *testing.T) {
	sig := parseHumanityBody([]byte(`{"v":1,"wd":false,"ptr":0,"tch":0,"key":0,"ow":1936,"oh":1056,"tz":"America/New_York","lng":"en-US","uab":140,"sw":1920,"sh":1080,"saw":1920,"sah":1040,"cvh":"0a1b2c3d","cvw":213.5,"fnt":48}`))
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	s := ChallengeSolve{
		UA:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
		UAFamily: "Chrome", UAMajor: 133, HumanityScored: true, CountryISO: "CO", IP: "198.51.100.7",
	}
	h := http.Header{}
	h.Set("Sec-CH-UA", `"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"`)
	h.Set("Accept-Language", "es-CO,es;q=0.9")
	s.setRequestHints(h)
	s.observeConsistency(sig, time.Now())
	want := " ua_ch=mismatch:140 tz=America/New_York tz_cc=mismatch lang=en-US lang_hdr=mismatch scr=1920x1080,1920x1040,1936x1056 scr_shape=normal cvh=0a1b2c3d cv_nets=1 cvw=213.5 fnt=dejavu+roboto fnt_os=mismatch"
	if got := s.ConsistencySuffix(); got != want {
		t.Fatalf("suffix:\n got %q\nwant %q", got, want)
	}
	if !strings.HasSuffix(s.CorpusSuffix(), want) {
		t.Fatalf("CorpusSuffix does not end with the readings: %q", s.CorpusSuffix())
	}
	if !strings.HasSuffix(s.RejectLine(), want) {
		t.Fatalf("reject line does not carry them last: %q", s.RejectLine())
	}

	// Log lines only: never in the history row (which scoped callers read)
	// or in sig=.
	p := s.historyPayload()
	for _, k := range []string{"ua_ch", "tz", "tz_cc", "lang", "lang_hdr", "scr", "scr_shape", "cvh", "cv_nets", "cvw", "fnt", "fnt_os"} {
		if _, ok := p[k]; ok {
			t.Fatalf("history payload carries %s: %v", k, p)
		}
	}
	s.sig = sig.sigFields()
	sm, _ := s.historyPayload()["sig"].(map[string]any)
	if sm == nil {
		t.Fatalf("payload sig missing: %v", s.historyPayload())
	}
	line := s.SignalSuffix()
	for _, k := range []string{"tz", "lng", "uab", "sw", "sh", "saw", "sah", "cvh", "cvw", "fnt"} {
		if _, ok := sm[k]; ok {
			t.Fatalf("payload sig carries %s: %v", k, sm)
		}
		if strings.Contains(line, "="+k+":") || strings.Contains(line, ","+k+":") {
			t.Fatalf("sig= carries %s: %q", k, line)
		}
	}

	// Unscored: nothing. No payload, a Chrome UA without hints: only ua_ch.
	if (ChallengeSolve{UACH: "none"}).ConsistencySuffix() != "" {
		t.Fatal("an unscored solve rendered readings")
	}
	bare := ChallengeSolve{UAFamily: "Chrome", UAMajor: 140, HumanityScored: true}
	bare.observeConsistency(nil, time.Now())
	if got := bare.ConsistencySuffix(); got != " ua_ch=none" {
		t.Fatalf("no payload: %q", got)
	}
	// No country: tz without tz_cc; no header: lang without lang_hdr; no
	// screen: no scr.
	part := ChallengeSolve{HumanityScored: true}
	part.observeConsistency(parseHumanityBody([]byte(`{"v":1,"tz":"Europe/Athens","lng":"el"}`)), time.Now())
	if got := part.ConsistencySuffix(); got != " tz=Europe/Athens lang=el" {
		t.Fatalf("partial: %q", got)
	}

	// Scored by nothing: the same report with and without the readings
	// scores the same.
	ua := s.UA
	base := `"v":1,"wd":false,"ow":0,"oh":0,"ptr":0,"tch":0,"key":0`
	hs1, t1 := scoreHumanity(parseHumanityBody([]byte(`{`+base+`}`)), ua)
	hs2, t2 := scoreHumanity(parseHumanityBody([]byte(`{`+base+`,"tz":"UTC","lng":"en-US","uab":99,"sw":800,"sh":600,"saw":800,"sah":600,"cvh":"0a1b2c3d","cvw":1,"fnt":0}`)), ua)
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
	run := func(t *testing.T, prelude string) map[string]any {
		t.Helper()
		return runChallengeCollector(t, node, prelude, "")
	}
	t.Run("a Chrome-like browser reports every reading", func(t *testing.T) {
		m := run(t, `
navigator.languages = ['el-GR', 'el', 'en'];
navigator.userAgentData = { brands: [{ brand: 'Not=A?Brand', version: '24' }, { brand: 'Google Chrome', version: '140' }, { brand: 'Chromium', version: '140.0.1' }] };
window.screen = { width: 1920.4, height: 1080, availWidth: 1920, availHeight: 1039.6 };
Intl.DateTimeFormat = function () { return { resolvedOptions: function () { return { timeZone: 'Europe/Athens' }; } }; };
`)
		if m["tz"] != "Europe/Athens" || m["lng"] != "el-GR" || m["uab"] != float64(140) ||
			m["sw"] != float64(1920) || m["sh"] != float64(1080) || m["saw"] != float64(1920) || m["sah"] != float64(1040) {
			t.Fatalf("readings: %v", m)
		}
	})
	t.Run("a browser without them omits them", func(t *testing.T) {
		m := run(t, `Intl.DateTimeFormat = function () { throw new Error('no Intl'); };`)
		for _, k := range []string{"tz", "lng", "uab", "sw", "sh", "saw", "sah", "cvh", "cvw", "fnt"} {
			if _, ok := m[k]; ok {
				t.Fatalf("%s reported without a source: %v", k, m)
			}
		}
	})
	t.Run("out-of-bound numbers are not sent (one would lose the whole report)", func(t *testing.T) {
		m := run(t, `
navigator.userAgentData = { brands: [{ brand: 'Chromium', version: '99999' }] };
window.screen = { width: 1e21, height: 1080, availWidth: 1920, availHeight: -1 };
`)
		for _, k := range []string{"uab", "sw", "sh", "saw", "sah"} {
			if _, ok := m[k]; ok {
				t.Fatalf("%s sent out of bound: %v", k, m)
			}
		}
	})
	t.Run("the page's bounds are the daemon's", func(t *testing.T) {
		page := challengeHTML()
		if !strings.Contains(page, fmt.Sprintf("bv < %d", chromeMaxMajor)) ||
			!strings.Contains(page, fmt.Sprintf("v <= %d", scrMax)) ||
			!strings.Contains(page, fmt.Sprintf("cvw <= %d", scrMax)) {
			t.Fatal("the page's uab / screen bounds drifted from chromeMaxMajor / scrMax")
		}
	})
	t.Run("the canvas and font probes", func(t *testing.T) {
		m := run(t, `
var ctx2d = { font: '', fillStyle: '', textBaseline: '', fillRect: function () {}, fillText: function () {},
  measureText: function (s) {
    // Segoe UI and DejaVu Sans are "installed": their stacks measure differently.
    if (this.font.indexOf('Segoe UI') >= 0 || this.font.indexOf('DejaVu Sans') >= 0) return { width: 555.5 };
    if (this.font.indexOf('16px') >= 0) return { width: 213.47265625 };
    return { width: this.font.indexOf('monospace') >= 0 ? 500 : 600 };
  } };
document.createElement = function () {
  return { getContext: function (k) { return k === '2d' ? ctx2d : null; }, toDataURL: function () { return 'data:image/png;base64,AAAA'; } };
};
`)
		if m["cvw"] != 213.47265625 || m["fnt"] != float64(1<<0|1<<4) {
			t.Fatalf("readings: %v", m)
		}
		h, _ := m["cvh"].(string)
		if !validCVH(h) {
			t.Fatalf("cvh %q is not 8 hex", h)
		}
		// The same render hashes the same.
		m2 := run(t, `document.createElement = function () { return { getContext: function (k) { return k === '2d' ? { measureText: function () { return { width: 1 }; }, fillRect: function () {}, fillText: function () {} } : null; }, toDataURL: function () { return 'data:image/png;base64,AAAA'; } }; };`)
		if m2["cvh"] != h {
			t.Fatalf("one render, two hashes: %v vs %v", m2["cvh"], h)
		}
	})
	t.Run("a canvas that throws keeps the rest of the report", func(t *testing.T) {
		m := run(t, `
navigator.languages = ['el-GR'];
var ctx2d = { fillRect: function () {}, fillText: function () {}, measureText: function () { return { width: 200 }; } };
document.createElement = function () { return { getContext: function (k) { return k === '2d' ? ctx2d : null; }, toDataURL: function () { throw new Error('tainted'); } }; };
`)
		// cvw is read before toDataURL, so it is kept; cvh and fnt are lost.
		if m["cvw"] != float64(200) {
			t.Fatalf("cvw: %v", m)
		}
		for _, k := range []string{"cvh", "fnt"} {
			if _, ok := m[k]; ok {
				t.Fatalf("%s sent: %v", k, m)
			}
		}
		if m["lng"] != "el-GR" || m["hc"] != float64(4) {
			t.Fatalf("the rest of the report was lost: %v", m)
		}
	})
	t.Run("the pixel and the voices", func(t *testing.T) {
		// The pixel's URL is the constant one the daemon answers (node fails
		// the run otherwise).
		pxURL := "\nif (window.cfmPx.src !== '/__cfm_verify?m=1') throw new Error('pixel src ' + window.cfmPx.src);\nwindow.cfmPx.onerror();\n"
		m := runChallengeCollector(t, node, `
function Image(w, h) {}
window.speechSynthesis = { getVoices: function () { return [1, 2, 3]; } };
`, pxURL)
		if m["pxv"] != float64(1) || m["pxs"] != float64(2) || m["vc"] != float64(3) || m["vl"] != float64(1) {
			t.Fatalf("readings: %v", m)
		}
		// The image still pending at the POST: pxs=3; one that loads by a
		// confirm re-post: pxs=1.
		m = runChallengeCollector(t, node, `function Image(w, h) {}`, "")
		if m["pxs"] != float64(3) {
			t.Fatalf("a pending pixel: %v", m)
		}
		m = runChallengeCollector(t, node, `function Image(w, h) {}`, "\nhsBody(); window.cfmPx.onload();\n")
		if m["pxs"] != float64(1) {
			t.Fatalf("a pixel that loaded after a first POST: %v", m)
		}
		m = runChallengeCollector(t, node, `function Image(w, h) {}`, "\nhsBody(); window.cfmPx.onerror();\n")
		if m["pxs"] != float64(2) {
			t.Fatalf("a pixel that failed after a first POST: %v", m)
		}
		// An empty list that then loads (voiceschanged): vl, with the count
		// read at POST time.
		voices := `
function Image(w, h) {}
var vlist = [], vfire = null;
window.speechSynthesis = { getVoices: function () { return vlist; }, addEventListener: function (t, fn) { if (t === 'voiceschanged') vfire = fn; } };
`
		m = runChallengeCollector(t, node, voices, "\nvlist = [1, 2]; vfire();\n")
		if m["vc"] != float64(2) || m["vl"] != float64(1) {
			t.Fatalf("after voiceschanged: %v", m)
		}
		// An empty list that never loads: vc=0 and no vl (the daemon then
		// reads voices_os unknown, never mismatch).
		m = runChallengeCollector(t, node, voices, "")
		if _, ok := m["vl"]; ok || m["vc"] != float64(0) {
			t.Fatalf("an empty list that never loaded: %v", m)
		}
		m = run(t, ``)
		if _, ok := m["pxs"]; ok {
			t.Fatalf("pxs without an Image: %v", m)
		}
		if _, ok := m["pxv"]; ok {
			t.Fatalf("pxv without an Image: %v", m)
		}
		if _, ok := m["vc"]; ok {
			t.Fatalf("vc without speechSynthesis: %v", m)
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

func TestScrShape(t *testing.T) {
	i := func(n int) *int { return &n }
	desk := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	phone := "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36"
	cases := []struct {
		name, ua string
		sig      *humanitySignals
		want     string
	}{
		{"a taskbar, a maximized window", desk, &humanitySignals{SW: i(1920), SH: i(1080), SAW: i(1920), SAH: i(1040), OW: i(1936), OH: i(1056)}, "normal"},
		{"no taskbar", desk, &humanitySignals{SW: i(1920), SH: i(1080), SAW: i(1920), SAH: i(1080), OW: i(1280), OH: i(800)}, "avail_eq"},
		{"window is the screen", desk, &humanitySignals{SW: i(1920), SH: i(1080), SAW: i(1920), SAH: i(1040), OW: i(1920), OH: i(1080)}, "win_eq"},
		{"both (headless)", desk, &humanitySignals{SW: i(800), SH: i(600), SAW: i(800), SAH: i(600), OW: i(800), OH: i(600)}, "avail_eq,win_eq"},
		{"a phone: no shape", phone, &humanitySignals{SW: i(360), SH: i(800), SAW: i(360), SAH: i(800)}, ""},
		{"no screen size", desk, &humanitySignals{OW: i(800), OH: i(600)}, ""},
		{"no avail or window: normal", desk, &humanitySignals{SW: i(1920), SH: i(1080)}, "normal"},
	}
	for _, c := range cases {
		if got := scrShape(c.ua, c.sig); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFontReadings(t *testing.T) {
	win := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	mac := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	linux := "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	if got := fntReading(0); got != "none" {
		t.Fatalf("fnt 0: %q", got)
	}
	if got := fntReading(1<<0 | 1<<1 | 1<<5); got != "segoe+consolas+roboto" {
		t.Fatalf("fnt: %q", got)
	}
	cases := []struct {
		ua   string
		bits int
		want string
	}{
		{win, 1 << 0, "match"},
		{win, 1 << 4, "mismatch"}, // a "Windows" with only DejaVu: a Linux box
		{mac, 1 << 2, "match"},
		{mac, 1<<4 | 1<<5, "mismatch"}, // the mac_sw farm's shape
		{linux, 1 << 4, ""},            // no font is certain on Linux
		{iphoneUA, 1 << 3, ""},         // a phone is never judged
	}
	for _, c := range cases {
		if got := fntOS(c.ua, c.bits); got != c.want {
			t.Errorf("fntOS(%q, %d) = %q, want %q", c.ua, c.bits, got, c.want)
		}
	}
}

func TestCanvasReadingsSanitizeAndRender(t *testing.T) {
	bad := parseHumanityBody([]byte(`{"v":1,"cvh":"ABCDEF12","cvw":-3,"fnt":64}`))
	if bad.CVH != "" || bad.CVW != nil || bad.FNT != nil {
		t.Fatalf("not dropped: %+v", bad)
	}
	if b := parseHumanityBody([]byte(`{"v":1,"cvh":"abc"}`)); b.CVH != "" {
		t.Fatal("a short cvh kept")
	}
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	sig := parseHumanityBody([]byte(`{"v":1,"cvh":"0a1b2c3d","cvw":213.47265625,"fnt":48}`))
	now := time.Now()
	var last ChallengeSolve
	for n, ip := range []string{"198.51.100.7", "203.0.113.9", "192.0.2.44"} {
		s := ChallengeSolve{HumanityScored: true, IP: ip, UA: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"}
		s.observeConsistency(sig, now)
		if s.CVNets != n+1 {
			t.Fatalf("cv_nets after %d networks: %d", n+1, s.CVNets)
		}
		last = s
	}
	want := " cvh=0a1b2c3d cv_nets=3 cvw=213.47 fnt=dejavu+roboto fnt_os=mismatch"
	if got := last.ConsistencySuffix(); got != want {
		t.Fatalf("suffix:\n got %q\nwant %q", got, want)
	}
}

// The page's font list is the daemon's, entry by entry and in order: the
// fnt bits mean fontNames[i] only while the page measures fontPageNames[i].
func TestFontNames_PageParity(t *testing.T) {
	m := regexp.MustCompile(`var FN = \[([^\]]*)\]`).FindStringSubmatch(challengeHTML())
	if m == nil {
		t.Fatal("the page's FN list was not found")
	}
	var page []string
	for _, q := range regexp.MustCompile(`'([^']*)'`).FindAllStringSubmatch(m[1], -1) {
		page = append(page, q[1])
	}
	if len(page) != len(fontPageNames) {
		t.Fatalf("page FN %v, daemon %v", page, fontPageNames)
	}
	for i := range page {
		if page[i] != fontPageNames[i] {
			t.Fatalf("FN[%d] = %q, daemon %q", i, page[i], fontPageNames[i])
		}
	}
}

func TestUAClaimsDesktopMac(t *testing.T) {
	for _, c := range []struct {
		ua   string
		want bool
	}{
		{macUA, true},
		{macSafariUA, true},
		// An iPad in-app WKWebView in desktop mode: "Macintosh" with a Mobile token.
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148", false},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.114 Safari/537.36 Puffin/9.7.2.51367AP", false},
		{"Mozilla/5.0 (iPad; CPU OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1", false},
		{iphoneUA, false},
		{winChromeUA, false},
	} {
		if got := uaClaimsDesktopMac(c.ua); got != c.want {
			t.Errorf("uaClaimsDesktopMac(%q) = %v, want %v", c.ua, got, c.want)
		}
	}
	// And the scorer uses it: no mac_sw on the Mobile one.
	_, tells := tellsOf(t, noInput(&humanitySignals{V: 1, GLR: swiftShader}), "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148")
	if strings.Contains(tells, "mac_sw") {
		t.Fatalf("mac_sw on a Mobile Macintosh UA: %s", tells)
	}
}

// near follows CLDR's Windows zones: a zone Windows keeps with one of the
// country's reads near; the same offset under another Windows zone, or a
// multi-zone country's offset band, stays mismatch.
func TestTZCountryClass_NearIsTheWindowsZone(t *testing.T) {
	for _, c := range []struct{ zone, cc, want string }{
		{"Europe/Bucharest", "GR", "near"}, // GTB Standard Time: Athens, Bucharest
		{"Europe/Bucharest", "CY", "near"},
		{"Europe/Berlin", "IT", "near"}, // W. Europe Standard Time
		{"Europe/Berlin", "NL", "near"},
		{"Europe/London", "PT", "near"}, // GMT Standard Time: Dublin, Lisbon, London
		{"Europe/Bucharest", "JP", "mismatch"},
		{"Africa/Cairo", "GR", "mismatch"},   // Egypt Standard Time, though +2/+3 too
		{"Asia/Jerusalem", "GR", "mismatch"}, // Israel Standard Time
		{"Europe/Kyiv", "GR", "mismatch"},    // FLE Standard Time
		{"Asia/Shanghai", "RU", "mismatch"},  // never a Russian zone's Windows zone
		{"Asia/Tokyo", "RU", "mismatch"},
		{"America/Sao_Paulo", "AR", "mismatch"},
		{"Asia/Calcutta", "LK", "mismatch"}, // India vs Sri Lanka Standard Time
		{"America/New_York", "GR", "mismatch"},
		// CLDR's territory column, never the tables' shared rows:
		// zone1970.tab lists Europe/Brussels for NL, CLDR puts NL in W. Europe.
		{"Europe/Paris", "NL", "mismatch"},
		{"Europe/Brussels", "DE", "mismatch"}, // a default-build Amsterdam/Luxembourg->Brussels link would merge Romance and W. Europe
		{"Europe/Berlin", "FR", "mismatch"},   // the same through Copenhagen->Berlin
		{"Europe/Rome", "DK", "mismatch"},     // DK is Romance in CLDR, not W. Europe
		// CLDR's older names, reached through links.tab both ways.
		{"Europe/Kyiv", "FI", "near"},   // CLDR lists Europe/Kiev
		{"Europe/Moscow", "UA", "near"}, // CLDR lists UA (Simferopol) under Russian Standard Time
		// Every row of a shared Windows zone: ICU reports the row of the
		// PC's home location, not of the address.
		{"Europe/Athens", "CY", "near"}, // a Cypriot on a Greek install
		{"Asia/Nicosia", "GR", "near"},
		{"Europe/Helsinki", "UA", "near"},  // UA's FLE row names Europe/Kiev
		{"Asia/Ho_Chi_Minh", "TH", "near"}, // CLDR lists Asia/Saigon
		{"Europe/Vienna", "IT", "near"},    // W. Europe's AT row
		// match wins over near for a country's own zone.
		{"Europe/Bucharest", "RO", "match"},
		{"Europe/Berlin", "DE", "match"},
		{"Europe/Uzhgorod", "FI", "near"},     // a links.tab alias of Europe/Kyiv counts as Kyiv
		{"Poland", "HR", "near"},              // a links.tab alias of Central Europe's default
		{"Europe/Bucharest", "XK", "unknown"}, // a country the tables never list
		{"Etc/GMT", "GR", "utc"},
	} {
		if got := tzCountryClass(c.zone, c.cc); got != c.want {
			t.Errorf("tzCountryClass(%q, %q) = %q, want %q", c.zone, c.cc, got, c.want)
		}
	}
	// The table loaded: a broken embed must not pass as "never near".
	tzOnce.Do(loadTZ)
	if len(tzWin) < 300 || len(tzWinTerr) < 100 {
		t.Fatalf("CLDR windowsZones loaded %d IANA names, %d Windows zones with territories", len(tzWin), len(tzWinTerr))
	}
	if w := tzWin["Europe/Athens"]; len(w) != 1 || w[0] != "GTB Standard Time" || !tzWinTerr["GTB Standard Time"]["CY"] {
		t.Fatalf("the XML fields are not mapped: Athens %v, GTB %v", w, tzWinTerr["GTB Standard Time"])
	}
}

// The solve line carries near: observeConsistency to ConsistencySuffix.
func TestConsistencySuffix_TZNear(t *testing.T) {
	s := ChallengeSolve{HumanityScored: true, CountryISO: "GR"}
	s.observeConsistency(parseHumanityBody([]byte(`{"v":1,"tz":"Europe/Bucharest"}`)), time.Now())
	if !strings.Contains(s.ConsistencySuffix(), " tz=Europe/Bucharest tz_cc=near") {
		t.Fatalf("suffix: %q", s.ConsistencySuffix())
	}
}
