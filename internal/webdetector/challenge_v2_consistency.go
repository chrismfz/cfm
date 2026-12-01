package webdetector

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/xml"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Consistency readings on the ChallengeV2 solve and reject lines, SCORED BY
// NOTHING (the "Report what was reported" rule), like ua_lag= / dev_nets=
// (challenge_v2_corpus.go). Each holds one thing the client says against
// another thing it says, or against where its address is, because a single
// device claim is cheap to spoof but a farm's claims rarely all agree. They
// exist so the reads can measure the farms that pass v2 with real browsers
// (2026-11-28: residential pools on www.mathematica.gr, vagoneto.gr and
// imeldebags.gr, hs 0, the UA's Chrome major spread over 133-156) before any
// tell is written from them:
//
//   - ua_ch=match|mismatch:N|split|none|engine_lie: the UA's Chrome major
//     (ChallengeSolve.UAMajor, the uaplausible parse) against the Chromium
//     major the browser's User-Agent Client Hints report: the Sec-CH-UA
//     request header of the verify POST, else the page's
//     navigator.userAgentData reading (uab). match when they agree;
//     mismatch:N when they differ (N the hint's major); split when the header
//     and the page disagree with each other; none when a Chrome UA (family
//     "Chrome", not CriOS) brought neither; engine_lie (2026-11-29) when a UA
//     whose engine has no hints (CriOS, which is WebKit, Firefox, Safari)
//     sent some anyway (also a UA switcher or DevTools device emulation on
//     desktop Chrome, and, once the EU DMA brings Blink to iOS, possibly a
//     real iOS browser: a population, not a verdict). Only the "Chromium" brand is read, else "Google
//     Chrome" (Edge, Opera, Brave and Samsung Internet carry "Chromium"
//     beside their own); a GREASE or vendor brand is never guessed from.
//     Absent for any other UA (no Chrome major and no hints, or a UA
//     uaplausible does not classify). The page solves only in a secure
//     context, where Chrome 89+ always has the hints, so none is a UA
//     claiming Chrome over an engine without them, but real browsers read
//     it too: Chrome before 89, old-Chromium browsers (UC Browser and the
//     like), an Android WebView or in-app browser whose app replaces the UA,
//     a fork or a managed Chrome with UA-CH off. A UA-switcher extension on
//     Chromium reads mismatch, or engine_lie when it claims Firefox or
//     Safari. With no payload, none means only "no header". Measure the none
//     share among solves with real input before reading it as a farm.
//   - tz=<IANA name> and tz_cc=match|near|mismatch|utc|unknown: the page's
//     Intl time zone, and whether the tz database places that zone in the
//     country of the solving address (tzdata zone.tab and zone1970.tab, a
//     link resolved through links.tab, every hop's own row counting). near
//     (2026-11-29) for a zone of a Windows time zone that CLDR's
//     windowsZones.xml lists for the address's country: ICU on Windows
//     reports the row of the PC's home location, or the zone's default, so
//     Windows' "(UTC+02:00) Athens, Bucharest" (GTB Standard Time) reaches
//     a Greek browser as Europe/Bucharest and a Cypriot one on a Greek
//     install as Europe/Athens, its W. Europe Standard Time an Italian or
//     Dutch one as Europe/Berlin. Any other zone stays mismatch, even at the
//     same offset (Africa/Cairo for GR), so a multi-zone country does not
//     absorb every zone at one of its offsets.
//     utc for UTC and its aliases (a server's or a VM's default), unknown
//     for a zone the tables do not place or a country they never list
//     (GeoIP's XK for Kosovo, EU, A1). A VPN or a traveller reads mismatch
//     too, or near from a neighbour in the same Windows zone: a
//     population, never a verdict. tz_cc is absent when the address has no
//     country.
//   - lang=<tag> and lang_hdr=match|mismatch: the page's first
//     navigator.languages tag, and whether the verify POST's Accept-Language
//     header starts with the same tag (case-insensitive). A browser builds
//     the header from that list, so they differ only when one of them was
//     set by hand. lang_hdr is absent without the header or when its first
//     tag is not a plain tag ("*", "el_GR").
//   - scr=WxH,WxH,WxH: screen, available screen and outer window size as
//     reported ("-" for a part not reported), absent without a screen size;
//     scr_shape (2026-11-29) names two shapes of it for a desktop UA
//     (scrShape).
//   - cvh= / cv_nets= / cvw= / fnt= / fnt_os= (2026-11-29, operator
//     decision: security only): an 8-hex hash of a fixed canvas render and
//     the networks that sent the same one (cvRepeat), a text width, and the
//     OS fonts text measurement finds, against the OS the UA claims (fntOS).
//
// The page strings are re-bounded and charset-checked at the parse choke
// point (sanitizeConsistency), so no client string reaches a log line as
// sent. Log lines only: not in the history payload, like the corpus readings.

//go:embed tzdata/zone.tab
var tzZoneTab []byte

//go:embed tzdata/zone1970.tab
var tzZone1970Tab []byte

//go:embed tzdata/links.tab
var tzLinksTab []byte

const (
	tzMaxLen   = 64
	langMaxLen = 35 // a BCP 47 tag the page reports; longer is not a reading
	scrMax     = 100000
	// chMaxMajor bounds a Client Hints major (the same bound as the UA's).
	chMaxMajor = chromeMaxMajor
)

var (
	tzOnce      sync.Once
	tzCountries map[string][]string // zone -> ISO 3166 codes
	tzLinks     map[string]string   // alias -> target
	tzListed    map[string]bool     // every country code the tables name
)

// tzWindowsZonesXML is Unicode CLDR's windowsZones.xml (Unicode License v3,
// see NOTICE), fetched 2026-11-29 from
// https://raw.githubusercontent.com/unicode-org/cldr/main/common/supplemental/windowsZones.xml
// (the source Go's time/genzabbrs.go reads). Refresh: fetch it again, then
// go test -run TZCountryClass ./internal/webdetector/, ideally with a tzdata
// bump. CLDR keeps older zone names than tzdata (Europe/Kiev, Asia/Saigon),
// so each name is also indexed under its links.tab target.
//
//go:embed tzdata/windowsZones.xml
var tzWindowsZonesXML []byte

var (
	// tzWin maps every IANA zone of a Windows zone (its 001 default and its
	// country rows, each also under its links.tab target) to the Windows
	// zone; built by loadWindowsZones. Every row, not only the default: ICU
	// on Windows picks the row of the PC's home location, not of the
	// address, so a Cypriot on a Greek install reports Europe/Athens.
	tzWin map[string][]string
	// tzWinTerr is each Windows zone's countries: CLDR's territory column
	// (never the tables' shared rows, which would widen near: zone1970.tab
	// lists Europe/Brussels for NL too).
	tzWinTerr map[string]map[string]bool
)

// tzUTC are the names of UTC itself (Etc/UTC's links resolve here too).
var tzUTC = map[string]bool{
	"UTC": true, "Etc/UTC": true, "GMT": true, "Etc/GMT": true,
	"Etc/GMT0": true, "Etc/GMT+0": true, "Etc/GMT-0": true, "GMT0": true,
	"Greenwich": true, "Etc/Greenwich": true,
}

func loadTZ() {
	tzCountries = make(map[string][]string, 512)
	tzLinks = make(map[string]string, 256)
	tzListed = make(map[string]bool, 256)
	add := func(zone, cc string) {
		tzListed[cc] = true
		for _, have := range tzCountries[zone] {
			if have == cc {
				return
			}
		}
		tzCountries[zone] = append(tzCountries[zone], cc)
	}
	for _, tab := range [][]byte{tzZoneTab, tzZone1970Tab} {
		sc := bufio.NewScanner(bytes.NewReader(tab))
		for sc.Scan() {
			l := sc.Text()
			if l == "" || l[0] == '#' {
				continue
			}
			f := strings.Split(l, "\t")
			if len(f) < 3 {
				continue
			}
			for _, cc := range strings.Split(f[0], ",") {
				add(f[2], cc)
			}
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(tzLinksTab))
	for sc.Scan() {
		l := sc.Text()
		if l == "" || l[0] == '#' {
			continue
		}
		if f := strings.Split(l, "\t"); len(f) == 2 {
			tzLinks[f[1]] = f[0]
		}
	}
	loadWindowsZones() // after the links: it indexes each name under its target
}

// loadWindowsZones reads CLDR's windowsZones.xml (mapZone rows: a Windows
// zone, a territory, space-separated IANA names): every zone into tzWin,
// also under its links.tab target so a browser's current name finds an
// older CLDR one (Europe/Kiev); each country row's territory into
// tzWinTerr. The ZZ rows are skipped; the Etc/GMT±N names some 001 rows
// carry are indexed but never reach near (no table places them, so
// tzCountryClass answers unknown first).
func loadWindowsZones() {
	var doc struct {
		Zones []struct {
			Other     string `xml:"other,attr"`
			Territory string `xml:"territory,attr"`
			Type      string `xml:"type,attr"`
		} `xml:"windowsZones>mapTimezones>mapZone"`
	}
	tzWin = make(map[string][]string, 512)
	tzWinTerr = make(map[string]map[string]bool, 160)
	if err := xml.Unmarshal(tzWindowsZonesXML, &doc); err != nil {
		return // no table: near is never read, mismatch as before (a test pins the load)
	}
	add := func(zone, win string) {
		for _, w := range tzWin[zone] {
			if w == win {
				return
			}
		}
		tzWin[zone] = append(tzWin[zone], win)
	}
	for _, z := range doc.Zones {
		if z.Other == "" {
			continue
		}
		switch z.Territory {
		case "ZZ":
			continue
		case "001":
		default:
			if tzWinTerr[z.Other] == nil {
				tzWinTerr[z.Other] = map[string]bool{}
			}
			tzWinTerr[z.Other][z.Territory] = true
		}
		for _, name := range strings.Fields(z.Type) {
			add(name, z.Other)
			for i, t := 0, name; i < 4; i++ {
				next, ok := tzLinks[t]
				if !ok {
					break
				}
				add(next, z.Other)
				t = next
			}
		}
	}
}

// tzCountryClass is tz_cc's value for zone and the address's country cc.
func tzCountryClass(zone, cc string) string {
	tzOnce.Do(loadTZ)
	asked := zone
	cc = strings.ToUpper(cc)
	// Every hop's own row counts: zone.tab gives some links a country of
	// their own (America/Marigot MF, a link to Port_of_Spain whose row is
	// TT), so a link matches its own country and its target's. A link can point at another link in principle; four hops is
	// plenty.
	placed := false
	for i := 0; i < 4; i++ {
		if tzUTC[zone] {
			return "utc"
		}
		for _, c := range tzCountries[zone] {
			placed = true
			if c == cc {
				return "match"
			}
		}
		t, ok := tzLinks[zone]
		if !ok {
			break
		}
		zone = t
	}
	if !placed || !tzListed[cc] {
		// No row for the zone, or a country the tables never name (GeoIP's
		// XK, EU, A1): there is nothing to hold it against.
		return "unknown"
	}
	if tzNear(asked, cc) {
		return "near"
	}
	return "mismatch"
}

// tzNear reports whether zone, or a links.tab target of it, is a zone of a
// Windows time zone CLDR lists for country cc: what a browser in cc reports
// on a Windows set to that zone, with its home location elsewhere (the
// zone's region row) or none (the zone's default). zone is the browser's
// own name: the walk below reaches CLDR's names through links.tab.
func tzNear(zone, cc string) bool {
	for i := 0; i < 4; i++ {
		for _, w := range tzWin[zone] {
			if tzWinTerr[w][cc] {
				return true
			}
		}
		t, ok := tzLinks[zone]
		if !ok {
			return false
		}
		zone = t
	}
	return false
}

// validTZ reports a plausible IANA name: letters, digits and _ + - / only.
func validTZ(s string) bool {
	if s == "" || len(s) > tzMaxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '_' || c == '+' || c == '-' || c == '/') {
			return false
		}
	}
	return true
}

// validLangTag reports a plausible BCP 47 tag: letters, digits and '-' only.
func validLangTag(s string) bool {
	if s == "" || len(s) > langMaxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// sanitizeConsistency drops a consistency reading that is not one, at the
// parse choke point (parseHumanityBody). Dropping only ever makes a reading
// absent; none of them feeds the scorer.
func (s *humanitySignals) sanitizeConsistency() {
	if !validTZ(s.TZ) {
		s.TZ = ""
	}
	// lng is the page's first navigator.languages tag; anything else (a
	// list, a quoted string) is not the reading.
	if !validLangTag(s.LNG) {
		s.LNG = ""
	}
	if s.UAB != nil && (*s.UAB <= 0 || *s.UAB >= chMaxMajor) {
		s.UAB = nil
	}
	for _, p := range []**int{&s.SW, &s.SH, &s.SAW, &s.SAH} {
		if *p != nil && (**p < 0 || **p > scrMax) {
			*p = nil
		}
	}
	if !validCVH(s.CVH) {
		s.CVH = ""
	}
	if s.CVW != nil && (*s.CVW < 0 || *s.CVW > scrMax || (*s.CVW > 0 && *s.CVW < sigMinPositive)) {
		s.CVW = nil
	}
	if s.FNT != nil && (*s.FNT < 0 || *s.FNT > fntMax) {
		s.FNT = nil
	}
	if s.PXV != nil && *s.PXV != 1 {
		s.PXV = nil
	}
	if s.PXS != nil && (*s.PXS < 1 || *s.PXS > 3) {
		s.PXS = nil
	}
	if s.RSP != nil && (*s.RSP < 0 || *s.RSP > 1<<resKinds-1) {
		s.RSP = nil
	}
	if s.RSW != nil && (*s.RSW < 0 || *s.RSW > 1<<resKinds-1) {
		s.RSW = nil
	}
	if s.VC != nil && (*s.VC < 0 || *s.VC > voicesMax) {
		s.VC = nil
	}
	s.sanitizeClick()
	if s.VL != nil && *s.VL != 1 {
		s.VL = nil
	}
}

// validCVH reports the page's canvas hash: exactly 8 lower-case hex digits.
func validCVH(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// secCHUAMajor parses the Chromium major out of a Sec-CH-UA header value
// (`"Chromium";v="140", "Not=A?Brand";v="24", "Google Chrome";v="140"`):
// the "Chromium" brand, else "Google Chrome"; 0 when neither is there or the
// version does not parse.
func secCHUAMajor(h string) int {
	if h == "" || len(h) > 512 {
		return 0
	}
	brands := map[string]int{}
	for _, item := range strings.Split(h, ",") {
		item = strings.TrimSpace(item)
		i := strings.Index(item, ";")
		if i < 0 {
			continue
		}
		name := strings.Trim(strings.TrimSpace(item[:i]), `"`)
		rest := strings.TrimSpace(item[i+1:])
		if !strings.HasPrefix(rest, "v=") {
			continue
		}
		v := strings.Trim(strings.TrimPrefix(rest, "v="), `"`)
		if j := strings.IndexByte(v, '.'); j >= 0 {
			v = v[:j]
		}
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 || n >= chMaxMajor {
			continue
		}
		brands[name] = n
	}
	if n := brands["Chromium"]; n > 0 {
		return n
	}
	return brands["Google Chrome"]
}

// acceptLangFirst is the first language tag of an Accept-Language header,
// lower-cased ("" when none or not a tag).
func acceptLangFirst(h string) string {
	if h == "" {
		return ""
	}
	first := h
	if i := strings.IndexByte(first, ','); i >= 0 {
		first = first[:i]
	}
	if i := strings.IndexByte(first, ';'); i >= 0 {
		first = first[:i]
	}
	first = strings.TrimSpace(first)
	if !validLangTag(first) {
		return ""
	}
	return strings.ToLower(first)
}

// setRequestHints keeps what the consistency readings need from the verify
// request's headers, bounded (the raw header values never reach a line).
func (s *ChallengeSolve) setRequestHints(h http.Header) {
	s.chHdrMajor = secCHUAMajor(h.Get("Sec-CH-UA"))
	s.acceptLang = acceptLangFirst(h.Get("Accept-Language"))
}

// observeConsistency fills the consistency readings at the verify outcome
// (after resolveGeo, which tz_cc needs); now times cv_nets' window.
func (s *ChallengeSolve) observeConsistency(sig *humanitySignals, now time.Time) {
	s.UACH = uaCHClass(s.UAFamily, s.UAMajor, s.chHdrMajor, sig)
	if sig == nil {
		return
	}
	if sig.TZ != "" {
		s.TZ = sig.TZ
		if s.CountryISO != "" {
			s.TZCC = tzCountryClass(sig.TZ, s.CountryISO)
		}
	}
	if sig.LNG != "" {
		s.Lang = sig.LNG
		if s.acceptLang != "" {
			if strings.EqualFold(s.acceptLang, sig.LNG) {
				s.LangHdr = "match"
			} else {
				s.LangHdr = "mismatch"
			}
		}
	}
	s.Scr = scrReading(sig)
	s.ScrShape = scrShape(s.UA, sig)
	if sig.CVH != "" {
		s.CVH = sig.CVH
		// The same canvas from how many networks (cvRepeat: dev_nets'
		// tracker type with its own budget): a farm replays one render.
		s.CVNets, s.CVNetsCapped, s.CVNetsKnown = cvRepeat.observe(sig.CVH, s.IP, now)
	}
	if sig.CVW != nil {
		s.CVW = sigString(sigRound(*sig.CVW, 2))
	}
	if sig.FNT != nil {
		s.Fnt = fntReading(*sig.FNT)
		s.FntOS = fntOS(s.UA, *sig.FNT)
	}
}

// uaCHClass is ua_ch's value ("" when absent).
func uaCHClass(family string, uaMajor, hdr int, sig *humanitySignals) string {
	js := 0
	if sig != nil && sig.UAB != nil {
		js = *sig.UAB
	}
	// A WebKit or Gecko UA (CriOS is WebKit on iOS) cannot send Client
	// Hints: only a Chromium engine has them, so hints under such a UA mean
	// the browser lies about its engine.
	if nonChromiumFamily[family] && (hdr > 0 || js > 0) {
		return "engine_lie"
	}
	if uaMajor <= 0 {
		return ""
	}
	if hdr > 0 && js > 0 && hdr != js {
		return "split"
	}
	ch := hdr
	if ch == 0 {
		ch = js
	}
	if ch == 0 {
		// CriOS is WebKit: no Client Hints exist to be missing.
		if family == "Chrome" {
			return "none"
		}
		return ""
	}
	if ch == uaMajor {
		return "match"
	}
	return "mismatch:" + strconv.Itoa(ch)
}

// nonChromiumFamily are the uaplausible families whose engine has no
// User-Agent Client Hints.
var nonChromiumFamily = map[string]bool{"CriOS": true, "Firefox": true, "Safari": true}

// scrShape is scr_shape's value for a desktop UA ("" for a phone or tablet
// UA, or without a screen size): "avail_eq" when the available screen is the
// whole screen (nothing reserved for a taskbar, dock or menu bar), "win_eq"
// when the outer window is exactly the screen, both comma-joined, else
// "normal". A desktop in full-screen or with an auto-hiding taskbar reads
// them too, and an iPad in desktop mode sends a Mac UA: a shape, not a
// verdict.
func scrShape(ua string, sig *humanitySignals) string {
	if sig.SW == nil || sig.SH == nil || uaClaimsMobile(ua) {
		return ""
	}
	var f []string
	if sig.SAW != nil && sig.SAH != nil && *sig.SAW == *sig.SW && *sig.SAH == *sig.SH {
		f = append(f, "avail_eq")
	}
	if sig.OW != nil && sig.OH != nil && *sig.OW == *sig.SW && *sig.OH == *sig.SH {
		f = append(f, "win_eq")
	}
	if len(f) == 0 {
		return "normal"
	}
	return strings.Join(f, ",")
}

// fontNames are the fnt bits, in the page's order: two Windows fonts, two
// macOS ones, one Linux, one Android / ChromeOS.
var fontNames = [...]string{"segoe", "consolas", "menlo", "hneue", "dejavu", "roboto"}

// fontPageNames are the font-family names the page measures, in the same
// order (the page's FN array; TestFontNames_PageParity pins the two).
var fontPageNames = [len(fontNames)]string{"Segoe UI", "Consolas", "Menlo", "Helvetica Neue", "DejaVu Sans", "Roboto"}

const fntMax = 1<<len(fontNames) - 1

// fntReading renders fnt= (the present fonts joined by '+', "none").
func fntReading(bits int) string {
	var out []string
	for i, n := range fontNames {
		if bits&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, "+")
}

// fntOS is fnt_os's value: whether the fonts of the OS the UA claims are
// there (Windows: Segoe UI or Consolas; a desktop Mac: Menlo or Helvetica
// Neue). "" for any other claim, where no font is certain.
func fntOS(ua string, bits int) string {
	var want int
	switch {
	case uaClaimsWindows(ua):
		want = 1<<0 | 1<<1
	case uaClaimsDesktopMac(ua):
		want = 1<<2 | 1<<3
	default:
		return ""
	}
	if bits&want != 0 {
		return "match"
	}
	return "mismatch"
}

// scrReading renders scr= ("" without a screen size).
func scrReading(sig *humanitySignals) string {
	if sig.SW == nil || sig.SH == nil {
		return ""
	}
	pair := func(w, h *int) string {
		if w == nil || h == nil {
			return "-"
		}
		return strconv.Itoa(*w) + "x" + strconv.Itoa(*h)
	}
	return pair(sig.SW, sig.SH) + "," + pair(sig.SAW, sig.SAH) + "," + pair(sig.OW, sig.OH)
}

// ConsistencySuffix renders the consistency readings, each only when known,
// in a fixed order: " ua_ch= tz= tz_cc= lang= lang_hdr= scr= scr_shape= cvh=
// cv_nets= cvw= fnt= fnt_os=". "" for an
// unscored solve (HumanityScored false), like every humanity field.
func (s ChallengeSolve) ConsistencySuffix() string {
	if !s.HumanityScored {
		return ""
	}
	var b strings.Builder
	add := func(k, v string) {
		if v != "" {
			b.WriteString(" " + k + "=" + v)
		}
	}
	add("ua_ch", s.UACH)
	add("tz", s.TZ)
	add("tz_cc", s.TZCC)
	add("lang", s.Lang)
	add("lang_hdr", s.LangHdr)
	add("scr", s.Scr)
	add("scr_shape", s.ScrShape)
	add("cvh", s.CVH)
	if s.CVNetsKnown {
		if s.CVNetsCapped {
			add("cv_nets", strconv.Itoa(devRepeatMaxNets)+"+")
		} else {
			add("cv_nets", strconv.Itoa(s.CVNets))
		}
	}
	add("cvw", s.CVW)
	add("fnt", s.Fnt)
	add("fnt_os", s.FntOS)
	return b.String()
}
