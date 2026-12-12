package webdetector

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

func webtopListFixture() listDataMsg {
	rows := []ShortRow{
		{Host: "shop.example.gr", RPS: 42.5, R2xx: 30, R3xx: 5, R4xx: 6, R5xx: 1.5, UniqueIPs: 310, ErrRatio: 0.18, BotRatio: 0.41,
			ProcAvgSec: 0.24, Score: 0.82, Reasons: []string{"high_rps", "bot_ratio"}, QueryCardinality: 900, CostPressure: 12},
		{Host: "blog.example.com", RPS: 3.1, R2xx: 3, UniqueIPs: 12, ProcAvgSec: 0.05, Score: 0.1},
		{Host: "evil\x1b[31mhost.example", RPS: 1, R2xx: 1, Score: 0.45},
	}
	return listDataMsg{
		at: time.Now(), window: 60, rows: rows, sortKey: sortKeys[0],
		chal: map[string]challLite{
			"shop.example.gr":   {host: "shop.example.gr", mode: "manual", score: 0.9},
			"quiet.example.org": {host: "quiet.example.org", mode: "auto", score: 0.5, reasons: []string{"uniq_ip"}},
		},
		hot: []HotIPRow{
			{IP: "203.0.113.7", Req: 900, Vhosts: 3, PTR: "crawl\x1b]0;pwn\x07.example.net", ASN: "64500", ASNName: "Example DC", Country: "NL"},
			{IP: "198.51.100.2", Req: 120, Vhosts: 1, Country: "GR"},
		},
		susp: []SuspiciousRow{{Host: "shop.example.gr", Score: 0.82, Reasons: []string{"high_rps"}, RPS: 40, UniqueIPs: 300}},
	}
}

func webtopDrillFixture(host string) drillDataMsg {
	return drillDataMsg{at: time.Now(), host: host, snap: liveSnapshot{
		Found: true,
		Row: ShortRow{Host: host, RPS: 42.5, R2xx: 30, R3xx: 5, R4xx: 6, R5xx: 1.5, R401: 0.5, R403: 2, R404: 3, R499: 0.2,
			UniqueIPs: 310, ErrRatio: 0.18, BotRatio: 0.41, ProcAvgSec: 0.24, Score: 0.82, Reasons: []string{"high_rps", "bot_ratio"}},
		Detail: HostDetail{Host: host, WindowSec: 60, TotalReq: 2550, DirectPct: 12, BotPct: 41, UniquePaths: 77, UniqueUAs: 19,
			PostRatio: 0.05, ProcAvgSec: 0.24,
			TopIPs:         []TopKV{{Key: "203.0.113.7", Count: 400}},
			TopPaths:       []TopKV{{Key: "/wp-login.php", Count: 300}, {Key: "/\x1b[2J", Count: 3}},
			TopAgents:      []TopKV{{Key: "Mozilla/5.0 AgentOne", Count: 200}},
			TopReferrers:   []TopKV{{Key: "https://ref.example/", Count: 9}},
			EnrichedTopIPs: []map[string]string{{"ip": "203.0.113.7", "count": "400", "ptr": "crawl.example.net", "country": "NL"}}},
		ChallengeActive: true, ChallengeMode: "manual", ChallengeExpiry: "29m",
	}}
}

// wtDrill delivers a drilldown read as the current screen's fetch.
func wtDrill(m *liveModel, d drillDataMsg) {
	d.gen = m.gen
	m.Update(d)
}

func newTestWebtop(t *testing.T, w, h int) *liveModel {
	t.Helper()
	m := newLiveModel("http://127.0.0.1:1", 25)
	m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	m.Update(webtopListFixture())
	return m
}

// wtPress feeds keys and returns the last command (nil when none).
func wtPress(m *liveModel, keys ...string) tea.Cmd {
	var cmd tea.Cmd
	for _, k := range keys {
		var msg tea.KeyPressMsg
		switch k {
		case "enter":
			msg = tea.KeyPressMsg{Code: tea.KeyEnter}
		case "esc":
			msg = tea.KeyPressMsg{Code: tea.KeyEscape}
		case "tab":
			msg = tea.KeyPressMsg{Code: tea.KeyTab}
		case "down":
			msg = tea.KeyPressMsg{Code: tea.KeyDown}
		case "end":
			msg = tea.KeyPressMsg{Code: tea.KeyEnd}
		default:
			r := []rune(k)[0]
			msg = tea.KeyPressMsg{Code: r, Text: k}
		}
		_, cmd = m.Update(msg)
	}
	return cmd
}

func wtScreen(t *testing.T, out string, w, h int) string {
	t.Helper()
	lines := strings.Split(out, "\n")
	if len(lines) != h {
		t.Fatalf("screen has %d lines, want %d", len(lines), h)
	}
	for i, l := range lines {
		if got := ansi.StringWidth(l); got > w {
			t.Fatalf("line %d is %d wide (> %d): %q", i, got, w, ansi.Strip(l))
		}
	}
	// Only colour (SGR) may reach the terminal: anything else left after
	// removing it is a sequence a host, path or PTR smuggled in.
	if rest := sgrRE.ReplaceAllString(out, ""); strings.ContainsAny(rest, "\x1b\x07\u009b\u009d\u0090") {
		t.Fatalf("a control sequence reached the screen: %q", rest)
	}
	return ansi.Strip(out)
}

var sgrRE = regexp.MustCompile("\x1b\\[[0-9;:]*m")

func isQuit(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

func TestWebtop_EveryScreenFits(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {100, 30}, {120, 36}, {200, 60}, {60, 15}, {40, 10}} {
		w, h := size[0], size[1]
		m := newTestWebtop(t, w, h)
		wtScreen(t, m.render(), w, h)
		wtPress(m, "x")
		wtScreen(t, m.render(), w, h)
		wtPress(m, "?")
		wtScreen(t, m.render(), w, h)
		wtPress(m, "esc", "enter")
		wtDrill(m, webtopDrillFixture(m.drill.host))
		wtScreen(t, m.render(), w, h)
		for range tabCount {
			wtPress(m, "tab")
			wtScreen(t, m.render(), w, h)
		}
		wtPress(m, "g")
		wtScreen(t, m.render(), w, h)
	}
}

func TestWebtop_ListShowsTheData(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	out := wtScreen(t, m.render(), 120, 36)
	for _, want := range []string{"shop.example.gr", "blog.example.com", "203.0.113.7", "Example DC", "SUP", "SIG"} {
		if !strings.Contains(out, want) {
			t.Fatalf("list misses %q:\n%s", want, out)
		}
	}
	// The legend fits at 36 rows (the termui screen lost it to a wrapped help line).
	if !strings.Contains(out, "facet") {
		t.Fatalf("the SUP/SIG legend is missing at 120x36:\n%s", out)
	}
}

func TestWebtop_AttentionPanelKeepsChallengedOnlyHosts(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	wtPress(m, "x")
	out := wtScreen(t, m.render(), 120, 36)
	// quiet.example.org is challenged but not in the suspicious list, and
	// not among the top vhosts: the old panel showed it too.
	for _, want := range []string{"shop.example.gr", "quiet.example.org", "uniq_ip"} {
		if !strings.Contains(out, want) {
			t.Fatalf("attention panel misses %q:\n%s", want, out)
		}
	}
}

func TestWebtop_DrilldownShowsTheNowPanel(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	wtPress(m, "enter")
	if m.drill == nil || m.drill.host != "shop.example.gr" {
		t.Fatalf("enter must open the selected vhost's drilldown")
	}
	wtDrill(m, webtopDrillFixture("shop.example.gr"))
	out := wtScreen(t, m.render(), 120, 36)
	for _, want := range []string{"Now", "Traffic", "Bots", "Response time", "Top IPs", "/wp-login.php", "crawl.example.net", "403", "high_rps"} {
		if !strings.Contains(out, want) {
			t.Fatalf("drilldown misses %q:\n%s", want, out)
		}
	}
	wtPress(m, "tab")
	if out := wtScreen(t, m.render(), 120, 36); !strings.Contains(out, "AgentOne") {
		t.Fatalf("tab must show the agents:\n%s", out)
	}
	wtPress(m, "tab")
	if out := wtScreen(t, m.render(), 120, 36); !strings.Contains(out, "ref.example") {
		t.Fatalf("tab must show the referrers:\n%s", out)
	}
	// A late answer for another vhost is dropped.
	other := webtopDrillFixture("blog.example.com")
	other.snap.Detail.TopPaths = []TopKV{{Key: "/not-this-one", Count: 1}}
	wtDrill(m, other)
	wtPress(m, "tab")
	if out := m.render(); strings.Contains(ansi.Strip(out), "/not-this-one") {
		t.Fatalf("another vhost's data must not reach the drilldown")
	}

	if isQuit(wtPress(m, "esc")) || m.drill != nil {
		t.Fatalf("esc must go back to the list, not quit")
	}
}

func TestWebtop_DrilldownFallsBackToPlainTopIPs(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	wtPress(m, "enter")
	d := webtopDrillFixture("shop.example.gr")
	d.snap.Detail.EnrichedTopIPs = nil // a node without the geo databases
	wtDrill(m, d)
	if out := wtScreen(t, m.render(), 120, 36); !strings.Contains(out, "203.0.113.7") {
		t.Fatalf("top IPs must show without enrichment:\n%s", out)
	}
}

func TestWebtop_DirectDrilldownQuits(t *testing.T) {
	m := newLiveModel("http://127.0.0.1:1", 0)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m.drill, m.direct = newDrill("shop.example.gr"), true
	wtScreen(t, m.render(), 120, 36) // no data yet
	wtDrill(m, webtopDrillFixture("shop.example.gr"))
	wtScreen(t, m.render(), 120, 36)
	if !isQuit(wtPress(m, "q")) {
		t.Fatalf("q in `cfm webtop <vhost>` must quit")
	}
}

func TestWebtop_BlockAsksFirst(t *testing.T) {
	var blocked []string
	old := blockIPFunc
	blockIPFunc = func(ip string) (string, error) { blocked = append(blocked, ip); return "ok", nil }
	t.Cleanup(func() { blockIPFunc = old })

	m := newTestWebtop(t, 120, 36)
	// The list's IP panel is on: b asks about the IP under its cursor.
	wtPress(m, "b")
	if m.confirmBlock != "203.0.113.7" {
		t.Fatalf("b must ask about the selected IP, got %q", m.confirmBlock)
	}
	if cmd := wtPress(m, "n"); cmd != nil || len(blocked) != 0 {
		t.Fatalf("any key but y must cancel")
	}
	wtPress(m, "j", "b")
	cmd := wtPress(m, "y")
	if cmd == nil {
		t.Fatalf("y must block")
	}
	msg := cmd()
	if len(blocked) != 1 || blocked[0] != "198.51.100.2" {
		t.Fatalf("blocked %v, want the second IP", blocked)
	}
	m.Update(msg)
	if !strings.Contains(m.flash, "blocked 198.51.100.2") {
		t.Fatalf("flash = %q", m.flash)
	}

	// The attention panel has no IP: b says so and blocks nothing.
	wtPress(m, "x", "b")
	if m.confirmBlock != "" {
		t.Fatalf("b without an IP panel must not ask")
	}

	// A failure is shown.
	blockIPFunc = func(string) (string, error) { return "", errors.New("nft busy") }
	wtPress(m, "x", "b")
	m.Update(wtPress(m, "y")())
	if !strings.Contains(m.flash, "FAILED") || !strings.Contains(m.flash, "nft busy") {
		t.Fatalf("flash = %q", m.flash)
	}
}

func TestWebtop_IPDetailModalCanBlock(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	m.Update(ipDetailMsg{ip: "203.0.113.7", d: IPDetail{IP: "203.0.113.7", Req: 900, Vhosts: 3, RPS: 15,
		Hosts: []TopKV{{Key: "shop.example.gr", Count: 800}}, PTR: "x\x1b[31m.example", LongHorizonSec: 3600, LongReq: 5000, LongVhosts: 4, LongRPS: 1.4, LongScore: 0.7, LongReasons: []string{"spread"}}})
	out := wtScreen(t, m.render(), 120, 36)
	if !strings.Contains(out, "shop.example.gr") || !strings.Contains(out, "spread") {
		t.Fatalf("ip detail modal misses data:\n%s", out)
	}
	wtPress(m, "b")
	if m.confirmBlock != "203.0.113.7" {
		t.Fatalf("b in the detail modal must ask to block its IP")
	}
	wtPress(m, "esc")
	if m.modal != nil || m.confirmBlock != "" {
		t.Fatalf("esc must cancel")
	}
}

func TestWebtop_LockdownNeedsTwoPresses(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	if cmd := wtPress(m, "L"); cmd != nil {
		t.Fatalf("the first L must only ask")
	}
	if !strings.Contains(m.flash, "L") {
		t.Fatalf("the first L must say what a second press does: %q", m.flash)
	}
	if cmd := wtPress(m, "L"); cmd == nil {
		t.Fatalf("the second L must act")
	}
}

func TestWebtop_FilterAndSort(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	wtPress(m, "/", "b", "l", "o", "g", "enter")
	out := wtScreen(t, m.render(), 120, 36)
	if m.vh.Len() != 1 || m.selectedHost() != "blog.example.com" || strings.Contains(out, "shop.example.gr") {
		t.Fatalf("filter must leave blog.example.com alone, have %d (%q)", m.vh.Len(), m.selectedHost())
	}
	wtPress(m, "esc")
	if m.vh.Len() != 3 {
		t.Fatalf("esc must clear the filter, have %d", m.vh.Len())
	}
	before := m.sortIdx
	wtPress(m, "s")
	if m.sortIdx == before {
		t.Fatalf("s must change the sort key")
	}
	if out := wtScreen(t, m.render(), 120, 36); !strings.Contains(out, sortKeys[m.sortIdx]) {
		t.Fatalf("the header must name the sort key %q", sortKeys[m.sortIdx])
	}
}

func TestWebtop_FailedFetchKeepsTheData(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	m.Update(listDataMsg{at: time.Now(), err: errors.New("connection refused")})
	out := wtScreen(t, m.render(), 120, 36)
	if !strings.Contains(out, "shop.example.gr") || !strings.Contains(out, "connection refused") {
		t.Fatalf("a failed fetch must keep the data and say so:\n%s", out)
	}
	d := webtopListFixture()
	d.hot, d.hotErr = nil, errors.New("hot down")
	m.Update(d)
	if out := wtScreen(t, m.render(), 120, 36); !strings.Contains(out, "203.0.113.7") {
		t.Fatalf("a failed side read must keep its last data:\n%s", out)
	}
}

func TestWebtop_PauseStopsTheRefresh(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	wtPress(m, "p")
	if !m.paused {
		t.Fatalf("p must pause")
	}
	_, cmd := m.Update(liveTickMsg(time.Now()))
	if cmd == nil {
		t.Fatalf("the tick must keep ticking")
	}
	if m.inflight {
		t.Fatalf("a paused screen must not fetch")
	}
}

func TestSpanText(t *testing.T) {
	for d, want := range map[time.Duration]string{
		238 * time.Second: "4m", 110 * time.Second: "1m50s", 40 * time.Second: "40s", 60 * time.Second: "1m", 2 * time.Second: "0s",
	} {
		if got := spanText(d); got != want {
			t.Fatalf("spanText(%v) = %q, want %q", d, got, want)
		}
	}
}

// The filter searches every vhost in the window, not only the top N.
func TestWebtop_FilterSearchesBeyondTheLimit(t *testing.T) {
	m := newLiveModel("http://127.0.0.1:1", 1)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m.Update(webtopListFixture())
	if m.vh.Len() != 1 {
		t.Fatalf("the limit must cut the list to 1, have %d", m.vh.Len())
	}
	wtPress(m, "/", "b", "l", "o", "g", "enter")
	if m.vh.Len() != 1 || m.selectedHost() != "blog.example.com" {
		t.Fatalf("a filter must find a vhost past the limit, have %d (%q)", m.vh.Len(), m.selectedHost())
	}
	wtPress(m, "esc")
	if m.vh.Len() != 1 || m.selectedHost() != "shop.example.gr" {
		t.Fatalf("esc must restore the top N")
	}
}

// c and L act on a known challenge state only: in the drilldown before its
// first read (cfm webtop <vhost>), they would re-arm a long manual
// challenge as a 30m one.
func TestWebtop_ChallengeKeysWaitForTheState(t *testing.T) {
	m := newLiveModel("http://127.0.0.1:1", 0)
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m.drill, m.direct = newDrill("shop.example.gr"), true
	if cmd := wtPress(m, "c"); cmd != nil {
		t.Fatalf("c before the first read must not act")
	}
	if cmd := wtPress(m, "L", "L"); cmd != nil {
		t.Fatalf("L before the first read must not act")
	}
	wtDrill(m, webtopDrillFixture("shop.example.gr"))
	if cmd := wtPress(m, "c"); cmd == nil {
		t.Fatalf("c after the read must act")
	}
	if m.chalState("shop.example.gr").ChallengeMode != "manual" {
		t.Fatalf("the drilldown's read must give the mode")
	}
}

// A failed challenge-status read keeps the traffic and the last state.
func TestWebtop_ChallengeReadFailureKeepsTheTraffic(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	wtPress(m, "enter")
	wtDrill(m, webtopDrillFixture("shop.example.gr"))
	d := webtopDrillFixture("shop.example.gr")
	d.snap.ChallengeActive, d.snap.ChallengeMode = false, ""
	d.snap.Detail.TopPaths = []TopKV{{Key: "/fresh-path", Count: 5}}
	d.err = &chalReadError{errors.New("http 500")}
	wtDrill(m, d)
	out := wtScreen(t, m.render(), 120, 36)
	if !strings.Contains(out, "/fresh-path") || !strings.Contains(out, "challenge status") {
		t.Fatalf("fresh traffic and the error must show:\n%s", out)
	}
	if m.chalState("shop.example.gr").ChallengeMode != "manual" {
		t.Fatalf("the last challenge state must stay")
	}
}

// A fetch started for the other screen is dropped and does not clear
// inflight (no second fetch in parallel).
func TestWebtop_StaleFetchIsDropped(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	m.inflight = true
	stale := webtopListFixture()
	stale.gen = m.gen
	wtPress(m, "enter") // drilldown: gen moves on, its fetch is in flight
	if !m.inflight {
		t.Fatalf("enter must start the drilldown's fetch")
	}
	if _, cmd := m.Update(stale); cmd != nil || !m.inflight {
		t.Fatalf("the list's late answer must be dropped quietly")
	}
	d := webtopDrillFixture("shop.example.gr")
	d.gen = m.gen
	wtDrill(m, d)
	if m.inflight || !m.drill.have {
		t.Fatalf("the drilldown's own answer must land")
	}
}

// The IP detail never replaces a modal opened meanwhile.
func TestWebtop_IPDetailDoesNotReplaceAConfirm(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	wtPress(m, "b")
	m.Update(ipDetailMsg{ip: "198.51.100.2", d: IPDetail{IP: "198.51.100.2"}})
	if m.confirmBlock != "203.0.113.7" {
		t.Fatalf("the block confirmation must stay, have %q", m.confirmBlock)
	}
}

// The vhost the keys act on is the real host, not its cleaned cell.
func TestWebtop_SelectedHostIsTheRealHost(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	wtPress(m, "end")
	if h := m.selectedHost(); !strings.Contains(h, "\x1b") {
		t.Fatalf("selectedHost = %q, want the host as the daemon sent it", h)
	}
}

// Every field the daemon sends is cleaned before it reaches the terminal,
// the drilldown's reasons included.
func TestWebtop_EscapesNeverReachTheTerminal(t *testing.T) {
	bad := "x\x1b]52;c;cHduZWQ=\x07\x1b[2J\u009b31m"
	m := newTestWebtop(t, 120, 36)
	wtPress(m, "enter")
	d := webtopDrillFixture("shop.example.gr")
	d.snap.Row.Reasons = []string{"high_rps", bad}
	d.snap.Detail.TopAgents = []TopKV{{Key: bad, Count: 3}}
	d.snap.Detail.TopReferrers = []TopKV{{Key: bad, Count: 2}}
	d.snap.Detail.EnrichedTopIPs = []map[string]string{{"ip": "203.0.113.7", "count": "4", "ptr": bad, "asn_name": bad, "country": bad}}
	d.snap.ChallengeExpiry = bad
	wtDrill(m, d)
	for range tabCount {
		wtScreen(t, m.render(), 120, 36)
		wtPress(m, "tab")
	}
}

func TestWebtop_BlockOnlyAnAddress(t *testing.T) {
	m := newTestWebtop(t, 120, 36)
	m.askBlock("-rf")
	if m.confirmBlock != "" {
		t.Fatalf("a non-address must never reach cfm block")
	}
	for _, ok := range []string{"203.0.113.7", "2001:db8::1", "2001:db8::/64"} {
		if !blockableIP(ok) {
			t.Fatalf("%s must be blockable", ok)
		}
	}
}
