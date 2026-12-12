package webdetector

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"cfm/internal/tui"
)

func botsFixture(tick int) botsDataMsg {
	now := time.Now()
	f := float64(tick % 7)
	return botsDataMsg{
		at: now,
		rows: []UATopRow{
			{UA: "facebookexternalhit", Reqs: 5400 + tick*10, RPS: 90 + f*4, UniqueIPs: 210, Vhosts: 61},
			{UA: "meta-externalagent", Reqs: 3100, RPS: 51.6 + f, UniqueIPs: 0, Vhosts: 44},
			{UA: "semrushbot", Reqs: 900, RPS: 15 + float64((tick*5)%11), UniqueIPs: 12, Vhosts: 30},
			{UA: "googlebot", Reqs: 400, RPS: 6.6 + float64(tick%4), UniqueIPs: 25, Vhosts: 80},
			{UA: "evil\x1b]0;pwn\x07bot", Reqs: 3, RPS: 0.05, UniqueIPs: 1, Vhosts: 1},
		},
		rules: []UAEmergencyRule{
			{UA: "facebookexternalhit", Action: "throttle", CreatedAt: now.Add(-10 * time.Minute), ExpiresAt: now.Add(20 * time.Minute), CreatedBy: "admin", Reason: "live_ui", Hits: 18234},
			{UA: "meta-externalagent", Action: "block", CreatedAt: now.Add(-50 * time.Minute), ExpiresAt: now.Add(10 * time.Minute), CreatedBy: "token:ops", Hits: 99},
		},
	}
}

type botsCalls struct {
	installs []string
	removes  []string
	drills   []string
}

func newTestBots(t *testing.T, w, h int) (*botsModel, *botsCalls) {
	t.Helper()
	calls := &botsCalls{}
	m := newBotsModel("http://127.0.0.1:1")
	m.fetch = func() botsDataMsg {
		return botsDataMsg{at: time.Now(), err: errors.New("no network in tests"), rulesErr: errors.New("no network")}
	}
	m.install = func(ua, action string, ttl time.Duration, confirm bool) botsActionMsg {
		calls.installs = append(calls.installs, action+" "+ua+" "+ttl.String()+map[bool]string{true: " confirm", false: ""}[confirm])
		if ua == "googlebot" && !confirm {
			return botsActionMsg{googleUA: ua, googleAction: action}
		}
		return botsActionMsg{text: "✓ " + action, lvl: tui.LevelOK}
	}
	m.remove = func(ua string) botsActionMsg {
		calls.removes = append(calls.removes, ua)
		return botsActionMsg{text: "✓ undone " + ua, lvl: tui.LevelOK}
	}
	m.drill = func(ua string) (UADetail, error) {
		calls.drills = append(calls.drills, ua)
		return UADetail{UA: ua, WindowSec: 60, Reqs: 5400, RPS: 90, UniqueIPs: 210, Vhosts: 61,
			TopIPInfo: []UAIPInfo{{IP: "31.13.127.1", Count: 800, Country: "IE", ASN: 32934, ASNName: "FACEBOOK", PTR: "fwdproxy.fbsv.net"}},
			TopHosts:  []TopKV{{Key: "shop.example.gr", Count: 900}},
			TopRawUAs: []TopKV{{Key: "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)", Count: 5000}},
			TopPaths:  []TopKV{{Key: "/product/123", Count: 40}}}, nil
	}
	m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	for i := 0; i < 20; i++ {
		m.Update(botsFixture(i))
	}
	return m, calls
}

// botsRun feeds keys and runs the commands they return (one level), so an
// action's result comes back like in the program.
func botsRun(m *botsModel, keys ...string) {
	for _, k := range keys {
		var msg tea.KeyPressMsg
		switch k {
		case "enter":
			msg = tea.KeyPressMsg{Code: tea.KeyEnter}
		case "esc":
			msg = tea.KeyPressMsg{Code: tea.KeyEscape}
		case "down":
			msg = tea.KeyPressMsg{Code: tea.KeyDown}
		case "up":
			msg = tea.KeyPressMsg{Code: tea.KeyUp}
		default:
			msg = tea.KeyPressMsg{Code: rune(k[0]), Text: k}
		}
		_, cmd := m.Update(msg)
		if cmd != nil {
			if out := cmd(); out != nil {
				if _, isQuit := out.(tea.QuitMsg); !isQuit {
					m.Update(out)
				}
			}
		}
	}
}

func TestBotsLive_FillsTheScreen(t *testing.T) {
	for _, sz := range [][2]int{{80, 24}, {120, 36}, {200, 60}, {70, 16}, {50, 10}} {
		m, _ := newTestBots(t, sz[0], sz[1])
		lines := strings.Split(m.render(), "\n")
		if len(lines) != sz[1] {
			t.Errorf("%dx%d: %d lines", sz[0], sz[1], len(lines))
		}
		for i, l := range lines {
			if w := ansi.StringWidth(l); w != sz[0] {
				t.Errorf("%dx%d: line %d is %d wide", sz[0], sz[1], i, w)
				break
			}
		}
	}
}

// Everything the termui screen showed is still on it.
func TestBotsLive_KeepsTheOldPanels(t *testing.T) {
	m, _ := newTestBots(t, 140, 36)
	out := ansi.Strip(m.render())
	for _, want := range []string{
		"bots", "TTL 30m", "● live",
		"Live UA top", "#", "UA", "RPS", "REQS", "IPS", "VHOSTS", "ACTIVE", "facebookexternalhit", "5590", "throttle",
		"Active emergency rules", "ACTION", "EXPIRES IN", "HITS", "BY", "REASON", "18234", "token:ops", "live_ui",
		" t  throttle", " b  block", " u  undo", " 1-4  TTL", " T  google-confirm", " d  drill",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("screen lacks %q", want)
		}
	}
	if strings.Contains(m.render(), "\x1b]0;pwn") {
		t.Error("a UA's escape sequence reached the screen")
	}
}

func TestBotsLive_ActionsAsk(t *testing.T) {
	m, calls := newTestBots(t, 120, 36)
	botsRun(m, "b")
	if m.pending == nil || len(calls.installs) != 0 {
		t.Fatal("b must ask before it blocks")
	}
	botsRun(m, "n")
	if m.pending != nil || len(calls.installs) != 0 {
		t.Fatal("a key other than y must cancel")
	}
	botsRun(m, "down", "1", "t", "y")
	if len(calls.installs) != 1 || calls.installs[0] != "throttle meta-externalagent 5m0s" {
		t.Fatalf("installs = %v", calls.installs)
	}

	// googlebot: the API asks for the confirm, the screen asks again.
	botsRun(m, "s", "s", "s", "up", "up", "up", "up", "up") // VHOSTS: googlebot first
	if ua := m.selectedUA(); ua != "googlebot" {
		t.Fatalf("selected %q after sorting by vhosts", ua)
	}
	botsRun(m, "b", "y")
	if m.pending == nil || !m.pending.confirm {
		t.Fatal("a refused Google crawler must open the confirm question")
	}
	botsRun(m, "y")
	if last := calls.installs[len(calls.installs)-1]; last != "block googlebot 5m0s confirm" {
		t.Errorf("last install %q", last)
	}
	// T asks too, with confirm.
	botsRun(m, "T")
	if m.pending == nil || !m.pending.confirm || m.pending.action != "block" {
		t.Error("T must ask a confirmed block")
	}
	botsRun(m, "esc")
}

func TestBotsLive_UndoAndDrill(t *testing.T) {
	m, calls := newTestBots(t, 120, 36)
	botsRun(m, "j", "u")
	if len(calls.removes) != 1 || calls.removes[0] != "meta-externalagent" {
		t.Errorf("removes = %v", calls.removes)
	}
	botsRun(m, "d")
	if m.modal == nil || m.drillUA != "facebookexternalhit" {
		t.Fatal("d opened no drilldown")
	}
	body := ansi.Strip(m.render())
	for _, want := range []string{"window 60s", "unique IPs 210", "Top IPs", "31.13.127.1", "IE", "AS32934 FACEBOOK", "fwdproxy.fbsv.net",
		"Top vhosts", "shop.example.gr", "Raw UA variants", "Top paths", "/product/123"} {
		if !strings.Contains(body, want) {
			t.Errorf("drilldown lacks %q", want)
		}
	}
	// b in the drilldown asks to block that UA.
	botsRun(m, "b")
	if m.pending == nil || m.pending.ua != "facebookexternalhit" || m.pending.action != "block" {
		t.Error("b in the drilldown must ask to block its UA")
	}
	botsRun(m, "esc")
}

// A failed rules read keeps the last list and never reads as "no rules".
func TestBotsLive_RulesErrorKeepsTheList(t *testing.T) {
	m, _ := newTestBots(t, 120, 36)
	d := botsFixture(30)
	d.rules, d.rulesErr = nil, errors.New("http 500")
	m.Update(d)
	if len(m.ruleList) != 2 {
		t.Fatalf("a failed rules read dropped the list (%d rules)", len(m.ruleList))
	}
	if !strings.Contains(ansi.Strip(m.render()), "last read failed") {
		t.Error("the stale rules list is not marked")
	}
	// A failed top read keeps the rows and shows the error.
	m.Update(botsDataMsg{at: time.Now(), err: errors.New("connection refused"), rules: botsFixture(0).rules})
	out := ansi.Strip(m.render())
	if !strings.Contains(out, "err: connection refused") || !strings.Contains(out, "facebookexternalhit") {
		t.Error("the error is not shown, or the last rows were dropped")
	}
}

func TestBotsLive_TrendFollowsTheTop(t *testing.T) {
	m, _ := newTestBots(t, 120, 36)
	if rb := m.trend["semrushbot"]; rb == nil || rb.size != 20 {
		t.Fatal("no trend kept for a UA in the top")
	}
	d := botsFixture(40)
	d.rows = d.rows[:2]
	m.Update(d)
	if _, ok := m.trend["semrushbot"]; ok {
		t.Error("a UA that left the top keeps its trend")
	}
}

// CFM_TUI_SHOTS=<dir> writes the screens as ANSI files; off by default.
func TestBotsLive_Shots(t *testing.T) {
	dir := os.Getenv("CFM_TUI_SHOTS")
	if dir == "" {
		t.Skip("CFM_TUI_SHOTS not set")
	}
	for _, th := range []struct {
		name string
		t    tui.Theme
	}{{"dark", tui.ThemeFor(true)}, {"light", tui.ThemeFor(false)}} {
		m, _ := newTestBots(t, 120, 36)
		m.host = "mars.example.gr"
		m.th = th.t
		write := func(n string) {
			if err := os.WriteFile(filepath.Join(dir, "bots-"+th.name+"-"+n+".ans"), []byte(m.render()), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write("live")
		botsRun(m, "down", "b")
		write("confirm")
		botsRun(m, "esc", "up", "d")
		write("drill")
	}
}
