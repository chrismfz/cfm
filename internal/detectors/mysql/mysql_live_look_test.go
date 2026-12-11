package mysql

import (
	"math"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"cfm/internal/tui"
)

func TestTopUserHistory_Trend(t *testing.T) {
	g := &Governor{}
	now := time.Now()
	// Polls only in the last ten minutes of the hour: earlier slices read
	// -1 (no poll), a poll without the user counts as 0 for them.
	for i := 0; i < 10; i++ {
		s := HistorySample{Ts: now.Add(-time.Duration(10-i) * time.Minute)}
		if i%2 == 0 {
			s.PerUser = []UserStat{{User: "alice", Total: 4}}
		}
		g.historySamples = append(g.historySamples, s)
	}
	stats := g.TopUserHistory(time.Hour, 0)
	if len(stats) != 1 || len(stats[0].Trend) != historyTrendBuckets {
		t.Fatalf("stats = %+v", stats)
	}
	tr := stats[0].Trend
	if tr[0] != -1 || tr[historyTrendBuckets/2] != -1 {
		t.Fatalf("slices without a poll must read -1: %v", tr)
	}
	sum, n := 0.0, 0
	for _, v := range tr {
		if v >= 0 {
			sum += v
			n++
			if v > 4 {
				t.Fatalf("a slice average above the peak: %v", tr)
			}
		}
	}
	if n == 0 || sum == 0 {
		t.Fatalf("the polled slices are missing: %v", tr)
	}
	if got := trendValues([]float64{-1, 2}); !math.IsNaN(got[0]) || got[1] != 2 {
		t.Fatalf("trendValues = %v", got)
	}
}

func TestSQLHighlight_WidthAndSafety(t *testing.T) {
	th := tui.ThemeFor(true)
	q := "SELECT a, 'it''s' FROM `t` WHERE id = 42 /* x */ AND\nb = ?\x1b]52;c;eA==\x07"
	for _, w := range []int{1, 5, 17, 80} {
		out := sqlHighlight(th, q, w, lipgloss.NewStyle())
		if got := ansi.StringWidth(out); got != w {
			t.Fatalf("w=%d: %d wide: %q", w, got, ansi.Strip(out))
		}
		if strings.Contains(out, "\x1b]52") || strings.Contains(out, "\x07") {
			t.Fatalf("a control sequence reached the screen: %q", out)
		}
	}
	if s := ansi.Strip(sqlHighlight(th, q, 80, lipgloss.NewStyle())); !strings.HasPrefix(s, "SELECT a, 'it''s' FROM `t` WHERE id = 42 /* x */ AND b = ?") {
		t.Fatalf("text changed: %q", s)
	}
}

func TestLockTree(t *testing.T) {
	th := tui.ThemeFor(true)
	if s := ansi.Strip(lockTree(th, nil, 40)); s != "no lock waits" {
		t.Fatalf("empty tree = %q", s)
	}
	groups := []LockGroup{{
		Blocker: Process{ID: 101, User: "alice_wp", DB: "alice_wp", TimeSec: 42, State: "Sending data", Info: "SELECT 1"},
		Waiters: []Process{{ID: 102, User: "alice_wp", TimeSec: 3, State: "Waiting for table metadata lock", Info: "ALTER TABLE t\x1b[2J"},
			{ID: 103, User: "bob", TimeSec: 1, State: "Waiting for table metadata lock"}},
	}}
	out := lockTree(th, groups, 50)
	if strings.Contains(out, "\x1b[2J") {
		t.Fatalf("statement escape reached the screen")
	}
	s := ansi.Strip(out)
	for _, want := range []string{"■ 101 alice_wp  42s", "│ SELECT 1", "├─◌ 102 alice_wp  3s", "│   ALTER TABLE t", "└─◌ 103 bob", "    -"} {
		if !strings.Contains(s, want) {
			t.Fatalf("tree is missing %q:\n%s", want, s)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		if ansi.StringWidth(l) > 50 {
			t.Fatalf("line wider than 50: %q", ansi.Strip(l))
		}
	}
}

func TestLive_TrendsViewAndBlocks(t *testing.T) {
	m := newTestLive(t, 120, 36)
	press(m, "2")
	s := assertScreen(t, m.render(), 120, 36)
	for _, want := range []string{"Queries / s", "Connections", "Threads running", "Row lock waits / s", "Lock graph", "■ 101 alice_wp", "select/s", "now"} {
		if !strings.Contains(s, want) {
			t.Errorf("trends view is missing %q", want)
		}
	}
	if !strings.ContainsAny(s, "⡀⣀⣤⣶⣿") {
		t.Errorf("no braille in the charts")
	}
	press(m, "b")
	s = assertScreen(t, m.render(), 120, 36)
	if strings.ContainsAny(s, "⡀⣀⣤⣶⣿") || !strings.Contains(s, "█") {
		t.Errorf("b must switch the charts to blocks")
	}
	press(m, "1", "b")
	if !m.blocks {
		t.Errorf("b outside the trends view must do nothing")
	}
}

func TestLive_BackgroundPicksThePalette(t *testing.T) {
	m := newTestLive(t, 120, 36)
	if m.th.Zebra != nil {
		t.Fatalf("the default palette must not stripe (unknown background)")
	}
	m.Update(tea.BackgroundColorMsg{Color: lipgloss.Color("#ffffff")})
	if m.th.Zebra == nil || m.th.SelBG != tui.ThemeFor(false).SelBG {
		t.Fatalf("a white background must pick the light palette")
	}
	m.Update(tea.BackgroundColorMsg{Color: lipgloss.Color("#101010")})
	if m.th.SelBG != tui.ThemeFor(true).SelBG {
		t.Fatalf("a dark background must pick the dark palette")
	}
	assertScreen(t, m.render(), 120, 36)
}

func TestLocalHostname(t *testing.T) {
	if localHostname("http://10.0.0.5:8080") != "" {
		t.Fatalf("a remote daemon must not show this host's name")
	}
	if localHostname("http://127.0.0.1:8080") == "" {
		t.Skip("no hostname on this machine")
	}
}

func TestSqueeze_KeepsTheWholeWindow(t *testing.T) {
	v := make([]float64, 30)
	v[0] = 9 // the oldest slice must still show
	v[1] = math.NaN()
	got := squeeze(v, 12)
	if len(got) != 12 || got[0] == 0 || math.IsNaN(got[0]) {
		t.Fatalf("squeeze = %v", got)
	}
	if s := squeeze([]float64{1, 2}, 12); len(s) != 2 {
		t.Fatalf("short input must stay as is: %v", s)
	}
}

func TestSQLHighlight_HugeStatementIsCheap(t *testing.T) {
	q := "INSERT INTO t VALUES " + strings.Repeat("(1,'abc'),", 400000)
	start := time.Now()
	for i := 0; i < 50; i++ {
		sqlHighlight(tui.ThemeFor(true), q, 80, lipgloss.NewStyle())
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("50 draws of a 4 MB statement took %s", d)
	}
}

func TestLive_FooterKeepsKillAt120(t *testing.T) {
	m := newTestLive(t, 120, 36)
	lines := strings.Split(assertScreen(t, m.render(), 120, 36), "\n")
	foot := lines[len(lines)-1]
	for _, want := range []string{"1 Overview", " K  kill", " u  user's queries"} {
		if !strings.Contains(foot, want) {
			t.Fatalf("footer at 120 cols is missing %q: %q", want, foot)
		}
	}
}

func TestBuildQueryRows_CapsAHugeStatement(t *testing.T) {
	big := "INSERT INTO t VALUES " + strings.Repeat("(1,'é'),", 1<<17)
	rows := buildQueryRows(GovernorState{Running: []Process{{ID: 1, User: "u", Info: big}}})
	if q := rows[0].Cells[5]; len(q) > queryCellMax || !strings.HasPrefix(q, "INSERT INTO t VALUES") || !utf8.ValidString(q) {
		t.Fatalf("query cell is %d bytes (valid utf8: %v)", len(q), utf8.ValidString(q))
	}
}
