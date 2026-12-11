package tui

import (
	"math"
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

func TestBraille_DotsFromTheBottom(t *testing.T) {
	// One cell, two values: 0.25 of the top lights the bottom dot row of
	// the left column, the top value the whole right column.
	got := Braille([]float64{1, 4}, 1, 1, 4)
	want := string(rune(0x2800 | 0x40 | 0x08 | 0x10 | 0x20 | 0x80))
	if len(got) != 1 || got[0] != want {
		t.Fatalf("braille = %q, want %q", got, want)
	}
	// Fewer values than dot columns: right-aligned, NaN and 0 draw nothing.
	got = Braille([]float64{math.NaN(), 0, 2}, 3, 2, 0)
	if len(got) != 2 || []rune(got[1])[0] != 0x2800 || []rune(got[1])[2] == 0x2800 {
		t.Fatalf("braille = %q", got)
	}
	for _, l := range got {
		if ansi.StringWidth(l) != 3 {
			t.Fatalf("width %d", ansi.StringWidth(l))
		}
	}
}

func TestBlocks_EighthsStackUp(t *testing.T) {
	// Right-aligned, one value per cell: 10 of 10 fills both rows, 5 one.
	got := Blocks([]float64{10, 5}, 3, 2, 10)
	if got[0] != " █ " || got[1] != " ██" {
		t.Fatalf("blocks = %q", got)
	}
}

func TestBarsAreExactlyTheirWidth(t *testing.T) {
	for _, th := range []Theme{DefaultTheme(), ThemeFor(true), ThemeFor(false)} {
		for _, w := range []int{1, 7, 20} {
			for _, f := range []float64{-1, 0, 0.01, 0.33, 0.5, 1, 2, math.NaN()} {
				if got := ansi.StringWidth(th.Meter(f, w, th.Accent)); got != w {
					t.Fatalf("meter(%v, %d) is %d wide", f, w, got)
				}
				if got := ansi.StringWidth(th.Gradient(f, w)); got != w {
					t.Fatalf("gradient(%v, %d) is %d wide", f, w, got)
				}
			}
			s := th.Stack(10, w, Segment{3, th.Accent}, Segment{0, th.Crit}, Segment{20, th.Sleep})
			if got := ansi.StringWidth(s); got != w {
				t.Fatalf("stack is %d wide, want %d", got, w)
			}
			if got := ansi.StringWidth(th.Spark([]float64{1, 2, math.NaN(), 3}, w)); got != w {
				t.Fatalf("spark is %d wide, want %d", got, w)
			}
		}
	}
	if got := ansi.Strip(ThemeFor(true).Meter(0.5, 4, ThemeFor(true).Accent)); got != "████" {
		t.Fatalf("meter = %q", got)
	}
}

func TestAreaChartIsTheBox(t *testing.T) {
	th := ThemeFor(true)
	for _, blocks := range []bool{false, true} {
		for _, size := range [][2]int{{10, 2}, {40, 6}, {80, 12}, {5, 1}} {
			out := th.AreaChart([]float64{1, 5, 3, 8}, size[0], size[1], ChartOpts{Left: "-10m", Right: "now", Blocks: blocks})
			if len(out) != size[1] {
				t.Fatalf("%v: %d lines, want %d", size, len(out), size[1])
			}
			for _, l := range out {
				if w := ansi.StringWidth(l); w > size[0] {
					t.Fatalf("%v: line is %d wide: %q", size, w, ansi.Strip(l))
				}
			}
		}
	}
	out := ansi.Strip(strings.Join(th.AreaChart([]float64{1, 8}, 40, 5, ChartOpts{Top: 10, Format: func(v float64) string { return "T" }, Left: "-1m", Right: "now"}), "\n"))
	if !strings.Contains(out, "T ┤") || !strings.Contains(out, "0 ┤") || !strings.Contains(out, "-1m") || !strings.Contains(out, "now") {
		t.Fatalf("chart axes:\n%s", out)
	}
}

func TestFramedPanel_DropsTheHintThenTheBadge(t *testing.T) {
	th := ThemeFor(true)
	f := Frame{Title: "Running queries", Badge: "9", Hint: "1 blocking · 2 waiting"}
	for _, w := range []int{60, 30, 20, 8} {
		out := FramedPanel(th, f, "x", w, 4, true)
		for _, l := range strings.Split(out, "\n") {
			if ansi.StringWidth(l) != w {
				t.Fatalf("w=%d: line %q is %d wide", w, ansi.Strip(l), ansi.StringWidth(l))
			}
		}
	}
	top := ansi.Strip(strings.Split(FramedPanel(th, f, "", 60, 3, false), "\n")[0])
	if !strings.Contains(top, "Running queries 9") || !strings.Contains(top, "1 blocking · 2 waiting") {
		t.Fatalf("top edge = %q", top)
	}
	top = ansi.Strip(strings.Split(FramedPanel(th, f, "", 24, 3, false), "\n")[0])
	if strings.Contains(top, "waiting") || !strings.Contains(top, "Running queries 9") {
		t.Fatalf("narrow top edge = %q", top)
	}
}

func TestTable_DrawnCellsKeepTheBox(t *testing.T) {
	tb := NewTable(Column{Title: "USER", Flex: true}, Column{Title: "N", Width: 4, Align: AlignRight}, Column{Title: "RISK", Width: 8})
	badge := func(c Cell) string { return c.Pad(c.Theme.Badge(c.Raw, LevelCrit)) }
	tb.SetRows([]Row{
		{ID: "a", Cells: []string{"alice", "3", "LOCKED"}, Draw: []CellFunc{nil, nil, badge}},
		{ID: "b", Cells: []string{"bob\x1b]52;c;x\x07", "1", "ok"}, Level: LevelWarn},
		{ID: "c", Cells: []string{"carol", "9", "LOCKED-AND-LONGER"}, Draw: []CellFunc{nil, Styled(func(th Theme) lipgloss.Style { return Fg(th.Crit) }), badge}},
	})
	for _, th := range []Theme{DefaultTheme(), ThemeFor(true), ThemeFor(false)} {
		for _, w := range []int{30, 18} {
			out := tb.View(th, w, 5, true)
			lines := strings.Split(out, "\n")
			if len(lines) != 5 {
				t.Fatalf("%d lines", len(lines))
			}
			for _, l := range lines {
				if ansi.StringWidth(l) != w {
					t.Fatalf("line %q is %d wide, want %d", ansi.Strip(l), ansi.StringWidth(l), w)
				}
				if strings.Contains(l, "\x1b]52") || strings.Contains(l, "\x07") {
					t.Fatalf("control sequence reached the screen: %q", l)
				}
			}
			if !strings.HasPrefix(ansi.Strip(lines[1]), "▌") {
				t.Fatalf("cursor row has no marker: %q", ansi.Strip(lines[1]))
			}
		}
	}
	if s := ansi.Strip(tb.View(ThemeFor(true), 30, 5, true)); !strings.Contains(s, " LOCKED ") {
		t.Fatalf("badge missing:\n%s", s)
	}
}

func TestHelpBar_KeyCapsAndTabs(t *testing.T) {
	th := ThemeFor(true)
	out := ansi.Strip(Tabs(th, []string{"1 Overview", "2 Trends"}, 1) + HelpBar(th, 30, []Binding{{"tab", "panel"}}))
	if !strings.Contains(out, " 1 Overview  2 Trends ") || !strings.Contains(out, " tab  panel") {
		t.Fatalf("footer = %q", out)
	}
}

func TestRampIsXterm256(t *testing.T) {
	th := ThemeFor(true)
	for _, c := range Ramp(12, th.OK, th.Warn, th.Crit) {
		if _, ok := c.(ansi.IndexedColor); !ok {
			t.Fatalf("ramp colour %T %v is not an xterm-256 index", c, c)
		}
	}
}
