package tui

import (
	"math"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
)

func TestStackChartIsTheBox(t *testing.T) {
	th := ThemeFor(true)
	series := []Series{
		{Values: []float64{1, 2, 3, 4}, Color: th.OK},
		{Values: []float64{0, 1, 0, 2}, Color: th.Warn},
		{Values: []float64{50, 60}, Color: th.Info, Line: true},
	}
	for _, blocks := range []bool{false, true} {
		for _, size := range [][2]int{{10, 2}, {40, 6}, {80, 12}, {5, 1}, {9, 4}} {
			out := th.StackChart(series, size[0], size[1], ChartOpts{Left: "-4m", Right: "now", Blocks: blocks})
			if len(out) != size[1] {
				t.Fatalf("%v: %d lines, want %d", size, len(out), size[1])
			}
			for _, l := range out {
				if w := ansi.StringWidth(l); w != size[0] {
					t.Fatalf("%v blocks=%v: line is %d wide: %q", size, blocks, w, ansi.Strip(l))
				}
			}
		}
	}
	if out := th.StackChart(nil, 20, 4, ChartOpts{}); len(out) != 4 {
		t.Fatalf("no series must still fill the box")
	}
}

// The stack's height is the sum of the area series; a line is not added.
func TestStackChart_StacksAreasNotLines(t *testing.T) {
	th := ThemeFor(true)
	out := th.StackChart([]Series{
		{Values: []float64{2}, Color: th.OK},
		{Values: []float64{2}, Color: th.Warn},
		{Values: []float64{1}, Color: th.Info, Line: true},
	}, 20, 5, ChartOpts{})
	plain := ansi.Strip(strings.Join(out, "\n"))
	if !strings.Contains(plain, "4 ┤") {
		t.Fatalf("top must be the stacked 4, not 5 (line added) or 2:\n%s", plain)
	}
	// Every plot row of the newest column is lit (the stack reaches the top).
	for _, l := range out[:4] {
		r := []rune(ansi.Strip(l))
		if r[len(r)-1] == 0x2800 {
			t.Fatalf("the full stack must light the top row:\n%s", plain)
		}
	}
}

// NaN and negative values read 0, and a short series aligns to the newest.
func TestStackChart_BadValues(t *testing.T) {
	th := ThemeFor(true)
	nan := math.NaN()
	for _, blocks := range []bool{false, true} {
		out := th.StackChart([]Series{{Values: []float64{nan, -3, 5}, Color: th.OK}, {Values: []float64{1}, Color: th.Crit}},
			30, 4, ChartOpts{Blocks: blocks})
		for _, l := range out {
			if ansi.StringWidth(l) != 30 {
				t.Fatalf("line %q", ansi.Strip(l))
			}
		}
	}
}
