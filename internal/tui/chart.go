package tui

import (
	"image/color"
	"math"
	"strconv"
	"strings"
)

// Series is one series of a StackChart: its values (oldest first, one per
// dot column in braille, per cell in blocks) and colour. Area series are
// stacked bottom-up in the order given; a Line series is drawn as a line
// over them at its own value (not stacked), and only in braille.
type Series struct {
	Values []float64
	Color  color.Color
	Line   bool
}

// StackChart is AreaChart for several series: a y axis (the top value and
// 0), the stacked areas and lines, and an x axis under it, exactly width x
// height (height >= 2). In braille a cell takes the colour of the series
// that lights most of its dots (a line wins, then the upper series on a
// tie, so a thin top band stays visible); in blocks each cell column shows
// the series at its stacked height. o.Top <= 0 scales to the largest stack.
// o.Lo / o.Hi are not used: each series has its own colour.
func (t Theme) StackChart(series []Series, width, height int, o ChartOpts) []string {
	if width <= 0 || height <= 0 {
		return nil
	}
	if height < 2 || width < 10 || len(series) == 0 {
		return strings.Split(Block("", width, height), "\n")
	}
	const labW = 6
	cw := width - labW - 1
	ch := height - 1
	top := o.Top
	if top <= 0 {
		top = stackMax(series)
	}
	format := o.Format
	if format == nil {
		format = func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	}
	var plot []string
	if o.Blocks {
		plot = stackBlocks(series, cw, ch, top)
	} else {
		plot = stackBraille(series, cw, ch, top)
	}
	axis := Fg(t.Border)
	lab := Fg(t.Muted)
	out := make([]string, 0, height)
	for r, l := range plot {
		label := ""
		switch {
		case r == 0 && top > 0:
			label = format(top)
		case r == ch-1:
			label = "0"
		}
		out = append(out, lab.Render(FitRight(label, labW-1))+" "+axis.Render("┤")+l)
	}
	left, right := Fit(o.Left, cw/2), FitRight(o.Right, cw-cw/2)
	out = append(out, strings.Repeat(" ", labW)+axis.Render("└")+lab.Render(left+right))
	return out
}

// stackMax is the largest sum of the area series at one index (and the
// largest line value).
func stackMax(series []Series) float64 {
	n := 0
	for _, s := range series {
		n = max(n, len(s.Values))
	}
	top := 0.0
	for i := 0; i < n; i++ {
		sum := 0.0
		for _, s := range series {
			v := valueAt(s.Values, i, n)
			if s.Line {
				top = math.Max(top, v)
			} else {
				sum += v
			}
		}
		top = math.Max(top, sum)
	}
	return top
}

// valueAt reads series values aligned to the newest: a series shorter than
// n has no value (0) at the oldest indexes; NaN reads 0.
func valueAt(vals []float64, i, n int) float64 {
	j := i - (n - len(vals))
	if j < 0 || j >= len(vals) || math.IsNaN(vals[j]) || vals[j] < 0 {
		return 0
	}
	return vals[j]
}

func stackBraille(series []Series, width, height int, top float64) []string {
	W, H := width*2, height*4
	n := 0
	for _, s := range series {
		n = max(n, len(s.Values))
	}
	if n > W {
		n = W
	}
	// owner[y][x]: index of the series that lit the dot, -1 for none.
	owner := make([][]int, H)
	for y := range owner {
		owner[y] = make([]int, W)
		for x := range owner[y] {
			owner[y][x] = -1
		}
	}
	full := 0
	for _, s := range series {
		full = max(full, len(s.Values))
	}
	off := W - n
	prevLine := make([]int, len(series))
	for i := range prevLine {
		prevLine[i] = -1
	}
	for k := 0; k < n; k++ {
		x := off + k
		idx := full - n + k
		cum, lit := 0.0, 0
		for si, s := range series {
			if s.Line {
				continue
			}
			v := valueAt(s.Values, idx, full)
			if v <= 0 || top <= 0 {
				continue
			}
			cum += v
			d := min(int(math.Round(cum/top*float64(H))), H)
			d = max(d, lit+1) // any positive value lights at least one dot
			d = min(d, H)
			for y := lit; y < d; y++ {
				owner[H-1-y][x] = si
			}
			lit = d
		}
		for si, s := range series {
			if !s.Line || top <= 0 || idx-(full-len(s.Values)) < 0 {
				continue
			}
			v := valueAt(s.Values, idx, full)
			y := min(max(int(math.Round(v/top*float64(H-1))), 0), H-1)
			lo, hi := y, y
			if p := prevLine[si]; p >= 0 {
				lo, hi = min(p, y), max(p, y)
			}
			for yy := lo; yy <= hi; yy++ {
				owner[H-1-yy][x] = si
			}
			prevLine[si] = y
		}
	}
	bits := [4][2]rune{{0x01, 0x08}, {0x02, 0x10}, {0x04, 0x20}, {0x40, 0x80}}
	out := make([]string, height)
	cnt := make([]int, len(series))
	for r := 0; r < height; r++ {
		var b strings.Builder
		for cx := 0; cx < width; cx++ {
			code := rune(0x2800)
			for i := range cnt {
				cnt[i] = 0
			}
			for dy := 0; dy < 4; dy++ {
				for dx := 0; dx < 2; dx++ {
					if o := owner[r*4+dy][cx*2+dx]; o >= 0 {
						code |= bits[dy][dx]
						cnt[o]++
					}
				}
			}
			best := -1
			for i, c := range cnt {
				if c == 0 {
					continue
				}
				switch {
				case best < 0:
					best = i
				case series[i].Line && !series[best].Line:
					best = i
				case series[i].Line == series[best].Line && c >= cnt[best]:
					best = i
				}
			}
			if best < 0 {
				b.WriteRune(code)
				continue
			}
			b.WriteString(Fg(series[best].Color).Render(string(code)))
		}
		out[r] = b.String()
	}
	return out
}

func stackBlocks(series []Series, width, height int, top float64) []string {
	full := 0
	for _, s := range series {
		full = max(full, len(s.Values))
	}
	n := min(full, width)
	off := width - n
	grid := make([][]string, height)
	for r := range grid {
		grid[r] = make([]string, width)
		for c := range grid[r] {
			grid[r][c] = " "
		}
	}
	for k := 0; k < n; k++ {
		x := off + k
		idx := full - n + k
		cum, lit := 0.0, 0 // eighths lit so far
		for _, s := range series {
			if s.Line {
				continue
			}
			v := valueAt(s.Values, idx, full)
			if v <= 0 || top <= 0 {
				continue
			}
			cum += v
			e := min(max(int(math.Round(cum/top*float64(height*8))), lit+1), height*8)
			// The cells this series reaches into, drawn in its colour.
			for r := lit / 8; r*8 < e && r < height; r++ {
				fill := min(e-r*8, 8)
				grid[height-1-r][x] = Fg(s.Color).Render(string(sparkRunes[fill-1]))
			}
			lit = e
		}
	}
	out := make([]string, height)
	for r := range grid {
		out[r] = strings.Join(grid[r], "")
	}
	return out
}
