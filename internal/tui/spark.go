package tui

import (
	"image/color"
	"math"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
)

// Ramp is n colours blended between stops, each snapped to the nearest
// xterm-256 colour: lipgloss blends in RGB, and the TUIs promise no
// truecolor (tmux without Tc shows it wrong).
func Ramp(n int, stops ...color.Color) []color.Color {
	out := lipgloss.Blend1D(n, stops...)
	for i, c := range out {
		out[i] = colorprofile.ANSI256.Convert(c)
	}
	return out
}

var sparkRunes = []rune("▁▂▃▄▅▆▇█")

// Sparkline draws the last width values as a one-line bar chart scaled to
// their own maximum. Fewer values than width are right-aligned (newest at
// the right edge). NaN draws a gap.
func Sparkline(values []float64, width int) string {
	if width <= 0 {
		return ""
	}
	if len(values) > width {
		values = values[len(values)-width:]
	}
	top := 0.0
	for _, v := range values {
		if !math.IsNaN(v) && v > top {
			top = v
		}
	}
	var sb strings.Builder
	sb.WriteString(strings.Repeat(" ", width-len(values)))
	for _, v := range values {
		switch {
		case math.IsNaN(v):
			sb.WriteRune(' ')
		case top <= 0 || v <= 0:
			sb.WriteRune(sparkRunes[0])
		default:
			i := int(v / top * float64(len(sparkRunes)-1))
			sb.WriteRune(sparkRunes[min(max(i, 0), len(sparkRunes)-1)])
		}
	}
	return sb.String()
}

// Bar draws a horizontal gauge of pct (0-100) in width cells.
func Bar(pct float64, width int) string {
	if width <= 0 {
		return ""
	}
	n := int(math.Round(pct / 100 * float64(width)))
	n = min(max(n, 0), width)
	return strings.Repeat("█", n) + strings.Repeat("░", width-n)
}

// eighths are the left-aligned partial blocks, 0/8 to 7/8 of a cell.
var eighths = []rune(" ▏▎▍▌▋▊▉")

// Meter is a horizontal bar of frac (0-1) in width cells with 1/8-cell
// precision, in col on a Track-coloured track.
func (t Theme) Meter(frac float64, width int, col color.Color) string {
	if width <= 0 {
		return ""
	}
	if math.IsNaN(frac) {
		frac = 0
	}
	frac = math.Max(0, math.Min(1, frac))
	cells := frac * float64(width)
	full := int(cells)
	rem := int((cells - float64(full)) * 8)
	var b strings.Builder
	b.WriteString(Fg(col).Render(strings.Repeat("█", full)))
	n := full
	if n < width && rem > 0 {
		b.WriteString(Fg(col).Background(t.Track).Render(string(eighths[rem])))
		n++
	}
	b.WriteString(Fg(t.Track).Render(strings.Repeat("█", width-n)))
	return b.String()
}

// Gradient is a bar whose cells are coloured by their position along the
// OK → Warn → Crit ramp, so the bar shows the zone it has reached.
func (t Theme) Gradient(frac float64, width int) string {
	if width <= 0 {
		return ""
	}
	if math.IsNaN(frac) {
		frac = 0
	}
	ramp := Ramp(width, t.OK, t.Warn, t.Crit)
	n := int(math.Round(math.Max(0, math.Min(1, frac)) * float64(width)))
	var b strings.Builder
	for i := 0; i < width; i++ {
		c := t.Track
		if i < n {
			c = ramp[i]
		}
		b.WriteString(Fg(c).Render("█"))
	}
	return b.String()
}

// Segment is one part of a Stack: a value and its colour.
type Segment struct {
	Value float64
	Color color.Color
}

// Stack draws segments side by side, scaled so total fills width; what the
// segments leave is the track. A non-zero segment gets at least one cell.
func (t Theme) Stack(total float64, width int, segs ...Segment) string {
	if width <= 0 {
		return ""
	}
	var b strings.Builder
	used := 0
	for _, s := range segs {
		if total <= 0 || s.Value <= 0 || used >= width {
			continue
		}
		n := int(math.Round(s.Value / total * float64(width)))
		n = min(max(n, 1), width-used)
		b.WriteString(Fg(s.Color).Render(strings.Repeat("█", n)))
		used += n
	}
	b.WriteString(Fg(t.Track).Render(strings.Repeat("█", width-used)))
	return b.String()
}

// Spark is Sparkline with each cell tinted from SparkLo (low) to SparkHi
// (high).
func (t Theme) Spark(values []float64, width int) string {
	return t.SparkOn(values, width, t.SparkLo, t.SparkHi, lipgloss.NewStyle())
}

// SparkIn is Spark between two given colours.
func (t Theme) SparkIn(values []float64, width int, lo, hi color.Color) string {
	return t.SparkOn(values, width, lo, hi, lipgloss.NewStyle())
}

// SparkOn is SparkIn drawn on base (a table row's background): the gaps and
// the padding take base's background too.
func (t Theme) SparkOn(values []float64, width int, lo, hi color.Color, base lipgloss.Style) string {
	plain := []rune(Sparkline(values, width))
	ramp := Ramp(len(sparkRunes), lo, hi)
	var b strings.Builder
	for _, r := range plain {
		i := sparkIndex(r)
		if i < 0 {
			b.WriteString(base.Render(string(r)))
			continue
		}
		b.WriteString(Fg(ramp[i]).Inherit(base).Render(string(r)))
	}
	return b.String()
}

// Braille draws values as an area chart in width x height cells, two dot
// columns and four dot rows per cell: one value per dot column, the newest
// at the right edge (fewer values leave the left empty). top is the value
// of the top dot row; <= 0 scales to the largest value. NaN draws nothing.
func Braille(values []float64, width, height int, top float64) []string {
	if width <= 0 || height <= 0 {
		return nil
	}
	W, H := width*2, height*4
	if len(values) > W {
		values = values[len(values)-W:]
	}
	if top <= 0 {
		for _, v := range values {
			if !math.IsNaN(v) {
				top = math.Max(top, v)
			}
		}
	}
	off := W - len(values)
	bits := [4][2]rune{{0x01, 0x08}, {0x02, 0x10}, {0x04, 0x20}, {0x40, 0x80}}
	cells := make([][]rune, height)
	for r := range cells {
		cells[r] = make([]rune, width)
		for c := range cells[r] {
			cells[r][c] = 0x2800
		}
	}
	for i, v := range values {
		if math.IsNaN(v) || v <= 0 || top <= 0 {
			continue
		}
		x := off + i
		// dots lit from the bottom: at least one for any positive value
		n := int(math.Round(math.Min(v/top, 1) * float64(H)))
		n = max(n, 1)
		for d := 0; d < n; d++ {
			y := H - 1 - d
			cells[y/4][x/2] |= bits[y%4][x%2]
		}
	}
	out := make([]string, height)
	for r := range cells {
		out[r] = string(cells[r])
	}
	return out
}

// Blocks is Braille drawn with the ▁…█ blocks, one value per cell: for a
// terminal font without braille (an old PuTTY / Windows console font).
func Blocks(values []float64, width, height int, top float64) []string {
	if width <= 0 || height <= 0 {
		return nil
	}
	if len(values) > width {
		values = values[len(values)-width:]
	}
	if top <= 0 {
		for _, v := range values {
			if !math.IsNaN(v) {
				top = math.Max(top, v)
			}
		}
	}
	off := width - len(values)
	rows := make([][]rune, height)
	for r := range rows {
		rows[r] = []rune(strings.Repeat(" ", width))
	}
	for i, v := range values {
		if math.IsNaN(v) || v <= 0 || top <= 0 {
			continue
		}
		e := int(math.Round(math.Min(v/top, 1) * float64(height*8))) // eighths lit
		e = max(e, 1)
		for r := 0; r < height && e > 0; r++ {
			y := height - 1 - r
			if e >= 8 {
				rows[y][off+i] = '█'
			} else {
				rows[y][off+i] = sparkRunes[e-1]
			}
			e -= 8
		}
	}
	out := make([]string, height)
	for r := range rows {
		out[r] = string(rows[r])
	}
	return out
}

// ChartOpts configures AreaChart.
type ChartOpts struct {
	Top    float64              // value of the top row; <= 0: the largest value
	Format func(float64) string // y-axis labels
	Lo, Hi color.Color          // bottom / top row colours (nil: SparkLo / SparkHi)
	Left   string               // x-axis label at the left ("-10m")
	Right  string               // and at the right ("now")
	Blocks bool                 // ▁…█ instead of braille
}

// AreaChart is a chart with a y axis (top value and 0) and an x axis under
// it, exactly width x height (height >= 2). Rows are tinted Lo → Hi upwards.
func (t Theme) AreaChart(values []float64, width, height int, o ChartOpts) []string {
	if width <= 0 || height <= 0 {
		return nil
	}
	if height < 2 || width < 10 {
		return strings.Split(Block("", width, height), "\n")
	}
	top := o.Top
	if top <= 0 {
		for _, v := range values {
			if !math.IsNaN(v) {
				top = math.Max(top, v)
			}
		}
	}
	format := o.Format
	if format == nil {
		format = func(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }
	}
	lo, hi := o.Lo, o.Hi
	if lo == nil {
		lo = t.SparkLo
	}
	if hi == nil {
		hi = t.SparkHi
	}
	const labW = 6
	cw := width - labW - 1
	ch := height - 1
	var plot []string
	if o.Blocks {
		plot = Blocks(values, cw, ch, top)
	} else {
		plot = Braille(values, cw, ch, top)
	}
	ramp := Ramp(max(ch, 2), lo, hi)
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
		out = append(out, lab.Render(FitRight(label, labW-1))+" "+axis.Render("┤")+Fg(ramp[ch-1-r]).Render(l))
	}
	left, right := Fit(o.Left, cw/2), FitRight(o.Right, cw-cw/2)
	out = append(out, strings.Repeat(" ", labW)+axis.Render("└")+lab.Render(left+right))
	return out
}

func sparkIndex(r rune) int {
	for i, s := range sparkRunes {
		if s == r {
			return i
		}
	}
	return -1
}
