package tui

import (
	"math"
	"strings"
)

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
