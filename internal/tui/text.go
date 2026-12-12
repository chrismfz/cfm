package tui

import (
	"strings"

	"github.com/charmbracelet/x/ansi"
)

// Fit truncates s (ANSI-aware) to width cells with a "…" tail, then pads it
// with spaces to exactly width. width <= 0 returns "".
func Fit(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if ansi.StringWidth(s) > width {
		s = ansi.Truncate(s, width, "…")
	}
	if pad := width - ansi.StringWidth(s); pad > 0 {
		s += strings.Repeat(" ", pad)
	}
	return s
}

// FitRight is Fit with the padding on the left (right-aligned).
func FitRight(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if ansi.StringWidth(s) > width {
		s = ansi.Truncate(s, width, "…")
	}
	if pad := width - ansi.StringWidth(s); pad > 0 {
		s = strings.Repeat(" ", pad) + s
	}
	return s
}

// Block makes text exactly width x height: each line Fit to width, extra
// lines dropped, missing lines blank.
func Block(text string, width, height int) string {
	if height <= 0 {
		return ""
	}
	lines := strings.Split(text, "\n")
	if len(lines) > height {
		lines = lines[:height]
	}
	out := make([]string, height)
	for i := range out {
		if i < len(lines) {
			out[i] = Fit(lines[i], width)
		} else {
			out[i] = strings.Repeat(" ", max(width, 0))
		}
	}
	return strings.Join(out, "\n")
}

// Wrap word-wraps text to width cells, hard-breaking words longer than the
// line (a long SQL literal or a URL). Newlines in text are kept.
func Wrap(text string, width int) []string {
	if width <= 0 {
		return nil
	}
	return strings.Split(ansi.Wrap(text, width, " ,"), "\n")
}

// Clean makes text from outside (a tenant's SQL, a user or host name, a
// server error) safe to print on the operator's terminal: every C0/C1
// control character and DEL becomes "?", so an ESC/OSC/BEL sequence in a
// statement can never reach the terminal. Newlines are kept, tabs become a
// space. Styling added by the TUI itself is applied after Clean.
func Clean(s string) string {
	clean := true
	for _, r := range s {
		if isControl(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteByte(' ')
		case isControl(r):
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isControl(r rune) bool {
	return (r < 0x20 && r != '\n') || r == 0x7f || (r >= 0x80 && r <= 0x9f)
}
