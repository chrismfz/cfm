package tui

import (
	"strings"

	"charm.land/lipgloss/v2"
)

// Binding is one key and what it does, for the help bar and overlay.
type Binding struct {
	Keys string // as shown: "↑/k", "enter", "/"
	Desc string
}

// HelpBar renders bindings on one line as key caps, dropping the ones that
// do not fit.
func HelpBar(th Theme, width int, bs []Binding) string {
	var parts []string
	used := 0
	for _, b := range bs {
		w := lipgloss.Width(b.Keys) + 2 + 1 + lipgloss.Width(b.Desc)
		if used > 0 {
			w += 2
		}
		if used+w > width {
			break
		}
		parts = append(parts, th.KeyCap(b.Keys)+" "+th.Desc.Render(b.Desc))
		used += w
	}
	return Fit(strings.Join(parts, "  "), width)
}

// KeyCap draws a key like a keyboard cap: " tab ".
func (t Theme) KeyCap(k string) string {
	return lipgloss.NewStyle().Foreground(t.ChipFG).Background(t.Chip).Bold(true).Render(" " + k + " ")
}

// Tabs draws a row of view names, the active one as a pill.
func Tabs(th Theme, names []string, active int) string {
	var b strings.Builder
	for i, n := range names {
		if i == active {
			b.WriteString(th.Pill(n))
		} else {
			b.WriteString(th.Desc.Render(" " + n + " "))
		}
	}
	return b.String()
}

// HelpSection is a titled group of bindings for the help overlay.
type HelpSection struct {
	Title    string
	Bindings []Binding
}

// HelpText lays sections out as plain text for a Modal body: one binding per
// line, keys padded to a column.
func HelpText(sections []HelpSection) string {
	keyW := 0
	for _, s := range sections {
		for _, b := range s.Bindings {
			keyW = max(keyW, len([]rune(b.Keys)))
		}
	}
	var sb strings.Builder
	for i, s := range sections {
		if i > 0 {
			sb.WriteString("\n")
		}
		if s.Title != "" {
			sb.WriteString(s.Title + "\n")
		}
		for _, b := range s.Bindings {
			sb.WriteString("  " + Fit(b.Keys, keyW) + "  " + b.Desc + "\n")
		}
	}
	return strings.TrimRight(sb.String(), "\n")
}
