package tui

import "strings"

// Binding is one key and what it does, for the help bar and overlay.
type Binding struct {
	Keys string // as shown: "↑/k", "enter", "/"
	Desc string
}

// HelpBar renders bindings on one line, dropping the ones that do not fit.
func HelpBar(th Theme, width int, bs []Binding) string {
	var parts []string
	used := 0
	for _, b := range bs {
		plain := b.Keys + " " + b.Desc
		w := len([]rune(plain))
		if used > 0 {
			w += 2
		}
		if used+w > width {
			break
		}
		parts = append(parts, th.Key.Render(b.Keys)+" "+th.Desc.Render(b.Desc))
		used += w
	}
	return Fit(strings.Join(parts, "  "), width)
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
