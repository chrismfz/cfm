package tui

import (
	"strings"

	"charm.land/lipgloss/v2"
)

// Frame is what a panel's top edge shows: the title, a muted badge after it
// (a count, "1h") and a faint hint on the right (a summary, "sort TOT").
type Frame struct {
	Title string
	Badge string
	Hint  string
}

// Panel draws content in a rounded border with the title in the top edge.
// The result is exactly width x height; content is clipped to the inside.
func Panel(th Theme, title, content string, width, height int, focused bool) string {
	return FramedPanel(th, Frame{Title: title}, content, width, height, focused)
}

// FramedPanel is Panel with a badge and a hint in the top edge. The hint is
// dropped first, then the badge, when the edge is too narrow.
func FramedPanel(th Theme, f Frame, content string, width, height int, focused bool) string {
	if width < 4 || height < 2 {
		return Block("", max(width, 0), max(height, 0))
	}
	bc, tc := th.Border, th.Muted
	if focused {
		bc, tc = th.Accent, th.Text
	}
	border := lipgloss.RoundedBorder()
	edge := Fg(bc)
	innerW := width - 2

	room := innerW - 2 // "─" after the corner and before the other one
	title := ""
	if f.Title != "" {
		title = " " + th.Title.Foreground(tc).Render(Fit(f.Title, min(lipgloss.Width(f.Title), max(room-2, 0)))) + " "
	}
	badge := ""
	if f.Badge != "" {
		badge = Fg(th.Muted).Render(f.Badge) + " "
	}
	hint := ""
	if f.Hint != "" {
		hint = " " + Fg(th.Faint).Render(f.Hint) + " "
	}
	if lipgloss.Width(title)+lipgloss.Width(badge)+lipgloss.Width(hint) > room {
		hint = ""
	}
	if lipgloss.Width(title)+lipgloss.Width(badge) > room {
		badge = ""
	}
	fill := room - lipgloss.Width(title) - lipgloss.Width(badge) - lipgloss.Width(hint)
	top := edge.Render(border.TopLeft+border.Top) + title + badge +
		edge.Render(strings.Repeat(border.Top, max(fill, 0))) + hint + edge.Render(border.Top+border.TopRight)

	body := strings.Split(Block(content, innerW, height-2), "\n")
	lines := []string{Fit(top, width)}
	for _, l := range body {
		if height-2 <= 0 {
			break
		}
		lines = append(lines, edge.Render(border.Left)+l+edge.Render(border.Right))
	}
	lines = append(lines, edge.Render(border.BottomLeft+strings.Repeat(border.Bottom, innerW)+border.BottomRight))
	return strings.Join(lines, "\n")
}
