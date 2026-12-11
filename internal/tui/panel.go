package tui

import (
	"strings"

	"charm.land/lipgloss/v2"
)

// Panel draws content in a rounded border with the title in the top edge.
// The result is exactly width x height; content is clipped to the inside.
func Panel(th Theme, title, content string, width, height int, focused bool) string {
	if width < 4 || height < 2 {
		return Block("", max(width, 0), max(height, 0))
	}
	bc := th.Muted
	if focused {
		bc = th.Accent
	}
	border := lipgloss.RoundedBorder()
	edge := lipgloss.NewStyle().Foreground(bc)

	innerW := width - 2
	t := ""
	if title != "" {
		t = " " + title + " "
	}
	t = Fit(t, min(len([]rune(t)), max(innerW-2, 0)))
	topFill := innerW - 1 - lipgloss.Width(t)
	top := edge.Render(border.TopLeft+border.Top) + th.Title.Render(t) +
		edge.Render(strings.Repeat(border.Top, max(topFill, 0))+border.TopRight)

	body := strings.Split(Block(content, innerW, height-2), "\n")
	lines := []string{top}
	for _, l := range body {
		if height-2 <= 0 {
			break
		}
		lines = append(lines, edge.Render(border.Left)+l+edge.Render(border.Right))
	}
	lines = append(lines, edge.Render(border.BottomLeft+strings.Repeat(border.Bottom, innerW)+border.BottomRight))
	return strings.Join(lines, "\n")
}
