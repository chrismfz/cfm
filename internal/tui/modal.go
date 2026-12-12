package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
)

// Modal is a scrollable box drawn over the screen: the full query text of a
// connection, a help page, a confirmation. Body is wrapped to the box width.
type Modal struct {
	Title  string
	Body   string
	Footer string // one line under the body, e.g. "y confirm  esc cancel"
	offset int
	lines  int // wrapped body lines at the last View
	room   int // body lines that fit at the last View
}

// NewModal returns a modal with the given title and body, both passed
// through Clean (a modal shows outside text: a statement, a server error).
func NewModal(title, body string) *Modal { return &Modal{Title: Clean(title), Body: Clean(body)} }

// Scroll moves the body by delta lines; PageDown/PageUp by one screen.
func (m *Modal) Scroll(delta int) {
	m.offset += delta
	if mx := max(m.lines-m.room, 0); m.offset > mx {
		m.offset = mx
	}
	if m.offset < 0 {
		m.offset = 0
	}
}
func (m *Modal) PageDown() { m.Scroll(max(m.room-1, 1)) }
func (m *Modal) PageUp()   { m.Scroll(-max(m.room-1, 1)) }

// View draws the modal centred on a width x height screen. The box takes up
// to 90% of the width and 80% of the height.
func (m *Modal) View(th Theme, width, height int) string {
	boxW := min(max(width*9/10, 20), width)
	innerW := max(boxW-4, 1) // border + one cell of padding each side
	body := Wrap(m.Body, innerW)

	chrome := 2 + 2 // border top/bottom + title + blank line
	if m.Footer != "" {
		chrome += 2
	}
	maxBody := max(height*8/10-chrome, 1)
	m.lines = len(body)
	m.room = min(len(body), maxBody)
	m.Scroll(0)

	shown := body[m.offset:min(m.offset+m.room, len(body))]
	title := m.Title
	if len(body) > m.room {
		title += fmt.Sprintf("  [%d-%d/%d]", m.offset+1, m.offset+len(shown), len(body))
	}
	parts := []string{th.Title.Render(Fit(title, innerW)), ""}
	for _, l := range shown {
		parts = append(parts, Fit(l, innerW))
	}
	if m.Footer != "" {
		parts = append(parts, "", th.Desc.Render(Fit(m.Footer, innerW)))
	}
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(th.Accent).
		Padding(0, 1).
		Render(strings.Join(parts, "\n"))
	return lipgloss.Place(width, height, lipgloss.Center, lipgloss.Center, box)
}
