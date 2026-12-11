package tui

import (
	"image/color"

	"charm.land/lipgloss/v2"
)

// Level classifies a row or value for colouring.
type Level int

const (
	LevelNormal Level = iota
	LevelDim
	LevelOK
	LevelWarn
	LevelCrit
)

// Theme is the palette every CFM TUI shares. ANSI 16-colour indices so it
// reads the same on a server console, in tmux and over a plain SSH session.
type Theme struct {
	Accent  color.Color
	Muted   color.Color
	OK      color.Color
	Warn    color.Color
	Crit    color.Color
	Text    color.Color
	SelFG   color.Color
	SelBG   color.Color
	Header  lipgloss.Style // top status line
	Title   lipgloss.Style // panel titles
	ColHead lipgloss.Style // table column headings
	Key     lipgloss.Style // a key in the help bar / overlay
	Desc    lipgloss.Style // its description
}

// DefaultTheme is the theme the CFM TUIs use.
func DefaultTheme() Theme {
	t := Theme{
		Accent: lipgloss.Color("6"), // cyan
		Muted:  lipgloss.Color("8"), // bright black
		OK:     lipgloss.Color("2"),
		Warn:   lipgloss.Color("3"),
		Crit:   lipgloss.Color("1"),
		Text:   lipgloss.Color("7"),
		SelFG:  lipgloss.Color("0"),
		SelBG:  lipgloss.Color("6"),
	}
	t.Header = lipgloss.NewStyle().Bold(true).Foreground(t.Accent)
	t.Title = lipgloss.NewStyle().Bold(true).Foreground(t.Accent)
	t.ColHead = lipgloss.NewStyle().Bold(true).Underline(true)
	t.Key = lipgloss.NewStyle().Bold(true).Foreground(t.Accent)
	t.Desc = lipgloss.NewStyle().Foreground(t.Muted)
	return t
}

// LevelStyle is the foreground style for a level.
func (t Theme) LevelStyle(l Level) lipgloss.Style {
	s := lipgloss.NewStyle()
	switch l {
	case LevelDim:
		return s.Foreground(t.Muted)
	case LevelOK:
		return s.Foreground(t.OK)
	case LevelWarn:
		return s.Foreground(t.Warn)
	case LevelCrit:
		return s.Foreground(t.Crit).Bold(true)
	}
	return s
}

// Selected is the style of the cursor row.
func (t Theme) Selected() lipgloss.Style {
	return lipgloss.NewStyle().Foreground(t.SelFG).Background(t.SelBG).Bold(true)
}

// PctLevel maps a percentage onto the usual 70/85 warn/crit thresholds.
func PctLevel(pct float64) Level {
	switch {
	case pct >= 85:
		return LevelCrit
	case pct >= 70:
		return LevelWarn
	}
	return LevelOK
}
