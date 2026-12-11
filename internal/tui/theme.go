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

// Theme is the palette every CFM TUI shares.
//
// Colours are xterm-256 indices only (no truecolor): that is what a server
// console, tmux and a plain SSH session show reliably, and a 16-colour or
// NO_COLOR terminal gets them downsampled by lipgloss. Text is the
// terminal's own foreground, so a screen reads on any background.
//
// DefaultTheme is the safe start: no background fills except the cursor and
// the badges, mid-tone colours that read on a dark and a light terminal.
// Once the terminal answers the background-colour query (bubbletea's
// RequestBackgroundColor), ThemeFor picks the tuned palette for it, which
// adds the zebra stripes.
type Theme struct {
	Accent  color.Color // focus, brand, keys
	Accent2 color.Color // a second series (CPU)
	Muted   color.Color // labels, secondary values
	Faint   color.Color // zeros, hints, separators
	Border  color.Color // unfocused panel borders
	OK      color.Color
	Warn    color.Color
	Crit    color.Color
	Info    color.Color // identifiers (`table`)
	Text    color.Color // the terminal's foreground (NoColor)
	SelFG   color.Color
	SelBG   color.Color
	Zebra   color.Color // odd table rows; nil = no stripes
	Track   color.Color // the empty part of a bar
	Chip    color.Color // key caps, a neutral badge
	ChipFG  color.Color // their text
	OnBadge color.Color // text on a badge / pill
	Sleep   color.Color // sleeping connections in a stacked bar
	SparkLo color.Color // sparkline / chart low end
	SparkHi color.Color // sparkline / chart high end

	SQLKeyword color.Color
	SQLString  color.Color
	SQLNumber  color.Color

	Header  lipgloss.Style // top status line
	Title   lipgloss.Style // panel titles
	ColHead lipgloss.Style // table column headings
	Key     lipgloss.Style // a key in the help overlay
	Desc    lipgloss.Style // its description
}

func ansi256(s string) color.Color { return lipgloss.Color(s) }

// DefaultTheme is the theme the CFM TUIs start with, before (or without) an
// answer to the background-colour query.
func DefaultTheme() Theme {
	t := Theme{
		Accent: ansi256("32"), Accent2: ansi256("98"),
		Muted: ansi256("244"), Faint: ansi256("244"), Border: ansi256("244"),
		OK: ansi256("35"), Warn: ansi256("172"), Crit: ansi256("160"), Info: ansi256("31"),
		Text:  lipgloss.NoColor{},
		SelFG: ansi256("231"), SelBG: ansi256("25"),
		Track: ansi256("240"), Chip: ansi256("240"), ChipFG: ansi256("231"), OnBadge: ansi256("231"), Sleep: ansi256("67"),
		SparkLo: ansi256("31"), SparkHi: ansi256("39"),
		SQLKeyword: ansi256("98"), SQLString: ansi256("35"), SQLNumber: ansi256("172"),
	}
	return t.withStyles()
}

// ThemeFor is the palette tuned for a dark or a light terminal background.
func ThemeFor(dark bool) Theme {
	if !dark {
		t := Theme{
			Accent: ansi256("25"), Accent2: ansi256("91"),
			Muted: ansi256("242"), Faint: ansi256("246"), Border: ansi256("250"),
			OK: ansi256("28"), Warn: ansi256("130"), Crit: ansi256("160"), Info: ansi256("31"),
			Text:  lipgloss.NoColor{},
			SelFG: ansi256("232"), SelBG: ansi256("153"), Zebra: ansi256("255"),
			Track: ansi256("253"), Chip: ansi256("253"), ChipFG: ansi256("235"), OnBadge: ansi256("231"), Sleep: ansi256("67"),
			SparkLo: ansi256("110"), SparkHi: ansi256("25"),
			SQLKeyword: ansi256("91"), SQLString: ansi256("28"), SQLNumber: ansi256("130"),
		}
		return t.withStyles()
	}
	t := Theme{
		Accent: ansi256("75"), Accent2: ansi256("141"),
		Muted: ansi256("245"), Faint: ansi256("240"), Border: ansi256("238"),
		OK: ansi256("114"), Warn: ansi256("221"), Crit: ansi256("203"), Info: ansi256("117"),
		Text:  lipgloss.NoColor{},
		SelFG: ansi256("255"), SelBG: ansi256("24"), Zebra: ansi256("235"),
		Track: ansi256("236"), Chip: ansi256("237"), ChipFG: ansi256("252"), OnBadge: ansi256("233"), Sleep: ansi256("67"),
		SparkLo: ansi256("31"), SparkHi: ansi256("117"),
		SQLKeyword: ansi256("141"), SQLString: ansi256("150"), SQLNumber: ansi256("215"),
	}
	return t.withStyles()
}

func (t Theme) withStyles() Theme {
	t.Header = lipgloss.NewStyle().Bold(true).Foreground(t.Accent)
	t.Title = lipgloss.NewStyle().Bold(true)
	t.ColHead = lipgloss.NewStyle().Bold(true).Foreground(t.Muted)
	t.Key = lipgloss.NewStyle().Bold(true).Foreground(t.Accent)
	t.Desc = lipgloss.NewStyle().Foreground(t.Muted)
	return t
}

// Fg is a style with only the foreground set.
func Fg(c color.Color) lipgloss.Style { return lipgloss.NewStyle().Foreground(c) }

// LevelColor is the colour of a level (Text for LevelNormal).
func (t Theme) LevelColor(l Level) color.Color {
	switch l {
	case LevelDim:
		return t.Muted
	case LevelOK:
		return t.OK
	case LevelWarn:
		return t.Warn
	case LevelCrit:
		return t.Crit
	}
	return t.Text
}

// LevelStyle is the foreground style for a level.
func (t Theme) LevelStyle(l Level) lipgloss.Style {
	s := Fg(t.LevelColor(l))
	if l == LevelCrit {
		s = s.Bold(true)
	}
	return s
}

// Selected is the style of the cursor row.
func (t Theme) Selected() lipgloss.Style {
	return lipgloss.NewStyle().Foreground(t.SelFG).Background(t.SelBG).Bold(true)
}

// Badge is a short label on a coloured pill: " LOCKED ".
func (t Theme) Badge(label string, l Level) string {
	bg := t.LevelColor(l)
	if l == LevelNormal {
		bg = t.Chip
	}
	fg := t.OnBadge
	if l == LevelNormal {
		fg = t.ChipFG
	}
	return lipgloss.NewStyle().Foreground(fg).Background(bg).Bold(true).Render(" " + label + " ")
}

// Pill is the brand / active-tab pill on the accent colour.
func (t Theme) Pill(label string) string {
	return lipgloss.NewStyle().Foreground(t.OnBadge).Background(t.Accent).Bold(true).Render(" " + label + " ")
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
