package mysql

import (
	"fmt"
	"image/color"
	"math"
	"regexp"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"cfm/internal/tui"
)

// Cell drawing for the mysqltop live UI: colours, badges, bars and SQL
// highlighting on top of the plain table text. Every helper draws on the
// row's base style (zebra / cursor background) and returns exactly the
// cell's width.

// fgCell draws the aligned text in a colour picked from the theme.
func fgCell(pick func(tui.Theme) color.Color, bold bool) tui.CellFunc {
	return func(c tui.Cell) string {
		return tui.Fg(pick(c.Theme)).Bold(bold).Inherit(c.Base).Render(c.Text)
	}
}

func textCol(th tui.Theme) color.Color  { return th.Text }
func mutedCol(th tui.Theme) color.Color { return th.Muted }
func faintCol(th tui.Theme) color.Color { return th.Faint }
func warnCol(th tui.Theme) color.Color  { return th.Warn }
func critCol(th tui.Theme) color.Color  { return th.Crit }

var (
	boldCell  = fgCell(textCol, true)
	mutedCell = fgCell(mutedCol, false)
	faintCell = fgCell(faintCol, false)
	warnCell  = fgCell(warnCol, true)
	critCell  = fgCell(critCol, true)
)

// levelCell colours the text by a level: normal text, warn, crit.
func levelCell(l tui.Level) tui.CellFunc {
	switch l {
	case tui.LevelCrit:
		return critCell
	case tui.LevelWarn:
		return warnCell
	case tui.LevelDim:
		return faintCell
	}
	return nil
}

// badgeCell draws the cell's text as a pill in the level's colour.
func badgeCell(l tui.Level) tui.CellFunc {
	return func(c tui.Cell) string {
		return c.Pad(c.Theme.Badge(strings.TrimSpace(c.Raw), l))
	}
}

// meterCell draws frac (0-1) as a bar in the colour picked from the theme.
func meterCell(frac float64, pick func(tui.Theme) color.Color) tui.CellFunc {
	return func(c tui.Cell) string { return c.Pad(c.Theme.Meter(frac, c.Width, pick(c.Theme))) }
}

// sparkCell draws a sparkline of vals (NaN = no data), squeezed to the
// cell's width: every value counts, a group of them as its average.
func sparkCell(vals []float64) tui.CellFunc {
	return func(c tui.Cell) string {
		return c.Pad(c.Theme.SparkOn(squeeze(vals, c.Width), c.Width, c.Theme.SparkLo, c.Theme.SparkHi, c.Base))
	}
}

// squeeze averages vals down to at most n values (NaN-aware: a group with
// no value is NaN), keeping the oldest-first order.
func squeeze(vals []float64, n int) []float64 {
	if n <= 0 || len(vals) <= n {
		return vals
	}
	out := make([]float64, n)
	for i := range out {
		lo, hi := i*len(vals)/n, (i+1)*len(vals)/n
		sum, cnt := 0.0, 0
		for _, v := range vals[lo:hi] {
			if !math.IsNaN(v) {
				sum += v
				cnt++
			}
		}
		out[i] = math.NaN()
		if cnt > 0 {
			out[i] = sum / float64(cnt)
		}
	}
	return out
}

// sqlCell draws the statement in the cell with keywords, strings, numbers
// and identifiers coloured.
func sqlCell(c tui.Cell) string {
	return sqlHighlight(c.Theme, c.Raw, c.Width, c.Base)
}

var sqlToken = regexp.MustCompile("'(?:[^'\\\\]|\\\\.)*'?|\"(?:[^\"\\\\]|\\\\.)*\"?|`[^`]*`?|/\\*.*?(?:\\*/|$)|\\b\\d+(?:\\.\\d+)?\\b|\\?|[A-Za-z_][A-Za-z0-9_$]*|\\s+|.")

var sqlKeywords = map[string]bool{}

func init() {
	for _, k := range strings.Fields(`SELECT FROM WHERE AND OR NOT IN IS NULL LIKE BETWEEN EXISTS AS ON USING
		JOIN LEFT RIGHT INNER OUTER CROSS STRAIGHT_JOIN GROUP BY ORDER HAVING LIMIT OFFSET ASC DESC DISTINCT UNION ALL
		INSERT INTO VALUES VALUE REPLACE UPDATE SET DELETE IGNORE DUPLICATE KEY
		CREATE ALTER DROP TRUNCATE TABLE INDEX VIEW ADD COLUMN MODIFY CHANGE RENAME DEFAULT PRIMARY
		BEGIN COMMIT ROLLBACK START TRANSACTION LOCK UNLOCK FOR SHARE MODE
		CASE WHEN THEN ELSE END IF COUNT SUM AVG MIN MAX SQL_CALC_FOUND_ROWS SQL_NO_CACHE
		SHOW DESCRIBE EXPLAIN USE CALL WITH RECURSIVE INTERVAL`) {
		sqlKeywords[k] = true
	}
}

// sqlHighlight renders q (one line, already cleaned) in exactly width cells
// on base, truncated with "…".
func sqlHighlight(th tui.Theme, q string, width int, base lipgloss.Style) string {
	if width <= 0 {
		return ""
	}
	// Only what can show is tokenized: a processlist INFO can be a
	// multi-MB extended INSERT, drawn every tick.
	if limit := width*8 + 64; len(q) > limit {
		q = strings.ToValidUTF8(q[:limit], "")
	}
	q = oneLine(tui.Clean(q))
	var b strings.Builder
	used := 0
	for _, tok := range sqlToken.FindAllString(q, -1) {
		st := tui.Fg(th.Text)
		switch {
		case tok[0] == '\'' || tok[0] == '"':
			st = tui.Fg(th.SQLString)
		case tok[0] == '`':
			st = tui.Fg(th.Info)
		case strings.HasPrefix(tok, "/*"):
			st = tui.Fg(th.Faint).Italic(true)
		case tok[0] >= '0' && tok[0] <= '9', tok == "?":
			st = tui.Fg(th.SQLNumber)
		case sqlKeywords[strings.ToUpper(tok)]:
			st = tui.Fg(th.SQLKeyword).Bold(true)
		}
		st = st.Inherit(base)
		tw := ansi.StringWidth(tok)
		if used+tw > width {
			if rest := width - used; rest > 0 {
				b.WriteString(st.Render(ansi.Truncate(tok, rest-1, "") + "…"))
				used = width
			}
			break
		}
		b.WriteString(st.Render(tok))
		used += tw
	}
	if used < width {
		b.WriteString(base.Render(strings.Repeat(" ", width-used)))
	}
	return b.String()
}

// lockTree draws the lock graph as a tree, blocker first, each statement
// under its connection:
//
//	■ 4211 shop_wp  42s  Sending data  db=shop_wp
//	│ SELECT option_name …
//	├─◌ 4215 shop_wp  3s  Waiting for table metadata lock
//	│   ALTER TABLE wp_posts …
//	└─◌ 4219 …
func lockTree(th tui.Theme, groups []LockGroup, width int) string {
	if len(groups) == 0 {
		return tui.Fg(th.OK).Render("no lock waits")
	}
	edge := tui.Fg(th.Border)
	bold := lipgloss.NewStyle().Bold(true)
	conn := func(p Process, mark string, col color.Color) string {
		s := tui.Fg(col).Render(mark) + bold.Render(fmt.Sprint(p.ID)) + " " + tui.Clean(p.User) + "  " +
			tui.Fg(col).Bold(true).Render(formatAge(p.TimeSec)) + "  " + tui.Fg(th.Muted).Render(tui.Clean(dash(p.State)))
		if p.DB != "" {
			s += tui.Fg(th.Faint).Render("  db=" + tui.Clean(p.DB))
		}
		return s
	}
	var out []string
	for gi, g := range groups {
		if gi > 0 {
			out = append(out, "")
		}
		out = append(out, tui.Fit(conn(g.Blocker, "■ ", th.Crit), width))
		lead := "│ "
		if len(g.Waiters) == 0 {
			lead = "  "
		}
		out = append(out, edge.Render(lead)+sqlHighlight(th, dash(g.Blocker.Info), width-2, lipgloss.NewStyle()))
		for i, w := range g.Waiters {
			branch, cont := "├─", "│   "
			if i == len(g.Waiters)-1 {
				branch, cont = "└─", "    "
			}
			out = append(out, tui.Fit(edge.Render(branch)+conn(w, "◌ ", th.Warn), width))
			out = append(out, edge.Render(cont)+sqlHighlight(th, dash(w.Info), width-4, lipgloss.NewStyle()))
		}
	}
	return strings.Join(out, "\n")
}
