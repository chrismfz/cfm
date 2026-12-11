package tui

import (
	"math"
	"sort"
	"strings"

	"charm.land/lipgloss/v2"
)

// Align is a column's text alignment.
type Align int

const (
	AlignLeft Align = iota
	AlignRight
)

// Column describes one table column. Width is its fixed width in cells; a
// column with Flex shares whatever width the fixed columns leave (at least
// MinWidth). Numeric columns sort by the row's Num value and default to a
// descending sort (the biggest first, as in top). An Optional column is
// dropped from the view (the last one first) while the flex columns would
// get less than their MinWidth; its cells stay in the rows, for the filter
// and the sort.
type Column struct {
	Title    string
	Width    int
	MinWidth int
	Flex     bool
	Align    Align
	Numeric  bool
	Optional bool
}

// Row is one table row. ID keeps the cursor on the same row across a refresh
// (a connection id, a user name). Num holds the numeric sort key of each
// Numeric column (same index as Cells; NaN or a short slice sorts last).
//
// Cells are the text the filter and the sort read. Draw, when set, draws a
// cell its own way (a badge, a bar, colours); a nil entry, or a short
// slice, draws the plain text. Level colours a row whose Draw is nil; a
// row that draws its own cells shows its level through them.
type Row struct {
	ID    string
	Cells []string
	Num   []float64
	Level Level
	Draw  []CellFunc
}

// Cell is what a CellFunc gets: the cell's text as given (cleaned) and as
// aligned to the column, its width, the row's base style (the zebra or
// cursor background, the row's foreground) and the theme.
type Cell struct {
	Raw   string
	Text  string
	Width int
	Base  lipgloss.Style
	Theme Theme
}

// CellFunc draws one cell. It must return exactly c.Width cells and draw
// every part on c.Base's background (start from c.Base, set a foreground).
type CellFunc func(c Cell) string

// Styled draws the aligned text with fg (and bold) on the row's background.
func Styled(fg func(Theme) lipgloss.Style) CellFunc {
	return func(c Cell) string { return fg(c.Theme).Inherit(c.Base).Render(c.Text) }
}

// Pad fills what a drawn cell left of its width with the row's background.
func (c Cell) Pad(s string) string {
	w := lipgloss.Width(s)
	if w > c.Width {
		return Fit(s, c.Width)
	}
	return s + c.Base.Render(strings.Repeat(" ", c.Width-w))
}

// Table is a sortable, filterable, scrollable table with a cursor. It is a
// plain value with no I/O: feed it rows with SetRows and draw it with View.
type Table struct {
	cols    []Column
	rows    []Row // as given
	visible []Row // filtered + sorted

	filter  string
	colFilt map[int]string // exact per-column match (SetColumnFilter)
	sortCol int            // -1: keep the given order
	desc    bool

	cursor int
	offset int
	height int // rows that fit, from the last View (for paging)
}

// NewTable returns a table with the given columns, unsorted.
func NewTable(cols ...Column) *Table {
	return &Table{cols: cols, sortCol: -1, height: 10}
}

// Columns returns the table's columns.
func (t *Table) Columns() []Column { return t.cols }

// SetRows replaces the data. The cursor stays on the row with the same ID
// when it is still visible, otherwise on the same position. Every cell is
// passed through Clean: a cell never carries a terminal control sequence.
func (t *Table) SetRows(rows []Row) {
	keep := ""
	if r, ok := t.Selected(); ok {
		keep = r.ID
	}
	for i := range rows {
		for j, c := range rows[i].Cells {
			rows[i].Cells[j] = Clean(c)
		}
	}
	t.rows = rows
	t.rebuild(keep)
}

// SetFilter keeps only rows whose cells contain every space-separated term
// of f (case-insensitive). "" shows every row.
func (t *Table) SetFilter(f string) {
	keep := ""
	if r, ok := t.Selected(); ok {
		keep = r.ID
	}
	t.filter = strings.TrimSpace(f)
	t.rebuild(keep)
}

// Filter returns the active filter.
func (t *Table) Filter() string { return t.filter }

// SetColumnFilter keeps only rows whose cell in column col equals value
// exactly (case-sensitive: MySQL user names are). "" removes it. It applies
// on top of the free-text filter.
func (t *Table) SetColumnFilter(col int, value string) {
	keep := ""
	if r, ok := t.Selected(); ok {
		keep = r.ID
	}
	if t.colFilt == nil {
		t.colFilt = map[int]string{}
	}
	if value == "" {
		delete(t.colFilt, col)
	} else {
		t.colFilt[col] = value
	}
	t.rebuild(keep)
}

// ColumnFilter returns the exact filter on column col ("" = none).
func (t *Table) ColumnFilter(col int) string { return t.colFilt[col] }

// ClearFilters removes the free-text and every column filter.
func (t *Table) ClearFilters() {
	t.colFilt = nil
	t.SetFilter("")
}

// Filtered reports whether any filter is active.
func (t *Table) Filtered() bool { return t.filter != "" || len(t.colFilt) > 0 }

// SortBy sorts by column col. Choosing the active column again flips the
// direction; a new numeric column starts descending, a text one ascending.
// col < 0 restores the given order.
func (t *Table) SortBy(col int) {
	if col >= len(t.cols) {
		return
	}
	if col == t.sortCol && col >= 0 {
		t.desc = !t.desc
	} else {
		t.sortCol = col
		t.desc = col >= 0 && t.cols[col].Numeric
	}
	keep := ""
	if r, ok := t.Selected(); ok {
		keep = r.ID
	}
	t.rebuild(keep)
}

// NextSort moves the sort to the next column (wrapping to "given order").
func (t *Table) NextSort() {
	next := t.sortCol + 1
	if next >= len(t.cols) {
		next = -1
	}
	t.sortCol = -2 // force SortBy to take it as a new column
	t.SortBy(next)
}

// Sort returns the sort column (-1: given order) and whether it is descending.
func (t *Table) Sort() (col int, desc bool) { return t.sortCol, t.desc }

// Len is the number of visible (filtered) rows; Total the number given.
func (t *Table) Len() int   { return len(t.visible) }
func (t *Table) Total() int { return len(t.rows) }

// Rows returns the visible rows in display order.
func (t *Table) Rows() []Row { return t.visible }

// Selected returns the row under the cursor.
func (t *Table) Selected() (Row, bool) {
	if t.cursor < 0 || t.cursor >= len(t.visible) {
		return Row{}, false
	}
	return t.visible[t.cursor], true
}

// Cursor returns the cursor's index among the visible rows.
func (t *Table) Cursor() int { return t.cursor }

// Move moves the cursor by delta rows, clamped.
func (t *Table) Move(delta int) {
	t.cursor += delta
	t.clamp()
}

// PageDown / PageUp move by one screen; Home / End jump to the ends.
func (t *Table) PageDown() { t.Move(max(t.height-1, 1)) }
func (t *Table) PageUp()   { t.Move(-max(t.height-1, 1)) }
func (t *Table) Home()     { t.cursor = 0; t.clamp() }
func (t *Table) End()      { t.cursor = len(t.visible) - 1; t.clamp() }

func (t *Table) clamp() {
	if t.cursor >= len(t.visible) {
		t.cursor = len(t.visible) - 1
	}
	if t.cursor < 0 {
		t.cursor = 0
	}
}

func (t *Table) rebuild(keepID string) {
	prev := t.cursor
	t.visible = t.visible[:0]
	terms := strings.Fields(strings.ToLower(t.filter))
	for _, r := range t.rows {
		if matchAll(r, terms) && t.matchCols(r) {
			t.visible = append(t.visible, r)
		}
	}
	if t.sortCol >= 0 && t.sortCol < len(t.cols) {
		c, numeric, desc := t.sortCol, t.cols[t.sortCol].Numeric, t.desc
		sort.SliceStable(t.visible, func(i, j int) bool {
			a, b := t.visible[i], t.visible[j]
			if numeric {
				x, y := numAt(a, c), numAt(b, c)
				switch {
				case math.IsNaN(x) && math.IsNaN(y):
					return false
				case math.IsNaN(x):
					return false // missing values last, either direction
				case math.IsNaN(y):
					return true
				}
				if desc {
					return x > y
				}
				return x < y
			}
			x, y := strings.ToLower(cellAt(a, c)), strings.ToLower(cellAt(b, c))
			if desc {
				return x > y
			}
			return x < y
		})
	}
	t.cursor = prev
	if keepID != "" {
		for i, r := range t.visible {
			if r.ID == keepID {
				t.cursor = i
				break
			}
		}
	}
	t.clamp()
}

func (t *Table) matchCols(r Row) bool {
	for c, v := range t.colFilt {
		if cellAt(r, c) != v {
			return false
		}
	}
	return true
}

func matchAll(r Row, terms []string) bool {
	if len(terms) == 0 {
		return true
	}
	hay := strings.ToLower(strings.Join(r.Cells, "\x00"))
	for _, term := range terms {
		if !strings.Contains(hay, term) {
			return false
		}
	}
	return true
}

func numAt(r Row, i int) float64 {
	if i < len(r.Num) {
		return r.Num[i]
	}
	return math.NaN()
}

func cellAt(r Row, i int) string {
	if i < len(r.Cells) {
		return r.Cells[i]
	}
	return ""
}

// widths lays the columns out in width cells, one space between columns.
// A dropped Optional column gets width 0 and is not drawn.
func (t *Table) widths(width int) []int {
	hidden := make([]bool, len(t.cols))
	for {
		ws, fits := t.layout(width, hidden)
		if fits {
			return ws
		}
		drop := -1
		for i := len(t.cols) - 1; i >= 0; i-- {
			if t.cols[i].Optional && !hidden[i] {
				drop = i
				break
			}
		}
		if drop < 0 {
			return ws
		}
		hidden[drop] = true
	}
}

// layout sizes the visible columns; fits is false when a flex column gets
// less than its MinWidth.
func (t *Table) layout(width int, hidden []bool) (ws []int, fits bool) {
	ws = make([]int, len(t.cols))
	fits = true
	visible := 0
	for i := range t.cols {
		if !hidden[i] {
			visible++
		}
	}
	if visible == 0 {
		return ws, true
	}
	fixed, flex := visible-1, 0 // separators
	for i, c := range t.cols {
		if hidden[i] {
			continue
		}
		if c.Flex {
			flex++
			continue
		}
		ws[i] = c.Width
		fixed += c.Width
	}
	if flex > 0 {
		left := width - fixed
		for i, c := range t.cols {
			if hidden[i] || !c.Flex {
				continue
			}
			w := left / flex
			if w < c.MinWidth {
				fits = false
				w = c.MinWidth
			}
			ws[i] = max(w, 1)
		}
	}
	return ws, fits
}

// View draws the heading and as many rows as fit in height lines, keeping
// the cursor in view. focused draws the cursor row highlighted; an unfocused
// table shows no cursor. The result is exactly height lines of width cells.
func (t *Table) View(th Theme, width, height int, focused bool) string {
	if height <= 0 || width <= 0 {
		return ""
	}
	ws := t.widths(width - 1)
	var lines []string

	// Heading, with the sort marker on the sort column.
	var head []string
	for i, c := range t.cols {
		if ws[i] == 0 {
			continue // a dropped Optional column
		}
		title := c.Title
		if i == t.sortCol {
			if t.desc {
				title += "▼"
			} else {
				title += "▲"
			}
		}
		head = append(head, t.align(title, ws[i], c.Align))
	}
	lines = append(lines, th.ColHead.Render(Fit(" "+strings.Join(head, " "), width)))

	t.height = max(height-1, 1)
	if t.cursor < t.offset {
		t.offset = t.cursor
	}
	if t.cursor >= t.offset+t.height {
		t.offset = t.cursor - t.height + 1
	}
	if maxOff := max(len(t.visible)-t.height, 0); t.offset > maxOff {
		t.offset = maxOff
	}
	if t.offset < 0 {
		t.offset = 0
	}

	if len(t.visible) == 0 {
		msg := "(no rows)"
		if t.Filtered() && len(t.rows) > 0 {
			msg = "(no rows match the filter)"
		}
		lines = append(lines, th.LevelStyle(LevelDim).Render(Fit(msg, width)))
	}
	for i := t.offset; i < len(t.visible) && len(lines) < height; i++ {
		lines = append(lines, t.drawRow(th, t.visible[i], ws, width, i, focused && i == t.cursor))
	}
	return Block(strings.Join(lines, "\n"), width, height)
}

// drawRow draws one row: a one-cell lead (the cursor's ▌), then the cells.
// The cursor row is on SelBG, odd rows on the theme's Zebra when it has one.
func (t *Table) drawRow(th Theme, r Row, ws []int, width, idx int, cursor bool) string {
	base := lipgloss.NewStyle()
	switch {
	case cursor:
		base = base.Background(th.SelBG).Foreground(th.SelFG)
	case th.Zebra != nil && idx%2 == 1:
		base = base.Background(th.Zebra)
	}
	plain := base
	if r.Draw == nil && !cursor {
		plain = th.LevelStyle(r.Level).Inherit(base)
	}
	if cursor {
		plain = plain.Bold(true)
	}
	var b strings.Builder
	if cursor {
		b.WriteString(Fg(th.Accent).Background(th.SelBG).Render("▌"))
	} else {
		b.WriteString(base.Render(" "))
	}
	used := 1
	first := true
	for j, c := range t.cols {
		w := ws[j]
		if w == 0 {
			continue
		}
		if !first {
			b.WriteString(base.Render(" "))
			used++
		}
		first = false
		if used+w > width {
			w = width - used
		}
		if w <= 0 {
			break
		}
		raw := cellAt(r, j)
		text := t.align(raw, w, c.Align)
		if j < len(r.Draw) && r.Draw[j] != nil {
			b.WriteString(Fit(r.Draw[j](Cell{Raw: raw, Text: text, Width: w, Base: base, Theme: th}), w))
		} else {
			b.WriteString(plain.Render(text))
		}
		used += w
	}
	if used < width {
		b.WriteString(base.Render(strings.Repeat(" ", width-used)))
	}
	return Fit(b.String(), width)
}

func (t *Table) align(s string, w int, a Align) string {
	if a == AlignRight {
		return FitRight(s, w)
	}
	return Fit(s, w)
}
