package tui

import (
	"math"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

func sampleTable() *Table {
	t := NewTable(
		Column{Title: "USER", Width: 8},
		Column{Title: "CONN", Width: 5, Align: AlignRight, Numeric: true},
		Column{Title: "QUERY", Flex: true, MinWidth: 5},
	)
	t.SetRows([]Row{
		{ID: "alice", Cells: []string{"alice", "3", "SELECT 1"}, Num: []float64{0, 3}},
		{ID: "bob", Cells: []string{"bob", "12", "UPDATE posts"}, Num: []float64{0, 12}},
		{ID: "carol", Cells: []string{"carol", "-", "select * from wp_options"}, Num: []float64{0, math.NaN()}},
		{ID: "dave", Cells: []string{"dave", "7", "INSERT"}, Num: []float64{0, 7}},
	})
	return t
}

func ids(t *Table) string {
	var s []string
	for _, r := range t.Rows() {
		s = append(s, r.ID)
	}
	return strings.Join(s, ",")
}

func TestTable_SortNumericDescendingFirstAndNaNLast(t *testing.T) {
	tb := sampleTable()
	tb.SortBy(1)
	if got := ids(tb); got != "bob,dave,alice,carol" {
		t.Fatalf("desc: %s", got)
	}
	tb.SortBy(1) // flip
	if got := ids(tb); got != "alice,dave,bob,carol" {
		t.Fatalf("asc: %s (missing values stay last)", got)
	}
	tb.SortBy(0) // text column starts ascending
	if got := ids(tb); got != "alice,bob,carol,dave" {
		t.Fatalf("text: %s", got)
	}
	tb.SortBy(-1)
	if c, _ := tb.Sort(); c != -1 {
		t.Fatalf("SortBy(-1) must restore the given order, col=%d", c)
	}
}

func TestTable_NextSortCycles(t *testing.T) {
	tb := sampleTable()
	for want := 0; want < 3; want++ {
		tb.NextSort()
		if c, _ := tb.Sort(); c != want {
			t.Fatalf("NextSort: col=%d want %d", c, want)
		}
	}
	tb.NextSort()
	if c, _ := tb.Sort(); c != -1 {
		t.Fatalf("NextSort past the last column: col=%d want -1", c)
	}
}

func TestTable_FilterIsCaseInsensitiveAndANDsTerms(t *testing.T) {
	tb := sampleTable()
	tb.SetFilter("SELECT")
	if got := ids(tb); got != "alice,carol" {
		t.Fatalf("filter SELECT: %s", got)
	}
	tb.SetFilter("select wp_")
	if got := ids(tb); got != "carol" {
		t.Fatalf("filter 'select wp_': %s", got)
	}
	tb.SetFilter("")
	if tb.Len() != 4 || tb.Total() != 4 {
		t.Fatalf("clearing the filter: len=%d", tb.Len())
	}
}

func TestTable_CursorFollowsTheRowAcrossRefreshAndSort(t *testing.T) {
	tb := sampleTable()
	tb.Move(1) // bob
	tb.SortBy(1)
	if r, _ := tb.Selected(); r.ID != "bob" {
		t.Fatalf("after sort: %s", r.ID)
	}
	// A refresh that drops alice and reorders keeps bob selected.
	tb.SetRows([]Row{
		{ID: "dave", Cells: []string{"dave", "9"}, Num: []float64{0, 9}},
		{ID: "bob", Cells: []string{"bob", "1"}, Num: []float64{0, 1}},
	})
	if r, _ := tb.Selected(); r.ID != "bob" {
		t.Fatalf("after refresh: %s", r.ID)
	}
	// The selected row vanishes: the cursor stays in range.
	tb.SetRows([]Row{{ID: "dave", Cells: []string{"dave"}}})
	if r, ok := tb.Selected(); !ok || r.ID != "dave" {
		t.Fatalf("after the row vanished: %v %v", r.ID, ok)
	}
	tb.SetRows(nil)
	if _, ok := tb.Selected(); ok {
		t.Fatal("empty table has no selection")
	}
	tb.Move(5)
	tb.End()
	if tb.Cursor() != 0 {
		t.Fatalf("cursor on an empty table = %d", tb.Cursor())
	}
}

func TestTable_ViewIsExactlyTheBox(t *testing.T) {
	th := DefaultTheme()
	tb := sampleTable()
	for _, size := range [][2]int{{40, 3}, {80, 10}, {12, 2}} {
		w, h := size[0], size[1]
		out := tb.View(th, w, h, true)
		lines := strings.Split(out, "\n")
		if len(lines) != h {
			t.Fatalf("%dx%d: %d lines", w, h, len(lines))
		}
		for i, l := range lines {
			if got := ansi.StringWidth(l); got != w {
				t.Fatalf("%dx%d: line %d is %d wide: %q", w, h, i, got, ansi.Strip(l))
			}
		}
	}
}

func TestTable_ViewKeepsTheCursorVisible(t *testing.T) {
	th := DefaultTheme()
	tb := sampleTable()
	tb.End()                                    // dave, the 4th row
	out := ansi.Strip(tb.View(th, 40, 3, true)) // heading + 2 rows
	if !strings.Contains(out, "dave") {
		t.Fatalf("cursor row scrolled out of view:\n%s", out)
	}
	tb.SortBy(1)
	if !strings.Contains(ansi.Strip(tb.View(th, 40, 3, true)), "CONN▼") {
		t.Fatal("sort marker missing from the heading")
	}
	tb.SetFilter("nomatch")
	if !strings.Contains(ansi.Strip(tb.View(th, 40, 3, true)), "no rows match") {
		t.Fatal("empty filter result must say so")
	}
}

func TestModal_ScrollsWithinTheBody(t *testing.T) {
	th := DefaultTheme()
	body := strings.Repeat("line\n", 50) + "last"
	m := NewModal("Query", body)
	out := m.View(th, 60, 20)
	if len(strings.Split(out, "\n")) != 20 {
		t.Fatal("modal must fill the screen it is placed on")
	}
	if strings.Contains(out, "last") {
		t.Fatal("51st line must not fit before scrolling")
	}
	m.Scroll(1000)
	if out = m.View(th, 60, 20); !strings.Contains(out, "last") {
		t.Fatal("scrolling to the end must show the last line")
	}
	m.Scroll(-1000)
	if m.offset != 0 {
		t.Fatalf("scroll clamps at the top, offset=%d", m.offset)
	}
}

func TestWrap_BreaksLongWords(t *testing.T) {
	long := strings.Repeat("x", 25)
	for _, l := range Wrap("SELECT "+long+" FROM t", 10) {
		if ansi.StringWidth(l) > 10 {
			t.Fatalf("line wider than 10: %q", l)
		}
	}
}

func TestLineInput(t *testing.T) {
	var in LineInput
	in.Value = "old"
	in.Start()
	in.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	in.HandleKey(tea.KeyPressMsg{Code: 'X', Text: "X"})
	if in.Value != "olX" {
		t.Fatalf("value = %q", in.Value)
	}
	if r := in.HandleKey(tea.KeyPressMsg{Code: tea.KeyEscape}); r != InputCanceled || in.Value != "old" || in.Active {
		t.Fatalf("esc must restore: %v %q %v", r, in.Value, in.Active)
	}
	in.Start()
	in.HandleKey(tea.KeyPressMsg{Code: '!', Text: "!"})
	if r := in.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter}); r != InputAccepted || in.Value != "old!" {
		t.Fatalf("enter must keep: %v %q", r, in.Value)
	}
}

func TestPanelIsExactlyTheBox(t *testing.T) {
	out := Panel(DefaultTheme(), "Connections", "a\nb\nc\nd", 30, 4, true)
	lines := strings.Split(out, "\n")
	if len(lines) != 4 {
		t.Fatalf("%d lines", len(lines))
	}
	for i, l := range lines {
		if w := ansi.StringWidth(l); w != 30 {
			t.Fatalf("line %d is %d wide: %q", i, w, ansi.Strip(l))
		}
	}
	if !strings.Contains(ansi.Strip(lines[0]), "Connections") {
		t.Fatal("title missing")
	}
}

func TestSparklineAndBar(t *testing.T) {
	if got := Sparkline([]float64{0, 5, 10}, 5); got != "  ▁▄█" {
		t.Fatalf("sparkline = %q", got)
	}
	if got := len([]rune(Sparkline(make([]float64, 100), 7))); got != 7 {
		t.Fatalf("sparkline width = %d", got)
	}
	if got := Bar(50, 10); got != "█████░░░░░" {
		t.Fatalf("bar = %q", got)
	}
	if got := Bar(150, 4); got != "████" {
		t.Fatalf("bar clamps: %q", got)
	}
}

func TestHelpBarFitsTheWidth(t *testing.T) {
	bs := []Binding{{"q", "quit"}, {"/", "filter"}, {"s", "sort"}, {"?", "help"}}
	out := HelpBar(DefaultTheme(), 14, bs)
	if ansi.StringWidth(out) != 14 {
		t.Fatalf("width %d", ansi.StringWidth(out))
	}
	if s := ansi.Strip(out); !strings.Contains(s, " q  quit") || strings.Contains(s, "sort") {
		t.Fatalf("help bar = %q", s)
	}
}

func TestClean_NeutralisesControlSequences(t *testing.T) {
	in := "SELECT '\x1b]52;c;ZXZpbA==\x07' \u009b31m \x9b\tx\nnext"
	got := Clean(in)
	if strings.ContainsAny(got, "\x1b\x07\u009b\t") || strings.Contains(got, "\xc2\x9b") {
		t.Fatalf("control characters survived: %q", got)
	}
	if !strings.Contains(got, "\nnext") || !strings.Contains(got, " x\nnext") {
		t.Fatalf("newline must stay, tab becomes a space: %q", got)
	}
	if s := "plain ünïcode 🔒"; Clean(s) != s {
		t.Fatalf("clean text must be unchanged: %q", Clean(s))
	}
	tb := NewTable(Column{Title: "Q", Flex: true})
	tb.SetRows([]Row{{ID: "1", Cells: []string{"a\x1b[2Jb"}}})
	if c := tb.Rows()[0].Cells[0]; c != "a?[2Jb" {
		t.Fatalf("table cell not cleaned: %q", c)
	}
	if m := NewModal("t\x1b", "b\x07"); m.Title != "t?" || m.Body != "b?" {
		t.Fatalf("modal not cleaned: %q %q", m.Title, m.Body)
	}
}

func TestTable_ColumnFilterIsExact(t *testing.T) {
	tb := NewTable(Column{Title: "USER", Width: 8}, Column{Title: "Q", Flex: true})
	tb.SetRows([]Row{
		{ID: "1", Cells: []string{"chris", "SELECT"}},
		{ID: "2", Cells: []string{"chris_wp", "SELECT chris"}},
		{ID: "3", Cells: []string{"Chris", "UPDATE"}},
	})
	tb.SetColumnFilter(0, "chris")
	if got := ids(tb); got != "1" {
		t.Fatalf("exact column filter: %s", got)
	}
	tb.SetFilter("update")
	if tb.Len() != 0 || !tb.Filtered() {
		t.Fatal("column and text filters combine")
	}
	tb.ClearFilters()
	if tb.Len() != 3 || tb.Filtered() || tb.ColumnFilter(0) != "" {
		t.Fatal("ClearFilters removes both")
	}
}

// A narrow table drops its Optional columns, the last first, so the flex
// column keeps its MinWidth; the cells stay in the rows for the filter.
func TestTable_OptionalColumnsDropWhenNarrow(t *testing.T) {
	tb := NewTable(
		Column{Title: "ID", Width: 4},
		Column{Title: "AAA", Width: 10, Optional: true},
		Column{Title: "BBB", Width: 10, Optional: true},
		Column{Title: "TEXT", Flex: true, MinWidth: 20},
	)
	tb.SetRows([]Row{{ID: "1", Cells: []string{"1", "aaa", "bbb", "hello"}}})
	wide := ansi.Strip(tb.View(DefaultTheme(), 60, 3, false))
	if !strings.Contains(wide, "AAA") || !strings.Contains(wide, "BBB") {
		t.Fatalf("wide table lost a column:\n%s", wide)
	}
	mid := ansi.Strip(tb.View(DefaultTheme(), 40, 3, false))
	if !strings.Contains(mid, "AAA") || strings.Contains(mid, "BBB") {
		t.Fatalf("40 cells: BBB (the last optional) goes first:\n%s", mid)
	}
	narrow := ansi.Strip(tb.View(DefaultTheme(), 26, 3, false))
	if strings.Contains(narrow, "AAA") || !strings.Contains(narrow, "hello") {
		t.Fatalf("26 cells: both optional columns go, the text stays:\n%s", narrow)
	}
	tb.SetFilter("bbb")
	if tb.Len() != 1 {
		t.Fatal("a dropped column's cells still match the filter")
	}
}
