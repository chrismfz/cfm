package mysql

import (
	"fmt"
	"image/color"
	"math"
	"strconv"
	"strings"
	"time"

	"cfm/internal/tui"
)

// Pure builders for the mysqltop live UI: governor data in, table rows and
// modal text out. No I/O, so they are tested without a terminal.

// The overview is four panels, as in the termui UI it replaced: connections
// and running queries on top, CPU / queries and the 1h history below.

func connColumns() []tui.Column {
	return []tui.Column{
		{Title: "USER", Flex: true, MinWidth: 10},
		{Title: "TOT", Width: 4, Align: tui.AlignRight, Numeric: true},
		{Title: "ACT", Width: 4, Align: tui.AlignRight, Numeric: true},
		{Title: "SLP", Width: 4, Align: tui.AlignRight, Numeric: true},
		{Title: "LCK", Width: 4, Align: tui.AlignRight, Numeric: true},
		{Title: "IDLE", Width: 6, Align: tui.AlignRight, Numeric: true},
		{Title: "RISK", Width: 8},
	}
}

func cpuColumns() []tui.Column {
	return []tui.Column{
		{Title: "USER", Flex: true, MinWidth: 10},
		{Title: "CPU_S", Width: 7, Align: tui.AlignRight, Numeric: true},
		{Title: "WAIT%", Width: 6, Align: tui.AlignRight, Numeric: true},
		{Title: "QRYS", Width: 7, Align: tui.AlignRight, Numeric: true},
		{Title: "AVG_MS", Width: 7, Align: tui.AlignRight, Numeric: true},
		{Title: "LOAD", Width: 8, Numeric: true},
	}
}

func histColumns() []tui.Column {
	return []tui.Column{
		{Title: "USER", Flex: true, MinWidth: 10},
		{Title: "PEAK", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "AVG", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "P_ACT", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "A_ACT", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "P_LCK", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "SAT", Width: 8, Numeric: true},
		{Title: "1h TREND", Width: 12, Optional: true},
	}
}

// queryColUser is the USER column of the running-queries table.
const queryColUser = 1

func queryColumns() []tui.Column {
	return []tui.Column{
		{Title: "PID", Width: 8, Align: tui.AlignRight, Numeric: true},
		{Title: "USER", Width: 14},
		{Title: "DB", Width: 14, Optional: true},
		{Title: "TIME", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "STATE", Width: 14, Optional: true},
		// A narrow panel drops STATE, then DB, so the statement keeps 25
		// cells (enter shows all of it, and the hidden columns).
		{Title: "QUERY", Flex: true, MinWidth: 25},
	}
}

func killColumns() []tui.Column {
	return []tui.Column{
		{Title: "TIME", Width: 8},
		{Title: "PID", Width: 9, Align: tui.AlignRight, Numeric: true},
		{Title: "USER", Width: 16},
		{Title: "DB", Width: 16},
		{Title: "ACTION", Width: 15},
		{Title: "RUN", Width: 6, Align: tui.AlignRight, Numeric: true},
		{Title: "RESULT", Width: 8},
		{Title: "REASON", Flex: true, MinWidth: 10},
	}
}

// userRisk is the per-user label and colour.
func userRisk(u UserStat) (string, tui.Level) {
	switch {
	case u.Locked > 0:
		return "LOCKED", tui.LevelCrit
	case u.MaxSleepSec > 300:
		return "STALE", tui.LevelWarn
	case u.Active >= 3:
		return "BUSY", tui.LevelWarn
	}
	return "ok", tui.LevelNormal
}

// riskCell: LOCKED / STALE as badges, BUSY in warn, ok as a faint dot.
func riskCell(risk string, l tui.Level) tui.CellFunc {
	switch {
	case l == tui.LevelCrit || risk == "STALE":
		return badgeCell(l)
	case l == tui.LevelWarn:
		return warnCell
	}
	return func(c tui.Cell) string { return tui.Fg(c.Theme.Faint).Inherit(c.Base).Render(tui.Fit(" ·", c.Width)) }
}

// zeroFaint shows a zero count faint, anything else as plain text.
func zeroFaint(n int) tui.CellFunc {
	if n == 0 {
		return faintCell
	}
	return nil
}

// countCell: a zero faint, a positive count in the level's colour.
func countCell(n int, l tui.Level) tui.CellFunc {
	if n == 0 {
		return faintCell
	}
	return levelCell(l)
}

func pick(cond bool, a, b tui.CellFunc) tui.CellFunc {
	if cond {
		return a
	}
	return b
}

// buildConnRows is one row per user with connections now.
func buildConnRows(s GovernorState) []tui.Row {
	nan := math.NaN()
	rows := make([]tui.Row, 0, len(s.PerUser))
	for _, u := range s.PerUser {
		risk, lvl := userRisk(u)
		rows = append(rows, tui.Row{
			ID: u.User,
			Cells: []string{u.User, strconv.Itoa(u.Total), strconv.Itoa(u.Active), strconv.Itoa(u.Sleeping),
				strconv.Itoa(u.Locked), formatAge(u.MaxSleepSec), risk},
			Num: []float64{nan, float64(u.Total), float64(u.Active), float64(u.Sleeping),
				float64(u.Locked), float64(u.MaxSleepSec), nan},
			Level: lvl,
			Draw: []tui.CellFunc{boldCell, nil, zeroFaint(u.Active), mutedCell, countCell(u.Locked, tui.LevelCrit),
				pick(u.MaxSleepSec > 300, warnCell, mutedCell), riskCell(risk, lvl)},
		})
	}
	return rows
}

// cpuNote explains an empty CPU panel; "" when there is data to show.
func cpuNote(cpu liveCPUResp) string {
	switch {
	case !cpu.PerfSchemaOK:
		return "performance_schema is off: no per-user CPU or query counts (cfm mysqltop cpu shows how to enable it)"
	case len(cpu.Users) == 0:
		return "no data yet (the first CPU window needs two governor polls)"
	}
	return ""
}

// buildCPURows is the last perf window per user: CPU seconds, the share of
// busy time spent waiting (I/O, locks: busy minus CPU), queries, average
// latency and a LOAD bar. LOAD is CPU seconds (1 s = full) where the server
// reports CPU time, otherwise queries relative to the busiest user (MariaDB
// without a CPU timer). Users with connections come first, in the
// connections panel's order.
func buildCPURows(s GovernorState, cpu liveCPUResp) []tui.Row {
	if !cpu.PerfSchemaOK {
		return nil
	}
	nan := math.NaN()
	byUser := make(map[string]UserPerfDelta, len(cpu.Users))
	var topQ int64
	// Busy time alone is not CPU time: MariaDB's userstat often reports
	// CPU_TIME 0 with BUSY_TIME > 0, and then LOAD falls back to queries and
	// WAIT% (busy minus CPU) means nothing.
	hasCPU := cpu.PerfHasCPU
	for _, u := range cpu.Users {
		byUser[u.User] = u
		topQ = max(topQ, u.QueryCount)
		if u.CPUSec > 0 {
			hasCPU = true
		}
	}
	var order []string
	seen := map[string]bool{}
	for _, u := range s.PerUser {
		if _, ok := byUser[u.User]; ok && !seen[u.User] {
			order = append(order, u.User)
			seen[u.User] = true
		}
	}
	for _, u := range cpu.Users {
		if !seen[u.User] {
			order = append(order, u.User)
			seen[u.User] = true
		}
	}
	rows := make([]tui.Row, 0, len(order))
	for _, user := range order {
		u := byUser[user]
		wait, waitNum, lvl := "-", nan, tui.LevelNormal
		if hasCPU && u.BusySec > 0 {
			w := max((u.BusySec-u.CPUSec)/u.BusySec*100, 0)
			wait, waitNum = fmt.Sprintf("%.0f%%", w), w
			switch {
			case w >= 80:
				lvl = tui.LevelCrit
			case w >= 50:
				lvl = tui.LevelWarn
			}
		}
		var load float64
		if hasCPU {
			load = min(u.CPUSec*100, 100)
		} else if topQ > 0 {
			load = float64(u.QueryCount) / float64(topQ) * 100
		}
		rows = append(rows, tui.Row{
			ID: user,
			Cells: []string{user, fmt.Sprintf("%.3f", u.CPUSec), wait, strconv.FormatInt(u.QueryCount, 10),
				fmt.Sprintf("%.1f", u.AvgQueryMsec), tui.Bar(load, 8)},
			Num:   []float64{nan, u.CPUSec, waitNum, float64(u.QueryCount), u.AvgQueryMsec, load},
			Level: lvl,
			Draw: []tui.CellFunc{boldCell, nil, pick(waitNum != waitNum, faintCell, levelCell(lvl)), mutedCell,
				latencyCell(u.AvgQueryMsec), meterCell(load/100, func(th tui.Theme) color.Color { return th.Accent2 })},
		})
	}
	return rows
}

// latencyCell colours an average statement time: >= 100 ms warn, >= 1 s crit.
func latencyCell(ms float64) tui.CellFunc {
	switch {
	case ms >= 1000:
		return critCell
	case ms >= 100:
		return warnCell
	}
	return nil
}

// trendValues is a history trend for a sparkline: a slice with no poll
// (-1) is a gap.
func trendValues(t []float64) []float64 {
	out := make([]float64, len(t))
	for i, v := range t {
		if v < 0 {
			v = math.NaN()
		}
		out[i] = v
	}
	return out
}

// buildHistRows is the last hour per user from the governor's history:
// peak and average connections, active and locked, and a SAT bar (the peak
// against the busiest user's). Users with connections come first.
func buildHistRows(s GovernorState, hist liveHistoryResp) []tui.Row {
	nan := math.NaN()
	byUser := make(map[string]UserHistoryStat, len(hist.Users))
	top := 0
	for _, u := range hist.Users {
		byUser[u.User] = u
		top = max(top, u.PeakConns)
	}
	var order []string
	seen := map[string]bool{}
	for _, u := range s.PerUser {
		if _, ok := byUser[u.User]; ok && !seen[u.User] {
			order = append(order, u.User)
			seen[u.User] = true
		}
	}
	for _, u := range hist.Users {
		if !seen[u.User] {
			order = append(order, u.User)
			seen[u.User] = true
		}
	}
	rows := make([]tui.Row, 0, len(order))
	for _, user := range order {
		u := byUser[user]
		sat := 0.0
		if top > 0 {
			sat = float64(u.PeakConns) / float64(top) * 100
		}
		lvl := tui.LevelNormal
		if u.PeakLocked > 0 {
			lvl = tui.LevelCrit
		}
		rows = append(rows, tui.Row{
			ID: user,
			Cells: []string{user, strconv.Itoa(u.PeakConns), fmt.Sprintf("%.1f", u.AvgConns), strconv.Itoa(u.PeakActive),
				fmt.Sprintf("%.1f", u.AvgActive), strconv.Itoa(u.PeakLocked), tui.Bar(sat, 10), ""},
			Num:   []float64{nan, float64(u.PeakConns), u.AvgConns, float64(u.PeakActive), u.AvgActive, float64(u.PeakLocked), sat, nan},
			Level: lvl,
			Draw: []tui.CellFunc{boldCell, nil, mutedCell, nil, mutedCell, countCell(u.PeakLocked, tui.LevelCrit),
				meterCell(sat/100, func(th tui.Theme) color.Color { return th.Accent }), sparkCell(trendValues(u.Trend))},
		})
	}
	return rows
}

// lockStateCell shows a lock wait as a LOCK WAIT badge (the full state is
// the cell's text, for the filter and the detail view).
func lockStateCell(c tui.Cell) string { return c.Pad(c.Theme.Badge("LOCK WAIT", tui.LevelCrit)) }

// queryCellMax caps the statement kept in a running-queries row: the cell
// is cleaned, filtered and aligned on every tick and key, and a processlist
// INFO can be a multi-MB extended INSERT. enter shows the whole statement
// (the modal reads the governor state, not the row); the filter matches
// within the first queryCellMax bytes.
const queryCellMax = 4096

// capText cuts s to at most n bytes on a rune boundary.
func capText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// buildQueryRows lists the running (active + waiting) connections. The query
// cell is the statement on one line; enter shows it whole.
func buildQueryRows(s GovernorState) []tui.Row {
	rows := make([]tui.Row, 0, len(s.Running))
	for _, p := range s.Running {
		lvl := tui.LevelNormal
		switch {
		case isLockState(p.State):
			lvl = tui.LevelCrit
		case p.TimeSec >= 10:
			lvl = tui.LevelWarn
		}
		q := oneLine(capText(p.Info, queryCellMax))
		if q == "" {
			q = "-"
		}
		db := p.DB
		if db == "" {
			db = "-"
		}
		rows = append(rows, tui.Row{
			ID:    strconv.FormatInt(p.ID, 10),
			Cells: []string{strconv.FormatInt(p.ID, 10), p.User, db, formatAge(p.TimeSec), p.State, q},
			Num:   []float64{float64(p.ID), math.NaN(), math.NaN(), float64(p.TimeSec)},
			Level: lvl,
			Draw: []tui.CellFunc{mutedCell, nil, mutedCell, levelCell(lvl),
				pick(isLockState(p.State), lockStateCell, mutedCell), sqlCell},
		})
	}
	return rows
}

// killRowID identifies a governor action stably across refreshes (the kill
// ring shifts when full, so an index would move the cursor to another one).
func killRowID(k KillRecord) string {
	return k.Ts.Format(time.RFC3339Nano) + "|" + strconv.FormatInt(k.PID, 10) + "|" + k.Action
}

// buildKillRows lists the governor's recent actions, newest first.
func buildKillRows(kills []KillRecord) []tui.Row {
	rows := make([]tui.Row, 0, len(kills))
	for i := len(kills) - 1; i >= 0; i-- {
		k := kills[i]
		lvl := tui.LevelNormal
		if k.Result != "OK" {
			lvl = tui.LevelCrit
		}
		secs := int64(k.Runtime.Seconds())
		rows = append(rows, tui.Row{
			ID: killRowID(k),
			Cells: []string{k.Ts.Local().Format("15:04:05"), strconv.FormatInt(k.PID, 10), k.User, k.DB,
				k.Action, formatAge(secs), k.Result, k.Reason},
			Num:   []float64{math.NaN(), float64(k.PID), math.NaN(), math.NaN(), math.NaN(), float64(secs)},
			Level: lvl,
		})
	}
	return rows
}

// oneLine collapses whitespace so a multi-line statement fits a table cell.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func processDetail(p Process, s GovernorState) string {
	var b strings.Builder
	fmt.Fprintf(&b, "user     %s\n", p.User)
	fmt.Fprintf(&b, "db       %s\n", dash(p.DB))
	fmt.Fprintf(&b, "host     %s\n", dash(p.Host))
	fmt.Fprintf(&b, "command  %s\n", dash(p.Command))
	fmt.Fprintf(&b, "time     %s\n", formatAge(p.TimeSec))
	fmt.Fprintf(&b, "state    %s\n", dash(p.State))
	for _, lg := range s.LockGraph {
		if lg.Blocker.ID == p.ID {
			fmt.Fprintf(&b, "blocking %d waiter(s)\n", len(lg.Waiters))
		}
		for _, w := range lg.Waiters {
			if w.ID == p.ID {
				fmt.Fprintf(&b, "waiting  on pid %d (%s)\n", lg.Blocker.ID, lg.Blocker.User)
			}
		}
	}
	b.WriteString("\n")
	if q := strings.TrimSpace(p.Info); q != "" {
		b.WriteString(q)
	} else {
		b.WriteString("(no statement text)")
	}
	return b.String()
}

func userDetail(user string, s GovernorState, cpu liveCPUResp, hist liveHistoryResp) string {
	var b strings.Builder
	for _, u := range s.PerUser {
		if u.User == user {
			risk, _ := userRisk(u)
			fmt.Fprintf(&b, "connections  %d total, %d active, %d sleeping, %d locked (%s)\n",
				u.Total, u.Active, u.Sleeping, u.Locked, risk)
			fmt.Fprintf(&b, "longest idle %s\n", formatAge(u.MaxSleepSec))
		}
	}
	for _, p := range cpu.Users {
		if p.User == user {
			fmt.Fprintf(&b, "last perf window  cpu %.2fs  queries %d  avg %.1f ms", p.CPUSec, p.QueryCount, p.AvgQueryMsec)
			if p.BusySec > 0 {
				fmt.Fprintf(&b, "  busy %.2fs", p.BusySec)
			}
			if p.RowsRead > 0 || p.RowsSent > 0 {
				fmt.Fprintf(&b, "  rows read %d sent %d", p.RowsRead, p.RowsSent)
			}
			b.WriteString("\n")
		}
	}
	for _, h := range hist.Users {
		if h.User == user {
			fmt.Fprintf(&b, "last 1h      peak %d conns (avg %.1f), peak %d active (avg %.1f), peak %d locked\n",
				h.PeakConns, h.AvgConns, h.PeakActive, h.AvgActive, h.PeakLocked)
		}
	}
	var running []Process
	for _, p := range s.Running {
		if p.User == user {
			running = append(running, p)
		}
	}
	fmt.Fprintf(&b, "\nrunning now: %d\n", len(running))
	for _, p := range running {
		fmt.Fprintf(&b, "  %d  %s  %s  %s  %s\n", p.ID, dash(p.DB), formatAge(p.TimeSec), dash(p.State), oneLine(p.Info))
	}
	return strings.TrimRight(b.String(), "\n")
}

func killDetail(k KillRecord) string {
	var b strings.Builder
	fmt.Fprintf(&b, "time     %s\n", k.Ts.Local().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "action   %s\n", k.Action)
	fmt.Fprintf(&b, "result   %s\n", k.Result)
	fmt.Fprintf(&b, "pid      %d\n", k.PID)
	fmt.Fprintf(&b, "user     %s\n", k.User)
	fmt.Fprintf(&b, "db       %s\n", dash(k.DB))
	fmt.Fprintf(&b, "host     %s\n", dash(k.Host))
	fmt.Fprintf(&b, "runtime  %s\n", k.Runtime)
	fmt.Fprintf(&b, "state    %s\n", dash(k.State))
	if k.Unblocked > 0 {
		fmt.Fprintf(&b, "freed    %d waiter(s)\n", k.Unblocked)
	}
	fmt.Fprintf(&b, "\n%s", dash(k.Reason))
	if q := strings.TrimSpace(k.Query); q != "" {
		fmt.Fprintf(&b, "\n\n%s", q)
	}
	return b.String()
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// fmtRate prints a per-second rate compactly: 0.4, 12, 1.2k, 3.4M.
func fmtRate(v float64) string {
	switch {
	case v >= 1e6:
		return fmt.Sprintf("%.1fM", v/1e6)
	case v >= 1e4:
		return fmt.Sprintf("%.0fk", v/1e3)
	case v >= 1e3:
		return fmt.Sprintf("%.1fk", v/1e3)
	case v >= 10:
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.1f", v)
}

// fmtBytes prints a byte count with a binary unit: 512B, 1.5K, 3.2M.
func fmtBytes(v float64) string {
	units := []string{"B", "K", "M", "G", "T"}
	i := 0
	for v >= 1024 && i < len(units)-1 {
		v /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f%s", v, units[i])
	}
	return fmt.Sprintf("%.1f%s", v, units[i])
}

func digestColumns() []tui.Column {
	return []tui.Column{
		{Title: "SCHEMA", Width: 18},
		{Title: "CALLS", Width: 8, Align: tui.AlignRight, Numeric: true},
		{Title: "TOTAL_MS", Width: 10, Align: tui.AlignRight, Numeric: true},
		{Title: "AVG_MS", Width: 9, Align: tui.AlignRight, Numeric: true},
		{Title: "ROWS_EX", Width: 9, Align: tui.AlignRight, Numeric: true},
		{Title: "NOIDX", Width: 6, Align: tui.AlignRight, Numeric: true},
		{Title: "STATEMENT", Flex: true, MinWidth: 10},
	}
}

func digestRowID(d DigestStat) string { return d.Schema + "\x00" + d.Digest }

// buildDigestRows lists the governor's top digests (already ordered by time
// spent). A digest that used no index is flagged in warn colour.
func buildDigestRows(ds []DigestStat) []tui.Row {
	rows := make([]tui.Row, 0, len(ds))
	nan := math.NaN()
	for _, d := range ds {
		lvl := tui.LevelNormal
		if d.NoIndexUsed > 0 {
			lvl = tui.LevelWarn
		}
		if d.Errors > 0 {
			lvl = tui.LevelCrit
		}
		rows = append(rows, tui.Row{
			ID: digestRowID(d),
			Cells: []string{dash(d.Schema), strconv.FormatInt(d.Calls, 10), fmt.Sprintf("%.0f", d.TotalMs),
				fmt.Sprintf("%.2f", d.AvgMs), strconv.FormatInt(d.RowsExamined, 10), strconv.FormatInt(d.NoIndexUsed, 10),
				oneLine(d.Text)},
			Num:   []float64{nan, float64(d.Calls), d.TotalMs, d.AvgMs, float64(d.RowsExamined), float64(d.NoIndexUsed)},
			Level: lvl,
			Draw: []tui.CellFunc{pick(d.Errors > 0, critCell, boldCell), nil, nil, latencyCell(d.AvgMs), mutedCell, countCell(int(min(d.NoIndexUsed, 1)), tui.LevelWarn),
				sqlCell},
		})
	}
	return rows
}

func digestDetail(d DigestStat, windowSec float64) string {
	var b strings.Builder
	fmt.Fprintf(&b, "schema         %s\n", dash(d.Schema))
	fmt.Fprintf(&b, "digest         %s\n", d.Digest)
	fmt.Fprintf(&b, "window         %.0fs\n", windowSec)
	fmt.Fprintf(&b, "calls          %d", d.Calls)
	if windowSec > 0 {
		fmt.Fprintf(&b, " (%.2f/s)", float64(d.Calls)/windowSec)
	}
	fmt.Fprintf(&b, "\ntime           %.0f ms total, %.2f ms avg\n", d.TotalMs, d.AvgMs)
	fmt.Fprintf(&b, "rows           %d examined, %d sent", d.RowsExamined, d.RowsSent)
	if d.RowsSent > 0 {
		fmt.Fprintf(&b, " (%.0f examined per row sent)", float64(d.RowsExamined)/float64(d.RowsSent))
	}
	fmt.Fprintf(&b, "\nno index used  %d\n", d.NoIndexUsed)
	if d.Errors > 0 {
		fmt.Fprintf(&b, "errors         %d\n", d.Errors)
	}
	b.WriteString("\n")
	b.WriteString(dash(d.Text))
	b.WriteString("\n\n(normalised by the server: literals are shown as ?)")
	return b.String()
}
