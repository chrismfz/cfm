package mysql

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"cfm/internal/tui"
)

// Pure builders for the mysqltop live UI: governor data in, table rows and
// modal text out. No I/O, so they are tested without a terminal.

func userColumns() []tui.Column {
	return []tui.Column{
		{Title: "USER", Flex: true, MinWidth: 12},
		{Title: "TOT", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "ACT", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "SLP", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "LCK", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "IDLE", Width: 6, Align: tui.AlignRight, Numeric: true},
		{Title: "CPU_S", Width: 7, Align: tui.AlignRight, Numeric: true},
		{Title: "QRYS", Width: 7, Align: tui.AlignRight, Numeric: true},
		{Title: "AVG_MS", Width: 8, Align: tui.AlignRight, Numeric: true},
		{Title: "PEAK1H", Width: 7, Align: tui.AlignRight, Numeric: true},
		{Title: "RISK", Width: 7},
	}
}

// queryColUser is the USER column of the running-queries table.
const queryColUser = 1

func queryColumns() []tui.Column {
	return []tui.Column{
		{Title: "PID", Width: 9, Align: tui.AlignRight, Numeric: true},
		{Title: "USER", Width: 16},
		{Title: "DB", Width: 16},
		{Title: "TIME", Width: 6, Align: tui.AlignRight, Numeric: true},
		{Title: "STATE", Width: 20},
		{Title: "QUERY", Flex: true, MinWidth: 10},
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

// buildUserRows merges the per-user connection counts, CPU/query deltas and
// 1h history into one row per user. Users seen only in CPU or history (no
// connection right now) are listed too, dimmed.
func buildUserRows(s GovernorState, cpu liveCPUResp, hist liveHistoryResp) []tui.Row {
	perf := make(map[string]UserPerfDelta, len(cpu.Users))
	for _, u := range cpu.Users {
		perf[u.User] = u
	}
	peak := make(map[string]UserHistoryStat, len(hist.Users))
	for _, u := range hist.Users {
		peak[u.User] = u
	}
	nan := math.NaN()
	perfCells := func(user string) (cells []string, nums []float64) {
		p, ok := perf[user]
		if !ok || !cpu.PerfSchemaOK {
			return []string{"-", "-", "-"}, []float64{nan, nan, nan}
		}
		return []string{fmt.Sprintf("%.2f", p.CPUSec), strconv.FormatInt(p.QueryCount, 10), fmt.Sprintf("%.1f", p.AvgQueryMsec)},
			[]float64{p.CPUSec, float64(p.QueryCount), p.AvgQueryMsec}
	}
	peakCell := func(user string) (string, float64) {
		if h, ok := peak[user]; ok {
			return strconv.Itoa(h.PeakConns), float64(h.PeakConns)
		}
		return "-", nan
	}

	var rows []tui.Row
	seen := map[string]bool{}
	for _, u := range s.PerUser {
		seen[u.User] = true
		risk, lvl := userRisk(u)
		pc, pn := perfCells(u.User)
		hc, hn := peakCell(u.User)
		rows = append(rows, tui.Row{
			ID: u.User,
			Cells: append(append([]string{u.User,
				strconv.Itoa(u.Total), strconv.Itoa(u.Active), strconv.Itoa(u.Sleeping), strconv.Itoa(u.Locked),
				formatAge(u.MaxSleepSec)}, pc...), hc, risk),
			Num: append(append([]float64{nan,
				float64(u.Total), float64(u.Active), float64(u.Sleeping), float64(u.Locked),
				float64(u.MaxSleepSec)}, pn...), hn, nan),
			Level: lvl,
		})
	}
	extra := func(user string) {
		if seen[user] {
			return
		}
		seen[user] = true
		pc, pn := perfCells(user)
		hc, hn := peakCell(user)
		rows = append(rows, tui.Row{
			ID:    user,
			Cells: append(append([]string{user, "0", "0", "0", "0", "-"}, pc...), hc, ""),
			Num:   append(append([]float64{nan, 0, 0, 0, 0, nan}, pn...), hn, nan),
			Level: tui.LevelDim,
		})
	}
	for _, u := range cpu.Users {
		extra(u.User)
	}
	for _, u := range hist.Users {
		extra(u.User)
	}
	return rows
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
		q := oneLine(p.Info)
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

func lockGraphText(groups []LockGroup) string {
	if len(groups) == 0 {
		return "(no locks)"
	}
	var b strings.Builder
	for _, g := range groups {
		fmt.Fprintf(&b, "⚡ pid %d  %s  db=%s  %s  %s\n", g.Blocker.ID, g.Blocker.User, dash(g.Blocker.DB),
			formatAge(g.Blocker.TimeSec), oneLine(g.Blocker.Info))
		for _, w := range g.Waiters {
			fmt.Fprintf(&b, "   └ 🔒 pid %d  %s  %s  %s\n", w.ID, w.User, formatAge(w.TimeSec), oneLine(w.Info))
		}
	}
	return strings.TrimRight(b.String(), "\n")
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
