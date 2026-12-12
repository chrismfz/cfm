package webdetector

import (
	"fmt"
	"image/color"
	"math"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"cfm/internal/tui"
)

// The webtop live UI's drawing: table rows and cells (pure builders, tested
// without a terminal), the vhost list and the drilldown.

// --------------------------------------------------------------------------
// Cells
// --------------------------------------------------------------------------

func fgCell(pick func(tui.Theme) color.Color, bold bool) tui.CellFunc {
	return func(c tui.Cell) string {
		return tui.Fg(pick(c.Theme)).Bold(bold).Inherit(c.Base).Render(c.Text)
	}
}

var (
	boldCell  = func(c tui.Cell) string { return lipgloss.NewStyle().Bold(true).Inherit(c.Base).Render(c.Text) }
	mutedCell = fgCell(func(t tui.Theme) color.Color { return t.Muted }, false)
	faintCell = fgCell(func(t tui.Theme) color.Color { return t.Faint }, false)
	warnCell  = fgCell(func(t tui.Theme) color.Color { return t.Warn }, false)
	critCell  = fgCell(func(t tui.Theme) color.Color { return t.Crit }, true)
)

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

// numCell: a zero faint, anything else plain.
func numCell(v float64) tui.CellFunc {
	if v == 0 {
		return faintCell
	}
	return nil
}

func scoreLevel(v float64) tui.Level {
	switch {
	case v >= 0.7:
		return tui.LevelCrit
	case v >= 0.4:
		return tui.LevelWarn
	}
	return tui.LevelNormal
}

func errLevel(pct float64) tui.Level {
	switch {
	case pct >= 30:
		return tui.LevelCrit
	case pct >= 10:
		return tui.LevelWarn
	case pct == 0:
		return tui.LevelDim
	}
	return tui.LevelNormal
}

func rtLevel(sec float64) tui.Level {
	switch {
	case sec >= 1:
		return tui.LevelCrit
	case sec >= 0.4:
		return tui.LevelWarn
	}
	return tui.LevelNormal
}

// scoreCell: the score, then a small bar in its level's colour.
func scoreCell(v float64) tui.CellFunc {
	return func(c tui.Cell) string {
		l := scoreLevel(v)
		col := c.Theme.LevelColor(l)
		if l == tui.LevelNormal {
			col = c.Theme.Faint
		}
		n := c.Theme.LevelStyle(l).Inherit(c.Base).Render(fmt.Sprintf("%.2f", v))
		if v < 0.05 {
			n = tui.Fg(c.Theme.Faint).Inherit(c.Base).Render(fmt.Sprintf("%.2f", v))
		}
		if c.Width < 7 {
			return c.Pad(n)
		}
		return c.Pad(n + c.Base.Render(" ") + c.Theme.Meter(v, c.Width-5, col))
	}
}

// shareCell: a count and a bar of its share of the largest.
func shareCell(n, top int) tui.CellFunc {
	return func(c tui.Cell) string {
		s := c.Base.Render(tui.FitRight(strconv.Itoa(n), 5))
		if c.Width < 8 || top <= 0 {
			return c.Pad(s)
		}
		return c.Pad(s + c.Base.Render(" ") + c.Theme.Meter(float64(n)/float64(top), c.Width-6, c.Theme.SparkLo))
	}
}

func badgeCell(l tui.Level) tui.CellFunc {
	return func(c tui.Cell) string {
		if strings.TrimSpace(c.Raw) == "" {
			return c.Pad("")
		}
		return c.Pad(c.Theme.Badge(strings.TrimSpace(c.Raw), l))
	}
}

// supText is the SUP cell: F (solver farm) in the first slot, then !! / ! /
// ? for a suspicious vhost by score, · for one that is not.
func supText(score float64, susp, farm bool) string {
	lead := " "
	if farm {
		lead = "F"
	}
	switch {
	case !susp:
		return lead + " ·"
	case score >= 0.70:
		return lead + "!!"
	case score >= 0.40:
		return lead + " !"
	}
	return lead + " ?"
}

func supCell(c tui.Cell) string {
	var b strings.Builder
	for _, r := range c.Text {
		st := c.Base
		switch r {
		case 'F':
			st = tui.Fg(c.Theme.Accent2).Bold(true).Inherit(c.Base)
		case '!':
			st = c.Theme.LevelStyle(tui.LevelWarn).Inherit(c.Base)
			if strings.Contains(c.Text, "!!") {
				st = c.Theme.LevelStyle(tui.LevelCrit).Inherit(c.Base)
			}
		case '?':
			st = tui.Fg(c.Theme.Muted).Inherit(c.Base)
		case '·':
			st = tui.Fg(c.Theme.Faint).Inherit(c.Base)
		}
		b.WriteString(st.Render(string(r)))
	}
	return b.String()
}

// sigColor is each SIG letter's colour (the attention panel's tokens use
// the same).
func sigColor(th tui.Theme, letter rune) color.Color {
	switch letter {
	case 'f':
		return th.Info
	case 'c':
		return th.Crit
	case 'd':
		return th.Warn
	case 's':
		return th.Accent2
	case 'a':
		return th.Accent
	}
	return th.Faint
}

func sigCell(c tui.Cell) string {
	var b strings.Builder
	for _, r := range c.Text {
		st := tui.Fg(sigColor(c.Theme, r)).Inherit(c.Base)
		if r != '·' && r != ' ' {
			st = st.Bold(true)
		}
		b.WriteString(st.Render(string(r)))
	}
	return b.String()
}

// tokensCell colours each signal token like its SIG letter.
func tokensCell(c tui.Cell) string {
	if strings.TrimSpace(c.Raw) == "-" {
		return faintCell(c)
	}
	var parts []string
	used := 0
	for _, tok := range strings.Fields(c.Raw) {
		parts = append(parts, tui.Fg(tokenColor(c.Theme, tok)).Inherit(c.Base).Render(tok))
		used += len(tok) + 1
		if used > c.Width {
			break
		}
	}
	return c.Pad(strings.Join(parts, c.Base.Render(" ")))
}

// pathCell: the path, its query string muted.
func pathCell(c tui.Cell) string {
	path, q, ok := strings.Cut(c.Text, "?")
	if !ok {
		return c.Base.Render(c.Text)
	}
	return c.Pad(c.Base.Render(path) + tui.Fg(c.Theme.Muted).Inherit(c.Base).Render("?"+q))
}

// asCell: the AS number muted, its name plain.
func asCell(c tui.Cell) string {
	num, name, ok := strings.Cut(c.Text, " ")
	if !ok || !strings.HasPrefix(num, "AS") {
		return c.Base.Render(c.Text)
	}
	return c.Pad(tui.Fg(c.Theme.Muted).Inherit(c.Base).Render(num) + c.Base.Render(" "+name))
}

// --------------------------------------------------------------------------
// Rows
// --------------------------------------------------------------------------

func vhostColumns() []tui.Column {
	return []tui.Column{
		{Title: "VHOST", Flex: true, MinWidth: 18},
		{Title: "CH", Width: 3},
		{Title: "SUP", Width: 3},
		{Title: "SIG", Width: 5},
		{Title: "RPS", Width: 6, Align: tui.AlignRight, Numeric: true},
		{Title: "2xx", Width: 6, Align: tui.AlignRight, Numeric: true, Optional: true},
		{Title: "4xx", Width: 5, Align: tui.AlignRight, Numeric: true, Optional: true},
		{Title: "5xx", Width: 5, Align: tui.AlignRight, Numeric: true, Optional: true},
		{Title: "ERR%", Width: 6, Align: tui.AlignRight, Numeric: true},
		{Title: "BOT%", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "RT", Width: 6, Align: tui.AlignRight, Numeric: true},
		{Title: "SCORE", Width: 10, Numeric: true},
		{Title: "UNIQ", Width: 5, Align: tui.AlignRight, Numeric: true},
	}
}

func chMark(mode string) string {
	switch mode {
	case "manual":
		return "M"
	case "auto":
		return "A"
	}
	return ""
}

func chCell(mode string) tui.CellFunc {
	if mode == "manual" {
		return badgeCell(tui.LevelCrit)
	}
	return badgeCell(tui.LevelWarn)
}

func buildVhostRows(rows []ShortRow, chal map[string]challLite, susp []SuspiciousRow) []tui.Row {
	suspM := make(map[string]bool, len(susp))
	for _, s := range susp {
		suspM[strings.ToLower(s.Host)] = true
	}
	out := make([]tui.Row, 0, len(rows))
	for _, r := range rows {
		lc := strings.ToLower(r.Host)
		mode := chal[lc].mode
		hostL := tui.LevelNormal
		switch {
		case r.ErrRatio >= 0.3 || r.Score >= 0.7:
			hostL = tui.LevelCrit
		case r.ErrRatio >= 0.1 || r.Score >= 0.4:
			hostL = tui.LevelWarn
		}
		botL := tui.LevelNormal
		if r.BotRatio >= 0.6 {
			botL = tui.LevelWarn
		}
		out = append(out, tui.Row{
			ID: lc,
			Cells: []string{r.Host, chMark(mode), supText(r.Score, suspM[lc], r.SolverFarm),
				sigLetters(r.QueryCardinality, r.CostPressure, r.DCFraction, r.ShadowOutliers, anomalyShown(r.AnomalyTells)),
				fmt.Sprintf("%.2f", r.RPS), fmt.Sprintf("%.2f", r.R2xx), fmt.Sprintf("%.2f", r.R4xx), fmt.Sprintf("%.2f", r.R5xx),
				fmt.Sprintf("%.1f%%", r.ErrRatio*100), fmt.Sprintf("%.0f%%", r.BotRatio*100),
				fmt.Sprintf("%.0fms", r.ProcAvgSec*1000), fmt.Sprintf("%.2f", r.Score), strconv.Itoa(r.UniqueIPs)},
			Num: []float64{0, 0, 0, 0, r.RPS, r.R2xx, r.R4xx, r.R5xx, r.ErrRatio, r.BotRatio, r.ProcAvgSec, r.Score, float64(r.UniqueIPs)},
			Draw: []tui.CellFunc{levelCell(hostL), chCell(mode), supCell, sigCell, boldCell,
				numCell(r.R2xx), numCell(r.R4xx), numCell(r.R5xx), levelCell(errLevel(r.ErrRatio * 100)), levelCell(botL),
				levelCell(rtLevel(r.ProcAvgSec)), scoreCell(r.Score), nil},
		})
	}
	return out
}

// liveIPRow is one row of an IP table, from /hot-ips (vhosts known) or the
// drilldown's enriched top IPs (vhosts < 0).
type liveIPRow struct {
	ip, ptr, asn, asnName, cc string
	req, vhosts               int
}

func hotIPEntries(rows []HotIPRow) []liveIPRow {
	out := make([]liveIPRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, liveIPRow{ip: r.IP, ptr: r.PTR, asn: r.ASN, asnName: r.ASNName, cc: r.Country, req: r.Req, vhosts: r.Vhosts})
	}
	return out
}

func enrichedIPEntries(rows []map[string]string) []liveIPRow {
	out := make([]liveIPRow, 0, len(rows))
	for _, r := range rows {
		n, _ := strconv.Atoi(r["count"])
		out = append(out, liveIPRow{ip: r["ip"], ptr: r["ptr"], asn: r["asn"], asnName: r["asn_name"], cc: r["country"], req: n, vhosts: -1})
	}
	return out
}

// drillIPEntries is the drilldown's top IPs: the enriched list, or the
// plain one on a node without the geo databases (nothing is enriched).
func drillIPEntries(d HostDetail) []liveIPRow {
	if len(d.EnrichedTopIPs) > 0 {
		return enrichedIPEntries(d.EnrichedTopIPs)
	}
	out := make([]liveIPRow, 0, len(d.TopIPs))
	for _, kv := range d.TopIPs {
		out = append(out, liveIPRow{ip: kv.Key, req: kv.Count, vhosts: -1})
	}
	return out
}

func ipColumns(withVhosts bool) []tui.Column {
	cols := []tui.Column{
		{Title: "#", Width: 2, Align: tui.AlignRight},
		{Title: "IP / CLIENT", Width: 17},
		{Title: "REQS", Width: 13, Numeric: true},
	}
	if withVhosts {
		cols = append(cols, tui.Column{Title: "VH", Width: 3, Align: tui.AlignRight, Numeric: true, Optional: true})
	}
	return append(cols,
		tui.Column{Title: "PTR", Flex: true, MinWidth: 20},
		tui.Column{Title: "ASN", Width: 22, Optional: true},
		tui.Column{Title: "CC", Width: 2})
}

func asText(asn, name string) string {
	if asn != "" && !strings.HasPrefix(asn, "AS") {
		asn = "AS" + asn
	}
	return strings.TrimSpace(asn + " " + name)
}

func buildIPRows(ips []liveIPRow) []tui.Row {
	top := 0
	for _, e := range ips {
		top = max(top, e.req)
	}
	out := make([]tui.Row, 0, len(ips))
	for i, e := range ips {
		ptr, ptrDraw := e.ptr, tui.CellFunc(mutedCell)
		if ptr == "" {
			ptr, ptrDraw = "-", faintCell
		}
		cells := []string{strconv.Itoa(i + 1), e.ip, strconv.Itoa(e.req)}
		num := []float64{0, 0, float64(e.req)}
		draw := []tui.CellFunc{faintCell, boldCell, shareCell(e.req, top)}
		if e.vhosts >= 0 {
			cells = append(cells, strconv.Itoa(e.vhosts))
			num = append(num, float64(e.vhosts))
			draw = append(draw, nil)
		}
		ccDraw := tui.CellFunc(nil)
		if e.cc == "GR" || e.cc == "CY" {
			ccDraw = mutedCell
		}
		cells = append(cells, ptr, asText(e.asn, e.asnName), e.cc)
		draw = append(draw, ptrDraw, asCell, ccDraw)
		out = append(out, tui.Row{ID: e.ip, Cells: cells, Num: num, Draw: draw})
	}
	return out
}

func attnColumns() []tui.Column {
	return []tui.Column{
		{Title: "HOST", Width: 24},
		{Title: "CH", Width: 3},
		{Title: "SCORE", Width: 10, Numeric: true},
		{Title: "ERR%", Width: 5, Align: tui.AlignRight, Numeric: true},
		{Title: "BOT%", Width: 5, Align: tui.AlignRight, Numeric: true, Optional: true},
		{Title: "UNIQ", Width: 5, Align: tui.AlignRight, Numeric: true, Optional: true},
		// Shadow signals get their OWN column, before REASONS, so a narrow
		// screen squeezes the score reasons, never the signals.
		{Title: "SIGNALS", Width: 30},
		{Title: "REASONS", Flex: true, MinWidth: 6},
	}
}

func buildAttnRows(list []attnRow) []tui.Row {
	out := make([]tui.Row, 0, len(list))
	for _, a := range list {
		errS, botS := "-", "-"
		errD, botD := tui.CellFunc(faintCell), tui.CellFunc(faintCell)
		if a.hasEB {
			errS, botS = fmt.Sprintf("%.1f", a.errPct), fmt.Sprintf("%.0f", a.botPct)
			errD, botD = levelCell(errLevel(a.errPct)), nil
		}
		sig := strings.Join(sigTokens(a.facet, a.cost, a.dc, a.shadow, a.farm, a.anomaly), " ")
		if sig == "" {
			sig = "-"
		}
		hostL := tui.LevelNormal
		switch {
		case a.score >= 0.70 || (a.hasEB && a.errPct >= 50):
			hostL = tui.LevelCrit
		case a.score >= 0.40 || (a.hasEB && a.errPct >= 20):
			hostL = tui.LevelWarn
		}
		out = append(out, tui.Row{
			ID:    strings.ToLower(a.host),
			Cells: []string{a.host, chMark(a.chal), fmt.Sprintf("%.2f", a.score), errS, botS, strconv.Itoa(a.uniq), sig, joinReasons(a.reasons)},
			Num:   []float64{0, 0, a.score, a.errPct, a.botPct, float64(a.uniq)},
			Draw:  []tui.CellFunc{levelCell(hostL), chCell(a.chal), scoreCell(a.score), errD, botD, nil, tokensCell, mutedCell},
		})
	}
	return out
}

func kvColumns(tab int) []tui.Column {
	title := "PATH"
	switch tab {
	case tabAgents:
		title = "USER AGENT"
	case tabReferrers:
		title = "REFERRER"
	}
	return []tui.Column{{Title: title, Flex: true, MinWidth: 8}, {Title: "HITS", Width: 6, Align: tui.AlignRight, Numeric: true}}
}

func buildKVRows(kvs []TopKV) []tui.Row {
	out := make([]tui.Row, 0, len(kvs))
	for i, kv := range kvs {
		out = append(out, tui.Row{
			ID:    strconv.Itoa(i) + "|" + kv.Key,
			Cells: []string{kv.Key, strconv.Itoa(kv.Count)},
			Num:   []float64{0, float64(kv.Count)},
			Draw:  []tui.CellFunc{pathCell, nil},
		})
	}
	return out
}

// ipDetailText is the l modal: the IP's short and long windows, its
// enrichment and its vhosts.
func ipDetailText(d IPDetail) string {
	var b strings.Builder
	head := []string{d.IP}
	if d.PTR != "" {
		head = append(head, d.PTR)
	}
	if as := asText(d.ASN, d.ASNName); as != "" {
		head = append(head, as)
	}
	if d.Country != "" {
		head = append(head, "country "+d.Country)
	}
	b.WriteString(strings.Join(head, "   ") + "\n\n")
	fmt.Fprintf(&b, "short  window %.0fs   reqs %d   vhosts %d   rps %.2f\n", d.WindowSec, d.Req, d.Vhosts, d.RPS)
	switch {
	case d.LongHorizonSec > 0 && d.LongReq > 0:
		fmt.Fprintf(&b, "long   horizon %s   reqs %d   vhosts %d   rps %.2f   score %.2f\n",
			(time.Duration(d.LongHorizonSec) * time.Second).String(), d.LongReq, d.LongVhosts, d.LongRPS, d.LongScore)
		fmt.Fprintf(&b, "       reasons %s\n", joinReasons(d.LongReasons))
	case d.LongHorizonSec > 0:
		fmt.Fprintf(&b, "long   horizon %s: no traffic yet for this IP\n", (time.Duration(d.LongHorizonSec) * time.Second).String())
	}
	if len(d.Hosts) > 0 {
		top := 0
		for _, h := range d.Hosts {
			top = max(top, h.Count)
		}
		b.WriteString("\nVHOST                                     REQS      %\n")
		for _, h := range d.Hosts {
			pct := 0.0
			if d.Req > 0 {
				pct = 100 * float64(h.Count) / float64(d.Req)
			}
			bar := strings.Repeat("█", int(math.Round(float64(h.Count)/float64(max(top, 1))*20)))
			fmt.Fprintf(&b, "%-40s %5d %6.1f  %s\n", tui.Fit(h.Key, 40), h.Count, pct, bar)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// --------------------------------------------------------------------------
// View
// --------------------------------------------------------------------------

func (m *liveModel) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "cfm webtop"
	if m.drill != nil {
		v.WindowTitle = "cfm webtop " + tui.Clean(m.drill.host)
	}
	return v
}

func (m *liveModel) render() string {
	w, h := m.w, m.h
	minW, minH := 60, 15
	if m.drill != nil {
		minW, minH = 80, 20
	}
	if w < minW || h < minH {
		return tui.Block(fmt.Sprintf("terminal too small (%dx%d, need %dx%d) — q quits", w, h, minW, minH), w, h)
	}
	if m.modal != nil {
		return m.modal.View(m.th, w, h)
	}
	if m.drill != nil {
		return m.drillView(w, h)
	}
	return m.listView(w, h)
}

var (
	bold  = lipgloss.NewStyle().Bold(true)
	muted = func(th tui.Theme) lipgloss.Style { return tui.Fg(th.Muted) }
)

// spreadLine puts left and right on one line of exactly w cells; when both
// do not fit, the right side (state, errors) wins and the left is cut.
func spreadLine(left, right string, w int) string {
	lw, rw := lipgloss.Width(left), lipgloss.Width(right)
	if rw == 0 {
		return tui.Fit(left, w)
	}
	if lw+1+rw > w {
		room := w - rw - 1
		if room < 12 {
			return tui.Fit(right, w)
		}
		left, lw = tui.Fit(left, room), room
	}
	return left + strings.Repeat(" ", w-lw-rw) + right
}

// headerRight is the app bar's right side: the last action, the error, live
// or paused, the time of the last read.
func (m *liveModel) headerRight(lastErr string, last time.Time) string {
	var right []string
	if m.flash != "" && time.Since(m.flashAt) < liveFlashFor {
		right = append(right, m.th.LevelStyle(m.flashLvl).Render(m.flash))
	}
	if lastErr != "" {
		right = append(right, m.th.LevelStyle(tui.LevelCrit).Render("err: "+tui.Clean(lastErr)))
	}
	switch {
	case m.paused:
		right = append(right, m.th.Badge("PAUSED", tui.LevelWarn))
	case lastErr == "" && !last.IsZero():
		right = append(right, tui.Fg(m.th.OK).Render("●")+muted(m.th).Render(" live"))
	}
	if !last.IsZero() {
		right = append(right, bold.Render(last.Format("15:04:05")))
	}
	return strings.Join(right, "  ")
}

func (m *liveModel) brand() string {
	s := m.th.Pill("◆ webtop")
	if m.host != "" {
		s += " " + bold.Render(m.host)
	}
	return s
}

// chalBadges are a vhost's challenge badges: the manual arm with its time
// left, an automatic one, the lockdown.
func (m *liveModel) chalBadges(mode, expiry, lockdown string) string {
	var b []string
	switch mode {
	case "manual":
		s := "CHALLENGE manual"
		if expiry != "" {
			s += " " + expiry
		}
		b = append(b, m.th.Badge(tui.Clean(s), tui.LevelCrit))
	case "auto":
		b = append(b, m.th.Badge("CHALLENGE auto", tui.LevelWarn))
	}
	if lockdown != "" {
		b = append(b, m.th.Badge(tui.Clean("LOCKDOWN "+lockdown), tui.LevelCrit))
	}
	return strings.Join(b, " ")
}

func (m *liveModel) footer(w int) string {
	if m.input.Active {
		return m.input.View(m.th, w)
	}
	return tui.HelpBar(m.th, w, liveHelpBar(m.drill != nil))
}

// ---------------------------------------------------------------- list

func (m *liveModel) listView(w, h int) string {
	left := m.brand()
	if m.window > 0 {
		left += "  " + muted(m.th).Render(fmt.Sprintf("window %.0fs", m.window))
	}
	left += "  " + m.th.Badge("SORT "+sortKeys[m.sortIdx], tui.LevelNormal)
	header := spreadLine(left, m.headerRight(m.lastErr, m.lastUpdate), w)

	top := []string{header, m.totalsLine(w)}
	showLegend := h >= 20
	chrome := len(top) + 1
	if showLegend {
		chrome++
	}
	body := h - chrome
	vhH := max(body*56/100, 5)
	botH := body - vhH

	fr := tui.Frame{Title: "Vhosts", Badge: fmt.Sprintf("%d · sort %s ▼", m.vh.Total(), sortKeys[m.sortIdx])}
	if m.vh.Filtered() {
		fr.Badge = fmt.Sprintf("%d/%d · sort %s ▼ · filter=%q", m.vh.Len(), m.vh.Total(), sortKeys[m.sortIdx], m.vh.Filter())
	}
	if hs := m.selectedHost(); hs != "" {
		c := m.chal[strings.ToLower(hs)]
		lock := ""
		if time.Now().Before(c.lockdown) {
			lock = leftDuration(c.lockdown)
		}
		if badges := m.chalBadges(c.mode, "", lock); badges != "" {
			fr.Hint = tui.Clean(hs) + " " + badges
		}
	}
	vh := tui.FramedPanel(m.th, fr, m.vh.View(m.th, w-2, vhH-2, true), w, vhH, true)

	parts := append(top, vh)
	if botH >= 3 {
		act := m.bottom
		bf := tui.Frame{Title: tui.Tabs(m.th, []string{"Top IPs", "Suspicious + challenged"}, act), Hint: "x switch"}
		t := m.bottomTable()
		bf.Badge = strconv.Itoa(t.Len())
		parts = append(parts, tui.FramedPanel(m.th, bf, t.View(m.th, w-2, botH-2, true), w, botH, false))
	}
	if showLegend {
		parts = append(parts, m.legend(w))
	}
	parts = append(parts, m.footer(w))
	return tui.Block(strings.Join(parts, "\n"), w, h)
}

// totalsLine is the node's figures over every vhost in the window.
func (m *liveModel) totalsLine(w int) string {
	var rps, r4, r5 float64
	for _, r := range m.all {
		rps += r.RPS
		r4 += r.R4xx
		r5 += r.R5xx
	}
	nM, nA, nL := 0, 0, 0
	for _, c := range m.chal {
		switch c.mode {
		case "manual":
			nM++
		case "auto":
			nA++
		}
		if time.Now().Before(c.lockdown) {
			nL++
		}
	}
	mu := muted(m.th)
	kv := func(k, v string) string { return mu.Render(k+" ") + v }
	lvl := func(n int, l tui.Level) string {
		if n == 0 {
			return tui.Fg(m.th.Faint).Render("0")
		}
		return m.th.LevelStyle(l).Render(strconv.Itoa(n))
	}
	rate := func(v float64, l tui.Level) string {
		if v == 0 {
			return tui.Fg(m.th.Faint).Render("0/s")
		}
		return m.th.LevelStyle(l).Render(fmt.Sprintf("%.1f/s", v))
	}
	sep := tui.Fg(m.th.Border).Render(" │ ")
	line := strings.Join([]string{
		kv("vhosts", bold.Render(strconv.Itoa(len(m.all)))) + "  " + kv("rps", bold.Render(fmt.Sprintf("%.1f", rps))),
		kv("4xx", rate(r4, tui.LevelWarn)) + "  " + kv("5xx", rate(r5, tui.LevelCrit)),
		kv("challenged", lvl(nM, tui.LevelCrit)+mu.Render(" manual ")+lvl(nA, tui.LevelWarn)+mu.Render(" auto")),
		kv("lockdown", lvl(nL, tui.LevelCrit)),
		kv("suspect", lvl(len(m.susp), tui.LevelWarn)),
		kv("hot IPs", bold.Render(strconv.Itoa(len(m.hot)))),
	}, sep)
	return tui.Fit(line, w)
}

// legend explains the SUP, SIG and CH columns (also in ?).
func (m *liveModel) legend(w int) string {
	th := m.th
	mu := muted(th)
	l := func(letter rune, s string) string {
		return tui.Fg(sigColor(th, letter)).Bold(true).Render(string(letter)) + mu.Render(" "+s+"  ")
	}
	sep := tui.Fg(th.Border).Render("│  ")
	s := mu.Render("SUP ") + th.LevelStyle(tui.LevelCrit).Render("!!") + mu.Render(" strong  ") +
		th.LevelStyle(tui.LevelWarn).Render("!") + mu.Render(" suspect  ? watch  ") +
		tui.Fg(th.Accent2).Bold(true).Render("F") + mu.Render(" farm  ") + sep +
		mu.Render("SIG ") + l('f', "facet") + l('c', "cost") + l('d', "dc") + l('s', "shadow") + l('a', "anomaly") + sep +
		mu.Render("CH ") + th.Badge("M", tui.LevelCrit) + mu.Render(" manual ") + th.Badge("A", tui.LevelWarn) + mu.Render(" auto")
	return tui.Fit(s, w)
}

// ---------------------------------------------------------------- drilldown

func (m *liveModel) drillView(w, h int) string {
	d := m.drill
	s := d.snap
	left := m.brand() + " " + muted(m.th).Render("›") + " " + bold.Render(tui.Clean(d.host))
	if b := m.chalBadges(s.ChallengeMode, s.ChallengeExpiry, s.ChallengeLockdown); b != "" {
		left += "  " + b
	}
	header := spreadLine(left, m.headerRight(d.lastErr, d.lastUpdate), w)

	body := h - 2
	upH := max(body*62/100, 10)
	botH := body - upH
	leftW := min(46, w*40/100)
	rightW := w - leftW

	now := tui.FramedPanel(m.th, tui.Frame{Title: "Now", Badge: m.windowBadge()},
		lipgloss.NewStyle().PaddingLeft(1).Render(strings.Join(m.nowLines(leftW-3), "\n")), leftW, upH, false)

	rpsH := upH - upH*48/100
	lowH := upH - rpsH
	hw := rightW / 2
	r := s.Row
	traffic := m.chartPanel(tui.Frame{Title: "Traffic", Badge: fmt.Sprintf("%.1f req/s", r.RPS),
		Hint: m.dot(m.th.OK, "2xx/3xx") + " " + m.dot(m.th.Warn, "4xx") + " " + m.dot(m.th.Crit, "5xx")},
		[]tui.Series{{Values: d.rbOK.slice(ringSize), Color: m.th.OK}, {Values: d.rb4xx.slice(ringSize), Color: m.th.Warn}, {Values: d.rb5xx.slice(ringSize), Color: m.th.Crit}},
		0, func(v float64) string { return fmtNum(v) }, rightW, rpsH)
	bot := d.rbBot.slice(ringSize)
	human := make([]float64, len(bot))
	for i, v := range bot {
		human[i] = 100 - v
	}
	bots := m.chartPanel(tui.Frame{Title: "Bots", Badge: fmt.Sprintf("%.0f%%", r.BotRatio*100),
		Hint: m.dot(m.th.Crit, "bot") + " " + tui.Fg(m.th.Info).Render("─") + muted(m.th).Render(" human")},
		[]tui.Series{{Values: bot, Color: m.th.Crit}, {Values: human, Color: m.th.Info, Line: true}},
		100, func(v float64) string { return fmt.Sprintf("%.0f%%", v) }, hw, lowH)
	rt := d.rbRT.slice(ringSize)
	rtMs := make([]float64, len(rt))
	for i, v := range rt {
		rtMs[i] = v * 1000
	}
	rtP := m.chartPanel(tui.Frame{Title: "Response time", Badge: fmt.Sprintf("%.0fms", lastOr(rtMs)), Hint: "ms"},
		[]tui.Series{{Values: rtMs, Color: m.th.Accent2}}, 0, func(v float64) string { return fmtNum(v) }, rightW-hw, lowH)
	right := lipgloss.JoinVertical(lipgloss.Left, traffic, lipgloss.JoinHorizontal(lipgloss.Top, bots, rtP))
	upper := lipgloss.JoinHorizontal(lipgloss.Top, now, right)

	parts := []string{header, upper}
	if botH >= 3 {
		ipW := w * 62 / 100
		ipF := tui.Frame{Title: "Top IPs", Badge: strconv.Itoa(d.ips.Len()), Hint: "↑↓ · b block · l detail"}
		ipP := tui.FramedPanel(m.th, ipF, d.ips.View(m.th, ipW-2, botH-2, true), ipW, botH, true)
		tf := tui.Frame{Title: tui.Tabs(m.th, tabNames, d.tab), Hint: "tab"}
		if d.tab == tabPaths && s.Detail.UniquePaths > 0 {
			tf.Badge = fmt.Sprintf("%d unique", s.Detail.UniquePaths)
		}
		if d.tab == tabAgents && s.Detail.UniqueUAs > 0 {
			tf.Badge = fmt.Sprintf("%d unique", s.Detail.UniqueUAs)
		}
		tP := tui.FramedPanel(m.th, tf, d.tabT[d.tab].View(m.th, w-ipW-2, botH-2, false), w-ipW, botH, false)
		parts = append(parts, lipgloss.JoinHorizontal(lipgloss.Top, ipP, tP))
	}
	parts = append(parts, m.footer(w))
	return tui.Block(strings.Join(parts, "\n"), w, h)
}

func (m *liveModel) windowBadge() string {
	if ws := m.drill.snap.Detail.WindowSec; ws > 0 {
		return fmt.Sprintf("%.0fs window", ws)
	}
	return ""
}

func (m *liveModel) dot(c color.Color, label string) string {
	return tui.Fg(c).Render("●") + muted(m.th).Render(" "+label)
}

func lastOr(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	return v[len(v)-1]
}

func fmtNum(v float64) string {
	switch {
	case v >= 1000:
		return fmt.Sprintf("%.1fk", v/1000)
	case v >= 10 || v == math.Trunc(v):
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.1f", v)
}

// niceTop rounds a chart's maximum up to 1, 2 or 5 times a power of ten.
func niceTop(v float64) float64 {
	if v <= 0 {
		return 1
	}
	p := math.Pow(10, math.Floor(math.Log10(v)))
	for _, f := range []float64{1, 2, 5, 10} {
		if v <= f*p {
			return f * p
		}
	}
	return 10 * p
}

// spanText is a chart's time span, rounded for the axis: 4m, 1m50s, 40s.
func spanText(d time.Duration) string {
	if d >= 2*time.Minute {
		d = d.Round(time.Minute)
	} else {
		d = d.Round(10 * time.Second)
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	return s
}

// chartPanel draws series as a stacked chart with axes in a framed panel;
// top <= 0 scales to the data (rounded up).
func (m *liveModel) chartPanel(f tui.Frame, series []tui.Series, top float64, format func(float64) string, w, h int) string {
	inner := w - 2
	n := 0
	for _, s := range series {
		n = max(n, len(s.Values))
	}
	if n == 0 {
		return tui.FramedPanel(m.th, f, m.th.LevelStyle(tui.LevelDim).Render("waiting for data…"), w, h, false)
	}
	cols := inner - 7
	if !m.blocks {
		cols *= 2
	}
	shown := min(n, max(cols, 0))
	left := ""
	if shown > 1 {
		left = "-" + spanText(time.Duration(shown-1)*liveTick)
	}
	if top <= 0 {
		mx := 0.0
		for i := 0; i < n; i++ {
			sum := 0.0
			for _, s := range series {
				if j := i - (n - len(s.Values)); j >= 0 && !s.Line {
					sum += s.Values[j]
				}
			}
			mx = math.Max(mx, sum)
		}
		top = niceTop(mx)
	}
	chart := m.th.StackChart(series, inner, h-2, tui.ChartOpts{Top: top, Format: format, Left: left, Right: "now", Blocks: m.blocks})
	return tui.FramedPanel(m.th, f, strings.Join(chart, "\n"), w, h, false)
}

// nowLines is the drilldown's left panel: the scores, the shares, the
// status mix and the window's counts, as the daemon reports them.
func (m *liveModel) nowLines(width int) []string {
	th := m.th
	d := m.drill
	if !d.have {
		if d.lastErr != "" {
			return []string{th.LevelStyle(tui.LevelCrit).Render(tui.Clean(d.lastErr))}
		}
		return []string{th.LevelStyle(tui.LevelDim).Render("loading…")}
	}
	s := d.snap
	r := s.Row
	det := s.Detail
	mu := muted(th)
	const labW = 13
	meterW := max(width-labW-7, 4)
	row := func(k, v string) string { return tui.Fit(mu.Render(tui.Fit(k, labW))+v, width) }
	pct := func(v float64) string { return fmt.Sprintf("%.0f%%", v) }
	var out []string
	if !s.Found {
		out = append(out, th.LevelStyle(tui.LevelDim).Render(tui.Fit("no request in the short window", width)), "")
	}
	score := s.Score()
	out = append(out, row("Threat score", th.Gradient(score, meterW)+" "+th.LevelStyle(scoreLevel(score)).Render(fmt.Sprintf("%.2f", score))))
	if rs := s.Reasons(); len(rs) > 0 {
		for _, l := range tui.Wrap(tui.Clean(strings.ReplaceAll(joinReasons(rs), ",", ", ")), width-labW) {
			out = append(out, strings.Repeat(" ", labW)+mu.Render(l))
		}
	}
	errPct := r.ErrRatio * 100
	out = append(out,
		row("Error rate", th.Meter(errPct/100, meterW, th.LevelColor(errLevel(errPct)))+" "+th.LevelStyle(errLevel(errPct)).Render(fmt.Sprintf("%.1f%%", errPct))),
		row("Bots", th.Meter(r.BotRatio, meterW, th.Crit)+" "+bold.Render(pct(r.BotRatio*100))),
		row("Direct", th.Meter(det.DirectPct/100, meterW, th.Info)+" "+bold.Render(pct(det.DirectPct))),
		row("POST", th.Meter(det.PostRatio, meterW, th.Accent2)+" "+bold.Render(pct(det.PostRatio*100))),
		"")
	tot := r.R2xx + r.R3xx + r.R4xx + r.R5xx
	out = append(out, row("Status mix", th.Stack(tot, meterW+6,
		tui.Segment{Value: r.R2xx, Color: th.OK}, tui.Segment{Value: r.R3xx, Color: th.Info},
		tui.Segment{Value: r.R4xx, Color: th.Warn}, tui.Segment{Value: r.R5xx, Color: th.Crit})))
	code := func(c color.Color, k string, v float64) string {
		return tui.Fg(c).Render(k) + " " + tui.Fit(fmt.Sprintf("%.1f", v), 6)
	}
	sub := func(k string, v float64) string {
		return mu.Render(k+" ") + tui.Fit(fmtRate(v), 6)
	}
	ind := strings.Repeat(" ", labW)
	out = append(out,
		tui.Fit(ind+code(th.OK, "2xx", r.R2xx)+code(th.Info, "3xx", r.R3xx), width),
		tui.Fit(ind+code(th.Warn, "4xx", r.R4xx)+code(th.Crit, "5xx", r.R5xx), width),
		tui.Fit(ind+sub("401", r.R401)+sub("403", r.R403), width),
		tui.Fit(ind+sub("404", r.R404)+sub("499", r.R499), width),
		"")
	win := det.WindowSec
	out = append(out,
		row("Requests", bold.Render(strconv.Itoa(det.TotalReq))+mu.Render(fmt.Sprintf(" in %.0fs  rps ", win))+bold.Render(fmt.Sprintf("%.1f", r.RPS))),
		row("Unique", bold.Render(strconv.Itoa(r.UniqueIPs))+mu.Render(" IPs  ")+bold.Render(strconv.Itoa(det.HotIPs))+mu.Render(" hot")),
		row("", bold.Render(strconv.Itoa(det.UniquePaths))+mu.Render(" paths  ")+bold.Render(strconv.Itoa(det.UniqueUAs))+mu.Render(" UAs")))
	rt := d.rbRT.slice(ringSize)
	maxRT := 0.0
	for _, v := range rt {
		maxRT = math.Max(maxRT, v)
	}
	out = append(out, row("Resp. time", th.LevelStyle(rtLevel(lastOr(rt))).Render(fmt.Sprintf("%.0fms", lastOr(rt)*1000))+mu.Render(fmt.Sprintf(" now  max %.0fms", maxRT*1000))))
	toks := sigTokens(r.QueryCardinality, r.CostPressure, r.DCFraction, r.ShadowOutliers, r.SolverFarm, r.AnomalyTells)
	if len(toks) == 0 {
		out = append(out, row("Signals", tui.Fg(th.Faint).Render("none")))
	} else {
		lines := tui.Wrap(strings.Join(toks, "  "), width-labW)
		for i, l := range lines {
			k := ""
			if i == 0 {
				k = "Signals"
			}
			out = append(out, row(k, colorTokens(th, l)))
		}
	}
	return out
}

func fmtRate(v float64) string {
	if v == 0 {
		return "0"
	}
	if v < 0.1 {
		return "<0.1"
	}
	return fmt.Sprintf("%.1f", v)
}

// colorTokens colours space-separated signal tokens like the SIG letters.
func colorTokens(th tui.Theme, s string) string {
	words := strings.Split(s, " ")
	for i, t := range words {
		if t != "" {
			words[i] = tui.Fg(tokenColor(th, t)).Render(t)
		}
	}
	return strings.Join(words, " ")
}

// tokenColor is a signal token's colour (sigTokens): its SIG letter's, and
// the solver farm's own.
func tokenColor(th tui.Theme, tok string) color.Color {
	letter := 'x'
	switch {
	case tok == "farm":
		return th.Accent2
	case strings.HasPrefix(tok, "anomaly="):
		letter = 'a'
	case strings.HasPrefix(tok, "facet="):
		letter = 'f'
	case strings.HasPrefix(tok, "cost="):
		letter = 'c'
	case strings.HasPrefix(tok, "dc="):
		letter = 'd'
	case strings.HasPrefix(tok, "shadow="):
		letter = 's'
	}
	return sigColor(th, letter)
}
