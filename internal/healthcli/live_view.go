package healthcli

// The drawing of `cfm health live`: table rows and cells (pure builders,
// tested without a terminal), the charts and the screen.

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

var bold = lipgloss.NewStyle().Bold(true)

func muted(th tui.Theme) lipgloss.Style { return tui.Fg(th.Muted) }

func fgCell(pick func(tui.Theme) color.Color, b bool) tui.CellFunc {
	return func(c tui.Cell) string {
		return tui.Fg(pick(c.Theme)).Bold(b).Inherit(c.Base).Render(c.Text)
	}
}

var (
	faintCell = fgCell(func(t tui.Theme) color.Color { return t.Faint }, false)
	okCell    = fgCell(func(t tui.Theme) color.Color { return t.OK }, false)
	warnCell  = fgCell(func(t tui.Theme) color.Color { return t.Warn }, false)
	critCell  = fgCell(func(t tui.Theme) color.Color { return t.Crit }, true)
	boldCell  = func(c tui.Cell) string { return lipgloss.NewStyle().Bold(true).Inherit(c.Base).Render(c.Text) }
)

func rankLevel(r healthLabelRank) tui.Level {
	switch r {
	case critLabel:
		return tui.LevelCrit
	case warnLabel:
		return tui.LevelWarn
	}
	return tui.LevelOK
}

func rankText(r healthLabelRank) string {
	switch r {
	case critLabel:
		return "CRIT"
	case warnLabel:
		return "WARN"
	}
	return "OK"
}

func levelCell(l tui.Level) tui.CellFunc {
	switch l {
	case tui.LevelCrit:
		return critCell
	case tui.LevelWarn:
		return warnCell
	case tui.LevelOK:
		return okCell
	case tui.LevelDim:
		return faintCell
	}
	return nil
}

func badgeCell(l tui.Level) tui.CellFunc {
	return func(c tui.Cell) string {
		if strings.TrimSpace(c.Raw) == "" {
			return c.Pad("")
		}
		return c.Pad(c.Theme.Badge(strings.TrimSpace(c.Raw), l))
	}
}

// pctBarCell: the percentage, then a bar in the colour of its health level
// (85% warn, 95% crit, as everywhere in `cfm health`).
// Without colours the bar is █ and ░ (a Meter's track is █ too).
func pctBarCell(pct float64, noColor bool) tui.CellFunc {
	return func(c tui.Cell) string {
		l := rankLevel(labelByPct(pct))
		txt := c.Theme.LevelStyle(l).Inherit(c.Base).Render(tui.FitRight(pctStr(pct), 6))
		if c.Width < 10 {
			return c.Pad(txt)
		}
		bar := c.Theme.Meter(pct/100, c.Width-7, c.Theme.LevelColor(l))
		if noColor {
			bar = c.Base.Render(tui.Bar(pct, c.Width-7))
		}
		return c.Pad(txt + c.Base.Render(" ") + bar)
	}
}

// ---------------------------------------------------------------- mounts

func mountColumns() []tui.Column {
	return []tui.Column{
		{Title: "STATE", Width: 6},
		{Title: "MOUNT", Flex: true, MinWidth: 8},
		{Title: "USED/TOTAL/FREE", Width: 22, Optional: true},
		{Title: "DISK %", Width: 16, Numeric: true},
		{Title: "INODE %", Width: 8, Numeric: true, Align: tui.AlignRight},
	}
}

func mountRank(r diskMountRow) healthLabelRank {
	st := labelByPct(r.usedPct)
	if r.hasInode && labelByPct(r.inodePct) > st {
		st = labelByPct(r.inodePct)
	}
	return st
}

func buildMountRows(rows []diskMountRow, noColor bool) []tui.Row {
	out := make([]tui.Row, 0, len(rows))
	for _, r := range rows {
		st := mountRank(r)
		capacity := "n/a"
		if r.totalBytes > 0 {
			capacity = fmt.Sprintf("%s/%s/%s", shortIEC(r.usedBytes), shortIEC(r.totalBytes), shortIEC(r.freeBytes))
		}
		inode, inodeNum := "n/a", math.NaN()
		var inodeDraw tui.CellFunc = faintCell
		if r.hasInode {
			inode, inodeNum = pctStr(r.inodePct), r.inodePct
			inodeDraw = levelCell(rankLevel(labelByPct(r.inodePct)))
		}
		out = append(out, tui.Row{
			ID:    r.mount,
			Cells: []string{rankText(st), oneLine(r.mount), capacity, pctStr(r.usedPct), inode},
			Num:   []float64{0, 0, 0, r.usedPct, inodeNum},
			Draw:  []tui.CellFunc{badgeCell(rankLevel(st)), boldCell, nil, pctBarCell(r.usedPct, noColor), inodeDraw},
		})
	}
	return out
}

// shortIEC is bytesIEC without the space and "iB": 400.0G (the table's
// column; the detail shows bytesIEC).
func shortIEC(v uint64) string {
	s := bytesIEC(v)
	if strings.HasSuffix(s, "iB") {
		return strings.TrimSuffix(strings.Replace(s, " ", "", 1), "iB")
	}
	return strings.Replace(s, " ", "", 1)
}

func mountDetailText(r diskMountRow) string {
	var b strings.Builder
	fmt.Fprintf(&b, "State:       %s\n", rankText(mountRank(r)))
	fmt.Fprintf(&b, "Mount:       %s\n", r.mount)
	if r.totalBytes > 0 {
		fmt.Fprintf(&b, "Used:        %s\nTotal:       %s\nFree:        %s\n", bytesIEC(r.usedBytes), bytesIEC(r.totalBytes), bytesIEC(r.freeBytes))
	}
	fmt.Fprintf(&b, "Disk:        %s\n", pctStr(r.usedPct))
	if r.hasInode {
		fmt.Fprintf(&b, "Inodes:      %d / %d (%s)\n", r.usedInodes, r.totalInodes, pctStr(r.inodePct))
	} else {
		b.WriteString("Inodes:      n/a\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// ---------------------------------------------------------------- services

func serviceColumns() []tui.Column {
	return []tui.Column{
		{Title: "SERVICE", Flex: true, MinWidth: 10},
		{Title: "STATE", Width: 10},
		{Title: "ENABLED", Width: 7},
		{Title: "LAST ERROR", Flex: true, MinWidth: 12, Optional: true},
	}
}

func serviceState(s serviceStatus) string {
	st := strings.TrimSpace(s.State)
	if st == "" {
		if s.Active {
			return "active"
		}
		return "inactive"
	}
	return st
}

func serviceLevel(state string) tui.Level {
	switch strings.ToLower(state) {
	case "active", "running":
		return tui.LevelOK
	case "failed":
		return tui.LevelCrit
	case "inactive", "dead":
		return tui.LevelDim
	}
	return tui.LevelWarn // activating, reloading, unknown…
}

func buildServiceRows(svcs []serviceStatus) []tui.Row {
	out := make([]tui.Row, 0, len(svcs))
	for _, s := range svcs {
		st := serviceState(s)
		errText := oneLine(s.LastError)
		var errDraw tui.CellFunc = critCell
		if errText == "" {
			errText, errDraw = "-", faintCell
		}
		var enDraw tui.CellFunc
		if !s.Enabled {
			enDraw = faintCell
		}
		out = append(out, tui.Row{
			ID:    s.Name,
			Cells: []string{oneLine(s.Name), oneLine(st), boolYN(s.Enabled), errText},
			Draw:  []tui.CellFunc{boldCell, levelCell(serviceLevel(st)), enDraw, errDraw},
		})
	}
	return out
}

func serviceDetailText(s serviceStatus) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Service:     %s\n", s.Name)
	fmt.Fprintf(&b, "State:       %s\n", serviceState(s))
	fmt.Fprintf(&b, "Active:      %s\n", boolYN(s.Active))
	fmt.Fprintf(&b, "Enabled:     %s\n", boolYN(s.Enabled))
	if ts := strings.TrimSpace(s.ActiveEnterTimestamp); ts != "" {
		fmt.Fprintf(&b, "Since:       %s\n", ts)
	}
	b.WriteString("\nLast error:\n")
	b.WriteString(nonEmptyOr(strings.TrimSpace(s.LastError), "(none)"))
	return b.String()
}

// ---------------------------------------------------------------- SMART

func smartColumns() []tui.Column {
	return []tui.Column{
		{Title: "DEVICE", Width: 8},
		{Title: "MODEL", Flex: true, MinWidth: 10},
		{Title: "HEALTH", Width: 9},
		{Title: "WEAR", Width: 5, Numeric: true, Align: tui.AlignRight},
		{Title: "TEMP", Width: 5, Align: tui.AlignRight},
		// Optional columns go last one first: the probe error is the
		// last to go (enter shows every field).
		{Title: "PROBE/ERROR", Flex: true, MinWidth: 12, Optional: true},
		{Title: "SERIAL", Width: 12, Optional: true},
		{Title: "TYPE", Width: 6, Optional: true},
		{Title: "WEAR SOURCE", Width: 14, Optional: true},
	}
}

func smartModel(d diskSmartRow, full bool) string {
	return truncateIdentifier(nonEmptyOr(d.Model, "-"), 18, full)
}

func buildSmartRows(rows []diskSmartRow, fullIdent bool) []tui.Row {
	out := make([]tui.Row, 0, len(rows))
	for _, d := range rows {
		wear, wearNum := "n/a", math.NaN()
		var wearDraw tui.CellFunc = faintCell
		if d.WearoutUsed != nil {
			wear, wearNum = fmt.Sprintf("%d%%", *d.WearoutUsed), float64(*d.WearoutUsed)
			wearDraw = levelCell(rankLevel(labelByPct(wearNum)))
		}
		health := nonEmptyOr(d.Normalized, "unknown")
		hl := rankLevel(healthLabel(health))
		if strings.EqualFold(health, "unknown") {
			hl = tui.LevelDim
		}
		probe := nonEmptyOr(oneLine(d.ProbeOrErr), "-")
		var probeDraw tui.CellFunc = warnCell
		if probe == "-" {
			probeDraw = faintCell
		}
		out = append(out, tui.Row{
			ID: d.Key,
			Cells: []string{oneLine(d.Key), oneLine(smartModel(d, fullIdent)), oneLine(health), wear, oneLine(nonEmptyOr(d.TemperatureC, "-")), probe,
				oneLine(maskOrTrimSerial(d.Serial, fullIdent)), oneLine(nonEmptyOr(d.DeviceType, "-")), oneLine(nonEmptyOr(d.WearoutSource, "-"))},
			Num:  []float64{0, 0, 0, wearNum},
			Draw: []tui.CellFunc{boldCell, nil, levelCell(hl), wearDraw, nil, probeDraw, faintCell, faintCell, faintCell},
		})
	}
	return out
}

func smartDetailText(d diskSmartRow, fullIdent bool) string {
	var b strings.Builder
	wear := "n/a"
	if d.WearoutUsed != nil {
		wear = fmt.Sprintf("%d%%", *d.WearoutUsed)
	}
	fmt.Fprintf(&b, "Device:            %s\n", d.Key)
	fmt.Fprintf(&b, "Model:             %s\n", nonEmptyOr(d.Model, "-"))
	fmt.Fprintf(&b, "Serial:            %s\n", maskOrTrimSerial(d.Serial, fullIdent))
	fmt.Fprintf(&b, "Type:              %s\n", nonEmptyOr(d.DeviceType, "-"))
	fmt.Fprintf(&b, "Normalized health: %s\n", nonEmptyOr(d.Normalized, "unknown"))
	fmt.Fprintf(&b, "Wearout used:      %s\n", wear)
	fmt.Fprintf(&b, "Wearout source:    %s\n", nonEmptyOr(d.WearoutSource, "-"))
	fmt.Fprintf(&b, "Temperature:       %s\n", nonEmptyOr(d.TemperatureC, "-"))
	b.WriteString("\nProbe / error:\n")
	b.WriteString(nonEmptyOr(d.ProbeOrErr, "(none)"))
	return b.String()
}

// ---------------------------------------------------------------- runtime

// runtimeLines is the Runtime panel: the daemon and DNAT (as before), then
// the edge path's own states when the snapshot reports them.
func (m *liveModel) runtimeLines(width int) []string {
	th := m.th
	if !m.have {
		return []string{th.LevelStyle(tui.LevelDim).Render("waiting for data…")}
	}
	rt := m.snap.Modern.Runtime
	mu := muted(th)
	kv := func(k, v string, l tui.Level) string {
		return tui.Fit(mu.Render(tui.Fit(k, 13))+th.LevelStyle(l).Render(oneLine(v)), width)
	}
	var out []string
	if rt.CFMDaemonLive {
		v := "live"
		if rt.CFMDaemonPID != nil {
			v += " (pid " + strconv.Itoa(*rt.CFMDaemonPID) + ")"
		}
		out = append(out, kv("cfm daemon", v, tui.LevelOK))
	} else {
		out = append(out, kv("cfm daemon", "down", tui.LevelCrit))
	}
	dnat := nonEmptyOr(strings.TrimSpace(rt.DNATEnabled), "unknown")
	frontend := nonEmptyOr(strings.TrimSpace(rt.DNATFrontend), "unknown")
	out = append(out, kv("dnat", fmt.Sprintf("%s (%s)", dnat, frontend), stateLevel(dnat)))
	add := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, kv(k, v, stateLevel(v)))
		}
	}
	add("panel dnat", rt.PanelDNATEnabled)
	if rt.EdgeStatus != "" {
		add("edge", strings.TrimSpace(rt.EdgeStatus+" "+paren(rt.EdgeService)))
	}
	if rt.UpstreamStatus != "" {
		add("upstream", strings.TrimSpace(rt.UpstreamStatus+" "+paren(rt.UpstreamService)))
	}
	add("frontend", rt.FrontendWorking)
	add("bridge", rt.BridgeSocketStatus)
	add("challenge", rt.ChallengeListenerStatus)
	add("ingest", rt.IngestSocketStatus)
	add("sslcollector", rt.SSLCollectorStatus)
	if w := strings.TrimSpace(rt.DNATWarning); w != "" {
		out = append(out, tui.Fit(th.LevelStyle(tui.LevelWarn).Render("⚠ "+oneLine(w)), width))
	}
	return out
}

func paren(s string) string {
	if s = strings.TrimSpace(s); s == "" {
		return ""
	}
	return "(" + s + ")"
}

// stateLevel colours a runtime state word.
func stateLevel(v string) tui.Level {
	x := strings.ToLower(v)
	switch {
	case strings.HasPrefix(x, "unknown"), x == "n/a", x == "":
		return tui.LevelDim
	case strings.Contains(x, "fail"), strings.Contains(x, "down"), strings.Contains(x, "error"),
		strings.Contains(x, "broken"), strings.Contains(x, "missing"), strings.Contains(x, "invalid"),
		strings.HasPrefix(x, "not_"), strings.HasPrefix(x, "not "), x == "no":
		return tui.LevelCrit
	case strings.HasPrefix(x, "ok"), strings.HasPrefix(x, "on"), strings.HasPrefix(x, "yes"),
		strings.HasPrefix(x, "enabled"), strings.HasPrefix(x, "active"), strings.HasPrefix(x, "running"),
		strings.HasPrefix(x, "listening"), strings.HasPrefix(x, "working"), strings.HasPrefix(x, "healthy"),
		strings.HasPrefix(x, "live"):
		return tui.LevelOK
	case strings.HasPrefix(x, "off"), strings.HasPrefix(x, "disabled"):
		return tui.LevelDim
	}
	return tui.LevelWarn
}

// ---------------------------------------------------------------- screen

func (m *liveModel) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "cfm health live"
	return v
}

func (m *liveModel) render() string {
	w, h := m.w, m.h
	if w < 70 || h < 20 {
		return tui.Block(fmt.Sprintf("terminal too small (%dx%d, need 70x20) — q quits", w, h), w, h)
	}
	if m.modal != nil {
		return m.modal.View(m.th, w, h)
	}

	body := h - 3 // header, vitals strip, help bar
	rowH := max(body*55/100/2, 5)
	lower := body - 2*rowH
	lowA := lower / 2
	lowB := lower - lowA

	hw := w / 2
	cpu, ram, disk := 0.0, 0.0, 0.0
	if m.have {
		cpu, ram, disk = liveVitals(m.snap)
	}
	charts := []string{
		lipgloss.JoinHorizontal(lipgloss.Top,
			m.pctChart("CPU", "", &m.cpu, cpu, hw, rowH),
			m.pctChart("RAM", m.ramBadge(), &m.ram, ram, w-hw, rowH)),
		lipgloss.JoinHorizontal(lipgloss.Top,
			m.pctChart("Disk", "max mount", &m.disk, disk, hw, rowH),
			m.netChart(w-hw, rowH)),
	}

	mw := w * 60 / 100
	mounts := m.tablePanel(panelMounts, mw, lowA)
	runtime := tui.FramedPanel(m.th, tui.Frame{Title: "Runtime"},
		lipgloss.NewStyle().PaddingLeft(1).Render(strings.Join(m.runtimeLines(w-mw-3), "\n")), w-mw, lowA, false)
	sw := w * 40 / 100
	svcs := m.tablePanel(panelServices, sw, lowB)
	smart := m.tablePanel(panelSmart, w-sw, lowB)

	parts := []string{m.header(w), m.vitalsLine(w)}
	parts = append(parts, charts...)
	parts = append(parts,
		lipgloss.JoinHorizontal(lipgloss.Top, mounts, runtime),
		lipgloss.JoinHorizontal(lipgloss.Top, svcs, smart),
		tui.HelpBar(m.th, w, healthHelpBar()))
	return tui.Block(strings.Join(parts, "\n"), w, h)
}

// stale: a read has been out for more than two intervals (a slow or hung
// daemon); the header must not say live meanwhile.
func (m *liveModel) stale() bool {
	return m.inflight && !m.fetchAt.IsZero() && time.Since(m.fetchAt) > 2*m.cfg.interval+time.Second
}

func (m *liveModel) hostName() string {
	if m.have {
		return tui.Clean(chooseHost(m.snap))
	}
	return tui.LocalHostname(m.baseURL)
}

func (m *liveModel) header(w int) string {
	th := m.th
	left := th.Pill("◆ health")
	if hn := m.hostName(); hn != "" {
		left += " " + bold.Render(hn)
	}
	if m.remote {
		left += " " + muted(th).Render(tui.Clean(m.baseURL))
	}
	left += "  " + muted(th).Render("every "+m.cfg.interval.String()) +
		"  " + th.Badge("WINDOW "+shortDur(liveWindows[m.cfg.windowIndex]), tui.LevelNormal)

	var right []string
	// The flash and the error are capped, so the state and the time stay
	// on the line.
	if m.flash != "" && time.Since(m.flashAt) < liveFlashFor {
		right = append(right, muted(th).Render(tui.Fit(m.flash, min(lipgloss.Width(m.flash), w/3))))
	}
	if m.lastErr != "" {
		e := "err: " + oneLine(m.lastErr)
		right = append(right, th.LevelStyle(tui.LevelCrit).Render(tui.Fit(e, min(lipgloss.Width(e), w/3))))
	}
	switch {
	case m.paused:
		right = append(right, th.Badge("PAUSED", tui.LevelWarn))
	case m.stale():
		right = append(right, th.Badge("NO ANSWER", tui.LevelWarn))
	case m.lastErr == "" && m.have:
		right = append(right, tui.Fg(th.OK).Render("●")+muted(th).Render(" live"))
	}
	if !m.lastRead.IsZero() {
		right = append(right, muted(th).Render("updated ")+bold.Render(m.lastRead.Local().Format("15:04:05")))
	}
	return spreadLine(left, strings.Join(right, "  "), w)
}

// vitalsLine is the strip under the header: load, the CPU split, memory,
// swap, uptime, conntrack and the mail queue, as far as the node reports
// them.
func (m *liveModel) vitalsLine(w int) string {
	th := m.th
	if !m.have {
		return tui.Fit(muted(th).Render("reading /api/v1/health/snapshot…"), w)
	}
	h := m.snap.Modern.Host
	mu := muted(th)
	kv := func(k, v string) string { return mu.Render(k+" ") + v }
	var parts []string
	l1 := nonZero(h.LoadAvg1, m.snap.Legacy.Load1)
	if l1 > 0 || h.LoadAvg5 > 0 {
		load := bold.Render(fmt.Sprintf("%.2f", l1)) + mu.Render(fmt.Sprintf(" %.2f %.2f", h.LoadAvg5, h.LoadAvg15))
		if h.CPUThreads > 0 {
			load += mu.Render(fmt.Sprintf(" /%d thr", h.CPUThreads))
		}
		parts = append(parts, kv("load", load))
	}
	if h.CPUUserPct+h.CPUSystemPct+h.CPUIOWaitPct+h.CPUStealPct > 0 {
		io := fmt.Sprintf("%.0f", h.CPUIOWaitPct)
		ioS := bold.Render(io)
		if h.CPUIOWaitPct >= 20 {
			ioS = th.LevelStyle(tui.LevelWarn).Render(io)
		}
		parts = append(parts, kv("cpu", fmt.Sprintf("usr %s sys %s io ", bold.Render(fmt.Sprintf("%.0f", h.CPUUserPct)),
			bold.Render(fmt.Sprintf("%.0f", h.CPUSystemPct)))+ioS+fmt.Sprintf(" st %s%%", bold.Render(fmt.Sprintf("%.0f", h.CPUStealPct)))))
	}
	if h.MemTotalBytes > 0 {
		parts = append(parts, kv("mem", bold.Render(bytesIEC(h.MemUsedBytes))+mu.Render(" / "+bytesIEC(h.MemTotalBytes))))
	}
	if h.SwapTotalBytes > 0 {
		pct := 100 * float64(h.SwapUsedBytes) / float64(h.SwapTotalBytes)
		parts = append(parts, kv("swap", th.LevelStyle(rankLevel(labelByPct(pct))).Render(pctWholeStr(pct))))
	}
	if n := m.snap.Modern.Network; n.ConntrackMax > 0 {
		pct := n.ConntrackUsagePct
		if pct <= 0 {
			pct = 100 * float64(n.ConntrackCount) / float64(n.ConntrackMax)
		}
		parts = append(parts, kv("conntrack", th.LevelStyle(rankLevel(labelByPct(pct))).Render(pctWholeStr(pct))+
			mu.Render(fmt.Sprintf(" %d", n.ConntrackCount))))
	}
	if mq := m.snap.Modern.Mail; mq != nil {
		q := bold.Render(strconv.Itoa(mq.Queued))
		if mq.Frozen > 0 {
			q += mu.Render(" frozen ") + th.LevelStyle(tui.LevelWarn).Render(strconv.Itoa(mq.Frozen))
		}
		parts = append(parts, kv("mailq", q))
	}
	if h.UptimeSeconds > 0 {
		parts = append(parts, kv("up", bold.Render(formatShortDuration(time.Duration(h.UptimeSeconds)*time.Second))))
	}
	// up goes last; an item that does not fit whole is left out, never cut.
	sep := tui.Fg(th.Border).Render(" │ ")
	line := ""
	for _, p := range parts {
		next := p
		if line != "" {
			next = line + sep + p
		}
		if lipgloss.Width(next) > w {
			continue
		}
		line = next
	}
	return tui.Fit(line, w)
}

func (m *liveModel) ramBadge() string {
	h := m.snap.Modern.Host
	if !m.have || h.MemTotalBytes == 0 {
		return ""
	}
	return bytesIEC(h.MemUsedBytes) + " / " + bytesIEC(h.MemTotalBytes)
}

func (m *liveModel) tablePanel(p, w, h int) string {
	t := m.tables[p]
	f := tui.Frame{Title: panelNames[p], Badge: strconv.Itoa(t.Total())}
	if m.focus == p {
		f.Hint = "↑↓ · ⏎ detail"
	} else {
		f.Hint = "tab"
	}
	var body string
	switch {
	case !m.have:
		body = m.th.LevelStyle(tui.LevelDim).Render("waiting for data…")
	case t.Total() == 0:
		body = m.th.LevelStyle(tui.LevelDim).Render("(no data)")
	default:
		body = t.View(m.th, w-2, h-2, m.focus == p)
	}
	return tui.FramedPanel(m.th, f, body, w, h, m.focus == p)
}

// windowValues are the ring's readings over the chosen window, cut to the
// chart's dot columns: when the window holds more readings than columns, a
// column is the highest of the readings it covers (a spike must not vanish
// when the window widens). span is the time the returned values cover.
func (m *liveModel) windowValues(r *liveRing, cols int) (vals []float64, span time.Duration) {
	points := max(int(liveWindows[m.cfg.windowIndex]/m.cfg.interval), 2)
	points = min(points, liveTrendLen)
	raw := r.values(points)
	if len(raw) > 1 {
		span = time.Duration(len(raw)-1) * m.cfg.interval
	}
	return fitColumns(raw, cols), span
}

// fitColumns makes vals exactly n values (when there are at least two):
// more are shrunk with bucketMax, fewer stretched (each reading repeated
// over its share of the columns), so the window always spans the chart and
// the axis's left label sits where the data starts.
func fitColumns(vals []float64, n int) []float64 {
	if len(vals) < 2 || n <= 0 {
		return vals
	}
	if len(vals) >= n {
		return bucketMax(vals, n)
	}
	out := make([]float64, n)
	for i := range out {
		out[i] = vals[i*len(vals)/n]
	}
	out[n-1] = vals[len(vals)-1]
	return out
}

// bucketMax shrinks vals to at most n values, each the largest of the
// readings it stands for; the newest reading is always the last value.
func bucketMax(vals []float64, n int) []float64 {
	if n <= 0 || len(vals) <= n {
		return vals
	}
	out := make([]float64, n)
	// Bucket boundaries anchored at the end, so the last bucket ends at now.
	for i := 0; i < n; i++ {
		lo := len(vals) - (n-i)*len(vals)/n
		hi := len(vals) - (n-i-1)*len(vals)/n
		mx := math.Inf(-1)
		for _, v := range vals[max(lo, 0):hi] {
			mx = math.Max(mx, v)
		}
		if math.IsInf(mx, -1) {
			mx = 0
		}
		out[i] = mx
	}
	return out
}

func (m *liveModel) dotCols(inner int) int {
	cols := inner - 7 // y labels + axis
	if !m.blocks {
		cols *= 2
	}
	return max(cols, 1)
}

func (m *liveModel) pctChart(title, hint string, r *liveRing, now float64, w, h int) string {
	th := m.th
	f := tui.Frame{Title: title, Hint: hint}
	if m.have {
		f.Badge = th.LevelStyle(rankLevel(labelByPct(now))).Render(fmt.Sprintf("%.1f%%", now))
	}
	inner := w - 2
	vals, span := m.windowValues(r, m.dotCols(inner))
	if len(vals) < 2 {
		return tui.FramedPanel(th, f, th.LevelStyle(tui.LevelDim).Render("waiting for data…"), w, h, false)
	}
	peak := 0.0
	for _, v := range vals {
		peak = math.Max(peak, v)
	}
	if f.Hint == "" {
		f.Hint = fmt.Sprintf("peak %.0f%%", peak)
	} else {
		f.Hint += fmt.Sprintf(" · peak %.0f%%", peak)
	}
	chart := th.AreaChart(vals, inner, h-2, tui.ChartOpts{
		// Above 100 only on a node without CPU % (load × 25).
		Top: niceTop(math.Max(100, peak)), Format: func(v float64) string { return fmt.Sprintf("%.0f%%", v) },
		Lo: th.OK, Hi: th.Crit, Left: "-" + shortDur(span), Right: "now", Blocks: m.blocks,
	})
	return tui.FramedPanel(th, f, strings.Join(chart, "\n"), w, h, false)
}

// netChart is the network panel: inbound and outbound on one scale. In
// braille inbound is the area and outbound a line over it; in blocks (no
// lines) they are two charts, one above the other, when there is room.
func (m *liveModel) netChart(w, h int) string {
	th := m.th
	f := tui.Frame{Title: "Network", Hint: tui.Fg(th.OK).Render("■") + muted(th).Render(" in ") +
		tui.Fg(th.Accent2).Render("─") + muted(th).Render(" out · MiB/s")}
	if m.have {
		in, out := networkBps(m.snap)
		f.Badge = tui.Fg(th.OK).Render("↓ "+bytesPerSec(in)) + " " + tui.Fg(th.Accent2).Render("↑ "+bytesPerSec(out))
	}
	inner := w - 2
	cols := m.dotCols(inner)
	in, span := m.windowValues(&m.netIn, cols)
	out, _ := m.windowValues(&m.netOut, cols)
	if len(in) < 2 {
		return tui.FramedPanel(th, f, th.LevelStyle(tui.LevelDim).Render("waiting for data…"), w, h, false)
	}
	top := 0.0
	for _, v := range append(append([]float64{}, in...), out...) {
		top = math.Max(top, v)
	}
	top = niceTop(top)
	chH := h - 2
	left := "-" + shortDur(span)
	var lines []string
	switch {
	case !m.blocks:
		lines = th.StackChart([]tui.Series{{Values: in, Color: th.OK}, {Values: out, Color: th.Accent2, Line: true}},
			inner, chH, tui.ChartOpts{Top: top, Format: fmtMiB, Left: left, Right: "now"})
	case chH >= 6:
		f.Hint = muted(th).Render("MiB/s")
		inH := chH / 2
		lines = th.AreaChart(in, inner, inH, tui.ChartOpts{Top: top, Format: fmtMiB, Lo: th.OK, Hi: th.OK,
			Left: "↓ in", Blocks: true})
		lines = append(lines, th.AreaChart(out, inner, chH-inH, tui.ChartOpts{Top: top, Format: fmtMiB,
			Lo: th.Accent2, Hi: th.Accent2, Left: "↑ out " + left, Right: "now", Blocks: true})...)
	default:
		f.Hint = muted(th).Render("in only · MiB/s")
		lines = th.AreaChart(in, inner, chH, tui.ChartOpts{Top: top, Format: fmtMiB, Lo: th.OK, Hi: th.OK,
			Left: left, Right: "now", Blocks: true})
	}
	return tui.FramedPanel(th, f, strings.Join(lines, "\n"), w, h, false)
}

func fmtMiB(v float64) string {
	switch {
	case v >= 1024:
		return fmt.Sprintf("%.0fG", v/1024)
	case v >= 10 || v == math.Trunc(v):
		return fmt.Sprintf("%.0f", v)
	case v >= 1:
		return fmt.Sprintf("%.1f", v)
	}
	return fmt.Sprintf("%.2f", v)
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

// shortDur is a span for a label: 15m, 4m30s, 40s.
func shortDur(d time.Duration) string {
	if d >= 2*time.Minute {
		d = d.Round(time.Minute)
	} else {
		d = d.Round(time.Second)
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	return s
}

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
