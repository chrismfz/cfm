package kernsec

import (
	"fmt"
	"image/color"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"cfm/internal/tui"
)

var ksBold = lipgloss.NewStyle().Bold(true)

func toneColor(th tui.Theme, t tone) color.Color {
	switch t {
	case toneOK:
		return th.OK
	case toneWarn:
		return th.Warn
	case toneCrit:
		return th.Crit
	case tonePending:
		return th.Accent2
	}
	return th.Muted
}

func toneStyle(th tui.Theme, t tone) lipgloss.Style {
	s := tui.Fg(toneColor(th, t))
	if t == toneCrit || t == tonePending {
		s = s.Bold(true)
	}
	return s
}

// tonePill is a state badge: " DRIFT " on the tone's colour.
func tonePill(th tui.Theme, label string, t tone) string {
	fg, bg := th.OnBadge, toneColor(th, t)
	if t == toneNeutral {
		fg, bg = th.ChipFG, th.Chip
	}
	return lipgloss.NewStyle().Foreground(fg).Background(bg).Bold(true).Render(" " + label + " ")
}

// ── tables ──────────────────────────────────────────────────────────────────

func groupColumns() []tui.Column {
	return []tui.Column{
		{Title: "TIER", Width: 4},
		{Title: "KIND", Width: 6, Optional: true},
		{Title: "GROUP", Flex: true, MinWidth: 8},
		{Title: "N", Width: 3, Align: tui.AlignRight},
	}
}

func ruleColumns() []tui.Column {
	return []tui.Column{
		{Title: "STATE", Width: 10},
		{Title: "RULE", Flex: true, MinWidth: 8},
	}
}

func toneCell(t tone) tui.CellFunc {
	return func(c tui.Cell) string { return toneStyle(c.Theme, t).Inherit(c.Base).Render(c.Text) }
}

func mutedCell(c tui.Cell) string { return tui.Fg(c.Theme.Muted).Inherit(c.Base).Render(c.Text) }

func pillCell(t tone) tui.CellFunc {
	return func(c tui.Cell) string { return c.Pad(tonePill(c.Theme, c.Raw, t)) }
}

func buildGroupRows(rows []AuditRow, groups []groupKey, pending map[string]RuleOverride) []tui.Row {
	out := make([]tui.Row, 0, len(groups))
	for _, g := range groups {
		t := groupWorstTone(rows, g, pending)
		out = append(out, tui.Row{
			ID:    g.id(),
			Cells: []string{"T" + g.Tier.label(), string(g.Kind), g.Group, strconv.Itoa(g.Count)},
			Draw:  []tui.CellFunc{mutedCell, mutedCell, toneCell(t), mutedCell},
		})
	}
	return out
}

func buildRuleRows(rules []AuditRow, pending map[string]RuleOverride) []tui.Row {
	out := make([]tui.Row, 0, len(rules))
	for _, r := range rules {
		t := rowTone(r, pending)
		out = append(out, tui.Row{
			ID:    r.ID,
			Cells: []string{stateCell(r, pending), r.Display},
			Draw:  []tui.CellFunc{pillCell(t), toneCell(t)},
		})
	}
	return out
}

// ── detail ──────────────────────────────────────────────────────────────────

// detailText is the selected rule's detail, styled; the pane wraps it.
// Every value from outside the rule table (a /proc reading, a bootloader
// error, a mount's options) is passed through tui.Clean.
func detailText(th tui.Theme, r AuditRow) string {
	lbl := th.Key.Render
	note := toneStyle(th, toneWarn).Bold(true).Render
	cl := tui.Clean
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n\n", lbl("Selected:"), ksBold.Render(cl(r.Display)))
	fmt.Fprintf(&b, "%s  %s\n", lbl("State:"), tonePill(th, string(r.State), stateTone(r.State)))
	if explanation := stateExplanation(r.State, r.Kind); explanation != "" {
		fmt.Fprintf(&b, "        %s\n", explanation)
	}
	if r.Reason != "" {
		fmt.Fprintf(&b, "%s %s\n", lbl("Reason:"), cl(r.Reason))
	}
	for _, n := range r.Advisories {
		fmt.Fprintf(&b, "%s %s\n", note("Note:"), cl(n))
	}
	fmt.Fprintf(&b, "\n%s\n  %s\n\n", lbl("Description:"), cl(r.Description))
	fmt.Fprintf(&b, "%s\n  %s\n\n", lbl("Affects:"), cl(r.Affects))
	fmt.Fprintf(&b, "%s\n", lbl("Live state:"))
	switch r.Kind {
	case KindSysctl:
		switch r.State {
		case StateSKIP:
			fmt.Fprintln(&b, "  /proc/sys: missing on this kernel")
		case StateOK:
			fmt.Fprintf(&b, "  /proc/sys: %s\n", cl(r.LiveValue))
		case StateEXT:
			owner := "another cfm component"
			if r.Reason != "" {
				owner = cl(r.Reason)
			}
			if r.LiveValue == "" {
				fmt.Fprintf(&b, "  /proc/sys: not exposed by this kernel  (%s)\n", owner)
			} else {
				fmt.Fprintf(&b, "  /proc/sys: %s  (%s; kernsec audits but does not enforce)\n", cl(r.LiveValue), owner)
			}
		default:
			fmt.Fprintf(&b, "  /proc/sys: %s  (expected %s)\n", cl(r.LiveValue), cl(r.ExpectedValue))
		}
	case KindBoot:
		fmt.Fprintf(&b, "  /proc/cmdline:    %s\n", presence(r.InCurrent))
		switch {
		case r.NextBootKnown:
			fmt.Fprintf(&b, "  next-boot config: %s\n", presence(r.InNextBoot))
		case r.Error != "":
			fmt.Fprintf(&b, "  next-boot config: %s\n", toneStyle(th, toneWarn).Render("unreadable"))
			fmt.Fprintf(&b, "  bootloader error: %s\n", cl(r.Error))
			if msg := bootDivergenceMsg([]AuditRow{r}); msg != "" {
				fmt.Fprintf(&b, "  %s %s\n", toneStyle(th, toneWarn).Bold(true).Render("BOOT:"), msg)
			}
		default:
			fmt.Fprintln(&b, "  next-boot config: unknown (could not read bootloader)")
		}
	case KindModule:
		fmt.Fprintf(&b, "  blacklisted in modprobe.d: %s\n", presence(r.BlacklistedInFile))
		fmt.Fprintf(&b, "  currently loaded:          %s\n", presence(r.Loaded))
		fmt.Fprintf(&b, "  built into this kernel:    %s\n", presence(r.PresentOnKernel))
		if r.State == StateLOADED {
			fmt.Fprintf(&b, "\n  %s blacklist active but module still loaded.\n", note("Note:"))
			fmt.Fprintln(&b, "  Reboot or `rmmod` for the blacklist to take effect.")
		}
	case KindMount:
		fmt.Fprintf(&b, "  mount point:        %s\n", cl(r.MountPoint))
		fmt.Fprintf(&b, "  recommended:        %s\n", cl(r.RecommendedOptions))
		if r.CurrentOptions == "" {
			fmt.Fprintln(&b, "  current /proc/mounts: not separately mounted")
		} else {
			fmt.Fprintf(&b, "  current /proc/mounts: %s\n", cl(r.CurrentOptions))
		}
		// Bind sibling: surface the inheritance explicitly so an
		// operator looking at /var/tmp can see at a glance why it's
		// green ("inherits from /tmp") rather than wonder whether the
		// audit was correctly evaluating it.
		if r.BindPrimaryPath != "" {
			if r.State == StateOK {
				fmt.Fprintf(&b, "  bind of:            %s  (inherits hardening)\n", cl(r.BindPrimaryPath))
			} else {
				fmt.Fprintf(&b, "  bind of:            %s  (fix the primary row to inherit)\n", cl(r.BindPrimaryPath))
			}
		}
		b.WriteString("\n")
		if r.State == StatePEND {
			fmt.Fprintf(&b, "  %s hardening persisted but live remount pending.\n", note("Note:"))
			fmt.Fprintln(&b, "  Reboot to converge — services with PrivateTmp=yes make a live remount unsafe.")
		} else {
			fmt.Fprintf(&b, "  %s kernsec edits /etc/fstab or systemd drop-ins only on Enable.\n", lbl("Note:"))
		}
		// A one-line tip; the full copy-pasteable guide lives in
		// `cfm kernsec status`.
		for _, mr := range Tier1Mounts {
			if mr.ID != r.ID {
				continue
			}
			if tip := BuildMountTip(mr); tip.Headline != "" {
				fmt.Fprintf(&b, "\n  %s %s\n", note("Tip:"), tip.Headline)
				fmt.Fprintln(&b, "  Run `cfm kernsec status` for the full copy-pasteable guide.")
			}
			break
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// plainDetail is the detail without styling, for the enter modal.
func plainDetail(th tui.Theme, r AuditRow) string { return ansi.Strip(detailText(th, r)) }

// wrapped lays styled text out in width cells; its lines past height are
// cut with a "more" mark (enter shows the rest).
func wrapped(th tui.Theme, text string, width, height int, more string) string {
	lines := tui.Wrap(text, width)
	if len(lines) > height && height > 0 {
		lines = append(lines[:height-1], tui.Fg(th.Faint).Render(more))
	}
	return strings.Join(lines, "\n")
}

// ── screen ──────────────────────────────────────────────────────────────────

func (m *kernsecModel) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "cfm kernsec"
	return v
}

// spreadLine puts left and right on one line of w cells. The right side
// (the flash, the read time) wins: a long left side is cut first.
func spreadLine(left, right string, w int) string {
	rw := lipgloss.Width(right)
	if rw > w-12 {
		right, rw = "", 0
	}
	if lw := w - rw - 1; lipgloss.Width(left) > lw && rw > 0 {
		left = tui.Fit(left, lw)
	}
	gap := w - lipgloss.Width(left) - rw
	if gap < 1 {
		return tui.Fit(left, w)
	}
	return left + strings.Repeat(" ", gap) + right
}

func (m *kernsecModel) render() string {
	w, h := m.w, m.h
	if m.tooSmall() {
		return tui.Block(fmt.Sprintf("terminal too small (%dx%d, need %dx%d) — q quits", w, h, kernsecMinW, kernsecMinH), w, h)
	}
	if m.modal != nil {
		return m.modal.View(m.th, w, h)
	}
	if m.mods != nil {
		return m.renderModules()
	}
	th := m.th
	bodyH := h - 3 // header, status line, help bar
	gw := w * 30 / 100
	rw := w * 34 / 100
	dw := w - gw - rw

	var gBody string
	if len(m.groups) == 0 {
		msg := "no rules read"
		if m.filter != "" {
			msg = "no rule matches the filter"
		}
		gBody = th.LevelStyle(tui.LevelDim).Render(msg)
	} else {
		gBody = m.groupsT.View(th, gw-2, bodyH-2, true)
	}
	groups := tui.FramedPanel(th, tui.Frame{Title: "Groups", Badge: strconv.Itoa(len(m.groups))}, gBody, gw, bodyH, m.focus == focusGroups)

	rf := tui.Frame{Title: "Rules"}
	if g, ok := m.selectedGroup(); ok {
		rf.Title = "Rules — " + g.Group
		rf.Badge = fmt.Sprintf("(%d)", len(m.inGroup))
	}
	var rBody string
	if len(m.inGroup) == 0 {
		rBody = th.LevelStyle(tui.LevelDim).Render("no group selected")
	} else {
		rBody = m.rulesT.View(th, rw-2, bodyH-2, true)
	}
	rules := tui.FramedPanel(th, rf, rBody, rw, bodyH, m.focus == focusRules)

	df := tui.Frame{Title: "Detail"}
	dBody := th.LevelStyle(tui.LevelDim).Render("no rule selected")
	if r, ok := m.selectedRule(); ok {
		more := "… enter (in Rules) shows the rest"
		if m.focus == focusRules {
			df.Hint, more = "enter: whole", "… enter shows the rest"
		}
		dBody = wrapped(th, detailText(th, r), dw-2, bodyH-2, more)
	}
	detail := tui.FramedPanel(th, df, dBody, dw, bodyH, false)

	bottom := tui.HelpBar(th, w, kernsecHelpBar())
	if m.input.Active {
		bottom = m.input.View(th, w)
	}
	parts := []string{
		spreadLine(m.headerLeft(), m.headerRight(), w),
		m.statusLine(w),
		lipgloss.JoinHorizontal(lipgloss.Top, groups, rules, detail),
		bottom,
	}
	return tui.Block(strings.Join(parts, "\n"), w, h)
}

// warnings counts the rows that want the operator: every state but OK,
// SKIP, OFF and EXT.
func warnings(rows []AuditRow) int {
	n := 0
	for _, r := range rows {
		if r.State != StateOK && r.State != StateSKIP && r.State != StateOFF && r.State != StateEXT {
			n++
		}
	}
	return n
}

func (m *kernsecModel) headerLeft() string {
	th := m.th
	mu := tui.Fg(th.Muted).Render
	s := th.Pill("◆ kernsec")
	if m.host != "" {
		s += " " + ksBold.Render(m.host)
	}
	s += "  " + mu("boot mode ") + ksBold.Render(tui.Clean(m.bootMode))
	s += "  " + mu("rules ") + ksBold.Render(strconv.Itoa(len(m.rows)))
	wn := warnings(m.rows)
	wt := toneOK
	if wn > 0 {
		wt = toneWarn
	}
	s += "  " + mu("warnings ") + toneStyle(th, wt).Bold(true).Render(strconv.Itoa(wn))
	if msg := bootDivergenceMsg(m.rows); msg != "" {
		s += "  " + th.Badge("BOOT: "+msg, tui.LevelWarn)
	}
	return s
}

func (m *kernsecModel) headerRight() string {
	right := m.flashParts()
	if !m.updated.IsZero() {
		right = append(right, tui.Fg(m.th.Muted).Render("updated ")+ksBold.Render(m.updated.Format("15:04:05")))
	}
	return strings.Join(right, "  ")
}

// flashParts is the flash and the APPLYING badge, for a header's right.
func (m *kernsecModel) flashParts() []string {
	th := m.th
	var right []string
	capW := max(m.w/3, 12)
	if m.flash != "" && (m.applying || time.Since(m.flashAt) < kernsecFlashFor) {
		right = append(right, th.LevelStyle(m.flashLvl).Render(tui.Fit(m.flash, min(lipgloss.Width(m.flash), capW))))
	}
	if m.applying {
		right = append(right, th.Badge("APPLYING", tui.LevelWarn))
	}
	return right
}

// statusLine counts the rules per state, then the queued changes and the
// filter.
func (m *kernsecModel) statusLine(w int) string {
	th := m.th
	mu := tui.Fg(th.Muted).Render
	sep := tui.Fg(th.Border).Render(" │ ")
	count := map[RuleState]int{}
	for _, r := range m.rows {
		count[r.State]++
	}
	var states []string
	for _, s := range []RuleState{StateOK, StateWARN, StateDIFF, StateMISSING, StateDRIFT, StateLOADED, StatePEND, StateSKIP, StateOFF, StateEXT} {
		if n := count[s]; n > 0 {
			states = append(states, toneStyle(th, stateTone(s)).Render(string(s))+" "+ksBold.Render(strconv.Itoa(n)))
		}
	}
	parts := []string{strings.Join(states, "  ")}
	if n := len(m.pending); n > 0 {
		parts = append(parts, toneStyle(th, tonePending).Render(fmt.Sprintf("pending: %d", n))+mu("  a apply · x discard"))
	} else {
		parts = append(parts, mu("pending: ")+tui.Fg(th.Faint).Render("0"))
	}
	if m.filter != "" {
		parts = append(parts, mu("filter: ")+ksBold.Render(tui.Clean(m.filter))+mu("  c clears"))
	}
	return tui.Fit(strings.Join(parts, sep), w)
}

func kernsecHelpBar() []tui.Binding {
	// The old footer's keys, in its order: the bar is cut on the right.
	return []tui.Binding{{Keys: "q", Desc: "quit"}, {Keys: "←/→/tab", Desc: "pane"}, {Keys: "↑/↓", Desc: "nav"},
		{Keys: "r", Desc: "refresh"}, {Keys: "t", Desc: "text"}, {Keys: "m", Desc: "modules"},
		{Keys: "e", Desc: "enable"}, {Keys: "d", Desc: "disable"}, {Keys: "u", Desc: "undo"},
		{Keys: "a", Desc: "apply"}, {Keys: "x", Desc: "discard"}, {Keys: "/", Desc: "filter"},
		{Keys: "c", Desc: "clear"}, {Keys: "enter", Desc: "detail"}, {Keys: "?", Desc: "help"}}
}

func kernsecHelpSections() []tui.HelpSection {
	return []tui.HelpSection{
		{Title: "Move", Bindings: []tui.Binding{
			{Keys: "←/→ tab h/l", Desc: "pane: groups / rules"},
			{Keys: "↑/↓ j/k", Desc: "move (pgup/pgdn, home/end or g/G)"},
			{Keys: "enter", Desc: "groups: go to the rules; rules: the rule's detail, whole"},
		}},
		{Title: "Queue and apply (written to kernsec.conf only on apply)", Bindings: []tui.Binding{
			{Keys: "e", Desc: "queue enable (force) of the selected rule"},
			{Keys: "d", Desc: "queue disable (skip) of the selected rule"},
			{Keys: "u", Desc: "undo the selected rule's queued change; with none, queue the removal of its kernsec.conf override (PEND-DEF)"},
			{Keys: "a", Desc: "apply the queued changes (root): asks first, y confirms"},
			{Keys: "x", Desc: "discard every queued change"},
		}},
		{Title: "Other", Bindings: []tui.Binding{
			{Keys: "/", Desc: "filter on rule, group or id; c (or esc) clears"},
			{Keys: "m", Desc: "the loaded-modules signature audit"},
			{Keys: "r", Desc: "refresh now (otherwise every 5 s)"},
			{Keys: "t", Desc: "leave for the text report (cfm kernsec status)"},
			{Keys: "?", Desc: "this help"},
			{Keys: "q", Desc: "quit"},
		}},
	}
}
