// `cfm kernsec live`: the interactive kernsec audit, on Bubble Tea in the
// look of the other CFM TUIs (internal/tui). Three panes: the rule groups,
// the rules of the selected group, and the selected rule's detail. `m`
// switches to the loaded-modules signature audit (tui_modules.go).
//
// Key bindings (rules screen):
//
//	←/→ tab h/l   pane (groups / rules)
//	↑/↓ j/k       move (pgup/pgdn, home/end, g/G)
//	enter         groups: go to the rules; rules: the rule's detail, whole
//	e / d / u     queue enable / disable / undo the selected rule
//	a             apply the queued changes (asks; y confirms)
//	x             discard the queued changes
//	/ c           filter (rule, group or id) / clear it
//	m             the loaded-modules signature audit
//	r t ? q       refresh, text mode, help + state legend, quit
package kernsec

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"golang.org/x/term"

	"cfm/internal/tui"
)

// IsTTY reports whether stdout is attached to a terminal. Used by the
// CLI dispatcher to auto-fall back from the default TUI to text output
// when the command is piped or run in a non-interactive context.
func IsTTY() bool {
	return term.IsTerminal(int(os.Stdout.Fd()))
}

// focus identifies which pane currently receives keyboard navigation
// (↑/↓/PageUp/PageDown/Home/End). The Detail pane is read-only and
// never takes focus.
const (
	focusGroups = 0
	focusRules  = 1
)

const (
	kernsecTick     = 5 * time.Second
	kernsecFlashFor = 3 * time.Second
	kernsecMinW     = 70
	kernsecMinH     = 16
	// kernsecForceQuit: a second ctrl+c within it leaves even while an
	// apply runs (a hung bootloader tool must not trap the operator).
	kernsecForceQuit = 3 * time.Second
)

// groupKey is one row in the LEFT pane: a (Tier, Kind, Group) tuple
// from the audit set, with the count of rules that share it. Used for
// hierarchical navigation — operator picks a group on the left, sees
// the group's rules on the middle pane, and the selected rule's
// detail on the right.
type groupKey struct {
	Tier  Tier
	Kind  RuleKind
	Group string
	Count int
}

func (g groupKey) id() string { return fmt.Sprintf("%d|%s|%s", g.Tier, g.Kind, g.Group) }

type kernsecTickMsg time.Time

type kernsecRowsMsg struct {
	seq  int // the read's number: an older read never replaces a newer one
	at   time.Time
	rows []AuditRow
	note string // flash when it lands ("refreshed")
}

type kernsecApplyMsg struct {
	applied map[string]RuleOverride // what was committed
	text    string
	lvl     tui.Level
	ok      bool
	output  string // applyCore's output, shown when the apply failed
}

type kernsecModulesMsg struct {
	screen *modulesScreen // the screen that asked: a closed one's read is dropped
	audit  *ModuleAudit
	note   string
}

type kernsecModel struct {
	th   tui.Theme
	w, h int
	host string

	bootMode string
	allRows  []AuditRow // as read, sorted by tier
	rows     []AuditRow // after the filter
	groups   []groupKey
	inGroup  []AuditRow // rules of the selected group

	groupsT, rulesT *tui.Table
	focus           int

	// pending maps rule ID -> queued RuleOverride. The user stages
	// enable/disable with e/d/u and commits the batch with `a`. Held
	// only in TUI memory until apply; `x` discards.
	pending map[string]RuleOverride

	input  tui.LineInput
	filter string

	flash    string
	flashLvl tui.Level
	flashAt  time.Time

	modal        *tui.Modal
	confirmApply map[string]RuleOverride // the batch the open question asks about
	applying     bool
	loading      bool
	readSeq      int // the newest read started
	failText     string    // a refused apply's output not shown yet (the screen was too small)
	quitArmedAt  time.Time // ctrl+c during an apply: a second one within kernsecForceQuit leaves
	updated      time.Time
	toText       bool

	mods *modulesScreen // non-nil while the modules screen is up

	// The I/O, replaceable in tests.
	load        func() []AuditRow
	loadModules func() *ModuleAudit
	isRoot      func() bool
	commit      func(batch map[string]RuleOverride) kernsecApplyMsg
}

func newKernsecModel() *kernsecModel {
	m := &kernsecModel{
		th:          tui.DefaultTheme(),
		w:           120,
		h:           36,
		groupsT:     tui.NewTable(groupColumns()...),
		rulesT:      tui.NewTable(ruleColumns()...),
		pending:     map[string]RuleOverride{},
		input:       tui.LineInput{Prompt: "filter: "},
		load:        buildAuditRowsForTUI,
		loadModules: CollectModuleAudit,
		isRoot:      func() bool { return os.Geteuid() == 0 },
		commit:      commitOverrides,
	}
	return m
}

// RunTUI launches the interactive kernsec audit. switchToText is set
// when the user pressed 't' to drop to plain-text mode; the caller
// should run RunStatus afterwards.
func RunTUI() (switchToText bool, err error) {
	m := newKernsecModel()
	m.bootMode = DetectBackend(RealFS{}).Label()
	if h, herr := os.Hostname(); herr == nil {
		m.host = tui.Clean(h)
	}
	m.setRows(m.load(), time.Now())
	if _, err := tea.NewProgram(m).Run(); err != nil {
		return false, err
	}
	return m.toText, nil
}

func (m *kernsecModel) Init() tea.Cmd {
	return tea.Batch(kernsecTickCmd(), tea.RequestBackgroundColor)
}

func kernsecTickCmd() tea.Cmd {
	return tea.Tick(kernsecTick, func(t time.Time) tea.Msg { return kernsecTickMsg(t) })
}

// loadCmd starts a read unless one is in flight; force starts one anyway
// (after an apply), and the read in flight is then dropped when it lands.
func (m *kernsecModel) loadCmd(force bool, note string) tea.Cmd {
	if m.loading && !force {
		return nil
	}
	m.loading = true
	m.readSeq++
	seq, load := m.readSeq, m.load
	return func() tea.Msg { return kernsecRowsMsg{seq: seq, at: time.Now(), rows: load(), note: note} }
}

func (m *kernsecModel) showFailure() {
	m.modal = tui.NewModal("Apply failed", m.failText)
	m.modal.Footer = "↑/↓ scroll  esc close"
	m.failText = ""
}

func (m *kernsecModel) setFlash(s string, l tui.Level) {
	m.flash, m.flashLvl, m.flashAt = strings.Join(strings.Fields(tui.Clean(s)), " "), l, time.Now()
}

func (m *kernsecModel) tooSmall() bool { return m.w < kernsecMinW || m.h < kernsecMinH }

func (m *kernsecModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		if m.tooSmall() {
			// The screen cannot show a question: drop it, never answer
			// it blind.
			m.modal, m.confirmApply = nil, nil
		} else if m.failText != "" && m.modal == nil {
			m.showFailure()
		}
	case tea.BackgroundColorMsg:
		m.th = tui.ThemeFor(msg.IsDark())
	case kernsecTickMsg:
		cmds := []tea.Cmd{kernsecTickCmd()}
		if !m.applying {
			cmds = append(cmds, m.loadCmd(false, ""))
		}
		return m, tea.Batch(cmds...)
	case kernsecRowsMsg:
		if msg.seq != m.readSeq {
			return m, nil // an older read (one in flight during an apply)
		}
		m.loading = false
		m.setRows(msg.rows, msg.at)
		if msg.note != "" {
			m.setFlash(msg.note, tui.LevelDim)
		}
	case kernsecApplyMsg:
		m.applying = false
		m.setFlash(msg.text, msg.lvl)
		if !msg.ok {
			if msg.output != "" {
				// Over whatever is open (help, a detail): the refusal's
				// reason is what the operator needs now.
				m.failText = msg.text + "\n\n" + msg.output
				if !m.tooSmall() {
					m.showFailure()
				}
			}
			return m, m.loadCmd(true, "") // the conf may be written: read it back
		}
		// Drop what was committed; a change queued while it ran stays.
		for id, ov := range msg.applied {
			if cur, ok := m.pending[id]; ok && cur == ov {
				delete(m.pending, id)
			}
		}
		m.rebuild()
		return m, m.loadCmd(true, "")
	case kernsecModulesMsg:
		if m.mods != nil && m.mods == msg.screen {
			m.mods.setAudit(msg.audit)
			if msg.note != "" {
				m.setFlash(msg.note, tui.LevelDim)
			}
		}
	case tea.KeyPressMsg:
		return m, m.handleKey(msg)
	}
	return m, nil
}

// setRows takes one read of the audit rows.
func (m *kernsecModel) setRows(rows []AuditRow, at time.Time) {
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Tier < rows[j].Tier })
	m.allRows = rows
	m.updated = at
	m.applyFilter()
}

// applyFilter keeps the rows whose rule, group or id contains the filter
// (case-insensitive), then rebuilds the panes.
func (m *kernsecModel) applyFilter() {
	if m.filter == "" {
		m.rows = m.allRows
	} else {
		needle := strings.ToLower(m.filter)
		m.rows = nil
		for _, r := range m.allRows {
			if strings.Contains(strings.ToLower(r.Display), needle) ||
				strings.Contains(strings.ToLower(r.Group), needle) ||
				strings.Contains(strings.ToLower(r.ID), needle) {
				m.rows = append(m.rows, r)
			}
		}
	}
	m.rebuild()
}

// rebuild refills both tables from m.rows; the cursors stay on the same
// group and rule (by id) when they are still there.
func (m *kernsecModel) rebuild() {
	m.groups = buildGroupList(m.rows)
	m.groupsT.SetRows(buildGroupRows(m.rows, m.groups, m.pending))
	m.rebuildRules()
}

func (m *kernsecModel) rebuildRules() {
	m.inGroup = m.inGroup[:0]
	if g, ok := m.selectedGroup(); ok {
		for _, r := range m.rows {
			if r.Tier == g.Tier && r.Kind == g.Kind && r.Group == g.Group {
				m.inGroup = append(m.inGroup, r)
			}
		}
	}
	m.rulesT.SetRows(buildRuleRows(m.inGroup, m.pending))
}

func (m *kernsecModel) selectedGroup() (groupKey, bool) {
	i := m.groupsT.Cursor()
	if i < 0 || i >= len(m.groups) || m.groupsT.Len() == 0 {
		return groupKey{}, false
	}
	return m.groups[i], true
}

func (m *kernsecModel) selectedRule() (AuditRow, bool) {
	i := m.rulesT.Cursor()
	if i < 0 || i >= len(m.inGroup) || m.rulesT.Len() == 0 {
		return AuditRow{}, false
	}
	return m.inGroup[i], true
}

// queue stages ov for the selected rule.
func (m *kernsecModel) queue(ov RuleOverride) {
	r, ok := m.selectedRule()
	if !ok {
		return
	}
	m.pending[r.ID] = ov
	m.rebuild()
}

// undo is u: it drops the selected rule's queued change; with none queued,
// a rule kernsec.conf overrides (force or skip) gets PEND-DEF queued, the
// override's removal (it follows the tier default again).
func (m *kernsecModel) undo() {
	r, ok := m.selectedRule()
	if !ok {
		return
	}
	switch {
	case hasPending(m.pending, r.ID):
		delete(m.pending, r.ID)
	case confOverridden(r):
		m.pending[r.ID] = OverrideDefault
	case m.loading:
		m.setFlash("re-reading kernsec.conf: press u again in a moment", tui.LevelDim)
		return
	default:
		m.setFlash("nothing to undo: no queued change and no override in kernsec.conf", tui.LevelDim)
		return
	}
	m.rebuild()
}

func hasPending(p map[string]RuleOverride, id string) bool { _, ok := p[id]; return ok }

// confOverridden reports whether kernsec.conf carries a per-rule override
// (state = force / skip) for r, from the resolver's decision.
func confOverridden(r AuditRow) bool {
	return r.Decision == SkipByConf || (r.Decision == Apply && r.Reason == reasonForcedByConf)
}

// askApply opens the question for the queued batch.
func (m *kernsecModel) askApply() {
	switch {
	case m.applying:
		m.setFlash("an apply is already running", tui.LevelDim)
		return
	case len(m.pending) == 0:
		m.setFlash("no pending changes", tui.LevelDim)
		return
	case !m.isRoot():
		m.setFlash("apply: must run as root", tui.LevelCrit)
		return
	}
	batch := make(map[string]RuleOverride, len(m.pending))
	for id, ov := range m.pending {
		batch[id] = ov
	}
	m.confirmApply = batch
	m.modal = tui.NewModal(fmt.Sprintf("Apply %d change(s)?", len(batch)), applyQuestion(batch, m.allRows))
	m.modal.Footer = "y apply  ↑/↓ pgup/pgdn scroll  any other key: cancel"
}

// applyQuestion lists the batch: each rule, its state now and what the
// apply does to it.
func applyQuestion(batch map[string]RuleOverride, rows []AuditRow) string {
	byID := make(map[string]AuditRow, len(rows))
	for _, r := range rows {
		byID[r.ID] = r
	}
	ids := make([]string, 0, len(batch))
	for id := range batch {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	for _, id := range ids {
		what := "follow the tier default"
		switch batch[id] {
		case OverrideForce:
			what = "enable (force)"
		case OverrideSkip:
			what = "disable (skip)"
		}
		name, state := id, "?"
		if r, ok := byID[id]; ok {
			name, state = r.Display, string(r.State)
		}
		fmt.Fprintf(&b, "%-8s %s\n         %s  →  %s\n", state, name, id, what)
	}
	fmt.Fprintf(&b, "\nWrites %s, then runs the same apply as\n`cfm kernsec apply --yes` (sysctl file, modprobe blacklist,\nbootloader cmdline, runtime sysctls, module unload pass).\n", ConfPath)
	b.WriteString("\ny = apply   ↑/↓ j/k pgup/pgdn space scroll\nany other key cancels")
	return b.String()
}

// commitOverrides merges the batch into the on-disk conf, then runs the
// full applier (sysctl file + modprobe file + bootloader cmdline +
// runtime sysctl -w). applyCore's output is captured into a buffer so it
// never reaches the screen; the operator gets a flash with rc + count.
func commitOverrides(batch map[string]RuleOverride) kernsecApplyMsg {
	fail := func(s string) kernsecApplyMsg { return kernsecApplyMsg{text: s, lvl: tui.LevelCrit} }
	// The same lock `cfm kernsec apply` / `disable` take: never two
	// writers of kernsec.conf and the bootloader at once.
	release, err := acquireKernsecLock()
	if err != nil {
		return fail("apply: " + err.Error())
	}
	defer release()
	conf, lerr := LoadConf(true)
	if lerr != nil {
		return fail("apply: load conf: " + lerr.Error())
	}
	if conf.Overrides == nil {
		conf.Overrides = map[string]RuleOverride{}
	}
	for id, ov := range batch {
		if ov == OverrideDefault {
			delete(conf.Overrides, id)
		} else {
			conf.Overrides[id] = ov
		}
	}
	if werr := WriteConf(conf); werr != nil {
		return fail("apply: write conf: " + werr.Error())
	}
	var buf bytes.Buffer
	rc := applyCore(&buf, conf, ApplyOptions{AssumeYes: true}, "APPLY")
	if rc != 0 {
		// The conf is written but the apply did not finish: the batch
		// stays queued, and the output (the refusal's reason) is shown.
		f := fail(fmt.Sprintf("apply failed (rc=%d) — conf saved; see the output, then `cfm kernsec apply` from the shell", rc))
		f.output = tui.Clean(strings.TrimSpace(buf.String()))
		return f
	}
	msg := fmt.Sprintf("applied %d change(s)", len(batch))
	if summary := unloadSummaryLine(buf.String()); summary != "" {
		msg += " — " + summary
	}
	return kernsecApplyMsg{applied: batch, text: msg, lvl: tui.LevelOK, ok: true}
}

func (m *kernsecModel) handleKey(k tea.KeyPressMsg) tea.Cmd {
	key := k.String()
	if key == "ctrl+c" {
		if !m.applying || time.Since(m.quitArmedAt) < kernsecForceQuit {
			return tea.Quit
		}
		m.quitArmedAt = time.Now()
		m.setFlash("an apply is running: ctrl+c again within 3 s leaves anyway (the apply stops partway)", tui.LevelCrit)
		return nil
	}
	if m.tooSmall() {
		// Nothing is on screen: no key may act blind.
		if key == "q" && !m.applying {
			return tea.Quit
		}
		return nil
	}

	// While an apply runs, nothing may end the process under it.
	if m.applying && !m.input.Active && m.modal == nil && (key == "q" || key == "t") {
		m.setFlash("an apply is running: wait for it to finish", tui.LevelWarn)
		return nil
	}

	// The apply question: y applies, the scroll keys scroll, any other
	// key cancels.
	if batch := m.confirmApply; batch != nil {
		switch key {
		case "up", "k":
			m.modal.Scroll(-1)
			return nil
		case "down", "j":
			m.modal.Scroll(1)
			return nil
		case "pgup":
			m.modal.PageUp()
			return nil
		case "pgdown", "space":
			m.modal.PageDown()
			return nil
		}
		m.confirmApply, m.modal = nil, nil
		if key != "y" {
			m.setFlash("apply cancelled", tui.LevelDim)
			return nil
		}
		m.applying = true
		m.setFlash(fmt.Sprintf("applying %d change(s)…", len(batch)), tui.LevelWarn)
		commit := m.commit
		return func() tea.Msg { return commit(batch) }
	}

	if m.modal != nil {
		switch key {
		case "esc", "q", "enter", "?":
			m.modal = nil
		case "up", "k":
			m.modal.Scroll(-1)
		case "down", "j":
			m.modal.Scroll(1)
		case "pgup":
			m.modal.PageUp()
		case "pgdown", "space":
			m.modal.PageDown()
		}
		return nil
	}

	if m.mods != nil {
		return m.modulesKey(key)
	}

	if m.input.Active {
		switch m.input.HandleKey(k) {
		case tui.InputAccepted:
			m.filter = strings.TrimSpace(m.input.Value)
			m.applyFilter()
		case tui.InputCanceled:
			m.input.Value = m.filter
		}
		return nil
	}

	t := m.rulesT
	onGroups := m.focus == focusGroups
	if onGroups {
		t = m.groupsT
	}
	move := func(f func()) {
		f()
		if onGroups {
			m.rebuildRules()
		}
	}
	switch key {
	case "q":
		return tea.Quit
	case "tab", "right", "l":
		m.focus = focusRules
	case "shift+tab", "left", "h":
		m.focus = focusGroups
	case "enter":
		if onGroups {
			if len(m.inGroup) > 0 {
				m.focus = focusRules
			}
		} else if r, ok := m.selectedRule(); ok {
			m.modal = tui.NewModal(r.Display, plainDetail(m.th, r))
			m.modal.Footer = "↑/↓ scroll  esc close"
		}
	case "up", "k":
		move(func() { t.Move(-1) })
	case "down", "j":
		move(func() { t.Move(1) })
	case "home", "g":
		move(t.Home)
	case "end", "G":
		move(t.End)
	case "pgup":
		move(t.PageUp)
	case "pgdown":
		move(t.PageDown)
	case "r":
		if m.applying {
			m.setFlash("an apply is running: it reads again when it ends", tui.LevelDim)
			return nil
		}
		return m.loadCmd(false, "refreshed")
	case "t":
		m.toText = true
		return tea.Quit
	case "e":
		m.queue(OverrideForce)
	case "d":
		m.queue(OverrideSkip)
	case "u":
		m.undo()
	case "a":
		m.askApply()
	case "x":
		if n := len(m.pending); n > 0 {
			m.pending = map[string]RuleOverride{}
			m.rebuild()
			m.setFlash(fmt.Sprintf("discarded %d pending change(s)", n), tui.LevelDim)
		}
	case "/":
		m.input.Value = m.filter
		m.input.Start()
	case "c", "esc":
		if m.filter != "" {
			m.filter, m.input.Value = "", ""
			m.applyFilter()
		}
	case "?":
		m.modal = tui.NewModal("cfm kernsec — keys and states", tui.HelpText(kernsecHelpSections())+"\n\n"+legendText())
		m.modal.Footer = "↑/↓ scroll  esc close"
	case "m":
		m.mods = newModulesScreen()
		return m.modulesLoadCmd("")
	}
	return nil
}

// stateExplanation returns a short plain-English line explaining what a
// given (state, kind) combination means in operator-actionable terms.
// Surfaces in the detail panel directly under the State badge so the
// operator doesn't have to memorise the state vocabulary or infer
// meaning from Live state. Returns "" when the State is self-evident
// for the kind (no extra text adds value).
func stateExplanation(state RuleState, kind RuleKind) string {
	switch state {
	case StateOK:
		switch kind {
		case KindSysctl:
			return "live value matches the recommendation"
		case KindBoot:
			return "configured for next boot and active in current cmdline"
		case KindModule:
			return "blacklisted in modprobe.d and not loaded"
		case KindMount:
			return "mount options match the recommendation"
		}
	case StateWARN:
		return "configured for next boot but not yet active — reboot to activate"
	case StateDIFF:
		if kind == KindSysctl {
			return "live value differs from the recommendation"
		}
		return "current state differs from the recommendation"
	case StateMISSING:
		switch kind {
		case KindSysctl:
			return "expected entry absent from the managed sysctl file — run `cfm kernsec apply`"
		case KindBoot:
			return "not present in current cmdline or next-boot config — run `cfm kernsec apply`"
		case KindModule:
			return "module exists on this kernel but no blacklist entry is configured — run `cfm kernsec apply`"
		case KindMount:
			return "recommended mount option(s) not applied — edit /etc/fstab and remount to persist"
		}
	case StateDRIFT:
		return "active in /proc/cmdline now, but next-boot config doesn't have it — will be lost on reboot. Run `cfm kernsec apply` to align all kernel entries"
	case StateLOADED:
		return "blacklist applied but module is still loaded — reboot or `rmmod` for the blacklist to take effect"
	case StatePEND:
		return "persisted (e.g. in /etc/fstab) — live remount pending reboot or `mount -o remount`"
	case StateSKIP:
		switch kind {
		case KindSysctl:
			return "key is not exposed by this kernel — nothing to enforce"
		case KindModule:
			return "module is not present on this kernel — nothing to enforce"
		case KindMount:
			return "not a separately-mounted filesystem (or bind/symlink) — recommendation not applicable"
		case KindBoot:
			return "blocked by host profile — would break host workloads"
		}
	case StateOFF:
		return "disabled — operator opted out, or rule tier is above the configured tier"
	case StateEXT:
		return "managed by another cfm component — kernsec audits but does not enforce"
	}
	return ""
}

// legendText is the state legend of the help page (`?`). Co-located with
// stateExplanation so updates stay in sync.
func legendText() string {
	return strings.Join([]string{
		"State legend",
		"  OK        compliant — live state matches the recommendation",
		"  WARN      configured for next boot, not yet active — reboot to activate",
		"  DIFF      sysctl present with the wrong value",
		"  MISSING   expected configuration absent — run `cfm kernsec apply`",
		"  DRIFT     active in cmdline now but missing from next-boot config — will be lost on reboot",
		"  LOADED    module blacklisted but still loaded — reboot or `rmmod`",
		"  PEND      persisted (e.g. fstab) — live remount pending",
		"  SKIP      not applicable on this host (kernel doesn't expose it, or host profile blocks it)",
		"  OFF       operator-disabled, or rule tier above the configured tier",
		"  EXT       managed by another cfm component — kernsec audits but does not enforce",
		"",
		"Queued changes (commit with `a`)",
		"  PEND-ON   enable queued — will be forced on the next apply",
		"  PEND-OFF  disable queued — will be skipped on the next apply",
		"  PEND-DEF  override removed — will follow the tier default",
	}, "\n")
}

// buildAuditRowsForTUI is the wrapper TUI / status callers use when they
// haven't already loaded conf + profile. Best-effort: a missing or
// unreadable conf falls back to tier=1 in memory (matching first-run UX
// and what `cfm kernsec status` prints on hosts that haven't run init).
func buildAuditRowsForTUI() []AuditRow {
	conf, err := LoadConf(false)
	if err != nil {
		conf = &Conf{Tier: Tier1, Overrides: map[string]RuleOverride{}}
	}
	profile := DetectHostProfile()
	return BuildAuditRows(conf, profile)
}

func presence(b bool) string {
	if b {
		return "present"
	}
	return "missing"
}

// stateCell is the STATE column value, swapped for a PEND-* badge when
// the rule has a queued override the operator hasn't committed yet.
func stateCell(r AuditRow, pending map[string]RuleOverride) string {
	if ov, ok := pending[r.ID]; ok {
		switch ov {
		case OverrideForce:
			return "PEND-ON"
		case OverrideSkip:
			return "PEND-OFF"
		default:
			return "PEND-DEF"
		}
	}
	return string(r.State)
}

// bootDivergenceMsg surfaces bootloader-read failures in the TUI
// header. BuildAuditRows attaches the bootloader error to every
// boot-arg row's Error field; all such rows share the same message,
// so we just pick the first non-empty one and short-summarise it.
func bootDivergenceMsg(rows []AuditRow) string {
	for _, r := range rows {
		if r.Kind != KindBoot || r.Error == "" {
			continue
		}
		if strings.Contains(r.Error, "diverge") {
			return "divergence — will auto-reconcile on apply"
		}
		return "next-boot unreadable"
	}
	return ""
}

// buildGroupList returns the distinct (Tier, Kind, Group) tuples in
// the same stable order as `rows`, with a count of rules per tuple.
// Sorted upstream by Tier (setRows), so groups inherit that order:
// all T1 groups before T2.
func buildGroupList(rows []AuditRow) []groupKey {
	seen := map[string]int{}
	var groups []groupKey
	for _, r := range rows {
		g := groupKey{Tier: r.Tier, Kind: r.Kind, Group: r.Group, Count: 1}
		key := g.id()
		if idx, ok := seen[key]; ok {
			groups[idx].Count++
			continue
		}
		seen[key] = len(groups)
		groups = append(groups, g)
	}
	return groups
}

// tone is the colour a state, rule or group is drawn in.
type tone int

const (
	toneNeutral tone = iota // SKIP / OFF / EXT: nothing to act on
	toneOK
	toneWarn
	toneCrit
	tonePending // a queued, uncommitted change
)

// stateTone maps a RuleState to its tone.
func stateTone(s RuleState) tone {
	switch s {
	case StateOK:
		return toneOK
	case StateDIFF, StateWARN, StateMISSING, StatePEND, StateLOADED:
		return toneWarn
	case StateDRIFT:
		return toneCrit
	}
	return toneNeutral
}

// rowTone is the rule row's tone: pending wins, so queued changes pop
// against the state palette.
func rowTone(r AuditRow, pending map[string]RuleOverride) tone {
	if _, ok := pending[r.ID]; ok {
		return tonePending
	}
	return stateTone(r.State)
}

// groupWorstTone returns the worst state tone across all rules in a
// group, so the LEFT pane's row flags any group that contains a
// drifted/diff/missing rule. Pending overrides anywhere in the group
// promote the row to the pending tone, matching the rule-pane convention.
//
// SKIP / OFF / EXT-with-mismatched-live contribute *nothing* to the
// rollup — they are neutral. A group with one rule OK and a sibling
// rule SKIP (e.g. tier2.namespace-001 universal + tier2.namespace-002
// Debian-only with the kernel.unprivileged_userns_clone key absent on
// RHEL family) therefore renders OK: the surface is covered by the
// kernel-applicable rule and the operator doesn't need to mentally
// reconcile "why is half this group neutral". EXT rules contribute OK
// only when their live value matches what kernsec would write — the
// other component is enforcing the same target, so the surface is
// effectively protected.
//
// Groups whose rules are entirely neutral (all SKIP / OFF / EXT-
// mismatched) stay neutral: nothing is enforced for the operator to
// anchor "OK" on.
func groupWorstTone(rows []AuditRow, g groupKey, pending map[string]RuleOverride) tone {
	rank := map[tone]int{toneCrit: 4, toneWarn: 3, toneOK: 1}
	worst := toneOK
	hasNonNeutral := false
	hasPending := false
	for _, r := range rows {
		if r.Tier != g.Tier || r.Kind != g.Kind || r.Group != g.Group {
			continue
		}
		if _, p := pending[r.ID]; p {
			hasPending = true
		}
		c, neutral := groupContribTone(r)
		if neutral {
			continue
		}
		hasNonNeutral = true
		if rank[c] > rank[worst] {
			worst = c
		}
	}
	if hasPending {
		return tonePending
	}
	if !hasNonNeutral {
		return toneNeutral
	}
	return worst
}

// groupContribTone maps an audit row to the tone it contributes to its
// group's left-pane rollup. The second return is true when the row is
// neutral (SKIP / OFF / EXT-with-mismatch) and shouldn't pull the group
// toward neutral when other rules are OK.
func groupContribTone(r AuditRow) (tone, bool) {
	switch r.State {
	case StateOK:
		return toneOK, false
	case StateEXT:
		// Another cfm component owns the key. Count as OK when its
		// live value matches what kernsec would write — the surface is
		// protected regardless of who applied it. A mismatch is
		// neutral: the rule's detail still surfaces the divergence,
		// but the group glance shouldn't go green on a wrong value.
		if r.LiveValue != "" && r.LiveValue == r.ExpectedValue {
			return toneOK, false
		}
		return toneNeutral, true
	case StateSKIP, StateOFF:
		return toneNeutral, true
	case StateDIFF, StateWARN, StateMISSING, StatePEND, StateLOADED:
		return toneWarn, false
	case StateDRIFT:
		return toneCrit, false
	}
	return toneNeutral, true
}
