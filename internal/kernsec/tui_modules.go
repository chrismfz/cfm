package kernsec

import (
	"fmt"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"cfm/internal/tui"
)

// modulesScreen is the "loaded modules signature audit" screen `m` opens
// over the rules screen: the same Buckets | Modules | Detail layout, fed
// by CollectModuleAudit. m / esc return to the rules, q quits.
type modulesScreen struct {
	audit    *ModuleAudit // nil until the first read comes back
	buckets  []ModuleSigBucket
	entries  []ModuleAuditEntry // in the selected bucket
	bucketsT *tui.Table
	modsT    *tui.Table
	focus    int
	loading  bool
}

// moduleBucketOrder matches the rendered text report: the risk-relevant
// buckets (unsigned, signed-untrusted, unknown) before trusted, since
// "trusted" is the no-action bucket.
var moduleBucketOrder = []ModuleSigBucket{
	ModuleSigUnsigned,
	ModuleSigSignedUntrusted,
	ModuleSigUnknown,
	ModuleSigTrusted,
}

func newModulesScreen() *modulesScreen {
	return &modulesScreen{
		bucketsT: tui.NewTable(
			tui.Column{Title: "BUCKET", Flex: true, MinWidth: 8},
			tui.Column{Title: "N", Width: 5, Align: tui.AlignRight},
		),
		modsT: tui.NewTable(tui.Column{Title: "MODULE", Flex: true, MinWidth: 8}),
	}
}

func bucketTone(b ModuleSigBucket) tone {
	switch b {
	case ModuleSigTrusted:
		return toneOK
	case ModuleSigSignedUntrusted:
		return toneWarn
	case ModuleSigUnsigned:
		return toneCrit
	}
	return tonePending // unknown: the old screen's magenta
}

func (s *modulesScreen) setAudit(a *ModuleAudit) {
	s.loading = false
	if a == nil {
		a = &ModuleAudit{Counts: map[ModuleSigBucket]int{}}
	}
	s.audit = a
	s.buckets = nil
	for _, b := range moduleBucketOrder {
		if a.Counts[b] > 0 {
			s.buckets = append(s.buckets, b)
		}
	}
	rows := make([]tui.Row, 0, len(s.buckets)+1)
	for _, b := range s.buckets {
		rows = append(rows, tui.Row{
			ID:    b.String(),
			Cells: []string{b.String(), strconv.Itoa(a.Counts[b])},
			Draw:  []tui.CellFunc{toneCell(bucketTone(b)), mutedCell},
		})
	}
	if len(s.buckets) == 0 {
		// Empty audit (no modinfo, empty /proc/modules): one pseudo
		// row so the panes still say something.
		rows = append(rows, tui.Row{ID: "", Cells: []string{"(none loaded)", "0"}, Level: tui.LevelDim})
	}
	s.bucketsT.SetRows(rows)
	s.rebuildMods()
}

func (s *modulesScreen) bucket() (ModuleSigBucket, bool) {
	i := s.bucketsT.Cursor()
	if s.audit == nil || i < 0 || i >= len(s.buckets) {
		return ModuleSigUnknown, false
	}
	return s.buckets[i], true
}

func (s *modulesScreen) rebuildMods() {
	s.entries = s.entries[:0]
	bk, ok := s.bucket()
	if ok {
		for _, e := range s.audit.Entries {
			if e.Bucket == bk {
				s.entries = append(s.entries, e)
			}
		}
	}
	rows := make([]tui.Row, 0, len(s.entries))
	for _, e := range s.entries {
		rows = append(rows, tui.Row{ID: e.Name, Cells: []string{e.Name}, Draw: []tui.CellFunc{toneCell(bucketTone(bk))}})
	}
	s.modsT.SetRows(rows)
}

func (s *modulesScreen) selected() (ModuleAuditEntry, bool) {
	i := s.modsT.Cursor()
	if i < 0 || i >= len(s.entries) || s.modsT.Len() == 0 {
		return ModuleAuditEntry{}, false
	}
	return s.entries[i], true
}

func (m *kernsecModel) modulesLoadCmd(note string) tea.Cmd {
	s := m.mods
	if s == nil || s.loading {
		return nil
	}
	s.loading = true
	load := m.loadModules
	return func() tea.Msg { return kernsecModulesMsg{screen: s, audit: load(), note: note} }
}

func (m *kernsecModel) modulesKey(key string) tea.Cmd {
	s := m.mods
	t := s.modsT
	onBuckets := s.focus == focusGroups
	if onBuckets {
		t = s.bucketsT
	}
	move := func(f func()) {
		f()
		if onBuckets {
			s.rebuildMods()
		}
	}
	switch key {
	case "q":
		return tea.Quit
	case "m", "esc":
		m.mods = nil
	case "tab", "right", "l":
		s.focus = focusRules
	case "shift+tab", "left", "h":
		s.focus = focusGroups
	case "enter":
		if onBuckets {
			if len(s.entries) > 0 {
				s.focus = focusRules
			}
		} else if e, ok := s.selected(); ok {
			m.modal = tui.NewModal("module "+e.Name, ansi.Strip(moduleDetailText(m.th, e, s.audit)))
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
		return m.modulesLoadCmd("refreshed")
	case "?":
		m.modal = tui.NewModal("cfm kernsec modules — keys", tui.HelpText(modulesHelpSections()))
		m.modal.Footer = "esc close"
	}
	return nil
}

func moduleDetailText(th tui.Theme, e ModuleAuditEntry, a *ModuleAudit) string {
	lbl := th.Key.Render
	cl := tui.Clean
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n\n", lbl("Module:"), ksBold.Render(cl(e.Name)))
	fmt.Fprintf(&b, "%s  %s\n", lbl("Bucket:"), tonePill(th, e.Bucket.String(), bucketTone(e.Bucket)))
	fmt.Fprintf(&b, "%s    %s\n", lbl("Path:"), cl(nonEmpty(e.Path, "(unknown)")))
	if e.Size > 0 {
		fmt.Fprintf(&b, "%s    %d bytes\n", lbl("Size:"), e.Size)
	}
	fmt.Fprintf(&b, "%s  %s\n", lbl("Signed:"), yesNo(e.Signed))
	if e.Signer != "" {
		fmt.Fprintf(&b, "%s  %s\n", lbl("Signer:"), cl(e.Signer))
	}
	if e.SigHashAlgo != "" {
		fmt.Fprintf(&b, "%s    %s\n", lbl("Hash:"), cl(e.SigHashAlgo))
	}
	if e.SigKeyID != "" {
		fmt.Fprintf(&b, "%s  %s\n", lbl("Key ID:"), cl(e.SigKeyID))
	}
	if e.TrustReason != "" {
		fmt.Fprintf(&b, "\n%s\n  %s\n", lbl("Verdict:"), cl(e.TrustReason))
	}
	if e.ReadErr != "" {
		fmt.Fprintf(&b, "\n%s\n  %s\n", toneStyle(th, toneWarn).Render("Read error:"), cl(e.ReadErr))
	}
	if a != nil && a.TaintBitUnsigned {
		fmt.Fprintf(&b, "\n%s kernel taint bit 13 is set —\nan unsigned module loaded into this kernel since boot,\npotentially one no longer in /proc/modules.\n",
			toneStyle(th, toneWarn).Bold(true).Render("Note:"))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *kernsecModel) renderModules() string {
	th, w, h, s := m.th, m.w, m.h, m.mods
	bodyH := h - 3 // header, status line, help bar
	gw := w * 30 / 100
	rw := w * 34 / 100
	dw := w - gw - rw

	dim := th.LevelStyle(tui.LevelDim).Render
	var bBody, mBody, dBody string
	switch {
	case s.audit == nil:
		bBody, mBody, dBody = dim("reading modules…"), "", ""
	default:
		bBody = s.bucketsT.View(th, gw-2, bodyH-2, true)
		mBody = dim("(no module loaded)")
		if len(s.entries) > 0 {
			mBody = s.modsT.View(th, rw-2, bodyH-2, true)
		}
		dBody = dim("(no module selected)")
		if e, ok := s.selected(); ok {
			dBody = wrapped(th, moduleDetailText(th, e, s.audit), dw-2, bodyH-2, "… enter shows the rest")
		}
	}
	mf := tui.Frame{Title: "Modules"}
	if bk, ok := s.bucket(); ok {
		mf.Title = "Modules — " + bk.String()
		mf.Badge = fmt.Sprintf("(%d)", s.audit.Counts[bk])
	}
	panes := lipgloss.JoinHorizontal(lipgloss.Top,
		tui.FramedPanel(th, tui.Frame{Title: "Buckets"}, bBody, gw, bodyH, s.focus == focusGroups),
		tui.FramedPanel(th, mf, mBody, rw, bodyH, s.focus == focusRules),
		tui.FramedPanel(th, tui.Frame{Title: "Detail"}, dBody, dw, bodyH, false),
	)
	parts := []string{
		spreadLine(m.modulesHeader(), strings.Join(m.flashParts(), "  "), w),
		tui.Fit(m.modulesStatus(), w),
		panes,
		tui.HelpBar(th, w, []tui.Binding{{Keys: "m/esc", Desc: "back"}, {Keys: "q", Desc: "quit"},
			{Keys: "←/→/tab", Desc: "pane"}, {Keys: "↑/↓", Desc: "nav"}, {Keys: "r", Desc: "refresh"},
			{Keys: "enter", Desc: "detail"}, {Keys: "?", Desc: "help"}}),
	}
	return tui.Block(strings.Join(parts, "\n"), w, h)
}

func (m *kernsecModel) modulesHeader() string {
	th := m.th
	mu := tui.Fg(th.Muted).Render
	s := th.Pill("◆ kernsec") + "  " + ksBold.Render("modules audit")
	a := m.mods.audit
	if a == nil {
		return s
	}
	n := func(b ModuleSigBucket) string {
		return toneStyle(th, bucketTone(b)).Render(strconv.Itoa(a.Counts[b]))
	}
	s += "  " + mu("loaded ") + ksBold.Render(strconv.Itoa(len(a.Entries))) +
		"  " + mu("trusted ") + n(ModuleSigTrusted) +
		"  " + mu("signed-untrusted ") + n(ModuleSigSignedUntrusted) +
		"  " + mu("unsigned ") + n(ModuleSigUnsigned) +
		"  " + mu("unknown ") + n(ModuleSigUnknown)
	return s
}

// modulesStatus is the line under the header: the taint bit and a missing
// modinfo, or that neither is the case.
func (m *kernsecModel) modulesStatus() string {
	th := m.th
	a := m.mods.audit
	switch {
	case a == nil:
		return th.LevelStyle(tui.LevelDim).Render("reading modules (modinfo on every loaded module)…")
	case !a.TaintBitUnsigned && !a.ModinfoMissing:
		return tui.Fg(th.OK).Render("●") + tui.Fg(th.Muted).Render(" taint bit 13 clear · modinfo present")
	}
	var parts []string
	if a.TaintBitUnsigned {
		parts = append(parts, th.Badge("TAINT 13: unsigned module loaded since boot", tui.LevelCrit))
	}
	if a.ModinfoMissing {
		parts = append(parts, th.Badge("modinfo missing — verdicts unavailable", tui.LevelWarn))
	}
	return strings.Join(parts, "  ")
}

func modulesHelpSections() []tui.HelpSection {
	return []tui.HelpSection{
		{Title: "Read-only signature audit of the loaded modules", Bindings: []tui.Binding{
			{Keys: "←/→ tab h/l", Desc: "pane: buckets / modules"},
			{Keys: "↑/↓ j/k", Desc: "move (pgup/pgdn, home/end or g/G)"},
			{Keys: "enter", Desc: "buckets: go to the modules; modules: the module's detail, whole"},
			{Keys: "r", Desc: "refresh: re-runs modinfo across loaded modules"},
			{Keys: "m / esc", Desc: "back to the rules"},
			{Keys: "q", Desc: "quit"},
		}},
	}
}

func nonEmpty(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}
