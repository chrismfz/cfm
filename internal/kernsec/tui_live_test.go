package kernsec

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"cfm/internal/tui"
)

func ksFixtureRows() []AuditRow {
	return []AuditRow{
		{ID: "KSEC-SCT-net-001", Tier: Tier1, Kind: KindSysctl, Group: "net.ipv4", Display: "net.ipv4.conf.all.rp_filter=1",
			State: StateOK, Description: "Reverse-path filtering.", Affects: "Asymmetric routing.", LiveValue: "1", ExpectedValue: "1"},
		{ID: "KSEC-SCT-net-002", Tier: Tier1, Kind: KindSysctl, Group: "net.ipv4", Display: "net.ipv4.tcp_syncookies=1",
			State: StateDIFF, Description: "SYN cookies.", Affects: "Nothing.", LiveValue: "0", ExpectedValue: "1"},
		{ID: "KSEC-SCT-kernel-001", Tier: Tier1, Kind: KindSysctl, Group: "kernel", Display: "kernel.kptr_restrict=2",
			State: StateEXT, Reason: "managed by cfm-lsm", Description: "Hide kernel pointers.", Affects: "perf.",
			LiveValue: "2\x1b]0;pwn\x07", ExpectedValue: "2"},
		{ID: "KSEC-BOOT-001", Tier: Tier1, Kind: KindBoot, Group: "boot.mitigations", Display: "slab_nomerge",
			State: StateDRIFT, Description: "No slab merging.", Affects: "Memory.", InCurrent: true,
			Error: "BLS entries diverge across kernels", Advisories: []string{"developer tooling will need sudo"}},
		{ID: "KSEC-MOD-001", Tier: Tier2, Kind: KindModule, Group: "tier2.fs", Display: "cramfs",
			State: StateLOADED, Description: "Blacklist cramfs.", Affects: "cramfs images.", BlacklistedInFile: true, Loaded: true, PresentOnKernel: true},
		{ID: "KSEC-MNT-x", Tier: Tier1, Kind: KindMount, Group: "mounts", Display: "/tmp nosuid,nodev,noexec",
			State: StatePEND, Description: "Harden /tmp.", Affects: "Installers in /tmp.", MountPoint: "/var/tmp",
			RecommendedOptions: "nosuid,nodev,noexec", CurrentOptions: "rw,relatime", BindPrimaryPath: "/tmp"},
		{ID: "KSEC-SCT-ns-001", Tier: Tier2, Kind: KindSysctl, Group: "tier2.namespace", Display: "user.max_user_namespaces=0",
			State: StateOFF, Reason: "rule tier 2 > conf tier 1", Description: "No user namespaces.", Affects: "Containers."},
	}
}

func ksFixtureModules() *ModuleAudit {
	return &ModuleAudit{
		Entries: []ModuleAuditEntry{
			{Name: "ext4", Path: "/lib/modules/x/ext4.ko.xz", Size: 1234, Signed: true, Signer: "AlmaLinux kernel signing key", SigHashAlgo: "sha256", SigKeyID: "AB:CD", Bucket: ModuleSigTrusted, TrustReason: "signer matches recognised kernel/distro signing key (almalinux)"},
			{Name: "kcare", Path: "/lib/modules/x/kcare.ko", Signed: true, Signer: "KernelCare", Bucket: ModuleSigSignedUntrusted, TrustReason: "signed by KernelCare — not in kernsec's recognised trusted-signer list"},
			{Name: "evil", Bucket: ModuleSigUnsigned, TrustReason: "no signature trailer"},
			{Name: "ghost", Bucket: ModuleSigUnknown, ReadErr: "modinfo: not found"},
		},
		Counts:           map[ModuleSigBucket]int{ModuleSigTrusted: 1, ModuleSigSignedUntrusted: 1, ModuleSigUnsigned: 1, ModuleSigUnknown: 1},
		TaintBitUnsigned: true,
		ModinfoMissing:   true,
	}
}

type ksCalls struct{ commits []map[string]RuleOverride }

func newTestKernsec(t *testing.T, w, h int) (*kernsecModel, *ksCalls) {
	t.Helper()
	calls := &ksCalls{}
	m := newKernsecModel()
	m.bootMode = "BLS (grubby)"
	m.load = ksFixtureRows
	m.loadModules = ksFixtureModules
	m.isRoot = func() bool { return true }
	m.commit = func(batch map[string]RuleOverride) kernsecApplyMsg {
		calls.commits = append(calls.commits, batch)
		return kernsecApplyMsg{applied: batch, text: "applied 1 change(s) — 1 unloaded", lvl: tui.LevelOK, ok: true}
	}
	m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	m.setRows(ksFixtureRows(), time.Date(2026, 12, 12, 14, 5, 9, 0, time.UTC))
	return m, calls
}

// ksRun feeds keys and runs the commands they return (one level), so a
// read or an apply comes back like in the program.
func ksRun(m *kernsecModel, keys ...string) (quit bool) {
	for _, k := range keys {
		var msg tea.KeyPressMsg
		switch k {
		case "enter":
			msg = tea.KeyPressMsg{Code: tea.KeyEnter}
		case "esc":
			msg = tea.KeyPressMsg{Code: tea.KeyEscape}
		case "down":
			msg = tea.KeyPressMsg{Code: tea.KeyDown}
		case "up":
			msg = tea.KeyPressMsg{Code: tea.KeyUp}
		case "tab":
			msg = tea.KeyPressMsg{Code: tea.KeyTab}
		case "left":
			msg = tea.KeyPressMsg{Code: tea.KeyLeft}
		case "backspace":
			msg = tea.KeyPressMsg{Code: tea.KeyBackspace}
		default:
			msg = tea.KeyPressMsg{Code: rune(k[0]), Text: k}
		}
		_, cmd := m.Update(msg)
		if cmd != nil {
			if out := cmd(); out != nil {
				if _, isQuit := out.(tea.QuitMsg); isQuit {
					quit = true
					continue
				}
				m.Update(out)
			}
		}
	}
	return quit
}

func TestKernsecLive_FillsTheScreen(t *testing.T) {
	for _, sz := range [][2]int{{80, 24}, {120, 36}, {200, 60}, {70, 16}, {50, 10}} {
		m, _ := newTestKernsec(t, sz[0], sz[1])
		for _, screen := range []string{"rules", "modules"} {
			if screen == "modules" {
				ksRun(m, "m")
			}
			lines := strings.Split(m.render(), "\n")
			if len(lines) != sz[1] {
				t.Errorf("%s %dx%d: %d lines", screen, sz[0], sz[1], len(lines))
			}
			for i, l := range lines {
				if w := ansi.StringWidth(l); w != sz[0] {
					t.Errorf("%s %dx%d: line %d is %d wide", screen, sz[0], sz[1], i, w)
					break
				}
			}
		}
	}
}

// Everything the termui screen showed is still on it: the header, the
// three panes with their columns, the detail of each kind and the footer's
// keys.
func TestKernsecLive_KeepsTheOldPanels(t *testing.T) {
	m, _ := newTestKernsec(t, 160, 44)
	out := ansi.Strip(m.render())
	for _, want := range []string{
		"kernsec", "boot mode", "BLS (grubby)", "rules 7", "warnings 4", "updated", "14:05:09",
		"BOOT: divergence — will auto-reconcile on apply",
		"Groups", "TIER", "KIND", "GROUP", " N", "T1", "sysctl", "net.ipv4", "boot.mitigations", "tier2.fs", "mounts",
		"Rules — net.ipv4", "(2)", "STATE", "RULE", "OK", "DIFF", "net.ipv4.conf.all.rp_filter=1",
		"Detail", "Selected:", "State:", "live value matches the recommendation",
		"Description:", "Reverse-path filtering.", "Affects:", "Asymmetric routing.", "Live state:", "/proc/sys: 1",
		" q  quit", " ←/→/tab  pane", " ↑/↓  nav", " r  refresh", " t  text", " m  modules",
		" e  enable", " d  disable", " u  undo", " a  apply", " x  discard", " /  filter",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("screen lacks %q", want)
		}
	}
	if strings.Contains(m.render(), "\x1b]0;pwn") {
		t.Error("a /proc value's escape sequence reached the screen")
	}
}

// The detail of every kind, with each field the termui pane printed.
func TestKernsecLive_DetailOfEveryKind(t *testing.T) {
	th := tui.DefaultTheme()
	rows := ksFixtureRows()
	want := map[string][]string{
		"KSEC-SCT-net-002":    {"State:", "DIFF", "live value differs", "/proc/sys: 0  (expected 1)"},
		"KSEC-SCT-kernel-001": {"Reason: managed by cfm-lsm", "(managed by cfm-lsm; kernsec audits but does not enforce)"},
		"KSEC-BOOT-001": {"DRIFT", "lost on reboot", "Note: developer tooling will need sudo",
			"/proc/cmdline:    present", "next-boot config: unreadable", "bootloader error: BLS entries diverge across kernels"},
		"KSEC-MOD-001": {"LOADED", "blacklisted in modprobe.d: present", "currently loaded:          present",
			"built into this kernel:    present", "Note: blacklist active but module still loaded.", "rmmod"},
		"KSEC-MNT-x": {"PEND", "mount point:        /var/tmp", "recommended:        nosuid,nodev,noexec",
			"current /proc/mounts: rw,relatime", "bind of:            /tmp  (fix the primary row to inherit)",
			"Note: hardening persisted but live remount pending."},
		"KSEC-SCT-ns-001": {"OFF", "Reason: rule tier 2 > conf tier 1", "operator opted out"},
	}
	for _, r := range rows {
		ws, ok := want[r.ID]
		if !ok {
			continue
		}
		got := plainDetail(th, r)
		for _, w := range ws {
			if !strings.Contains(got, w) {
				t.Errorf("%s detail lacks %q:\n%s", r.ID, w, got)
			}
		}
	}
	if strings.Contains(plainDetail(th, rows[2]), "\x1b") {
		t.Error("detail carries an escape sequence")
	}
}

func TestKernsecLive_NavigationFollowsTheGroup(t *testing.T) {
	m, _ := newTestKernsec(t, 120, 36)
	ksRun(m, "down") // kernel
	if g, _ := m.selectedGroup(); g.Group != "kernel" {
		t.Fatalf("group = %q", g.Group)
	}
	if r, _ := m.selectedRule(); r.ID != "KSEC-SCT-kernel-001" {
		t.Fatalf("rule = %q", r.ID)
	}
	ksRun(m, "up", "enter", "down") // into the rules of net.ipv4, second rule
	if m.focus != focusRules {
		t.Fatal("enter on a group did not move to the rules")
	}
	if r, _ := m.selectedRule(); r.ID != "KSEC-SCT-net-002" {
		t.Fatalf("rule = %q", r.ID)
	}
	ksRun(m, "enter")
	if m.modal == nil || !strings.Contains(m.modal.Body, "/proc/sys: 0  (expected 1)") {
		t.Fatal("enter on a rule did not show its detail")
	}
	ksRun(m, "esc", "left")
	if m.focus != focusGroups || m.modal != nil {
		t.Fatal("esc/left")
	}
}

func TestKernsecLive_QueueAskApply(t *testing.T) {
	m, calls := newTestKernsec(t, 120, 36)
	ksRun(m, "tab", "down", "e") // net.ipv4.tcp_syncookies
	if m.pending["KSEC-SCT-net-002"] != OverrideForce {
		t.Fatalf("pending = %v", m.pending)
	}
	out := ansi.Strip(m.render())
	for _, w := range []string{"PEND-ON", "pending: 1"} {
		if !strings.Contains(out, w) {
			t.Errorf("screen lacks %q", w)
		}
	}
	ksRun(m, "u")
	if len(m.pending) != 0 {
		t.Fatal("u did not unqueue")
	}
	ksRun(m, "d", "a")
	if m.modal == nil || len(calls.commits) != 0 {
		t.Fatal("a must ask first")
	}
	body := ansi.Strip(m.render())
	for _, w := range []string{"Apply 1 change(s)?", "net.ipv4.tcp_syncookies=1", "KSEC-SCT-net-002", "disable (skip)", "y = apply"} {
		if !strings.Contains(body, w) {
			t.Errorf("question lacks %q", w)
		}
	}
	ksRun(m, "n")
	if len(calls.commits) != 0 || len(m.pending) != 1 {
		t.Fatal("another key must cancel and keep the queue")
	}
	ksRun(m, "a", "y")
	if len(calls.commits) != 1 || calls.commits[0]["KSEC-SCT-net-002"] != OverrideSkip {
		t.Fatalf("commits = %v", calls.commits)
	}
	if len(m.pending) != 0 || m.applying {
		t.Fatalf("after apply: pending %v applying %v", m.pending, m.applying)
	}
	if !strings.Contains(m.flash, "applied 1 change(s) — 1 unloaded") {
		t.Errorf("flash = %q", m.flash)
	}

	// x discards; apply refuses without root.
	ksRun(m, "e", "x")
	if len(m.pending) != 0 {
		t.Fatal("x did not discard")
	}
	m.isRoot = func() bool { return false }
	ksRun(m, "e", "a")
	if m.modal != nil || !strings.Contains(m.flash, "must run as root") {
		t.Fatalf("non-root apply: modal %v flash %q", m.modal != nil, m.flash)
	}
}

// A change queued while an apply runs stays queued.
func TestKernsecLive_QueuedDuringApplyStays(t *testing.T) {
	m, _ := newTestKernsec(t, 120, 36)
	ksRun(m, "tab", "e")
	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	_, cmd := m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	if !m.applying || cmd == nil {
		t.Fatal("y did not start the apply")
	}
	ksRun(m, "down", "d") // queued while it runs
	m.Update(cmd())
	if len(m.pending) != 1 || m.pending["KSEC-SCT-net-002"] != OverrideSkip {
		t.Fatalf("pending after apply = %v", m.pending)
	}
}

func TestKernsecLive_Filter(t *testing.T) {
	m, _ := newTestKernsec(t, 120, 36)
	ksRun(m, "/", "c", "r", "a", "m", "f", "enter")
	if m.filter != "cramf" || len(m.rows) != 1 || len(m.groups) != 1 {
		t.Fatalf("filter %q rows %d groups %d", m.filter, len(m.rows), len(m.groups))
	}
	if out := ansi.Strip(m.render()); !strings.Contains(out, "filter: cramf") {
		t.Error("filter not shown")
	}
	ksRun(m, "c")
	if m.filter != "" || len(m.rows) != 7 {
		t.Fatal("c did not clear the filter")
	}
	ksRun(m, "/", "z", "z", "z", "enter")
	if out := ansi.Strip(m.render()); !strings.Contains(out, "no rule matches the filter") {
		t.Error("empty filter result not said")
	}
}

func TestKernsecLive_KeysQuitAndText(t *testing.T) {
	m, _ := newTestKernsec(t, 120, 36)
	if !ksRun(m, "t") || !m.toText {
		t.Fatal("t must leave for the text report")
	}
	m, _ = newTestKernsec(t, 120, 36)
	if !ksRun(m, "q") || m.toText {
		t.Fatal("q must quit")
	}
	m, _ = newTestKernsec(t, 50, 10)
	if ksRun(m, "e", "a", "y") || len(m.pending) != 0 {
		t.Fatal("a too-small screen must take no key but q")
	}
	ksRun(m, "?")
	m, _ = newTestKernsec(t, 120, 36)
	ksRun(m, "?")
	if m.modal == nil {
		t.Fatal("? opens no help")
	}
	h := ansi.Strip(m.modal.Body)
	for _, w := range []string{"State legend", "OK", "WARN", "DIFF", "MISSING", "DRIFT", "LOADED", "PEND ", "SKIP", "OFF", "EXT", "PEND-ON", "PEND-OFF", "PEND-DEF"} {
		if !strings.Contains(h, w) {
			t.Errorf("help lacks %q", w)
		}
	}
}

func TestKernsecLive_ModulesScreen(t *testing.T) {
	m, _ := newTestKernsec(t, 200, 40)
	ksRun(m, "m")
	if m.mods == nil || m.mods.audit == nil {
		t.Fatal("m did not open the modules screen")
	}
	out := ansi.Strip(m.render())
	for _, w := range []string{
		"modules audit", "loaded 4", "trusted 1", "signed-untrusted 1", "unsigned 1", "unknown 1",
		"TAINT 13: unsigned module loaded since boot", "modinfo missing — verdicts unavailable",
		"Buckets", "BUCKET", "Modules — unsigned", "(1)", "MODULE", "evil", "Detail", "Module:", "Bucket:",
		"Path:", "(unknown)", "Signed:", "no", "Verdict:", "no signature trailer", "Note: kernel taint bit 13 is set",
		" m/esc  back", " q  quit", " r  refresh", " ?  help",
	} {
		if !strings.Contains(out, w) {
			t.Errorf("modules screen lacks %q", w)
		}
	}
	// The bucket order of the text report: unsigned, signed-untrusted, unknown, trusted.
	var order []string
	for _, r := range m.mods.bucketsT.Rows() {
		order = append(order, r.Cells[0])
	}
	if strings.Join(order, " ") != "unsigned signed-untrusted unknown trusted" {
		t.Errorf("bucket order = %v", order)
	}
	ksRun(m, "end", "tab", "enter")
	if m.modal == nil {
		t.Fatal("enter on a module shows nothing")
	}
	for _, w := range []string{"Module: ext4", "Size:    1234 bytes", "Signed:  yes", "Signer:  AlmaLinux kernel signing key", "Hash:    sha256", "Key ID:  AB:CD"} {
		if !strings.Contains(m.modal.Body, w) {
			t.Errorf("module detail lacks %q:\n%s", w, m.modal.Body)
		}
	}
	ksRun(m, "esc", "left", "up", "up", "tab")
	if e, ok := m.mods.selected(); !ok || e.Name != "kcare" {
		t.Fatalf("selected = %v", e.Name)
	}
	ksRun(m, "esc")
	if m.mods != nil {
		t.Fatal("esc did not return to the rules")
	}
	ksRun(m, "m")
	if !ksRun(m, "q") {
		t.Fatal("q in the modules screen must quit")
	}

	// An empty audit says so.
	m, _ = newTestKernsec(t, 120, 36)
	m.loadModules = func() *ModuleAudit { return &ModuleAudit{Counts: map[ModuleSigBucket]int{}} }
	ksRun(m, "m")
	if out := ansi.Strip(m.render()); !strings.Contains(out, "(none loaded)") {
		t.Error("an empty audit is not said")
	}
}

// The tick reads again; a read in flight is not doubled, and an older read
// never replaces a newer one.
func TestKernsecLive_TickRefreshes(t *testing.T) {
	m, _ := newTestKernsec(t, 120, 36)
	m.load = func() []AuditRow { return ksFixtureRows()[:2] }
	_, cmd := m.Update(kernsecTickMsg(time.Now()))
	if cmd == nil {
		t.Fatal("tick returned no command")
	}
	if c := m.loadCmd(false, ""); c != nil {
		t.Fatal("a second read started while one is in flight")
	}
	stale := kernsecRowsMsg{seq: m.readSeq, at: time.Now(), rows: ksFixtureRows()[:1]}
	fresh := m.loadCmd(true, "")() // forced (after an apply)
	m.Update(fresh)
	m.Update(stale)
	if len(m.rows) != 2 || m.loading {
		t.Fatalf("rows %d loading %v: the older read won", len(m.rows), m.loading)
	}
}

// While an apply runs nothing ends the process under it, r does not read
// half-written state, and a failed apply shows applyCore's output.
func TestKernsecLive_ApplyRunning(t *testing.T) {
	m, _ := newTestKernsec(t, 120, 36)
	m.commit = func(batch map[string]RuleOverride) kernsecApplyMsg {
		return kernsecApplyMsg{text: "apply failed (rc=1)", lvl: tui.LevelCrit,
			output: "kernsec apply: refusing to force llc on a container host (--force-unsafe)"}
	}
	ksRun(m, "tab", "e")
	m.Update(tea.KeyPressMsg{Code: 'a', Text: "a"})
	_, cmd := m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	ksRun(m, "?") // a modal open when the refusal comes back
	ksRun(m, "esc")
	m.Update(tea.KeyPressMsg{Code: '?', Text: "?"})
	for _, k := range []tea.KeyPressMsg{{Code: 'c', Mod: tea.ModCtrl}} {
		if _, c := m.Update(k); c != nil {
			t.Fatal("the first ctrl+c during an apply returned a command")
		}
	}
	m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	for _, k := range []tea.KeyPressMsg{{Code: 'q', Text: "q"}, {Code: 't', Text: "t"}, {Code: 'r', Text: "r"}} {
		if _, c := m.Update(k); c != nil {
			t.Fatalf("%q during an apply returned a command", k.String())
		}
	}
	if m.toText {
		t.Fatal("t left during an apply")
	}
	m.Update(tea.KeyPressMsg{Code: '?', Text: "?"}) // help open when the refusal lands
	m.Update(cmd())
	if m.applying || m.modal == nil || !strings.Contains(m.modal.Body, "--force-unsafe") {
		t.Fatalf("failed apply: applying %v modal %v", m.applying, m.modal != nil)
	}
	if len(m.pending) != 1 {
		t.Fatal("a failed apply dropped the queue")
	}
}

// u with nothing queued removes kernsec.conf's override (PEND-DEF).
func TestKernsecLive_UndoQueuesTheDefault(t *testing.T) {
	m, _ := newTestKernsec(t, 120, 36)
	rows := ksFixtureRows()
	rows[0].Decision, rows[0].Reason = Apply, "forced by conf"
	m.setRows(rows, time.Now())
	ksRun(m, "tab", "u")
	if ov, ok := m.pending["KSEC-SCT-net-001"]; !ok || ov != OverrideDefault {
		t.Fatalf("pending = %v", m.pending)
	}
	if out := ansi.Strip(m.render()); !strings.Contains(out, "PEND-DEF") {
		t.Error("PEND-DEF not shown")
	}
	ksRun(m, "u")
	if len(m.pending) != 0 {
		t.Fatal("u did not drop the queued PEND-DEF")
	}
	ksRun(m, "down", "u") // net-002: no override, nothing queued
	if len(m.pending) != 0 || !strings.Contains(m.flash, "nothing to undo") {
		t.Fatalf("pending %v flash %q", m.pending, m.flash)
	}
}

// The apply question scrolls; only another key cancels it.
func TestKernsecLive_ApplyQuestionScrolls(t *testing.T) {
	m, calls := newTestKernsec(t, 80, 24)
	for _, r := range ksFixtureRows() {
		m.pending[r.ID] = OverrideForce
	}
	m.rebuild()
	ksRun(m, "a", "down", "down", "y")
	if len(calls.commits) != 1 || len(calls.commits[0]) != 7 {
		t.Fatalf("commits = %v", calls.commits)
	}
}

// At 80 columns the groups keep their count (KIND gives way).
func TestKernsecLive_GroupsAt80(t *testing.T) {
	m, _ := newTestKernsec(t, 80, 24)
	out := ansi.Strip(m.render())
	if !strings.Contains(out, "TIER GROUP") || !strings.Contains(out, "net.ipv4") {
		t.Errorf("groups at 80:\n%s", out)
	}
	if !regexp.MustCompile(`T1 +net\.ipv4 +2│`).MatchString(out) {
		t.Errorf("net.ipv4's count lost at 80 columns:\n%s", out)
	}
}

// A read from a modules screen that was closed never fills a new one.
func TestKernsecLive_ModulesStaleRead(t *testing.T) {
	m, _ := newTestKernsec(t, 120, 36)
	m.Update(tea.KeyPressMsg{Code: 'm', Text: "m"}) // its read not delivered
	first := m.mods
	ksRun(m, "esc")
	m.Update(tea.KeyPressMsg{Code: 'm', Text: "m"})
	m.Update(kernsecModulesMsg{screen: first, audit: ksFixtureModules()})
	if m.mods.audit != nil {
		t.Fatal("a closed screen's read filled the new one")
	}
}

// CFM_TUI_SHOTS=<dir> writes the screens as ANSI files; off by default.
func TestKernsecLive_Shots(t *testing.T) {
	dir := os.Getenv("CFM_TUI_SHOTS")
	if dir == "" {
		t.Skip("CFM_TUI_SHOTS not set")
	}
	for _, th := range []struct {
		name string
		t    tui.Theme
	}{{"dark", tui.ThemeFor(true)}, {"light", tui.ThemeFor(false)}} {
		m, _ := newTestKernsec(t, 120, 36)
		m.host = "mars.example.gr"
		m.th = th.t
		write := func(n string) {
			if err := os.WriteFile(filepath.Join(dir, "kernsec-"+th.name+"-"+n+".ans"), []byte(m.render()), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write("rules")
		ksRun(m, "down", "down", "tab", "e")
		write("pending")
		ksRun(m, "a")
		write("confirm")
		ksRun(m, "n", "m")
		write("modules")
	}
}

// A second ctrl+c within 3 s leaves even during an apply; a refusal that
// lands on a too-small screen is shown once the screen is big again.
func TestKernsecLive_ApplyEscapeAndLateFailure(t *testing.T) {
	m, _ := newTestKernsec(t, 120, 36)
	m.applying = true
	ctrlC := tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	if _, c := m.Update(ctrlC); c != nil {
		t.Fatal("first ctrl+c left during an apply")
	}
	if _, c := m.Update(ctrlC); c == nil {
		t.Fatal("second ctrl+c did not leave")
	}

	m, _ = newTestKernsec(t, 120, 36)
	m.applying = true
	m.Update(tea.WindowSizeMsg{Width: 50, Height: 10})
	m.Update(kernsecApplyMsg{text: "apply failed (rc=1)", lvl: tui.LevelCrit, output: "refused: reason"})
	if m.modal != nil {
		t.Fatal("a modal on a too-small screen")
	}
	m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	if m.modal == nil || !strings.Contains(m.modal.Body, "refused: reason") {
		t.Fatal("the refusal was lost")
	}
}
