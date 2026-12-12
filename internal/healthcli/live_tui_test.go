package healthcli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"cfm/internal/healthmodel"
	"cfm/internal/tui"
)

func intp(v int) *int { return &v }

func healthFixture(cpu float64) parsedSnapshot {
	var s parsedSnapshot
	s.Modern.CollectedAt = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	h := &s.Modern.Host
	h.Hostname = "mars.example.gr"
	h.CPUPercent = cpu
	h.LoadAvg1, h.LoadAvg5, h.LoadAvg15 = 3.2, 2.9, 2.5
	h.CPUThreads = 16
	h.CPUUserPct, h.CPUSystemPct, h.CPUIOWaitPct = 30, 8, 2
	h.MemUsedBytes, h.MemTotalBytes = 24<<30, 64<<30
	h.SwapUsedBytes, h.SwapTotalBytes = 1<<30, 8<<30
	h.UptimeSeconds = 86400 * 12
	s.Modern.Disk.Mounts = append(s.Modern.Disk.Mounts,
		struct {
			Mount        string  `json:"mount"`
			UsedBytes    uint64  `json:"used_bytes"`
			TotalBytes   uint64  `json:"total_bytes"`
			UsedPct      float64 `json:"used_pct"`
			UsedInodes   uint64  `json:"used_inodes"`
			TotalInodes  uint64  `json:"total_inodes"`
			InodeUsedPct float64 `json:"inode_used_pct"`
		}{Mount: "/", UsedBytes: 400 << 30, TotalBytes: 500 << 30, UsedPct: 80, UsedInodes: 10, TotalInodes: 100, InodeUsedPct: 10},
		struct {
			Mount        string  `json:"mount"`
			UsedBytes    uint64  `json:"used_bytes"`
			TotalBytes   uint64  `json:"total_bytes"`
			UsedPct      float64 `json:"used_pct"`
			UsedInodes   uint64  `json:"used_inodes"`
			TotalInodes  uint64  `json:"total_inodes"`
			InodeUsedPct float64 `json:"inode_used_pct"`
		}{Mount: "/home\x1b[2J", UsedBytes: 1900 << 30, TotalBytes: 2000 << 30, UsedPct: 96},
	)
	s.Modern.Disk.SmartDevices = map[string]healthmodel.SmartDevice{
		"/dev/nvme0n1": {Model: "SAMSUNG MZQL2960HCJR-00A07", Serial: "S64FNE0R123456", DeviceType: "nvme",
			NormalizedHealth: "ok", WearoutPctUsed: intp(7), WearoutSource: "percentage_used", TemperatureC: "41"},
		"/dev/sda": {Model: "WDC WD4003FRYZ", Serial: "V1GABCDE", DeviceType: "sat", NormalizedHealth: "warning",
			Error: "reallocated sectors 12, pending 3; a very long probe message that the table has to cut"},
	}
	s.Modern.Runtime.CFMDaemonLive = true
	s.Modern.Runtime.CFMDaemonPID = intp(4242)
	s.Modern.Runtime.DNATEnabled = "on"
	s.Modern.Runtime.DNATFrontend = "cfm-edge"
	s.Modern.Runtime.EdgeStatus = "ok"
	s.Modern.Runtime.EdgeService = "cfm-edge"
	s.Modern.Runtime.BridgeSocketStatus = "ok"
	s.Modern.Network.InBps, s.Modern.Network.OutBps = 12<<20, 3<<20
	s.Modern.Network.ConntrackCount, s.Modern.Network.ConntrackMax = 50000, 262144
	s.Modern.Mail = &mailQueueSample{MTA: "exim", Queued: 12, Frozen: 2}
	s.Modern.Services = []serviceStatus{
		{Name: "cfm", Active: true, Enabled: true, State: "active"},
		{Name: "cfm-edge", Active: true, Enabled: true, State: "active"},
		{Name: "exim", Active: false, Enabled: true, State: "failed", LastError: "exim.service: Main process exited, code=exited, status=1/FAILURE and more text after the cut"},
	}
	return s
}

func newTestHealth(t *testing.T, w, h int) *liveModel {
	t.Helper()
	m := newHealthLive("http://127.0.0.1:1", liveCfg{interval: 2 * time.Second}, cliOptions{})
	m.fetch = func() (parsedSnapshot, error) { return parsedSnapshot{}, errors.New("no network in tests") }
	m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	for i := 0; i < 40; i++ {
		m.Update(healthSnapMsg{at: time.Now(), s: healthFixture(float64(10 + i%30))})
	}
	return m
}

func press(m *liveModel, keys ...string) tea.Cmd {
	var cmd tea.Cmd
	for _, k := range keys {
		var msg tea.KeyPressMsg
		switch k {
		case "enter":
			msg = tea.KeyPressMsg{Code: tea.KeyEnter}
		case "esc":
			msg = tea.KeyPressMsg{Code: tea.KeyEscape}
		case "tab":
			msg = tea.KeyPressMsg{Code: tea.KeyTab}
		case "down":
			msg = tea.KeyPressMsg{Code: tea.KeyDown}
		default:
			msg = tea.KeyPressMsg{Code: rune(k[0]), Text: k}
		}
		_, cmd = m.Update(msg)
	}
	return cmd
}

func plain(s string) string { return ansi.Strip(s) }

// Every size draws exactly w x h cells, never wider.
func TestHealthLive_FillsTheScreen(t *testing.T) {
	for _, sz := range [][2]int{{70, 20}, {80, 24}, {120, 36}, {200, 60}, {60, 20}} {
		m := newTestHealth(t, sz[0], sz[1])
		out := m.render()
		lines := strings.Split(out, "\n")
		if len(lines) != sz[1] {
			t.Errorf("%dx%d: %d lines", sz[0], sz[1], len(lines))
		}
		for i, l := range lines {
			if w := ansi.StringWidth(l); w != sz[0] {
				t.Errorf("%dx%d: line %d is %d wide", sz[0], sz[1], i, w)
				break
			}
		}
	}
}

// Everything the termui screen showed is still on it: the four charts,
// the mount, runtime, service and SMART tables with their columns.
func TestHealthLive_KeepsTheOldPanels(t *testing.T) {
	m := newTestHealth(t, 160, 48)
	out := plain(m.render())
	for _, want := range []string{
		"health", "mars.example.gr", "every 2s", "WINDOW 1m", "updated",
		"CPU", "RAM", "Disk", "max mount", "Network",
		"Disk mounts", "STATE", "MOUNT", "USED/TOTAL/FREE", "DISK %", "INODE %", "400.0G/500.0G/100.0G",
		"Runtime", "cfm daemon", "live (pid 4242)", "dnat", "on (cfm-edge)",
		"Service states", "SERVICE", "ENABLED", "LAST ERROR", "failed", "exim.service",
		"Disk SMART devices", "DEVICE", "MODEL", "HEALTH", "WEAR", "TEMP", "nvme0n1", "7%",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("screen lacks %q", want)
		}
	}
	// Outside text is cleaned: no raw ESC from a mount name.
	if strings.Contains(m.render(), "\x1b[2J") {
		t.Error("a mount name's escape sequence reached the screen")
	}
}

func TestHealthLive_Keys(t *testing.T) {
	m := newTestHealth(t, 120, 36)
	press(m, "w")
	if !strings.Contains(plain(m.render()), "WINDOW 5m") {
		t.Error("w did not switch the window to 5m")
	}
	press(m, "w", "w")
	if m.cfg.windowIndex != 0 {
		t.Errorf("window index %d after three w", m.cfg.windowIndex)
	}
	press(m, "p")
	if !m.paused || !strings.Contains(plain(m.render()), "PAUSED") {
		t.Error("p did not pause")
	}
	if cmd := func() tea.Cmd { _, c := m.Update(healthTickMsg(time.Now())); return c }(); cmd == nil {
		t.Error("a paused tick must still schedule the next tick")
	}
	press(m, "p")

	// tab to the services, down to exim, enter: the whole error.
	press(m, "tab", "down", "down", "enter")
	if m.modal == nil {
		t.Fatal("enter opened no detail")
	}
	if !strings.Contains(plain(m.render()), "and more text after the cut") {
		t.Error("the service detail does not show the whole last error")
	}
	press(m, "esc")
	if m.modal != nil {
		t.Error("esc did not close the detail")
	}
	press(m, "tab", "enter")
	if m.modal == nil || !strings.Contains(m.modal.Body, "a very long probe message that the table has to cut") {
		t.Error("the SMART detail does not show the whole probe error")
	}
	if strings.Contains(m.modal.Body, "S64FNE0R123456") {
		t.Error("the serial is shown whole without --full-ident")
	}
	press(m, "esc", "g")
	if !m.blocks {
		t.Error("g did not switch to blocks")
	}
	if cmd := press(m, "q"); cmd == nil {
		t.Error("q does not quit")
	} else if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Error("q does not quit")
	}
}

// A failed read keeps the last figures and adds no chart point.
func TestHealthLive_ErrorKeepsTheData(t *testing.T) {
	m := newTestHealth(t, 120, 36)
	n := m.cpu.size
	m.Update(healthSnapMsg{at: time.Now(), err: errors.New("connection refused")})
	if m.cpu.size != n {
		t.Error("a failed read added a chart point")
	}
	out := plain(m.render())
	if !strings.Contains(out, "err: connection refused") || !strings.Contains(out, "nvme0n1") {
		t.Error("the error is not shown, or the last data was dropped")
	}
	if strings.Contains(out, "● live") {
		t.Error("live shown with an error")
	}
}

func TestBucketMax(t *testing.T) {
	v := []float64{1, 9, 2, 3, 4, 5, 6, 7}
	got := bucketMax(v, 4)
	want := []float64{9, 3, 5, 7}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("bucketMax = %v, want %v", got, want)
		}
	}
	if g := bucketMax(v, 20); len(g) != len(v) {
		t.Error("fewer values than columns must pass through")
	}
	// Uneven: the newest reading is always the last value.
	if g := bucketMax([]float64{1, 2, 3, 4, 5, 6, 7}, 3); g[len(g)-1] != 7 {
		t.Errorf("last bucket %v lost the newest reading", g)
	}
}

// The window cuts the ring: 1m at 2s is 30 readings, stretched over the
// chart's columns so the axis's -58s sits at the left edge.
func TestHealthLive_WindowValues(t *testing.T) {
	m := newTestHealth(t, 120, 36)
	vals, span := m.windowValues(&m.cpu, 1000)
	if len(vals) != 1000 || span != 58*time.Second {
		t.Errorf("1m window: %d values over %s", len(vals), span)
	}
	raw := m.cpu.values(30)
	if vals[0] != raw[0] || vals[999] != raw[29] {
		t.Error("the stretched window does not start with the oldest and end with the newest reading")
	}
	m.cfg.windowIndex = 1
	if _, span = m.windowValues(&m.cpu, 1000); span != 78*time.Second {
		t.Errorf("5m window with 40 readings spans %s", span)
	}
	if got := fitColumns([]float64{1, 2}, 4); len(got) != 4 || got[0] != 1 || got[3] != 2 {
		t.Errorf("fitColumns stretch = %v", got)
	}
}

// Outside text with newlines (a 4 KB error body, a multi-line probe or
// service error) stays on its line: the screen does not move down.
func TestHealthLive_NewlinesStayOnTheirLine(t *testing.T) {
	m := newTestHealth(t, 120, 36)
	s := healthFixture(20)
	s.Modern.Services[2].LastError = "line one\nline two"
	s.Modern.Runtime.DNATWarning = "warn one\nwarn two"
	m.Update(healthSnapMsg{at: time.Now(), s: s})
	m.Update(healthSnapMsg{at: time.Now(), err: errors.New("health snapshot failed: status=502 body=<html>\n<body>\nBad gateway</body>")})
	lines := strings.Split(plain(m.render()), "\n")
	if !strings.HasPrefix(lines[1], "load") {
		t.Errorf("line 2 is %q, not the vitals strip", lines[1])
	}
	if !strings.Contains(lines[len(lines)-1], "help") {
		t.Errorf("the help bar fell off: last line %q", lines[len(lines)-1])
	}
	var cell string
	for _, r := range m.tables[panelServices].Rows() {
		if r.ID == "exim" {
			cell = r.Cells[3]
		}
	}
	if cell != "line one line two" {
		t.Errorf("a multi-line last error reads %q in its cell", cell)
	}
}

// A read that does not come back reads as NO ANSWER, never as live.
func TestHealthLive_HungReadIsNotLive(t *testing.T) {
	m := newTestHealth(t, 120, 36)
	m.inflight, m.fetchAt = true, time.Now().Add(-time.Minute)
	out := plain(m.render())
	if strings.Contains(out, "● live") || !strings.Contains(out, "NO ANSWER") {
		t.Error("a read out for a minute still reads as live")
	}
	if fetchTimeout(2*time.Second) != 10*time.Second || fetchTimeout(time.Minute) != 3*time.Minute {
		t.Error("fetchTimeout")
	}
}

func TestHealthLive_NoColorBar(t *testing.T) {
	m := newTestHealth(t, 120, 36)
	m.opts.NoColor = true
	m.Update(healthSnapMsg{at: time.Now(), s: healthFixture(20)})
	if !strings.Contains(plain(m.render()), "░") {
		t.Error("with --no-color the disk bar has no empty part")
	}
}

// CFM_TUI_SHOTS=<dir> writes the screens as ANSI files (for a look in a
// terminal or render.py); off by default.
func TestHealthLive_Shots(t *testing.T) {
	dir := os.Getenv("CFM_TUI_SHOTS")
	if dir == "" {
		t.Skip("CFM_TUI_SHOTS not set")
	}
	for _, th := range []struct {
		name string
		t    tui.Theme
	}{{"dark", tui.ThemeFor(true)}, {"light", tui.ThemeFor(false)}, {"default", tui.DefaultTheme()}} {
		m := newTestHealth(t, 120, 36)
		for i := 0; i < 200; i++ {
			s := healthFixture(20 + 15*float64((i/7)%4) + float64(i%5))
			s.Modern.Network.InBps = uint64(8+i%9) << 20
			m.Update(healthSnapMsg{at: time.Now(), s: s})
		}
		m.th = th.t
		write := func(n string) {
			if err := os.WriteFile(filepath.Join(dir, "health-"+th.name+"-"+n+".ans"), []byte(m.render()), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write("live")
		press(m, "w", "tab", "down", "down")
		write("5m-services")
		press(m, "enter")
		write("detail")
		press(m, "esc", "g", "tab")
		write("blocks")
	}
}
