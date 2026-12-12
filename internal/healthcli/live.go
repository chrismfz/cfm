package healthcli

// `cfm health live`: the node's vitals as a live Bubble Tea screen, in the
// look the other CFM TUIs share (internal/tui): CPU / RAM / disk / network
// charts over a 1m / 5m / 15m window, then the disk mounts, the runtime, the
// service states and the SMART devices as scrollable tables, each row's
// whole record a key away (enter).

import (
	"context"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/colorprofile"

	"cfm/internal/tui"
)

const liveTrendLen = 1800 // enough for 30m @ 1s polls

type liveRing struct {
	buf  [liveTrendLen]float64
	head int
	size int
}

func (r *liveRing) push(v float64) {
	r.buf[r.head] = v
	r.head = (r.head + 1) % liveTrendLen
	if r.size < liveTrendLen {
		r.size++
	}
}

// values returns the last n values, oldest first (fewer when the ring holds
// fewer).
func (r *liveRing) values(n int) []float64 {
	n = min(n, r.size)
	if n <= 0 {
		return nil
	}
	out := make([]float64, n)
	for i := 0; i < n; i++ {
		out[i] = r.buf[(r.head-n+i+liveTrendLen)%liveTrendLen]
	}
	return out
}

type liveCfg struct {
	interval    time.Duration
	windowIndex int
}

var liveWindows = []time.Duration{1 * time.Minute, 5 * time.Minute, 15 * time.Minute}

func parseLiveConfig(args []string) liveCfg {
	cfg := liveCfg{interval: 2 * time.Second}
	for i := 0; i < len(args); i++ {
		a := strings.TrimSpace(args[i])
		switch {
		case a == "--interval" || a == "-i":
			if i+1 < len(args) {
				i++
				if d, err := time.ParseDuration(args[i]); err == nil && d > 0 {
					cfg.interval = d
				}
			}
		case strings.HasPrefix(a, "--interval="):
			if d, err := time.ParseDuration(strings.TrimPrefix(a, "--interval=")); err == nil && d > 0 {
				cfg.interval = d
			}
		default:
			if n, err := strconv.Atoi(a); err == nil && n > 0 {
				cfg.interval = time.Duration(n) * time.Second
			}
		}
	}
	return cfg
}

// The lower tables, in tab order.
const (
	panelMounts = iota
	panelServices
	panelSmart
	panelCount
)

var panelNames = []string{"Disk mounts", "Service states", "Disk SMART devices"}

const liveFlashFor = 8 * time.Second

type healthTickMsg time.Time

type healthSnapMsg struct {
	at  time.Time
	s   parsedSnapshot
	err error
}

type liveModel struct {
	baseURL string
	remote  bool // baseURL is not this machine: the header shows it
	cfg     liveCfg
	opts    cliOptions
	fetch   func() (parsedSnapshot, error)

	th   tui.Theme
	w, h int

	cpu, ram, disk, netIn, netOut liveRing

	snap     parsedSnapshot
	have     bool
	lastErr  string
	lastRead time.Time // collected_at of the last snapshot
	inflight bool
	fetchAt  time.Time // when the read in flight started
	paused   bool
	blocks   bool // charts in ▁…█ instead of braille

	focus  int
	tables [panelCount]*tui.Table
	mounts []diskMountRow
	svcs   []serviceStatus
	smart  []diskSmartRow

	modal   *tui.Modal
	flash   string
	flashAt time.Time
}

func newHealthLive(baseURL string, cfg liveCfg, opts cliOptions) *liveModel {
	baseURL = strings.TrimRight(baseURL, "/")
	m := &liveModel{
		baseURL: baseURL,
		remote:  tui.LocalHostname(baseURL) == "",
		cfg:     cfg,
		opts:    opts,
		fetch: func() (parsedSnapshot, error) {
			ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout(cfg.interval))
			defer cancel()
			return fetchSnapshotCtx(ctx, baseURL)
		},
		th: tui.DefaultTheme(),
		w:  120,
		h:  36,
	}
	m.tables[panelMounts] = tui.NewTable(mountColumns()...)
	m.tables[panelServices] = tui.NewTable(serviceColumns()...)
	m.tables[panelSmart] = tui.NewTable(smartColumns()...)
	return m
}

// fetchTimeout bounds one snapshot read: three intervals, at least 10 s.
func fetchTimeout(interval time.Duration) time.Duration {
	return max(3*interval, 10*time.Second)
}

// oneLine is outside text for a single screen line: cleaned of control
// characters and with its newlines folded (a 4 KB error body or a
// multi-line probe error would otherwise push the screen down).
func oneLine(s string) string {
	return strings.Join(strings.Fields(tui.Clean(s)), " ")
}

func runLive(baseURL string, args []string, opts cliOptions) error {
	m := newHealthLive(baseURL, parseLiveConfig(args), opts)
	var popts []tea.ProgramOption
	if opts.NoColor {
		popts = append(popts, tea.WithColorProfile(colorprofile.Ascii))
	}
	_, err := tea.NewProgram(m, popts...).Run()
	return err
}

func (m *liveModel) Init() tea.Cmd {
	m.inflight, m.fetchAt = true, time.Now()
	return tea.Batch(m.fetchCmd(), m.tickCmd(), tea.RequestBackgroundColor)
}

func (m *liveModel) tickCmd() tea.Cmd {
	return tea.Tick(m.cfg.interval, func(t time.Time) tea.Msg { return healthTickMsg(t) })
}

func (m *liveModel) fetchCmd() tea.Cmd {
	fetch := m.fetch
	return func() tea.Msg {
		s, err := fetch()
		return healthSnapMsg{at: time.Now(), s: s, err: err}
	}
}

func (m *liveModel) refresh() tea.Cmd {
	if m.inflight {
		return nil
	}
	m.inflight, m.fetchAt = true, time.Now()
	return m.fetchCmd()
}

func (m *liveModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
	case tea.BackgroundColorMsg:
		m.th = tui.ThemeFor(msg.IsDark())
	case healthTickMsg:
		cmds := []tea.Cmd{m.tickCmd()}
		if !m.paused {
			cmds = append(cmds, m.refresh())
		}
		return m, tea.Batch(cmds...)
	case healthSnapMsg:
		m.inflight = false
		m.apply(msg)
	case tea.KeyPressMsg:
		return m, m.handleKey(msg)
	}
	return m, nil
}

// apply takes one snapshot: a point on each chart, the tables' rows. A
// failed read keeps the last good figures on screen and adds no point.
func (m *liveModel) apply(d healthSnapMsg) {
	if d.err != nil {
		m.lastErr = d.err.Error()
		return
	}
	s := d.s
	m.lastErr = ""
	m.snap, m.have = s, true
	m.lastRead = chooseCollectedAt(s)
	if m.lastRead.IsZero() {
		m.lastRead = d.at
	}

	cpu, ramPct, maxDisk := liveVitals(s)
	inBps, outBps := networkBps(s)
	m.cpu.push(cpu)
	m.ram.push(ramPct)
	m.disk.push(maxDisk)
	m.netIn.push(float64(inBps) / (1024 * 1024))
	m.netOut.push(float64(outBps) / (1024 * 1024))

	m.mounts = collectDiskMountRows(s)
	m.tables[panelMounts].SetRows(buildMountRows(m.mounts, m.noColor()))

	m.svcs = s.Modern.Services
	if len(m.svcs) == 0 {
		m.svcs = servicesFromRaw(s.RawMap)
	}
	m.tables[panelServices].SetRows(buildServiceRows(m.svcs))

	m.smart = collectDiskSmartRows(s)
	m.tables[panelSmart].SetRows(buildSmartRows(m.smart, m.opts.FullIdent))
}

// liveVitals are the three percentages the charts plot: CPU (load × 25 on
// a node that reports no CPU %), RAM and the fullest mount.
func liveVitals(s parsedSnapshot) (cpu, ram, disk float64) {
	cpu = nonZero(s.Modern.Host.CPUPercent, nonZero(s.Legacy.Load1*25, s.Modern.Host.LoadAvg1*25))
	ram = s.Legacy.RamUsedPct
	if s.Modern.Host.MemTotalBytes > 0 {
		ram = 100 * float64(s.Modern.Host.MemUsedBytes) / float64(s.Modern.Host.MemTotalBytes)
	}
	disk = nonZero(s.Legacy.DiskRootPct, s.Legacy.DiskTmpPct)
	for _, mt := range s.Modern.Disk.Mounts {
		disk = math.Max(disk, mt.UsedPct)
	}
	return cpu, ram, disk
}

// noColor: --no-color or NO_COLOR, where a bar's empty part must not be
// drawn with the same █ as its filled part.
func (m *liveModel) noColor() bool { return m.opts.NoColor || os.Getenv("NO_COLOR") != "" }

func (m *liveModel) setFlash(s string) { m.flash, m.flashAt = oneLine(s), time.Now() }

func (m *liveModel) handleKey(k tea.KeyPressMsg) tea.Cmd {
	key := k.String()
	if key == "ctrl+c" {
		return tea.Quit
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
	t := m.tables[m.focus]
	switch key {
	case "q":
		return tea.Quit
	case "?", "h":
		m.modal = tui.NewModal("cfm health live — keys", tui.HelpText(healthHelpSections()))
		m.modal.Footer = "esc close"
	case "p", "space":
		m.paused = !m.paused
	case "r":
		m.paused = false
		return m.refresh()
	case "w":
		m.cfg.windowIndex = (m.cfg.windowIndex + 1) % len(liveWindows)
	case "g":
		m.blocks = !m.blocks
	case "tab":
		m.focus = (m.focus + 1) % panelCount
	case "shift+tab":
		m.focus = (m.focus + panelCount - 1) % panelCount
	case "up", "k":
		t.Move(-1)
	case "down", "j":
		t.Move(1)
	case "pgup":
		t.PageUp()
	case "pgdown":
		t.PageDown()
	case "home":
		t.Home()
	case "end":
		t.End()
	case "enter":
		m.openDetail()
	}
	return nil
}

// openDetail shows the whole record of the focused table's cursor row:
// what the columns cut (a service's last error, a disk's probe error).
func (m *liveModel) openDetail() {
	r, ok := m.tables[m.focus].Selected()
	if !ok {
		m.setFlash("nothing selected in " + panelNames[m.focus])
		return
	}
	switch m.focus {
	case panelMounts:
		for _, mt := range m.mounts {
			if mt.mount == r.ID {
				m.modal = tui.NewModal("Mount "+mt.mount, mountDetailText(mt))
				break
			}
		}
	case panelServices:
		for _, s := range m.svcs {
			if s.Name == r.ID {
				m.modal = tui.NewModal("Service "+s.Name, serviceDetailText(s))
				break
			}
		}
	case panelSmart:
		for _, d := range m.smart {
			if d.Key == r.ID {
				m.modal = tui.NewModal("Disk "+d.Key, smartDetailText(d, m.opts.FullIdent))
				break
			}
		}
	}
	if m.modal != nil {
		m.modal.Footer = "↑/↓ scroll  esc close"
	}
}

func healthHelpBar() []tui.Binding {
	return []tui.Binding{{Keys: "?", Desc: "help"}, {Keys: "q", Desc: "quit"}, {Keys: "p", Desc: "pause"},
		{Keys: "w", Desc: "window"}, {Keys: "tab", Desc: "table"}, {Keys: "↑/↓", Desc: "move"},
		{Keys: "⏎", Desc: "detail"}, {Keys: "g", Desc: "braille/blocks"}, {Keys: "r", Desc: "refresh"}}
}

func healthHelpSections() []tui.HelpSection {
	return []tui.HelpSection{
		{Title: "Charts", Bindings: []tui.Binding{
			{Keys: "w", Desc: "window: 1m / 5m / 15m (a dot is the highest reading it covers)"},
			{Keys: "g", Desc: "charts in braille / in blocks (for a font without braille)"},
		}},
		{Title: "Tables", Bindings: []tui.Binding{
			{Keys: "tab / shift+tab", Desc: "next / previous table: " + strings.Join(panelNames, ", ")},
			{Keys: "↑/↓ j/k pgup/pgdn", Desc: "move in the table"},
			{Keys: "enter", Desc: "the row's whole record (a service's last error, a disk's probe error)"},
		}},
		{Title: "Thresholds", Bindings: []tui.Binding{
			{Keys: "disk / inode", Desc: "WARN from 85%, CRIT from 95%"},
		}},
		{Title: "Other", Bindings: []tui.Binding{
			{Keys: "p / space", Desc: "pause / resume"},
			{Keys: "r", Desc: "refresh now (and resume when paused)"},
			{Keys: "? / h", Desc: "this help"},
			{Keys: "q", Desc: "quit"},
		}},
	}
}

func boolYN(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func truncateText(v string, n int) string {
	v = strings.TrimSpace(v)
	if len(v) <= n {
		return v
	}
	if n <= 2 {
		return v[:n]
	}
	return v[:n-2] + ".."
}

func servicesFromRaw(m map[string]any) []serviceStatus {
	v, ok := m["services"]
	if !ok {
		return nil
	}
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]serviceStatus, 0, len(raw))
	for _, item := range raw {
		row, ok := item.(map[string]any)
		if !ok {
			continue
		}
		s := serviceStatus{
			Name:      strings.TrimSpace(anyToString(row["name"])),
			Active:    anyToBool(row["active"]),
			Enabled:   anyToBool(row["enabled"]),
			State:     strings.TrimSpace(anyToString(row["state"])),
			LastError: strings.TrimSpace(anyToString(row["last_error"])),
		}
		if s.Name == "" {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func anyToString(v any) string {
	s, _ := v.(string)
	return s
}

func anyToBool(v any) bool {
	b, ok := v.(bool)
	if ok {
		return b
	}
	return false
}
