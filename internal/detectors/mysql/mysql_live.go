package mysql

import (
	"encoding/json"
	"fmt"
	"image/color"
	"math"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"cfm/internal/clihttp"
	"cfm/internal/tui"
)

// `cfm mysqltop` live UI (Bubble Tea v2, internal/tui).
//
// The UI is a client of the daemon's governor: it only reads what the
// governor's own poll published (/state, /cpu, /history, /status), so any
// number of open windows add no load on the database. Nothing here queries
// MySQL directly.

// --------------------------------------------------------------------------
// API response types
// --------------------------------------------------------------------------

type liveCPUResp struct {
	Ts            time.Time       `json:"ts"`
	PerfSchemaOK  bool            `json:"perf_schema_ok"`
	PerfHasCPU    bool            `json:"perf_has_cpu"`
	PerfCPUActive bool            `json:"perf_cpu_active"`
	UserstatOK    bool            `json:"userstat_ok"`
	UserstatOff   bool            `json:"userstat_off"`
	Users         []UserPerfDelta `json:"users"`
}

type liveHistoryResp struct {
	Ts          time.Time         `json:"ts"`
	Window      string            `json:"window"`
	SampleCount int               `json:"sample_count"`
	Users       []UserHistoryStat `json:"users"`
}

// liveGlobalStatus mirrors the governor's GlobalStatus JSON (/api/v1/mysql/status).
// It is decoded into a local type so the CLI also runs against a daemon that
// predates the endpoint (the status line then reads "n/a").
type liveGlobalStatus struct {
	IntervalSec      float64 `json:"interval_sec"`
	ThreadsConnected int64   `json:"threads_connected"`
	ThreadsRunning   int64   `json:"threads_running"`
	QPS              float64 `json:"qps"`
	SelectPS         float64 `json:"select_ps"`
	InsertPS         float64 `json:"insert_ps"`
	UpdatePS         float64 `json:"update_ps"`
	DeletePS         float64 `json:"delete_ps"`
	SlowPS           float64 `json:"slow_ps"`
	BytesInPS        float64 `json:"bytes_in_ps"`
	BytesOutPS       float64 `json:"bytes_out_ps"`
	TmpDiskTablesPS  float64 `json:"tmp_disk_tables_ps"`
	RowLockWaitsPS   float64 `json:"row_lock_waits_ps"`
	BufferPoolHitPct float64 `json:"buffer_pool_hit_pct"`
}

type liveStatusResp struct {
	Current *liveGlobalStatus  `json:"current"`
	Series  []liveGlobalStatus `json:"series"`
	Error   string             `json:"error"`
}

type liveDigestsResp struct {
	WindowSec float64      `json:"window_sec"`
	Available bool         `json:"available"`
	ReadOK    bool         `json:"read_ok"`
	Digests   []DigestStat `json:"digests"`
	Error     string       `json:"error"`
}

func fetchLiveJSON(url string, v any) error {
	resp, err := clihttp.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := governorRespError(resp); err != nil {
		return err
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// --------------------------------------------------------------------------
// UI-local ring buffer (connection trend; the server series comes from /status)
// --------------------------------------------------------------------------

const trendLen = 150 // ~5 min at 2 s ticks

type uiRing struct {
	buf  [trendLen]float64
	head int
	size int
}

func (r *uiRing) push(v float64) {
	r.buf[r.head] = v
	r.head = (r.head + 1) % trendLen
	if r.size < trendLen {
		r.size++
	}
}

// slice returns the last n values in chronological order.
func (r *uiRing) slice(n int) []float64 {
	if n > r.size {
		n = r.size
	}
	if n < 0 {
		n = 0
	}
	out := make([]float64, n)
	for i := 0; i < n; i++ {
		idx := (r.head - n + i + trendLen) % trendLen
		out[i] = r.buf[idx]
	}
	return out
}

// --------------------------------------------------------------------------
// Model
// --------------------------------------------------------------------------

const (
	liveTick         = 2 * time.Second
	liveHistoryEvery = 30 * time.Second // the 1h history moves slowly
	liveDigestsEvery = 30 * time.Second // the governor refreshes digests once a minute
)

type liveView int

const (
	viewOverview liveView = iota
	viewCharts
	viewKills
	viewDigests
)

type livePanel int

// The overview's four panels, in tab order.
const (
	panelConns livePanel = iota
	panelQueries
	panelCPU
	panelHist
	livePanels
)

// userPanel: the panel's rows are users (enter = user summary, u = queries).
func (p livePanel) userPanel() bool { return p == panelConns || p == panelCPU || p == panelHist }

type liveTickMsg time.Time

// liveKillMsg is the answer to a kill the operator confirmed.
type liveKillMsg struct {
	pid    int64
	user   string
	action string
	err    error
}

// liveKillFunc posts the kill; a var so tests can observe it.
var liveKillFunc = func(baseURL string, p Process, connection bool, users, dbs []string) (userKillResp, error) {
	typ := "query"
	if connection {
		typ = "connection"
	}
	return postUserKill(baseURL, strconv.FormatInt(p.ID, 10), typ, p.User, p.TimeSec, statementHash(p.Info), users, dbs)
}

const liveFlashFor = 8 * time.Second

// liveDataMsg is one fetch round. hist is nil when history was not due.
type liveDataMsg struct {
	at        time.Time
	state     GovernorState
	stateErr  error
	cpu       liveCPUResp
	cpuErr    error
	hist      *liveHistoryResp
	histErr   error
	status    liveStatusResp
	statusErr error
	digests   *liveDigestsResp // nil when not due
	digestErr error
}

type liveModel struct {
	baseURL    string
	filterUser string
	filterDB   string

	th   tui.Theme
	w, h int

	view  liveView
	focus livePanel

	conns   *tui.Table
	queries *tui.Table
	cpuT    *tui.Table
	histT   *tui.Table
	kills   *tui.Table
	digest  *tui.Table

	modal *tui.Modal
	// confirmKill is the connection the open confirm modal asks about.
	confirmKill *Process
	flash       string
	flashLvl    tui.Level
	flashAt     time.Time
	input       tui.LineInput
	inputT      *tui.Table // the table the filter prompt edits

	state      GovernorState
	cpu        liveCPUResp
	hist       liveHistoryResp
	histAt     time.Time
	status     liveStatusResp
	statusErr  string
	digests    liveDigestsResp
	digestsAt  time.Time
	digestErr  string
	lastErr    string
	lastUpdate time.Time
	paused     bool
	inflight   bool

	host   string // this server's name, when the daemon is local
	blocks bool   // view 2 draws ▁…█ instead of braille

	rbTotal, rbActive uiRing
	// Per perf window (the /cpu deltas): queries, average latency and CPU
	// seconds summed over the users, as the termui UI charted them.
	rbQueries, rbLat, rbCPU uiRing
	cpuSig                  string
}

// perfSignature identifies one perf window by its deltas. Two windows with
// exactly the same numbers for every user would merge into one point.
func perfSignature(c liveCPUResp) string {
	var b strings.Builder
	for _, u := range c.Users {
		fmt.Fprintf(&b, "%s|%g|%g|%d|%g;", u.User, u.CPUSec, u.BusySec, u.QueryCount, u.AvgQueryMsec)
	}
	return b.String()
}

func newLiveModel(baseURL, filterUser, filterDB string) *liveModel {
	return &liveModel{
		baseURL:    baseURL,
		filterUser: filterUser,
		filterDB:   filterDB,
		th:         tui.DefaultTheme(),
		w:          120,
		h:          40,
		conns:      tui.NewTable(connColumns()...),
		queries:    tui.NewTable(queryColumns()...),
		cpuT:       tui.NewTable(cpuColumns()...),
		histT:      tui.NewTable(histColumns()...),
		kills:      tui.NewTable(killColumns()...),
		digest:     tui.NewTable(digestColumns()...),
		focus:      panelQueries,
		input:      tui.LineInput{Prompt: "filter: "},
	}
}

func mysqlLiveUI(baseURL, filterUser, filterDB string) error {
	m := newLiveModel(baseURL, filterUser, filterDB)
	m.host = localHostname(baseURL)
	_, err := tea.NewProgram(m).Run()
	return err
}

// localHostname is this machine's name when baseURL is the local daemon
// (the header shows which server you are looking at); "" otherwise.
func localHostname(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	switch u.Hostname() {
	case "127.0.0.1", "localhost", "::1":
		if h, err := os.Hostname(); err == nil {
			return h
		}
	}
	return ""
}

func (m *liveModel) Init() tea.Cmd {
	m.inflight = true
	// The terminal's background picks the dark or light palette; one that
	// does not answer keeps the default, which reads on both.
	return tea.Batch(m.fetchCmd(true, true), liveTickCmd(), tea.RequestBackgroundColor)
}

func liveTickCmd() tea.Cmd {
	return tea.Tick(liveTick, func(t time.Time) tea.Msg { return liveTickMsg(t) })
}

func (m *liveModel) liveURL(path string) string {
	q := url.Values{}
	if m.filterUser != "" {
		q.Set("user", m.filterUser)
	}
	if m.filterDB != "" {
		q.Set("db", m.filterDB)
	}
	full := strings.TrimRight(m.baseURL, "/") + path
	if enc := q.Encode(); enc != "" {
		if strings.Contains(full, "?") {
			return full + "&" + enc
		}
		return full + "?" + enc
	}
	return full
}

// fetchCmd reads the governor's published state. Runs off the UI goroutine.
func (m *liveModel) fetchCmd(withHistory, withDigests bool) tea.Cmd {
	stateURL := m.liveURL("/api/v1/mysql/state")
	cpuURL := m.liveURL("/api/v1/mysql/cpu")
	histURL := m.liveURL("/api/v1/mysql/history?window=1h&top=50")
	statusURL := strings.TrimRight(m.baseURL, "/") + "/api/v1/mysql/status?n=120"
	// Digests are keyed by schema, not by user: --db narrows them to that
	// schema, --user cannot (the view then says it shows every schema).
	digestURL := strings.TrimRight(m.baseURL, "/") + "/api/v1/mysql/digests?top=100"
	if m.filterDB != "" {
		digestURL += "&schema=" + url.QueryEscape(m.filterDB)
	}
	return func() tea.Msg {
		d := liveDataMsg{at: time.Now()}
		d.stateErr = fetchLiveJSON(stateURL, &d.state)
		if d.stateErr != nil {
			return d
		}
		d.cpuErr = fetchLiveJSON(cpuURL, &d.cpu)
		d.statusErr = fetchLiveJSON(statusURL, &d.status)
		if withDigests {
			var dg liveDigestsResp
			if d.digestErr = fetchLiveJSON(digestURL, &dg); d.digestErr == nil {
				d.digests = &dg
			}
		}
		if withHistory {
			var h liveHistoryResp
			if d.histErr = fetchLiveJSON(histURL, &h); d.histErr == nil {
				d.hist = &h
			}
		}
		return d
	}
}

// --------------------------------------------------------------------------
// Update
// --------------------------------------------------------------------------

func (m *liveModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m, nil

	case tea.BackgroundColorMsg:
		m.th = tui.ThemeFor(msg.IsDark())
		return m, nil

	case liveTickMsg:
		cmds := []tea.Cmd{liveTickCmd()}
		if !m.paused && !m.inflight {
			m.inflight = true
			cmds = append(cmds, m.fetchCmd(time.Since(m.histAt) >= liveHistoryEvery, time.Since(m.digestsAt) >= liveDigestsEvery))
		}
		return m, tea.Batch(cmds...)

	case liveDataMsg:
		m.inflight = false
		m.applyData(msg)
		return m, nil

	case liveKillMsg:
		m.flashAt = time.Now()
		if msg.err != nil {
			m.flash, m.flashLvl = fmt.Sprintf("%s pid %d (%s) failed: %v", msg.action, msg.pid, msg.user, msg.err), tui.LevelCrit
		} else {
			m.flash, m.flashLvl = fmt.Sprintf("%s pid %d (%s): OK", msg.action, msg.pid, msg.user), tui.LevelOK
		}
		if !m.inflight {
			m.inflight = true
			return m, m.fetchCmd(false, false)
		}
		return m, nil

	case tea.KeyPressMsg:
		return m, m.handleKey(msg)
	}
	return m, nil
}

func (m *liveModel) applyData(d liveDataMsg) {
	m.lastUpdate = d.at
	m.lastErr = ""
	if d.stateErr != nil {
		m.lastErr = d.stateErr.Error()
		return
	}
	m.state = scopeLiveState(d.state, m.filterUser, m.filterDB)
	if d.cpuErr != nil {
		m.lastErr = "cpu: " + d.cpuErr.Error()
	} else {
		m.cpu = d.cpu
		// One chart point per perf window, not per UI tick or governor poll:
		// the governor recomputes the deltas every few polls and republishes
		// them in between, and /cpu's ts is the time of the request. So the
		// key is the deltas themselves.
		if sig := perfSignature(d.cpu); d.cpu.PerfSchemaOK && len(d.cpu.Users) > 0 && sig != m.cpuSig {
			m.cpuSig = sig
			var q int64
			var cpuS, weighted float64
			for _, u := range d.cpu.Users {
				q += u.QueryCount
				cpuS += u.CPUSec
				weighted += float64(u.QueryCount) * u.AvgQueryMsec
			}
			m.rbQueries.push(float64(q))
			m.rbCPU.push(cpuS)
			if q > 0 {
				m.rbLat.push(weighted / float64(q))
			} else {
				m.rbLat.push(0)
			}
		}
	}
	if d.hist != nil {
		m.hist = *d.hist
		m.histAt = d.at
	} else if d.histErr != nil && m.lastErr == "" {
		m.lastErr = "history: " + d.histErr.Error()
	}
	if d.statusErr != nil {
		m.status = liveStatusResp{}
		m.statusErr = d.statusErr.Error()
	} else {
		m.status = d.status
		m.statusErr = d.status.Error
	}
	if d.digests != nil {
		m.digests = *d.digests
		m.digestsAt = d.at
		m.digestErr = d.digests.Error
	} else if d.digestErr != nil {
		m.digestErr = d.digestErr.Error()
		m.digestsAt = d.at // retry on the normal cadence, not every tick
	}
	m.rbTotal.push(float64(m.state.TotalConn))
	m.rbActive.push(float64(m.state.ActiveConn))
	m.rebuildTables()
}

// scopeLiveState applies --user/--db to the admin's unfiltered /state, so the
// panels show what the header's "scope" says (the /cpu and /history reads
// already take the filter). Query text is kept: this is the admin's own
// terminal. The values are the CLI's comma lists, read like the daemon's
// parseMultiParam (trimmed, lower-cased, globs allowed).
//
// The daemon's scoped filter matches a user row on the user name alone, so a
// --db-only scope would show no users; here a user is kept when one of its
// connections is in a matching database.
func scopeLiveState(s GovernorState, user, db string) GovernorState {
	users, dbs := splitLiveFilter(user), splitLiveFilter(db)
	if len(users) == 0 && len(dbs) == 0 {
		return s
	}
	out := filterGovernorStateText(s, users, dbs, true)
	out.Global = s.Global // server-wide, like MaxConn
	if len(users) == 0 {
		inScope := map[string]bool{}
		for _, p := range s.Processes {
			if userDBMatch(p.User, p.DB, nil, dbs) {
				inScope[p.User] = true
			}
		}
		out.TotalConn, out.ActiveConn, out.SleepConn, out.LockedConn = 0, 0, 0, 0
		out.PerUser = nil
		for _, u := range s.PerUser {
			if inScope[u.User] {
				out.PerUser = append(out.PerUser, u)
				out.TotalConn += u.Total
				out.ActiveConn += u.Active
				out.SleepConn += u.Sleeping
				out.LockedConn += u.Locked
			}
		}
		out.ConnPct = 0
		if out.MaxConn > 0 {
			out.ConnPct = float64(out.TotalConn) / float64(out.MaxConn) * 100
		}
	}
	return out
}

func splitLiveFilter(v string) []string {
	var out []string
	for _, part := range strings.Split(v, ",") {
		if s := strings.TrimSpace(strings.ToLower(part)); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (m *liveModel) rebuildTables() {
	m.conns.SetRows(buildConnRows(m.state))
	m.queries.SetRows(buildQueryRows(m.state))
	m.cpuT.SetRows(buildCPURows(m.state, m.cpu))
	m.histT.SetRows(buildHistRows(m.state, m.hist))
	m.kills.SetRows(buildKillRows(m.state.RecentKills))
	m.digest.SetRows(buildDigestRows(m.digests.Digests))
}

// activeTable is the table the cursor keys act on.
func (m *liveModel) activeTable() *tui.Table {
	switch m.view {
	case viewKills:
		return m.kills
	case viewDigests:
		return m.digest
	case viewOverview:
		return m.panelTable(m.focus)
	}
	return nil
}

func (m *liveModel) panelTable(p livePanel) *tui.Table {
	switch p {
	case panelConns:
		return m.conns
	case panelCPU:
		return m.cpuT
	case panelHist:
		return m.histT
	}
	return m.queries
}

func (m *liveModel) handleKey(k tea.KeyPressMsg) tea.Cmd {
	key := k.String()
	if key == "ctrl+c" {
		return tea.Quit
	}

	// Filter prompt owns the keyboard while active; the table follows each key.
	if m.input.Active {
		m.input.HandleKey(k)
		if m.inputT != nil {
			m.inputT.SetFilter(m.input.Value)
		}
		return nil
	}

	// The kill confirmation: y kills the statement, C the connection, any
	// other key cancels. Nothing is killed without one of those two keys.
	if m.confirmKill != nil {
		switch key { // reading the statement first is allowed
		case "up":
			m.modal.Scroll(-1)
			return nil
		case "down":
			m.modal.Scroll(1)
			return nil
		case "pgup":
			m.modal.PageUp()
			return nil
		case "pgdown":
			m.modal.PageDown()
			return nil
		}
		p := *m.confirmKill
		m.confirmKill, m.modal = nil, nil
		switch key {
		case "y":
			return m.killCmd(p, false)
		case "C":
			return m.killCmd(p, true)
		}
		m.flash, m.flashLvl, m.flashAt = "kill cancelled", tui.LevelDim, time.Now()
		return nil
	}

	// A modal owns the keyboard while open.
	if m.modal != nil {
		switch key {
		case "esc", "q", "enter", "?":
			m.modal = nil
		case "up", "k":
			m.modal.Scroll(-1)
		case "down", "j":
			m.modal.Scroll(1)
		case "pgup", "b":
			m.modal.PageUp()
		case "pgdown", "space", "f":
			m.modal.PageDown()
		}
		return nil
	}

	t := m.activeTable()
	switch key {
	case "q":
		return tea.Quit
	case "?", "h":
		m.modal = tui.NewModal("cfm mysqltop — keys", tui.HelpText(liveHelpSections()))
		m.modal.Footer = "esc close"
	case "1":
		m.view = viewOverview
	case "2", "x":
		if m.view == viewCharts {
			m.view = viewOverview
		} else {
			m.view = viewCharts
		}
	case "3":
		m.view = viewKills
	case "4":
		m.view = viewDigests
	case "tab":
		if m.view == viewOverview {
			m.focus = (m.focus + 1) % livePanels
		}
	case "shift+tab":
		if m.view == viewOverview {
			m.focus = (m.focus + livePanels - 1) % livePanels
		}
	case "b":
		if m.view == viewCharts {
			m.blocks = !m.blocks
		}
	case "p", "space":
		m.paused = !m.paused
	case "r":
		m.paused = false
		if !m.inflight {
			m.inflight = true
			return m.fetchCmd(true, true)
		}
	case "up", "k":
		if t != nil {
			t.Move(-1)
		}
	case "down", "j":
		if t != nil {
			t.Move(1)
		}
	case "pgup":
		if t != nil {
			t.PageUp()
		}
	case "pgdown":
		if t != nil {
			t.PageDown()
		}
	case "home", "g":
		if t != nil {
			t.Home()
		}
	case "end", "G":
		if t != nil {
			t.End()
		}
	case "s", ">":
		if t != nil {
			t.NextSort()
		}
	case "S", "<":
		if t != nil {
			c, _ := t.Sort()
			if c >= 0 {
				t.SortBy(c) // same column again flips the direction
			}
		}
	case "/":
		if t != nil {
			m.inputT = t
			m.input.Value = t.Filter()
			m.input.Start()
		}
	case "esc":
		if t != nil && t.Filtered() {
			t.ClearFilters()
		}
	case "u":
		// On a user row: show only that user's queries.
		if m.view == viewOverview && m.focus.userPanel() {
			if r, ok := m.panelTable(m.focus).Selected(); ok {
				m.queries.ClearFilters()
				m.queries.SetColumnFilter(queryColUser, r.ID) // exact: chris is not chris_wp
				m.focus = panelQueries
			}
		}
	case "enter":
		m.openDetail()
	case "K":
		m.askKill()
	}
	return nil
}

// askKill opens the confirmation for the connection under the cursor
// (running queries panel only).
func (m *liveModel) askKill() {
	if m.view != viewOverview || m.focus != panelQueries {
		m.flash, m.flashLvl, m.flashAt = "K kills from the running queries panel (tab to it)", tui.LevelDim, time.Now()
		return
	}
	r, ok := m.queries.Selected()
	if !ok {
		return
	}
	pid, _ := strconv.ParseInt(r.ID, 10, 64)
	for _, p := range m.state.Running {
		if p.ID != pid {
			continue
		}
		p := p
		var b strings.Builder
		fmt.Fprintf(&b, "pid %d  user %s  db %s  running %s  state %s\n\n", p.ID, p.User, dash(p.DB), formatAge(p.TimeSec), dash(p.State))
		if IsExemptUser(p.User) {
			b.WriteString("WARNING: " + p.User + " is a panel/system account the governor never kills.\n\n")
		}
		if n := m.waitersOf(p.ID); n > 0 {
			fmt.Fprintf(&b, "It blocks %d waiting connection(s).\n\n", n)
		}
		b.WriteString(strings.TrimSpace(p.Info))
		b.WriteString("\n\ny = KILL QUERY (the statement stops, the connection stays)\n")
		b.WriteString("C = KILL CONNECTION (drops the whole connection)\n")
		b.WriteString("any other key cancels")
		m.confirmKill = &p
		m.modal = tui.NewModal(fmt.Sprintf("Kill connection %d?", p.ID), b.String())
		m.modal.Footer = "y kill query  C kill connection  ↑/↓ read  other key: cancel"
		return
	}
}

func (m *liveModel) waitersOf(pid int64) int {
	for _, lg := range m.state.LockGraph {
		if lg.Blocker.ID == pid {
			return len(lg.Waiters)
		}
	}
	return 0
}

// killCmd posts the kill through the daemon (ManualKill: audited in the
// governor's kill ring and history like any other action). The daemon
// re-reads the connection live and refuses it if it now belongs to another
// user or runs a statement younger than the one on screen.
func (m *liveModel) killCmd(p Process, connection bool) tea.Cmd {
	var users, dbs []string
	if m.filterUser != "" {
		users = []string{m.filterUser}
	}
	if m.filterDB != "" {
		dbs = []string{m.filterDB}
	}
	baseURL := m.baseURL
	action := "KILL QUERY"
	if connection {
		action = "KILL CONNECTION"
	}
	return func() tea.Msg {
		_, err := liveKillFunc(baseURL, p, connection, users, dbs)
		return liveKillMsg{pid: p.ID, user: p.User, action: action, err: err}
	}
}

func (m *liveModel) openDetail() {
	switch {
	case m.view == viewKills:
		if r, ok := m.kills.Selected(); ok {
			for _, k := range m.state.RecentKills {
				if killRowID(k) == r.ID {
					m.modal = tui.NewModal("Governor action", killDetail(k))
					break
				}
			}
		}
	case m.view == viewDigests:
		if r, ok := m.digest.Selected(); ok {
			for _, d := range m.digests.Digests {
				if digestRowID(d) == r.ID {
					m.modal = tui.NewModal("Statement digest", digestDetail(d, m.digests.WindowSec))
					break
				}
			}
		}
	case m.view == viewOverview && m.focus == panelQueries:
		if r, ok := m.queries.Selected(); ok {
			pid, _ := strconv.ParseInt(r.ID, 10, 64)
			for _, p := range m.state.Running {
				if p.ID == pid {
					m.modal = tui.NewModal(fmt.Sprintf("Connection %d", p.ID), processDetail(p, m.state))
					break
				}
			}
		}
	case m.view == viewOverview && m.focus.userPanel():
		if r, ok := m.panelTable(m.focus).Selected(); ok {
			m.modal = tui.NewModal("User "+r.ID, userDetail(r.ID, m.state, m.cpu, m.hist))
		}
	}
	if m.modal != nil {
		m.modal.Footer = "↑/↓ scroll  esc close"
	}
}

// --------------------------------------------------------------------------
// View
// --------------------------------------------------------------------------

func (m *liveModel) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "cfm mysqltop"
	return v
}

func (m *liveModel) render() string {
	w, h := m.w, m.h
	if w < 60 || h < 15 {
		return tui.Block(fmt.Sprintf("terminal too small (%dx%d, need 60x15) — q quits", w, h), w, h)
	}

	top := []string{m.headerLine(w), m.statusLine(w), m.gauge(w)}
	var bottom string
	if m.input.Active {
		bottom = m.input.View(m.th, w)
	} else {
		bottom = m.footer(w)
	}
	bodyH := h - lipgloss.Height(strings.Join(top, "\n")) - 1

	var body string
	switch m.view {
	case viewCharts:
		body = m.chartsView(w, bodyH)
	case viewDigests:
		f := m.panelFrame("Top statements", m.digest)
		if m.digests.WindowSec > 0 {
			f.Badge += fmt.Sprintf(" · last %.0fs", m.digests.WindowSec)
		}
		if m.filterUser != "" && m.filterDB == "" {
			f.Hint = "every schema: digests have no user"
		}
		content := m.digest.View(m.th, w-2, bodyH-2, true)
		if why := m.digestNote(); why != "" {
			content = m.th.LevelStyle(tui.LevelDim).Render(why)
		}
		body = tui.FramedPanel(m.th, f, content, w, bodyH, true)
	case viewKills:
		body = tui.FramedPanel(m.th, m.panelFrame("Governor actions", m.kills), m.kills.View(m.th, w-2, bodyH-2, true), w, bodyH, true)
	default:
		body = m.overview(w, bodyH)
	}

	screen := strings.Join(append(top, body, bottom), "\n")
	if m.modal != nil {
		return m.modal.View(m.th, w, h)
	}
	return screen
}

// digestNote explains an empty digests view; "" when there is data to show.
func (m *liveModel) digestNote() string {
	switch {
	case len(m.digests.Digests) > 0:
		return ""
	case m.digestErr != "":
		return "statement digests n/a: " + tui.Clean(m.digestErr)
	case m.digestsAt.IsZero():
		return "loading…"
	case !m.digests.Available:
		return "statement digests n/a (performance_schema off on this server)"
	case !m.digests.ReadOK:
		return "the governor's last digest read failed; retrying next minute"
	case m.digests.WindowSec == 0:
		return "the governor reads digests once a minute: the first window is ready after its second read"
	}
	return "no statement ran in the last window"
}

// panelFrame is a table panel's top edge: the name, the row count (shown /
// total and the filters when filtered) as the badge.
func (m *liveModel) panelFrame(name string, t *tui.Table) tui.Frame {
	if !t.Filtered() {
		return tui.Frame{Title: name, Badge: strconv.Itoa(t.Len())}
	}
	b := fmt.Sprintf("%d/%d", t.Len(), t.Total())
	if t == m.queries {
		if u := t.ColumnFilter(queryColUser); u != "" {
			b += fmt.Sprintf(" user=%q", u)
		}
	}
	if f := t.Filter(); f != "" {
		b += fmt.Sprintf(" filter=%q", f)
	}
	return tui.Frame{Title: name, Badge: tui.Clean(b)}
}

// headerLine is the app bar: the brand, the host, the server, the governor
// mode on the left; live / paused, errors, the last flash and the time on
// the right.
func (m *liveModel) headerLine(w int) string {
	bold := lipgloss.NewStyle().Bold(true)
	muted := tui.Fg(m.th.Muted)
	left := m.th.Pill("◆ mysqltop")
	if m.host != "" {
		left += " " + bold.Render(tui.Clean(m.host))
	}
	if m.state.Flavor != "" {
		left += "  " + muted.Render(tui.Clean(m.state.Flavor))
	}
	if m.state.Mode != "" {
		lvl := tui.LevelNormal
		if m.state.Mode == "enforce" {
			lvl = tui.LevelWarn
		}
		left += "  " + m.th.Badge(strings.ToUpper(tui.Clean(m.state.Mode)), lvl)
	}
	if m.filterUser != "" || m.filterDB != "" {
		left += "  " + muted.Render(tui.Clean(fmt.Sprintf("scope user=%q db=%q", m.filterUser, m.filterDB)))
	}

	var right []string
	if m.flash != "" && time.Since(m.flashAt) < liveFlashFor {
		right = append(right, m.th.LevelStyle(m.flashLvl).Render(tui.Clean(m.flash)))
	}
	if m.lastErr != "" {
		right = append(right, m.th.LevelStyle(tui.LevelCrit).Render("err: "+tui.Clean(m.lastErr)))
	}
	switch {
	case m.paused:
		right = append(right, m.th.Badge("PAUSED", tui.LevelWarn))
	case m.lastErr == "" && !m.lastUpdate.IsZero():
		right = append(right, tui.Fg(m.th.OK).Render("●")+muted.Render(" live"))
	}
	if !m.lastUpdate.IsZero() {
		right = append(right, bold.Render(m.lastUpdate.Format("15:04:05")))
	}
	return spreadLine(left, strings.Join(right, "  "), w)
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

// gauge is the connection pressure panel (all views): the connections as a
// stacked bar of max_connections (active, locked, sleeping, other), the
// share in use as a badge coloured by level, and the counts behind it.
func (m *liveModel) gauge(w int) string {
	s := m.state
	bold := lipgloss.NewStyle().Bold(true)
	muted := tui.Fg(m.th.Muted)
	other := max(s.TotalConn-s.ActiveConn-s.SleepConn-s.LockedConn, 0)
	item := func(c color.Color, label string, n int) string {
		return tui.Fg(c).Render("●") + muted.Render(" "+label+" ") + bold.Render(strconv.Itoa(n))
	}
	parts := []string{item(m.th.Accent, "active", s.ActiveConn), item(m.th.Sleep, "sleep", s.SleepConn)}
	lockCol := m.th.Faint
	if s.LockedConn > 0 {
		lockCol = m.th.Crit
	}
	parts = append(parts, item(lockCol, "locked", s.LockedConn))
	if other > 0 {
		parts = append(parts, item(m.th.Faint, "other", other))
	}
	if s.MaxConn > 0 {
		parts = append(parts, item(m.th.Track, "free", max(s.MaxConn-s.TotalConn, 0)))
	}
	if n := len(s.LockGraph); n > 0 {
		parts = append(parts, m.th.LevelStyle(tui.LevelCrit).Render(fmt.Sprintf("%d blocker(s)", n)))
	}
	legend := strings.Join(parts, "  ")
	inner := w - 2
	barW := max(inner-2-lipgloss.Width(legend)-2, 10)
	scale := float64(max(s.MaxConn, s.TotalConn))
	bar := m.th.Stack(scale, barW,
		tui.Segment{Value: float64(s.ActiveConn), Color: m.th.Accent},
		tui.Segment{Value: float64(s.LockedConn), Color: m.th.Crit},
		tui.Segment{Value: float64(s.SleepConn), Color: m.th.Sleep},
		tui.Segment{Value: float64(other), Color: m.th.Faint})
	f := tui.Frame{Title: "Connection pressure",
		Badge: fmt.Sprintf("%d/%d ", s.TotalConn, s.MaxConn) + m.th.Badge(fmt.Sprintf("%.0f%%", s.ConnPct), tui.PctLevel(s.ConnPct)),
		Hint:  "warn ≥70% · crit ≥85%"}
	return tui.FramedPanel(m.th, f, tui.Fit(" "+bar+"  "+legend, inner), w, 3, false)
}

// overview is the four panels of the termui UI: connections and running
// queries on top, CPU / queries and the 1h history below; the left column
// takes 38%, or up to half the screen when that is what its columns need.
func (m *liveModel) overview(w, h int) string {
	leftW := min(max(w*38/100, min(54, w/2)), w-20)
	rightW := w - leftW
	topH := max(h/2, 6)
	botH := h - topH
	panel := func(p livePanel, name string, pw, ph int) string {
		t := m.panelTable(p)
		f := m.focus == p
		content := t.View(m.th, pw-2, ph-2, f)
		if p == panelCPU {
			if why := cpuNote(m.cpu); why != "" {
				content = m.th.LevelStyle(tui.LevelDim).Render(strings.Join(tui.Wrap(why, pw-2), "\n"))
			}
		}
		fr := m.panelFrame(name, t)
		switch p {
		case panelQueries:
			if n := len(m.state.LockGraph); n > 0 {
				waiting := 0
				for _, g := range m.state.LockGraph {
					waiting += len(g.Waiters)
				}
				fr.Hint = fmt.Sprintf("%d blocking · %d waiting", n, waiting)
			}
		case panelHist:
			fr.Badge += " · 1h"
		}
		return tui.FramedPanel(m.th, fr, content, pw, ph, f)
	}
	top := lipgloss.JoinHorizontal(lipgloss.Top,
		panel(panelConns, "Connections", leftW, topH),
		panel(panelQueries, "Running queries", rightW, topH))
	if botH < 3 {
		return top
	}
	bottom := lipgloss.JoinHorizontal(lipgloss.Top,
		panel(panelCPU, "CPU / queries", leftW, botH),
		panel(panelHist, "History", rightW, botH))
	return lipgloss.JoinVertical(lipgloss.Left, top, bottom)
}

// statusLine is the server's own counters: labels muted, values bold.
func (m *liveModel) statusLine(w int) string {
	g := m.status.Current
	if g == nil {
		why := "n/a"
		if m.statusErr != "" {
			why = "n/a (" + tui.Clean(m.statusErr) + ")"
		}
		return m.th.LevelStyle(tui.LevelDim).Render(tui.Fit(" Server "+why, w))
	}
	if g.IntervalSec == 0 {
		return m.th.LevelStyle(tui.LevelDim).Render(tui.Fit(
			fmt.Sprintf(" Server running %d  (rates after the next governor poll)", g.ThreadsRunning), w))
	}
	muted := tui.Fg(m.th.Muted)
	kv := func(k, v string, l tui.Level) string {
		st := lipgloss.NewStyle().Bold(true)
		if l != tui.LevelNormal {
			st = m.th.LevelStyle(l).Bold(true)
		}
		return muted.Render(k+" ") + st.Render(v)
	}
	slowL := tui.LevelNormal
	if g.SlowPS > 0 {
		slowL = tui.LevelWarn
	}
	hit, hitL := "-", tui.LevelNormal
	if g.BufferPoolHitPct >= 0 {
		hit, hitL = fmt.Sprintf("%.1f%%", g.BufferPoolHitPct), tui.LevelOK
		if g.BufferPoolHitPct < 95 {
			hitL = tui.LevelWarn
		}
	}
	sep := tui.Fg(m.th.Border).Render(" │ ")
	line := " " + strings.Join([]string{
		kv("QPS", fmtRate(g.QPS), tui.LevelNormal) + " " + m.th.Spark(statusSeries(m.status.Series, func(s liveGlobalStatus) float64 { return s.QPS }), 12),
		kv("sel", fmtRate(g.SelectPS), tui.LevelNormal) + " " + kv("ins", fmtRate(g.InsertPS), tui.LevelNormal) + " " +
			kv("upd", fmtRate(g.UpdatePS), tui.LevelNormal) + " " + kv("del", fmtRate(g.DeletePS), tui.LevelNormal),
		kv("slow", fmt.Sprintf("%.2f/s", g.SlowPS), slowL),
		kv("running", strconv.FormatInt(g.ThreadsRunning, 10), tui.LevelNormal),
		kv("bp hit", hit, hitL),
		kv("in", fmtBytes(g.BytesInPS)+"/s", tui.LevelNormal) + " " + kv("out", fmtBytes(g.BytesOutPS)+"/s", tui.LevelNormal),
	}, sep)
	return tui.Fit(line, w)
}

// footer is the view tabs on the left and the keys on the right.
func (m *liveModel) footer(w int) string {
	active := map[liveView]int{viewOverview: 0, viewCharts: 1, viewKills: 2, viewDigests: 3}[m.view]
	tabs := tui.Tabs(m.th, []string{"1 Overview", "2 Trends", "3 Actions", "4 Statements"}, active)
	tw := lipgloss.Width(tabs)
	if tw+20 > w {
		return tui.HelpBar(m.th, w, liveHelpBar(m.view))
	}
	keys := tui.HelpBar(m.th, w-tw-2, liveHelpBar(m.view))
	return tabs + "  " + keys
}

// chartsView (view 2) is the trends: four charts (queries/s, connections,
// threads running, row lock waits), the rest as sparklines, and the lock
// graph as a tree. b switches the charts between braille and blocks.
func (m *liveModel) chartsView(w, h int) string {
	bottomH := min(max(h/3, 7), h)
	chartH := (h - bottomH) / 2
	if chartH < 5 {
		bottomH, chartH = h, 0
	}
	leftW := w / 2
	rightW := w - leftW
	pick := func(f func(liveGlobalStatus) float64) []float64 { return statusSeries(m.status.Series, f) }

	var rows []string
	if chartH > 0 {
		hasStatus := len(m.status.Series) > 0
		step := m.statusStep()
		r2H := (h - bottomH) - chartH
		maxConn := float64(m.state.MaxConn)
		r1 := lipgloss.JoinHorizontal(lipgloss.Top,
			m.chartPanel("Queries / s", pick(func(g liveGlobalStatus) float64 { return g.QPS }), hasStatus, step, 0, fmtRate, leftW, chartH, nil, nil),
			m.chartPanel("Connections", m.rbTotal.slice(trendLen), true, liveTick.Seconds(), maxConn, func(v float64) string { return strconv.FormatFloat(v, 'f', 0, 64) },
				rightW, chartH, m.th.OK, m.th.Warn))
		r2 := lipgloss.JoinHorizontal(lipgloss.Top,
			m.chartPanel("Threads running", pick(func(g liveGlobalStatus) float64 { return float64(g.ThreadsRunning) }), hasStatus, step, 0,
				func(v float64) string { return strconv.FormatFloat(v, 'f', 0, 64) }, leftW, r2H, m.th.Accent2, nil),
			m.chartPanel("Row lock waits / s", pick(func(g liveGlobalStatus) float64 { return g.RowLockWaitsPS }), hasStatus, step, 0,
				func(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) }, rightW, r2H, m.th.Warn, m.th.Crit))
		rows = append(rows, r1, r2)
	}
	more := tui.FramedPanel(m.th, tui.Frame{Title: "More", Badge: "per governor poll"}, m.moreSparks(leftW-2), leftW, bottomH, false)
	waiting := 0
	for _, g := range m.state.LockGraph {
		waiting += len(g.Waiters)
	}
	lf := tui.Frame{Title: "Lock graph", Badge: fmt.Sprintf("%d blocker(s) · %d waiting", len(m.state.LockGraph), waiting)}
	if len(m.state.LockGraph) > 0 {
		lf.Hint = "K on the blocker (view 1) frees them"
	}
	lock := tui.FramedPanel(m.th, lf, lockTree(m.th, m.state.LockGraph, rightW-2), rightW, bottomH, false)
	rows = append(rows, lipgloss.JoinHorizontal(lipgloss.Top, more, lock))
	return lipgloss.JoinVertical(lipgloss.Left, rows...)
}

// statusStep is the spacing of the /status series: the average interval of
// its samples (the governor's poll, which is configurable); 5 s before any.
func (m *liveModel) statusStep() float64 {
	sum, n := 0.0, 0
	for _, g := range m.status.Series {
		if g.IntervalSec > 0 {
			sum += g.IntervalSec
			n++
		}
	}
	if n == 0 {
		return 5
	}
	return sum / float64(n)
}

// chartPanel is one chart: the current value and min / max on its first
// line, the chart under it. stepSec is the spacing of the values (for the
// x axis label).
func (m *liveModel) chartPanel(title string, vals []float64, ok bool, stepSec, top float64, format func(float64) string, w, h int, lo, hi color.Color) string {
	inner := w - 2
	if !ok {
		return tui.FramedPanel(m.th, tui.Frame{Title: title}, m.th.LevelStyle(tui.LevelDim).Render("n/a (daemon without /api/v1/mysql/status)"), w, h, false)
	}
	if hi == nil {
		hi = m.th.Accent
	}
	if lo == nil {
		lo = m.th.SparkLo
	}
	cur, mn, mx := "-", math.Inf(1), 0.0
	for _, v := range vals {
		mn, mx = math.Min(mn, v), math.Max(mx, v)
	}
	if len(vals) > 0 {
		cur = format(vals[len(vals)-1])
	} else {
		mn = 0
	}
	head := lipgloss.NewStyle().Bold(true).Foreground(hi).Render(cur)
	stats := tui.Fg(m.th.Muted).Render(fmt.Sprintf("min %s  max %s", format(mn), format(mx)))
	// The x axis spans what the chart shows: one value per dot column
	// (braille) or per cell (blocks).
	cols := inner - 7
	if !m.blocks {
		cols *= 2
	}
	shown := min(len(vals), max(cols, 0))
	left := ""
	if shown > 1 {
		left = "-" + (time.Duration(float64(shown-1)*stepSec) * time.Second).String()
	}
	if top <= 0 {
		top = niceTop(mx)
	}
	chart := m.th.AreaChart(vals, inner, h-3, tui.ChartOpts{Top: top, Format: format, Lo: lo, Hi: hi, Left: left, Right: "now", Blocks: m.blocks})
	content := spreadLine(head, stats, inner) + "\n" + strings.Join(chart, "\n")
	return tui.FramedPanel(m.th, tui.Frame{Title: title}, content, w, h, false)
}

// niceTop rounds a chart's maximum up to 1, 2 or 5 times a power of ten,
// so the axis reads 200, not 187.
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

// moreSparks is the other server rates and the per-window CPU / query
// figures, one sparkline each.
func (m *liveModel) moreSparks(w int) string {
	labW, curW := 11, 8
	sw := max(w-labW-curW-2, 5)
	row := func(label string, vals []float64, f func(float64) string) string {
		cur := "-"
		if len(vals) > 0 {
			cur = f(vals[len(vals)-1])
		}
		return tui.Fit(tui.Fg(m.th.Muted).Render(label), labW) + tui.FitRight(lipgloss.NewStyle().Bold(true).Render(cur), curW) + "  " + m.th.Spark(vals, sw)
	}
	pick := func(f func(liveGlobalStatus) float64) []float64 { return statusSeries(m.status.Series, f) }
	f2 := func(v float64) string { return fmt.Sprintf("%.2f", v) }
	num := func(v float64) string { return strconv.FormatFloat(v, 'f', 0, 64) }
	var lines []string
	if len(m.status.Series) > 0 {
		lines = append(lines,
			row("select/s", pick(func(g liveGlobalStatus) float64 { return g.SelectPS }), fmtRate),
			row("write/s", pick(func(g liveGlobalStatus) float64 { return g.InsertPS + g.UpdatePS + g.DeletePS }), fmtRate),
			row("slow/s", pick(func(g liveGlobalStatus) float64 { return g.SlowPS }), f2),
			row("tmpdisk/s", pick(func(g liveGlobalStatus) float64 { return g.TmpDiskTablesPS }), f2),
			row("out B/s", pick(func(g liveGlobalStatus) float64 { return g.BytesOutPS }), fmtBytes))
	} else {
		lines = append(lines, m.th.LevelStyle(tui.LevelDim).Render("server rates n/a (daemon without /api/v1/mysql/status)"))
	}
	if a := m.rbActive.slice(trendLen); len(a) > 0 {
		lines = append(lines, row("active", a, num))
	}
	if q := m.rbQueries.slice(trendLen); len(q) > 0 {
		lines = append(lines,
			row("qrys/win", q, num),
			row("avg ms", m.rbLat.slice(trendLen), func(v float64) string { return fmt.Sprintf("%.1f", v) }),
			row("cpu s/win", m.rbCPU.slice(trendLen), f2))
	} else if why := cpuNote(m.cpu); why != "" {
		lines = append(lines, m.th.LevelStyle(tui.LevelDim).Render(tui.Fit(why, w)))
	}
	return strings.Join(lines, "\n")
}

func statusSeries(series []liveGlobalStatus, f func(liveGlobalStatus) float64) []float64 {
	out := make([]float64, 0, len(series))
	for _, s := range series {
		if s.IntervalSec == 0 {
			continue // first sample / after a restart: no rates
		}
		out = append(out, f(s))
	}
	return out
}

// --------------------------------------------------------------------------
// Help
// --------------------------------------------------------------------------

// liveHelpBar is the footer's keys, most needed first: the bar drops what
// does not fit from the end (q and ? are in the help overlay, which ? opens).
func liveHelpBar(v liveView) []tui.Binding {
	var bs []tui.Binding
	switch v {
	case viewOverview:
		bs = []tui.Binding{{Keys: "K", Desc: "kill"}, {Keys: "⏎", Desc: "details"}, {Keys: "tab", Desc: "panel"},
			{Keys: "u", Desc: "user's queries"}, {Keys: "/", Desc: "filter"}, {Keys: "s", Desc: "sort"}}
	case viewCharts:
		bs = []tui.Binding{{Keys: "b", Desc: "braille/blocks"}}
	case viewKills, viewDigests:
		bs = []tui.Binding{{Keys: "⏎", Desc: "details"}, {Keys: "/", Desc: "filter"}, {Keys: "s", Desc: "sort"}}
	}
	return append(bs, tui.Binding{Keys: "?", Desc: "help"}, tui.Binding{Keys: "p", Desc: "pause"},
		tui.Binding{Keys: "r", Desc: "refresh"}, tui.Binding{Keys: "q", Desc: "quit"})
}

func liveHelpSections() []tui.HelpSection {
	return []tui.HelpSection{
		{Title: "Views", Bindings: []tui.Binding{
			{Keys: "1", Desc: "overview: connections, running queries, CPU / queries, history (1h)"},
			{Keys: "2 / x", Desc: "trends: charts, the other rates, the lock graph as a tree"},
			{Keys: "  b", Desc: "charts in braille / in blocks (for a font without braille)"},
			{Keys: "3", Desc: "governor actions (kills, reaps)"},
			{Keys: "4", Desc: "top statements (digests) of the last minute, by time spent"},
			{Keys: "tab / shift+tab", Desc: "next / previous panel (overview)"},
		}},
		{Title: "Tables", Bindings: []tui.Binding{
			{Keys: "↑/↓ j/k", Desc: "move"},
			{Keys: "pgup/pgdn", Desc: "page"},
			{Keys: "g / G", Desc: "first / last row"},
			{Keys: "enter", Desc: "details: full query text, user summary, action"},
			{Keys: "/", Desc: "filter rows (words AND-ed, any column); enter keeps, esc cancels"},
			{Keys: "esc", Desc: "clear the filter"},
			{Keys: "s", Desc: "sort by the next column"},
			{Keys: "S", Desc: "reverse the sort"},
			{Keys: "u", Desc: "on a user (connections, CPU, history): show only that user's queries"},
		}},
		{Title: "Kill (running queries panel)", Bindings: []tui.Binding{
			{Keys: "K", Desc: "ask to kill the connection under the cursor"},
			{Keys: "  y", Desc: "KILL QUERY: the statement stops, the connection stays"},
			{Keys: "  C", Desc: "KILL CONNECTION: drops the connection"},
			{Keys: "", Desc: "↑/↓ scroll the statement; any other key cancels. The daemon re-reads the"},
			{Keys: "", Desc: "connection and refuses if another user or a newer statement holds it now."},
			{Keys: "", Desc: "Every kill is audited in view 3."},
		}},
		{Title: "Other", Bindings: []tui.Binding{
			{Keys: "p / space", Desc: "pause / resume"},
			{Keys: "r", Desc: "refresh now"},
			{Keys: "? / h", Desc: "this help"},
			{Keys: "q", Desc: "quit"},
		}},
		{Title: "Data", Bindings: []tui.Binding{
			{Keys: "", Desc: "Everything shown is what the daemon's governor last polled (every 5 s);"},
			{Keys: "", Desc: "this window never queries MySQL itself (a kill goes through the daemon)."},
		}},
	}
}
