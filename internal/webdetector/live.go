package webdetector

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"cfm/internal/clihttp"
	"cfm/internal/tui"
)

// `cfm webtop` live UI (Bubble Tea v2, internal/tui): the vhost list and,
// on enter (or `cfm webtop <vhost>`), one vhost's drilldown.
//
// The UI is a client of the daemon's web detector: it reads the windows the
// daemon already keeps (/webdet/top-short, /drilldown, /hot-ips,
// /suspicious, /challenge/vhosts), so an open window adds no work beyond
// those reads every 2 s. The actions (block, challenge, lockdown) go
// through the same API / CLI as their commands.

// --------------------------------------------------------------------------
// History ring (the drilldown's charts)
// --------------------------------------------------------------------------

const ringSize = 120 // 4 minutes at the 2 s tick

type ringBuf struct {
	data [ringSize]float64
	head int
	size int
}

func (r *ringBuf) push(v float64) {
	r.data[r.head] = v
	r.head = (r.head + 1) % ringSize
	if r.size < ringSize {
		r.size++
	}
}

// slice returns the last n values (at most what was pushed), oldest first.
func (r *ringBuf) slice(n int) []float64 {
	n = min(max(n, 0), r.size)
	out := make([]float64, n)
	for i := 0; i < n; i++ {
		out[i] = r.data[(r.head-n+i+ringSize)%ringSize]
	}
	return out
}

// --------------------------------------------------------------------------
// Drilldown data
// --------------------------------------------------------------------------

type liveSnapshot struct {
	// Row is the vhost's top-short row; Found is false when the vhost had
	// no request in the short window (the row is then zero).
	Row    ShortRow
	Found  bool
	Detail HostDetail

	ChallengeActive bool
	ChallengeMode   string // "manual" | "auto" | ""
	ChallengeExpiry string
	// ChallengeLockdown is the time left on the manual arm's LOCKDOWN (no
	// client exemption, vhost_lockdown.go); "" = none.
	ChallengeLockdown string
}

// Score and Reasons: the top-short row's, else the drilldown's own.
func (s liveSnapshot) Score() float64 {
	if s.Row.Score == 0 {
		return s.Detail.ShortScore
	}
	return s.Row.Score
}

func (s liveSnapshot) Reasons() []string {
	if len(s.Row.Reasons) == 0 {
		return s.Detail.ShortReasons
	}
	return s.Row.Reasons
}

func getJSON(u string, v any) error {
	r, err := clihttp.Get(u)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		return fmt.Errorf("http %s", r.Status)
	}
	return json.NewDecoder(r.Body).Decode(v)
}

func fetchLiveSnapshot(baseURL, host string) (liveSnapshot, error) {
	var snap liveSnapshot

	var top topShortCLIResponse
	if err := getJSON(baseURL+"/api/v1/webdet/top-short", &top); err != nil {
		return snap, err
	}
	for _, row := range top.Rows {
		if strings.EqualFold(row.Host, host) {
			snap.Row, snap.Found = row, true
			break
		}
	}

	var raw map[string]json.RawMessage
	if err := getJSON(baseURL+"/api/v1/webdet/drilldown?host="+url.QueryEscape(host)+"&top=25", &raw); err != nil {
		return snap, err
	}
	if b, ok := raw["short"]; ok {
		_ = json.Unmarshal(b, &snap.Detail)
	}

	var err error
	snap.ChallengeActive, snap.ChallengeMode, snap.ChallengeExpiry, snap.ChallengeLockdown, err = fetchChallengeStatus(baseURL, host)
	if err != nil {
		// The traffic is still worth drawing; the caller keeps the last
		// challenge state and says the read failed.
		return snap, &chalReadError{err}
	}
	return snap, nil
}

// chalReadError is a drilldown read whose traffic arrived but whose
// challenge status did not.
type chalReadError struct{ err error }

func (e *chalReadError) Error() string { return "challenge status: " + e.err.Error() }
func (e *chalReadError) Unwrap() error { return e.err }

func fetchChallengeStatus(baseURL, host string) (active bool, mode, expiry, lockdown string, err error) {
	u := fmt.Sprintf("%s/api/v1/challenge/vhost/status?host=%s", baseURL, url.QueryEscape(host))
	r, err := clihttp.Get(u)
	if err != nil {
		return
	}
	defer r.Body.Close()
	if r.StatusCode < 200 || r.StatusCode >= 300 {
		err = fmt.Errorf("http %s", r.Status)
		return
	}

	var result map[string]interface{}
	if decodeErr := json.NewDecoder(r.Body).Decode(&result); decodeErr != nil {
		err = decodeErr
		return
	}
	manualActive, _ := result["manual_active"].(bool)
	autoActive, _ := result["auto_active"].(bool)
	expiresAt, _ := result["expires_at"].(string)

	if manualActive {
		active = true
		mode = "manual"
		// Show the remaining window, not a bare HH:MM:SS. Slicing [11:19] off
		// the RFC3339 string dropped the date, so a >24h manual TTL (e.g. 34h)
		// read as "expires in a few hours" when it was actually tomorrow.
		if t, perr := time.Parse(time.RFC3339, expiresAt); perr == nil {
			expiry = leftDuration(t)
		} else {
			// Unparseable expiry: show "?" rather than an absolute timestamp,
			// which the badge would mislabel as a remaining duration (left=).
			expiry = "?"
		}
	} else if autoActive {
		active = true
		mode = "auto"
	}
	if on, _ := result["lockdown"].(bool); on {
		lockdown = "?"
		if lu, _ := result["lockdown_until"].(string); lu != "" {
			if t, perr := time.Parse(time.RFC3339, lu); perr == nil {
				lockdown = leftDuration(t)
			}
		}
	}
	return
}

// --------------------------------------------------------------------------
// List data
// --------------------------------------------------------------------------

var sortKeys = []string{"rps", "uniq", "err", "bot", "score", "4xx", "5xx", "rt"}

// challLite is the subset of a /challenge/vhosts row the live TUI needs: the
// CH column, and — merged with the suspicious list — a challenged vhost's row
// (auto or manual) in the attention panel, carrying its shadow signals.
type challLite struct {
	host    string // original-case host (the map key is lowercased)
	mode    string // auto|manual
	score   float64
	rps     float64
	uniq    int
	reasons []string
	facet   int // query_cardinality
	cost    int // cost_pressure (5xx %)
	dc      int // dc_fraction (%)
	shadow  int // shadow_outliers
	farm    bool
	anomaly []string // the anomaly badge's tells (admin rows only)
	// lockdown: the manual arm is in LOCKDOWN until then (zero = none).
	lockdown time.Time
}

func fetchChallenged(baseURL string) (map[string]challLite, error) {
	var vhs []struct {
		Host             string     `json:"host"`
		Mode             string     `json:"mode"`
		Score            float64    `json:"score"`
		RPS              float64    `json:"rps"`
		UniqIP           int        `json:"uniq_ip"`
		Reasons          []string   `json:"reasons"`
		QueryCardinality int        `json:"query_cardinality"`
		CostPressure     int        `json:"cost_pressure"`
		DCFraction       int        `json:"dc_fraction"`
		ShadowOutliers   int        `json:"shadow_outliers"`
		SolverFarm       bool       `json:"solver_farm"`
		AnomalyTells     []string   `json:"anomaly_tells"`
		LockdownUntil    *time.Time `json:"lockdown_until"`
	}
	if err := getJSON(baseURL+"/api/v1/challenge/vhosts?status=active&limit=500", &vhs); err != nil {
		return nil, err
	}
	// Keyed lowercase to join cleanly with the suspicious list (also
	// lowercased) — a case-inconsistent join would double-list a challenged
	// vhost in the attention panel (CLAUDE.md §6). The original-case host
	// rides along for display.
	m := make(map[string]challLite, len(vhs))
	for _, v := range vhs {
		c := challLite{
			host: v.Host, mode: v.Mode, score: v.Score, rps: v.RPS, uniq: v.UniqIP,
			reasons: v.Reasons, facet: v.QueryCardinality, cost: v.CostPressure,
			dc: v.DCFraction, shadow: v.ShadowOutliers, farm: v.SolverFarm,
			anomaly: v.AnomalyTells,
		}
		if v.LockdownUntil != nil {
			c.lockdown = *v.LockdownUntil
		}
		m[strings.ToLower(v.Host)] = c
	}
	return m, nil
}

// attnRow is one vhost of the attention list: suspicious ∪ challenged.
type attnRow struct {
	host                    string
	chal                    string // "", auto, manual
	score, errPct, botPct   float64
	hasEB                   bool // err/bot known (suspicious rows only)
	uniq                    int
	reasons                 []string
	facet, cost, dc, shadow int
	farm                    bool
	anomaly                 []string
}

// attentionList merges the suspicious rows and the challenged vhosts (auto
// or manual), deduped by lowercased host — the same merge cfm-admin's
// "Suspicious + challenged" card does — highest score first. A
// challenged-only vhost (not scored suspicious) still appears, with its
// shadow signals; it has no err/bot sample of its own.
func attentionList(susp []SuspiciousRow, chal map[string]challLite) []attnRow {
	seen := make(map[string]bool, len(susp))
	list := make([]attnRow, 0, len(susp)+len(chal))
	for _, s := range susp {
		lc := strings.ToLower(s.Host)
		seen[lc] = true
		list = append(list, attnRow{
			host: s.Host, chal: chal[lc].mode, score: s.Score,
			errPct: s.ErrRatio * 100, botPct: s.BotRatio * 100, hasEB: true,
			uniq: s.UniqueIPs, reasons: s.Reasons, facet: s.QueryCardinality,
			cost: s.CostPressure, dc: s.DCFraction, shadow: s.ShadowOutliers, farm: s.SolverFarm,
			anomaly: s.AnomalyTells,
		})
	}
	for lc, c := range chal {
		if seen[lc] {
			continue
		}
		list = append(list, attnRow{
			host: c.host, chal: c.mode, score: c.score,
			uniq: c.uniq, reasons: c.reasons, facet: c.facet, cost: c.cost,
			dc: c.dc, shadow: c.shadow, farm: c.farm, anomaly: c.anomaly,
		})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].score != list[j].score {
			return list[i].score > list[j].score
		}
		return strings.ToLower(list[i].host) < strings.ToLower(list[j].host) // map order is random
	})
	return list
}

// sigLetters renders a compact fixed-slot facet/cost/dc/shadow presence cell for
// the list's SIG column: each slot is the signal's letter when active, else
// '·', so the column scans vertically (a signal is always in the same position).
func sigLetters(facet, cost, dc, shadow int, anomaly bool) string {
	// []rune, not []byte: '·' (U+00B7) is 2 bytes in UTF-8, so byte-indexing would
	// corrupt the cell — write runes by position instead.
	r := []rune("·····")
	if facet > 0 {
		r[0] = 'f'
	}
	if cost > 0 {
		r[1] = 'c'
	}
	if dc > 0 {
		r[2] = 'd'
	}
	if shadow > 0 {
		r[3] = 's'
	}
	if anomaly {
		r[4] = 'a' // the anomaly badge (abuse_shadow_anomaly.go)
	}
	return string(r)
}

// sigTokens returns the shadow-signal tokens for the attention panel's SIGNALS
// column (the anomaly tells, farm, the three signals, the rate-outlier count).
// Empty slice when nothing is active.
func sigTokens(facet, cost, dc, shadow int, farm bool, anomaly []string) []string {
	var t []string
	if anomalyShown(anomaly) {
		t = append(t, "anomaly="+strings.Join(anomaly, "+"))
	}
	if farm {
		t = append(t, "farm")
	}
	if facet > 0 {
		t = append(t, fmt.Sprintf("facet=%d", facet))
	}
	if cost > 0 {
		t = append(t, fmt.Sprintf("cost=%d%%", cost))
	}
	if dc > 0 {
		t = append(t, fmt.Sprintf("dc=%d%%", dc))
	}
	if shadow > 0 {
		t = append(t, fmt.Sprintf("shadow=%d", shadow))
	}
	return t
}

// --------------------------------------------------------------------------
// Actions
// --------------------------------------------------------------------------

// lockdownConfirmWindow: the TUI's [L] arms a lockdown only on a second press
// within this window (a single keystroke must not shut every crawler out of a
// production vhost; lifting needs no confirmation).
const lockdownConfirmWindow = 5 * time.Second

// lockdownKeyPress is the [L] key's confirm step: it returns whether to act
// now, and the status line to show when not. pending holds the host and
// time of the first press.
func lockdownKeyPress(host string, locked bool, pendingHost *string, pendingAt *time.Time, now time.Time) (act bool, msg string) {
	if locked {
		*pendingHost = ""
		return true, ""
	}
	if *pendingHost == host && now.Sub(*pendingAt) <= lockdownConfirmWindow {
		*pendingHost = ""
		return true, ""
	}
	*pendingHost, *pendingAt = host, now
	return false, "press L again within 5s to LOCK DOWN " + host + " (crawlers and verified bots get the challenge too, 30m)"
}

// liveLockdownToggle is the TUI's [L] key: lift a lockdown, lock down an
// armed vhost in place, or arm a 30m challenge with the lockdown at once. It
// returns a one-line outcome for the status line.
func liveLockdownToggle(baseURL, host string, snap liveSnapshot) string {
	var u, did string
	switch {
	case snap.ChallengeLockdown != "":
		u = fmt.Sprintf("%s/api/v1/challenge/vhost/lockdown?host=%s&lockdown=0", baseURL, url.QueryEscape(host))
		did = "lockdown lifted"
	case snap.ChallengeActive && snap.ChallengeMode == "manual":
		u = fmt.Sprintf("%s/api/v1/challenge/vhost/lockdown?host=%s&lockdown=1&ttl=30m", baseURL, url.QueryEscape(host))
		did = "LOCKDOWN 30m on the manual challenge"
	default:
		u = fmt.Sprintf("%s/api/v1/challenge/vhost/add?host=%s&ttl=30m&reason=live_lockdown&lockdown=1&lockdown_ttl=30m", baseURL, url.QueryEscape(host))
		did = "challenge + LOCKDOWN 30m armed"
	}
	resp, err := clihttp.Post(u, "application/json", nil)
	if err != nil {
		return "lockdown: " + err.Error()
	}
	defer resp.Body.Close()
	var result map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&result)
	if msg, ok := result["error"].(string); ok {
		return "lockdown: " + msg
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "lockdown: http " + resp.Status
	}
	return did
}

// liveChallengeToggle is the TUI's [c] key: remove the vhost's manual
// challenge, or arm a 30m manual one (over an automatic one too).
func liveChallengeToggle(baseURL, host string, manual bool) (string, error) {
	u := fmt.Sprintf("%s/api/v1/challenge/vhost/add?host=%s&ttl=30m&reason=live_manual", baseURL, url.QueryEscape(host))
	did := "manual challenge 30m armed on " + host
	if manual {
		u = fmt.Sprintf("%s/api/v1/challenge/vhost/remove?host=%s", baseURL, url.QueryEscape(host))
		did = "manual challenge removed from " + host
	}
	resp, err := clihttp.Post(u, "application/json", nil)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var result map[string]interface{}
	_ = json.NewDecoder(resp.Body).Decode(&result)
	if msg, ok := result["error"].(string); ok {
		return "", fmt.Errorf("%s", msg)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("http %s", resp.Status)
	}
	return did, nil
}

// blockableIP: ip is an address or a prefix (an IPv6 client's /64), the
// only things b hands to `cfm block`.
func blockableIP(ip string) bool {
	if _, err := netip.ParseAddr(ip); err == nil {
		return true
	}
	_, err := netip.ParsePrefix(ip)
	return err == nil
}

// blockIPFunc runs `cfm block <ip>` (the same path as the command: nft,
// the edge ban store, the API report); a var so tests can observe it.
var blockIPFunc = func(ip string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		exe = "cfm"
	}
	out, err := exec.Command(exe, "block", ip).CombinedOutput()
	msg := strings.Join(strings.Fields(string(out)), " ")
	if err != nil {
		if msg != "" {
			return "", fmt.Errorf("%v: %s", err, msg)
		}
		return "", err
	}
	return msg, nil
}

func fetchIPDetail(baseURL, ip string) (IPDetail, error) {
	var d IPDetail
	err := getJSON(fmt.Sprintf("%s/api/v1/webdet/ip-drilldown?ip=%s", baseURL, url.QueryEscape(ip)), &d)
	return d, err
}

// --------------------------------------------------------------------------
// Model
// --------------------------------------------------------------------------

const (
	liveTick     = 2 * time.Second
	liveFlashFor = 8 * time.Second
)

type liveTickMsg time.Time

// listDataMsg is one fetch round of the list: every top-short row (sorted,
// not yet cut to the limit), the challenged vhosts, the hot IPs and the
// suspicious rows.
type listDataMsg struct {
	gen     int
	at      time.Time
	window  float64
	rows    []ShortRow
	err     error
	chal    map[string]challLite
	chalErr error
	hot     []HotIPRow
	hotErr  error
	susp    []SuspiciousRow
	suspErr error
	sortKey string
}

type drillDataMsg struct {
	gen  int
	at   time.Time
	host string
	snap liveSnapshot
	err  error
}

// actionMsg is an action's outcome for the status line; refresh asks for
// a fetch to show its effect.
type actionMsg struct {
	text    string
	lvl     tui.Level
	refresh bool
}

type ipDetailMsg struct {
	ip  string
	d   IPDetail
	err error
}

// The drilldown's lower right panel.
const (
	tabPaths = iota
	tabAgents
	tabReferrers
	tabCount
)

var tabNames = []string{"Paths", "Agents", "Referrers"}

type drillModel struct {
	host string
	snap liveSnapshot
	have bool

	lastErr    string
	lastUpdate time.Time

	// one value per fetch: 2xx+3xx, 4xx, 5xx req/s, bot %, response time (s)
	rbOK, rb4xx, rb5xx, rbBot, rbRT ringBuf

	// chalKnown: snap's challenge fields come from a successful read.
	chalKnown bool
	ips       *tui.Table
	tab       int
	tabT      [tabCount]*tui.Table
}

func newDrill(host string) *drillModel {
	d := &drillModel{host: host, ips: tui.NewTable(ipColumns(false)...)}
	for i := range d.tabT {
		d.tabT[i] = tui.NewTable(kvColumns(i)...)
	}
	return d
}

type liveModel struct {
	baseURL string
	limit   int
	host    string // this server's name, when the daemon is local

	th   tui.Theme
	w, h int

	// list
	vh, ips, attn *tui.Table
	rows          []ShortRow // sorted, cut to the limit
	all           []ShortRow // every row, for the totals
	window        float64
	chal          map[string]challLite
	chalLoaded    bool // chal holds a successful read
	hot           []HotIPRow
	susp          []SuspiciousRow
	bottom        int // bottomIPs | bottomAttn
	sortIdx       int

	lastErr    string
	lastUpdate time.Time
	inflight   bool
	// gen counts screen switches (enter, esc): a fetch started for the
	// other screen is dropped on arrival and does not clear inflight.
	gen    int
	paused bool
	blocks bool // drilldown charts in ▁…█ instead of braille

	flash    string
	flashLvl tui.Level
	flashAt  time.Time

	modal        *tui.Modal
	confirmBlock string // the IP the open confirm modal asks about
	modalIP      string // the IP whose detail the open modal shows (b blocks it)
	input        tui.LineInput

	lockPendHost string // [L] confirm step (lockdownKeyPress)
	lockPendAt   time.Time

	// drill is the drilldown on screen (nil: the list). direct: started
	// as `cfm webtop <vhost>`, so leaving the drilldown quits.
	drill  *drillModel
	direct bool
}

const (
	bottomIPs = iota
	bottomAttn
)

func newLiveModel(baseURL string, limit int) *liveModel {
	if limit <= 0 {
		limit = 25
	}
	return &liveModel{
		baseURL: strings.TrimRight(baseURL, "/"),
		limit:   limit,
		th:      tui.DefaultTheme(),
		w:       120,
		h:       36,
		vh:      tui.NewTable(vhostColumns()...),
		ips:     tui.NewTable(ipColumns(true)...),
		attn:    tui.NewTable(attnColumns()...),
		chal:    map[string]challLite{},
		input:   tui.LineInput{Prompt: "filter vhosts: "},
	}
}

// RunLiveTop is `cfm webtop`: the live vhost list (enter drills into one).
func RunLiveTop(baseURL string, limit int) error {
	m := newLiveModel(baseURL, limit)
	m.host = tui.LocalHostname(baseURL)
	_, err := tea.NewProgram(m).Run()
	return err
}

// RunLiveDrilldown is `cfm webtop <vhost>`: one vhost's drilldown.
func RunLiveDrilldown(baseURL, host string) error {
	m := newLiveModel(baseURL, 0)
	m.host = tui.LocalHostname(baseURL)
	m.drill, m.direct = newDrill(host), true
	_, err := tea.NewProgram(m).Run()
	return err
}

func (m *liveModel) Init() tea.Cmd {
	m.inflight = true
	// The terminal's background picks the dark or light palette; one that
	// does not answer keeps the default, which reads on both.
	return tea.Batch(m.fetchCmd(), liveTickCmd(), tea.RequestBackgroundColor)
}

func liveTickCmd() tea.Cmd {
	return tea.Tick(liveTick, func(t time.Time) tea.Msg { return liveTickMsg(t) })
}

// fetchCmd reads what the screen on show needs. Runs off the UI goroutine.
func (m *liveModel) fetchCmd() tea.Cmd {
	base, gen := m.baseURL, m.gen
	if m.drill != nil {
		host := m.drill.host
		return func() tea.Msg {
			snap, err := fetchLiveSnapshot(base, host)
			return drillDataMsg{gen: gen, at: time.Now(), host: host, snap: snap, err: err}
		}
	}
	key := sortKeys[m.sortIdx]
	return func() tea.Msg {
		d := listDataMsg{gen: gen, at: time.Now(), sortKey: key}
		var top topShortCLIResponse
		if d.err = getJSON(base+"/api/v1/webdet/top-short", &top); d.err != nil {
			return d
		}
		d.window = top.WindowSec
		sortShortRows(top.Rows, key)
		d.rows = top.Rows
		d.chal, d.chalErr = fetchChallenged(base)
		d.hotErr = getJSON(base+"/api/v1/webdet/hot-ips?limit=50", &d.hot)
		d.suspErr = getJSON(base+"/api/v1/webdet/suspicious", &d.susp)
		return d
	}
}

func (m *liveModel) refresh() tea.Cmd {
	if m.inflight {
		return nil
	}
	m.inflight = true
	return m.fetchCmd()
}

func (m *liveModel) setFlash(s string, l tui.Level) {
	m.flash, m.flashLvl, m.flashAt = tui.Clean(s), l, time.Now()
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
		if !m.paused {
			cmds = append(cmds, m.refresh())
		}
		return m, tea.Batch(cmds...)

	case listDataMsg:
		if msg.gen != m.gen || m.drill != nil {
			return m, nil // started before the drilldown opened
		}
		m.inflight = false
		m.applyList(msg)
		return m, nil

	case drillDataMsg:
		if msg.gen != m.gen || m.drill == nil || !strings.EqualFold(m.drill.host, msg.host) {
			return m, nil // started for the list or another vhost
		}
		m.inflight = false
		m.applyDrill(msg)
		return m, nil

	case actionMsg:
		m.setFlash(msg.text, msg.lvl)
		if msg.refresh {
			return m, m.refresh()
		}
		return m, nil

	case ipDetailMsg:
		if msg.err != nil {
			m.setFlash("ip "+msg.ip+": "+msg.err.Error(), tui.LevelCrit)
			return m, nil
		}
		if m.modal != nil || m.input.Active {
			// Another modal (a block confirmation, help) opened meanwhile:
			// never replace it under the operator's hands.
			m.setFlash("ip "+msg.ip+": detail ready, press l again", tui.LevelDim)
			return m, nil
		}
		m.modal = tui.NewModal("IP "+msg.ip, ipDetailText(msg.d))
		m.modal.Footer = "b block this IP  ↑/↓ scroll  esc close"
		m.confirmBlock = ""
		m.modalIP = msg.ip
		return m, nil

	case tea.KeyPressMsg:
		return m, m.handleKey(msg)
	}
	return m, nil
}

func (m *liveModel) applyList(d listDataMsg) {
	m.lastUpdate = d.at
	m.lastErr = ""
	if d.err != nil {
		m.lastErr = d.err.Error()
		return
	}
	if d.sortKey != sortKeys[m.sortIdx] {
		// s was pressed meanwhile: keep the order the header names.
		sortShortRows(d.rows, sortKeys[m.sortIdx])
	}
	m.window = d.window
	m.all = d.rows
	m.rows = d.rows
	if len(m.rows) > m.limit {
		m.rows = m.rows[:m.limit]
	}
	// A failed side read keeps its last data and says so.
	if d.chalErr != nil {
		m.lastErr = "challenge vhosts: " + d.chalErr.Error()
	} else {
		m.chal, m.chalLoaded = d.chal, true
	}
	if d.hotErr != nil {
		m.lastErr = "hot ips: " + d.hotErr.Error()
	} else {
		m.hot = d.hot
	}
	if d.suspErr != nil {
		m.lastErr = "suspicious: " + d.suspErr.Error()
	} else {
		m.susp = d.susp
	}
	m.rebuildList()
}

func (m *liveModel) rebuildList() {
	rows := m.rows
	if m.vh.Filter() != "" || m.input.Active {
		rows = m.all // a filter searches every vhost, not only the top N
	}
	m.vh.SetRows(buildVhostRows(rows, m.chal, m.susp))
	m.ips.SetRows(buildIPRows(hotIPEntries(m.hot)))
	m.attn.SetRows(buildAttnRows(attentionList(m.susp, m.chal)))
}

func (m *liveModel) applyDrill(d drillDataMsg) {
	dr := m.drill
	dr.lastUpdate = d.at
	var ce *chalReadError
	if d.err != nil && !errors.As(d.err, &ce) {
		// The last data stays on screen; the header says it is stale.
		dr.lastErr = d.err.Error()
		return
	}
	dr.lastErr = ""
	if ce != nil {
		// The traffic is fresh; the challenge fields keep the last read.
		dr.lastErr = ce.Error()
		prev := dr.snap
		d.snap.ChallengeActive, d.snap.ChallengeMode = prev.ChallengeActive, prev.ChallengeMode
		d.snap.ChallengeExpiry, d.snap.ChallengeLockdown = prev.ChallengeExpiry, prev.ChallengeLockdown
	} else {
		dr.chalKnown = true
	}
	dr.snap, dr.have = d.snap, true
	r := d.snap.Row
	dr.rbOK.push(r.R2xx + r.R3xx)
	dr.rb4xx.push(r.R4xx)
	dr.rb5xx.push(r.R5xx)
	dr.rbBot.push(clampF(r.BotRatio*100, 0, 100))
	rt := d.snap.Detail.ProcAvgSec
	if rt == 0 {
		rt = r.ProcAvgSec
	}
	dr.rbRT.push(rt)
	dr.ips.SetRows(buildIPRows(drillIPEntries(d.snap.Detail)))
	dr.tabT[tabPaths].SetRows(buildKVRows(d.snap.Detail.TopPaths))
	dr.tabT[tabAgents].SetRows(buildKVRows(d.snap.Detail.TopAgents))
	dr.tabT[tabReferrers].SetRows(buildKVRows(d.snap.Detail.TopReferrers))
}

func clampF(v, lo, hi float64) float64 {
	if math.IsNaN(v) {
		return lo
	}
	return math.Max(lo, math.Min(hi, v))
}

// selectedHost is the vhost under the list's cursor ("" with no row).
func (m *liveModel) selectedHost() string {
	if r, ok := m.vh.Selected(); ok {
		return r.ID // the real host (lowercased): the cell is Clean'd for the screen
	}
	return ""
}

// selectedIP is the IP under the cursor of the IP table on screen.
func (m *liveModel) selectedIP() string {
	t := m.ips
	if m.drill != nil {
		t = m.drill.ips
	} else if m.bottom != bottomIPs {
		return ""
	}
	if r, ok := t.Selected(); ok {
		return r.ID
	}
	return ""
}

// chalStateKnown: the screen has read host's challenge state (the
// drilldown's own read, or the list's challenged vhosts).
func (m *liveModel) chalStateKnown(host string) bool {
	if m.drill != nil && strings.EqualFold(m.drill.host, host) {
		return m.drill.chalKnown || m.chalLoaded
	}
	return m.chalLoaded
}

// chalState is the challenge state of host as the screen knows it.
func (m *liveModel) chalState(host string) liveSnapshot {
	if m.drill != nil && m.drill.chalKnown && strings.EqualFold(m.drill.host, host) {
		return m.drill.snap
	}
	c := m.chal[strings.ToLower(host)]
	s := liveSnapshot{ChallengeActive: c.mode != "", ChallengeMode: c.mode}
	if time.Now().Before(c.lockdown) {
		s.ChallengeLockdown = leftDuration(c.lockdown)
	}
	return s
}

func (m *liveModel) handleKey(k tea.KeyPressMsg) tea.Cmd {
	key := k.String()
	if key == "ctrl+c" {
		return tea.Quit
	}

	if m.input.Active {
		m.input.HandleKey(k)
		m.vh.SetFilter(m.input.Value)
		m.rebuildList()
		return nil
	}

	// The block confirmation: y blocks, any other key cancels.
	if m.confirmBlock != "" {
		ip := m.confirmBlock
		m.confirmBlock, m.modal, m.modalIP = "", nil, ""
		if key == "y" {
			return func() tea.Msg {
				out, err := blockIPFunc(ip)
				if err != nil {
					return actionMsg{text: "block " + ip + " FAILED: " + err.Error(), lvl: tui.LevelCrit}
				}
				return actionMsg{text: strings.TrimSpace("✓ blocked " + ip + "  " + out), lvl: tui.LevelOK, refresh: true}
			}
		}
		m.setFlash("block cancelled", tui.LevelDim)
		return nil
	}

	if m.modal != nil {
		switch key {
		case "esc", "q", "enter", "?":
			m.modal, m.modalIP = nil, ""
		case "up", "k":
			m.modal.Scroll(-1)
		case "down", "j":
			m.modal.Scroll(1)
		case "pgup":
			m.modal.PageUp()
		case "pgdown", "space":
			m.modal.PageDown()
		case "b":
			if m.modalIP != "" {
				m.askBlock(m.modalIP)
			}
		}
		return nil
	}

	switch key {
	case "?", "h":
		m.modal = tui.NewModal("cfm webtop — keys", tui.HelpText(liveHelpSections(m.drill != nil)))
		m.modal.Footer = "esc close"
		return nil
	case "p", "space":
		m.paused = !m.paused
		return nil
	case "r":
		m.paused = false
		return m.refresh()
	case "b":
		if ip := m.selectedIP(); ip != "" {
			m.askBlock(ip)
		} else {
			m.setFlash("select an IP first (x shows the IP panel)", tui.LevelDim)
		}
		return nil
	case "l":
		ip := m.selectedIP()
		if ip == "" {
			m.setFlash("select an IP first (x shows the IP panel)", tui.LevelDim)
			return nil
		}
		base := m.baseURL
		return func() tea.Msg {
			d, err := fetchIPDetail(base, ip)
			return ipDetailMsg{ip: ip, d: d, err: err}
		}
	case "c":
		return m.challengeKey()
	case "L":
		return m.lockdownKey()
	}

	if m.drill != nil {
		return m.drillKey(key)
	}
	return m.listKey(key)
}

func (m *liveModel) listKey(key string) tea.Cmd {
	switch key {
	case "q":
		return tea.Quit
	case "up":
		m.vh.Move(-1)
	case "down":
		m.vh.Move(1)
	case "pgup":
		m.vh.PageUp()
	case "pgdown":
		m.vh.PageDown()
	case "home":
		m.vh.Home()
	case "end":
		m.vh.End()
	case "k":
		m.bottomTable().Move(-1)
	case "j":
		m.bottomTable().Move(1)
	case "x", "tab":
		m.bottom = (m.bottom + 1) % 2
	case "s":
		m.sortIdx = (m.sortIdx + 1) % len(sortKeys)
		sortShortRows(m.all, sortKeys[m.sortIdx])
		m.rows = m.all
		if len(m.rows) > m.limit {
			m.rows = m.rows[:m.limit]
		}
		m.rebuildList()
	case "/":
		m.input.Value = m.vh.Filter()
		m.input.Start()
	case "esc":
		if m.vh.Filtered() {
			m.vh.ClearFilters()
			m.rebuildList()
		}
	case "enter":
		if h := m.selectedHost(); h != "" {
			m.drill = newDrill(h)
			m.gen++ // a list fetch in flight is dropped on arrival
			m.inflight = false
			return m.refresh()
		}
	}
	return nil
}

func (m *liveModel) bottomTable() *tui.Table {
	if m.bottom == bottomAttn {
		return m.attn
	}
	return m.ips
}

func (m *liveModel) drillKey(key string) tea.Cmd {
	d := m.drill
	switch key {
	case "q", "esc", "backspace":
		if m.direct {
			return tea.Quit
		}
		m.drill = nil
		m.gen++ // the drilldown's fetch in flight is dropped on arrival
		m.inflight = false
		return m.refresh()
	case "up", "k":
		d.ips.Move(-1)
	case "down", "j":
		d.ips.Move(1)
	case "pgup":
		d.ips.PageUp()
	case "pgdown":
		d.ips.PageDown()
	case "tab":
		d.tab = (d.tab + 1) % tabCount
	case "shift+tab":
		d.tab = (d.tab + tabCount - 1) % tabCount
	case "g":
		m.blocks = !m.blocks
	}
	return nil
}

func (m *liveModel) askBlock(ip string) {
	if !blockableIP(ip) {
		m.setFlash("not an IP address: "+ip, tui.LevelWarn)
		return
	}
	m.confirmBlock = ip
	m.modal = tui.NewModal("Block "+ip+"?",
		"Runs `cfm block "+ip+"`: the same ban as the command (nft, and the edge ban for clients behind a proxy).\n\n"+
			"y = block\nany other key cancels")
	m.modal.Footer = "y block  other key: cancel"
}

// actionHost is the vhost c and L act on: the drilldown's, else the list's
// cursor.
func (m *liveModel) actionHost() string {
	if m.drill != nil {
		return m.drill.host
	}
	return m.selectedHost()
}

func (m *liveModel) challengeKey() tea.Cmd {
	host := m.actionHost()
	if host == "" {
		return nil
	}
	if !m.chalStateKnown(host) {
		// Acting on an unknown state would re-arm a long manual challenge
		// as a 30m one (c), or arm a new one instead of locking it (L).
		m.setFlash("the challenge state of "+host+" is not read yet: try again in a moment", tui.LevelWarn)
		return nil
	}
	manual := m.chalState(host).ChallengeMode == "manual"
	base := m.baseURL
	return func() tea.Msg {
		did, err := liveChallengeToggle(base, host, manual)
		if err != nil {
			return actionMsg{text: "challenge " + host + ": " + err.Error(), lvl: tui.LevelCrit, refresh: true}
		}
		return actionMsg{text: did, lvl: tui.LevelOK, refresh: true}
	}
}

func (m *liveModel) lockdownKey() tea.Cmd {
	host := m.actionHost()
	if host == "" {
		return nil
	}
	if !m.chalStateKnown(host) {
		// Acting on an unknown state would re-arm a long manual challenge
		// as a 30m one (c), or arm a new one instead of locking it (L).
		m.setFlash("the challenge state of "+host+" is not read yet: try again in a moment", tui.LevelWarn)
		return nil
	}
	snap := m.chalState(host)
	if act, msg := lockdownKeyPress(host, snap.ChallengeLockdown != "", &m.lockPendHost, &m.lockPendAt, time.Now()); !act {
		m.setFlash(msg, tui.LevelWarn)
		return nil
	}
	base := m.baseURL
	return func() tea.Msg {
		out := liveLockdownToggle(base, host, snap)
		lvl := tui.LevelOK
		if strings.HasPrefix(out, "lockdown: ") {
			lvl = tui.LevelCrit
		}
		return actionMsg{text: host + ": " + out, lvl: lvl, refresh: true}
	}
}

// --------------------------------------------------------------------------
// Help
// --------------------------------------------------------------------------

func liveHelpBar(drill bool) []tui.Binding {
	// ? and the way out first: the bar is cut on the right at 80 columns.
	if drill {
		return []tui.Binding{{Keys: "?", Desc: "help"}, {Keys: "esc", Desc: "back"}, {Keys: "↑/↓", Desc: "IP"},
			{Keys: "b", Desc: "block"}, {Keys: "l", Desc: "IP detail"}, {Keys: "tab", Desc: "paths/agents/refs"},
			{Keys: "c", Desc: "challenge"}, {Keys: "L", Desc: "lockdown"}, {Keys: "g", Desc: "braille/blocks"}, {Keys: "p", Desc: "pause"}}
	}
	return []tui.Binding{{Keys: "?", Desc: "help"}, {Keys: "q", Desc: "quit"}, {Keys: "↑/↓", Desc: "vhost"}, {Keys: "⏎", Desc: "drill"},
		{Keys: "j/k", Desc: "IP"}, {Keys: "l", Desc: "IP detail"}, {Keys: "b", Desc: "block"}, {Keys: "c", Desc: "challenge"},
		{Keys: "L", Desc: "lockdown"}, {Keys: "s", Desc: "sort"}, {Keys: "x", Desc: "panel"}, {Keys: "/", Desc: "filter"}}
}

func liveHelpSections(drill bool) []tui.HelpSection {
	list := tui.HelpSection{Title: "Vhost list", Bindings: []tui.Binding{
		{Keys: "↑/↓ pgup/pgdn", Desc: "move in the vhosts"},
		{Keys: "enter", Desc: "the vhost's drilldown (esc comes back)"},
		{Keys: "s", Desc: "sort by the next key: " + strings.Join(sortKeys, " ")},
		{Keys: "/", Desc: "filter every vhost in the window, not only the top N (words AND-ed); esc clears"},
		{Keys: "x / tab", Desc: "lower panel: top IPs / suspicious + challenged"},
		{Keys: "j/k", Desc: "move in the lower panel"},
	}}
	drillS := tui.HelpSection{Title: "Drilldown", Bindings: []tui.Binding{
		{Keys: "↑/↓ j/k", Desc: "move in the top IPs"},
		{Keys: "tab / shift+tab", Desc: "top paths / agents / referrers"},
		{Keys: "g", Desc: "charts in braille / in blocks (for a font without braille)"},
		{Keys: "esc / q", Desc: "back to the list (quit when started as cfm webtop <vhost>)"},
	}}
	acts := tui.HelpSection{Title: "Actions", Bindings: []tui.Binding{
		{Keys: "b", Desc: "block the IP under the cursor: asks first, y confirms"},
		{Keys: "l", Desc: "the IP's detail: short and 1h windows, its vhosts"},
		{Keys: "c", Desc: "arm a 30m manual challenge on the vhost, or remove the manual one"},
		{Keys: "L", Desc: "LOCKDOWN 30m (no exemption, crawlers too): press twice; lifting is one press"},
	}}
	legend := tui.HelpSection{Title: "Columns", Bindings: []tui.Binding{
		{Keys: "CH", Desc: "M manual challenge, A automatic"},
		{Keys: "SUP", Desc: "!! strong suspect (score ≥0.70), ! suspect (≥0.40), ? watch, F solver farm"},
		{Keys: "SIG", Desc: "f facet (query cardinality)  c cost (5xx)  d datacenter share  s shadow (rate outliers)  a anomaly"},
	}}
	other := tui.HelpSection{Title: "Other", Bindings: []tui.Binding{
		{Keys: "p / space", Desc: "pause / resume"},
		{Keys: "r", Desc: "refresh now"},
		{Keys: "? / h", Desc: "this help"},
		{Keys: "q", Desc: "quit (in the drilldown: back)"},
	}}
	if drill {
		return []tui.HelpSection{drillS, acts, list, legend, other}
	}
	return []tui.HelpSection{list, acts, legend, drillS, other}
}
