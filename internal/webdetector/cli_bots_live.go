// internal/webdetector/cli_bots_live.go
//
// `cfm bots`: the live screen of the box-wide UA emergency rules, on
// Bubble Tea in the look of the other CFM TUIs (internal/tui). The upper
// table is the UA top (the busiest normalized User-Agents across every
// vhost), the lower one the emergency rules in force, so the operator sees
// what is in flight and undoes it with one key.
//
// Key bindings:
//
//	↑/↓        move in the UA top (pgup/pgdn, home/end)
//	j/k        move in the active rules
//	t/b        throttle / block the selected UA (asks; y confirms)
//	T          as b (a verified Google crawler gets its warning and the
//	           API's confirm from t and b too)
//	u          undo the rule selected in the rules table (asks; y confirms)
//	d / enter  the UA's drilldown (top IPs, vhosts, raw UA variants, paths)
//	1/2/3/4    TTL preset 5m / 15m / 30m / 60m (default 30m)
//	s, /       sort, filter the UA top
//	p, r       pause, refresh now (otherwise every 2 s)
//	?, q       help, quit
//
// "allow" is intentionally not exposed: UA-keyed bypass would be a
// trivially spoofable WAF gap. Use per-vhost rules with IP/ASN
// verification for verified-crawler exemptions.
package webdetector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	clihttp "cfm/internal/clihttp"
	"cfm/internal/tui"
)

const (
	botsTick   = 2 * time.Second
	botsTopMax = 50
)

var botsTTLPresets = []time.Duration{5 * time.Minute, 15 * time.Minute, 30 * time.Minute, 60 * time.Minute}

// The UA top's sort keys (s cycles): the API's order (requests), then RPS,
// unique IPs, vhosts.
var botsSortNames = []string{"REQS", "RPS", "IPS", "VHOSTS"}

// UA-top columns.
const (
	bcRank = iota
	bcUA
	bcTrend
	bcRPS
	bcReqs
	bcIPs
	bcVhosts
	bcActive
)

type botsTickMsg time.Time

type botsDataMsg struct {
	at       time.Time
	rows     []UATopRow
	err      error
	rules    []UAEmergencyRule
	rulesErr error
}

type botsActionMsg struct {
	text    string
	lvl     tui.Level
	refresh bool
	// googleUA / googleAction / ttl: the API refused a verified Google
	// crawler without confirm; the screen asks again with confirm, with
	// the TTL the operator confirmed (not the preset of the moment).
	googleUA, googleAction string
	ttl                    time.Duration
}

type botsDrillMsg struct {
	ua  string
	d   UADetail
	err error
}

// botsPending is the action the open confirmation asks about: throttle,
// block or undo (remove the UA's rule).
type botsPending struct {
	ua, action string
	confirm    bool
	ttl        time.Duration
	rule       UAEmergencyRule // undo: the rule as it was asked about
}

type botsModel struct {
	baseURL string
	host    string

	th   tui.Theme
	w, h int

	top, rules *tui.Table
	rows       []UATopRow
	ruleList   []UAEmergencyRule
	ruleByUA   map[string]UAEmergencyRule
	trend      map[string]*ringBuf // per UA RPS, one value per read
	sortIdx    int

	lastErr    string
	rulesErr   string
	lastUpdate time.Time
	inflight   bool
	paused     bool
	ttlIdx     int

	flash    string
	flashLvl tui.Level
	flashAt  time.Time

	modal    *tui.Modal
	pending  *botsPending // the open confirmation
	deferred *botsPending // a Google re-ask that came while a modal was open
	// drillUntil: a drilldown turned the daemon's IP tracking on until then
	// (UAObserveTTL).
	drillUntil time.Time
	drillUA    string // the UA whose drilldown the open modal shows
	input      tui.LineInput

	// The API calls, replaceable in tests.
	fetch   func() botsDataMsg
	install func(ua, action string, ttl time.Duration, confirm bool) botsActionMsg
	remove  func(ua string) botsActionMsg
	drill   func(ua string) (UADetail, error)
}

func newBotsModel(baseURL string) *botsModel {
	base := strings.TrimRight(baseURL, "/")
	m := &botsModel{
		baseURL:  base,
		th:       tui.DefaultTheme(),
		w:        120,
		h:        36,
		top:      tui.NewTable(botsTopColumns()...),
		rules:    tui.NewTable(botsRuleColumns()...),
		ruleByUA: map[string]UAEmergencyRule{},
		trend:    map[string]*ringBuf{},
		ttlIdx:   2, // 30m
		input:    tui.LineInput{Prompt: "filter UAs: "},
	}
	m.fetch = func() botsDataMsg {
		d := botsDataMsg{at: time.Now()}
		d.rows, d.err = fetchUATop(base, botsTopMax)
		d.rules, d.rulesErr = fetchUAEmergencyList(base)
		return d
	}
	m.install = func(ua, action string, ttl time.Duration, confirm bool) botsActionMsg {
		return botsInstall(base, ua, action, ttl, confirm)
	}
	m.remove = func(ua string) botsActionMsg { return botsRemove(base, ua) }
	m.drill = func(ua string) (UADetail, error) { return fetchUADrill(base, ua) }
	return m
}

// runBotsLive is `cfm bots` (and `cfm bots live`).
func runBotsLive(baseURL string) error {
	m := newBotsModel(baseURL)
	m.host = tui.LocalHostname(baseURL)
	_, err := tea.NewProgram(m).Run()
	return err
}

func (m *botsModel) Init() tea.Cmd {
	m.inflight = true
	return tea.Batch(m.fetchCmd(), botsTickCmd(), tea.RequestBackgroundColor)
}

func botsTickCmd() tea.Cmd {
	return tea.Tick(botsTick, func(t time.Time) tea.Msg { return botsTickMsg(t) })
}

func (m *botsModel) fetchCmd() tea.Cmd {
	f := m.fetch
	return func() tea.Msg { return f() }
}

func (m *botsModel) refresh() tea.Cmd {
	if m.inflight {
		return nil
	}
	m.inflight = true
	return m.fetchCmd()
}

func (m *botsModel) setFlash(s string, l tui.Level) {
	m.flash, m.flashLvl, m.flashAt = botsOneLine(s), l, time.Now()
}

func (m *botsModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		if m.tooSmall() {
			// The screen cannot show a question: drop it, never answer it
			// blind.
			m.pending, m.deferred, m.modal, m.drillUA = nil, nil, nil, ""
		}
	case tea.BackgroundColorMsg:
		m.th = tui.ThemeFor(msg.IsDark())
	case botsTickMsg:
		cmds := []tea.Cmd{botsTickCmd()}
		if !m.paused {
			cmds = append(cmds, m.refresh())
		}
		return m, tea.Batch(cmds...)
	case botsDataMsg:
		m.inflight = false
		m.apply(msg)
	case botsActionMsg:
		if msg.googleUA != "" {
			p := botsPending{ua: msg.googleUA, action: msg.googleAction, confirm: true, ttl: msg.ttl}
			if m.modal != nil || m.input.Active || m.tooSmall() {
				// Never replace a question under the operator's hands:
				// ask when the open one closes.
				m.deferred = &p
				m.setFlash(msg.googleUA+" is a verified Google crawler: asking again when this closes", tui.LevelWarn)
				return m, nil
			}
			m.ask(p)
			return m, nil
		}
		m.setFlash(msg.text, msg.lvl)
		if msg.refresh {
			return m, m.refresh()
		}
	case botsDrillMsg:
		if msg.err != nil {
			m.setFlash("drill "+msg.ua+": "+msg.err.Error(), tui.LevelCrit)
			return m, nil
		}
		m.drillUntil = time.Now().Add(UAObserveTTL) // the read armed it
		if m.modal != nil || m.input.Active {
			m.setFlash("drill "+msg.ua+": ready, close this and press d", tui.LevelDim)
			return m, nil
		}
		m.modal = tui.NewModal("UA "+msg.ua, uaDrillText(msg.d))
		m.modal.Footer = "t throttle  b block  T google-confirm  ↑/↓ scroll  esc close"
		m.drillUA = msg.ua
	case tea.KeyPressMsg:
		return m, m.handleKey(msg)
	}
	return m, nil
}

// apply takes one read. A failed UA-top read keeps the last rows on
// screen; a failed rules read keeps the last rules and says so (it never
// reads as "no rules").
func (m *botsModel) apply(d botsDataMsg) {
	m.lastUpdate = d.at
	m.lastErr = ""
	if d.err != nil {
		m.lastErr = d.err.Error()
	} else {
		m.rows = d.rows
		seen := make(map[string]bool, len(d.rows))
		for _, r := range d.rows {
			seen[r.UA] = true
			rb := m.trend[r.UA]
			if rb == nil {
				rb = &ringBuf{}
				m.trend[r.UA] = rb
			}
			rb.push(r.RPS)
		}
		for ua := range m.trend {
			if !seen[ua] {
				delete(m.trend, ua) // left the top: its line would have a gap
			}
		}
	}
	m.rulesErr = ""
	if d.rulesErr != nil {
		m.rulesErr = d.rulesErr.Error()
	} else {
		m.ruleList = d.rules
		m.ruleByUA = indexRulesByUA(d.rules)
	}
	m.rebuild()
}

func (m *botsModel) rebuild() {
	rows := append([]UATopRow(nil), m.rows...)
	sortUATop(rows, m.sortIdx)
	m.top.SetRows(buildUATopRows(rows, m.ruleByUA, m.trend))
	m.rules.SetRows(buildUARuleRows(m.ruleList))
}

// sortUATop orders the rows by botsSortNames[idx], biggest first; the
// API's order (requests) breaks ties.
func sortUATop(rows []UATopRow, idx int) {
	key := func(r UATopRow) float64 {
		switch idx {
		case 1:
			return r.RPS
		case 2:
			return float64(r.UniqueIPs)
		case 3:
			return float64(r.Vhosts)
		}
		return float64(r.Reqs)
	}
	sort.SliceStable(rows, func(i, j int) bool { return key(rows[i]) > key(rows[j]) })
}

func (m *botsModel) selectedUA() string {
	if r, ok := m.top.Selected(); ok {
		return r.ID
	}
	return ""
}

func (m *botsModel) tooSmall() bool { return m.w < 70 || m.h < 16 }

// ask opens the confirmation of p. A verified Google crawler (the API's
// list, IsGoogleVerifiedBot, or a 409 from the API, which sets confirm) is
// said so and asked with the API's confirm, whichever key asked; any other
// UA is never called one.
func (m *botsModel) ask(p botsPending) {
	p.confirm = p.action != "undo" && (p.confirm || IsGoogleVerifiedBot(p.ua))
	m.pending = &p
	var title, body string
	if p.action == "undo" {
		title = "Undo the rule on " + p.ua + "?"
		body = fmt.Sprintf("UA:      %s\nRule:    %s, %s left, %d hits\n\nIts requests are served again on every vhost.\n",
			p.ua, p.rule.Action, leftDuration(p.rule.ExpiresAt), p.rule.Hits)
	} else {
		what := map[string]string{
			"throttle": "box-wide token bucket (10 r/s, burst 20) for this UA on every vhost",
			"block":    "every request with this UA is dropped (444) on every vhost",
		}[p.action]
		body = fmt.Sprintf("UA:      %s\nAction:  %s — %s\nTTL:     %s (the preset; 1-4 before t/b change it)\n", p.ua, p.action, what, ttlText(p.ttl))
		title = strings.ToUpper(p.action[:1]) + p.action[1:] + " " + p.ua + "?"
		if p.confirm {
			body += "\n⚠ This is a verified Google crawler: acting on it affects search indexing.\n"
			title += " (verified Google crawler)"
		}
	}
	body += "\ny = " + p.action + "\nany other key cancels"
	m.modal = tui.NewModal(title, body)
	m.modal.Footer = "y " + p.action + "  other key: cancel"
	m.drillUA = ""
}

// closeModal closes the open modal and asks a deferred question.
func (m *botsModel) closeModal() {
	m.modal, m.drillUA = nil, ""
	if p := m.deferred; p != nil && !m.input.Active {
		m.deferred = nil
		m.ask(*p)
	}
}

func (m *botsModel) handleKey(k tea.KeyPressMsg) tea.Cmd {
	key := k.String()
	if key == "ctrl+c" {
		return tea.Quit
	}
	if m.tooSmall() {
		// Nothing is on screen: no key may act blind.
		if key == "q" {
			return tea.Quit
		}
		return nil
	}

	if m.input.Active {
		if m.input.HandleKey(k) != tui.InputEditing && m.deferred != nil && m.modal == nil {
			p := m.deferred
			m.deferred = nil
			m.ask(*p)
		}
		m.top.SetFilter(m.input.Value)
		return nil
	}

	// The confirmation: y acts, any other key cancels.
	if p := m.pending; p != nil {
		m.pending = nil
		m.closeModal()
		if key != "y" {
			m.setFlash(p.action+" cancelled", tui.LevelDim)
			return nil
		}
		if p.action == "undo" {
			rm := m.remove
			return func() tea.Msg { return rm(p.ua) }
		}
		inst := m.install
		return func() tea.Msg { return inst(p.ua, p.action, p.ttl, p.confirm) }
	}

	if m.modal != nil {
		switch key {
		case "esc", "q", "enter", "?", "d":
			m.closeModal()
		case "up", "k":
			m.modal.Scroll(-1)
		case "down", "j":
			m.modal.Scroll(1)
		case "pgup":
			m.modal.PageUp()
		case "pgdown", "space":
			m.modal.PageDown()
		case "t", "b", "T":
			if ua := m.drillUA; ua != "" {
				m.ask(botsPending{ua: ua, action: map[string]string{"t": "throttle", "b": "block", "T": "block"}[key], ttl: botsTTLPresets[m.ttlIdx]})
			}
		}
		return nil
	}

	switch key {
	case "q":
		return tea.Quit
	case "?", "h":
		m.modal = tui.NewModal("cfm bots — keys", tui.HelpText(botsHelpSections()))
		m.modal.Footer = "esc close"
	case "up":
		m.top.Move(-1)
	case "down":
		m.top.Move(1)
	case "pgup":
		m.top.PageUp()
	case "pgdown":
		m.top.PageDown()
	case "home":
		m.top.Home()
	case "end":
		m.top.End()
	case "k":
		m.rules.Move(-1)
	case "j":
		m.rules.Move(1)
	case "t", "b", "T":
		ua := m.selectedUA()
		if ua == "" {
			m.setFlash("select a UA row first", tui.LevelDim)
			return nil
		}
		action := "throttle"
		if key != "t" {
			action = "block"
		}
		m.ask(botsPending{ua: ua, action: action, ttl: botsTTLPresets[m.ttlIdx]})
	case "u":
		r, ok := m.rules.Selected()
		if !ok {
			m.setFlash("select an active rule first (j/k)", tui.LevelDim)
			return nil
		}
		m.ask(botsPending{ua: r.ID, action: "undo", rule: m.ruleByUA[r.ID]})
	case "d", "enter":
		ua := m.selectedUA()
		if ua == "" {
			m.setFlash("select a UA row first", tui.LevelDim)
			return nil
		}
		dr := m.drill
		return func() tea.Msg {
			d, err := dr(ua)
			return botsDrillMsg{ua: ua, d: d, err: err}
		}
	case "1", "2", "3", "4":
		m.ttlIdx = int(key[0] - '1')
		m.setFlash("TTL for the next rule: "+ttlText(botsTTLPresets[m.ttlIdx]), tui.LevelDim)
	case "s":
		m.sortIdx = (m.sortIdx + 1) % len(botsSortNames)
		m.rebuild()
	case "/":
		m.input.Value = m.top.Filter()
		m.input.Start()
	case "esc":
		if m.top.Filtered() {
			m.top.ClearFilters()
		}
	case "p", "space":
		m.paused = !m.paused
	case "r", "R":
		m.paused = false
		return m.refresh()
	}
	return nil
}

// ── API calls (off the UI goroutine) ────────────────────────────────────────

func botsInstall(baseURL, ua, action string, ttl time.Duration, confirm bool) botsActionMsg {
	body, _ := json.Marshal(uaEmergencyPostBody{
		UA:         ua,
		Action:     action,
		TTLSeconds: int(ttl.Seconds()),
		Reason:     "live_ui",
		Confirm:    confirm,
	})
	resp, err := clihttp.Post(baseURL+"/api/v1/webdet/ua-emergency", "application/json", bytes.NewReader(body))
	if err != nil {
		return botsActionMsg{text: "✖ " + action + " " + ua + ": " + err.Error(), lvl: tui.LevelCrit}
	}
	defer drainClose(resp.Body)
	if resp.StatusCode == http.StatusConflict {
		var errBody map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&errBody)
		if errBody["error"] == "google_verified_bot_requires_confirm" {
			return botsActionMsg{googleUA: ua, googleAction: action, ttl: ttl}
		}
		return botsActionMsg{text: "✖ " + action + " " + ua + ": conflict", lvl: tui.LevelCrit}
	}
	if resp.StatusCode/100 != 2 {
		return botsActionMsg{text: "✖ " + action + " " + ua + ": " + httpStatusErr(resp).Error(), lvl: tui.LevelCrit}
	}
	return botsActionMsg{text: fmt.Sprintf("✓ %s ua=%s ttl=%s", action, ua, ttlText(ttl)), lvl: tui.LevelOK, refresh: true}
}

func botsRemove(baseURL, ua string) botsActionMsg {
	u := fmt.Sprintf("%s/api/v1/webdet/ua-emergency?ua=%s", baseURL, url.QueryEscape(ua))
	req, err := http.NewRequest(http.MethodDelete, u, nil)
	if err != nil {
		return botsActionMsg{text: "✖ undo " + ua + ": " + err.Error(), lvl: tui.LevelCrit}
	}
	resp, err := clihttp.Do(req)
	if err != nil {
		return botsActionMsg{text: "✖ undo " + ua + ": " + err.Error(), lvl: tui.LevelCrit}
	}
	defer drainClose(resp.Body)
	if resp.StatusCode/100 != 2 {
		return botsActionMsg{text: "✖ undo " + ua + ": " + httpStatusErr(resp).Error(), lvl: tui.LevelCrit, refresh: true}
	}
	return botsActionMsg{text: "✓ undone " + ua, lvl: tui.LevelOK, refresh: true}
}

func fetchUADrill(baseURL, ua string) (UADetail, error) {
	var d UADetail
	u := fmt.Sprintf("%s/api/v1/webdet/ua-drill?ua=%s", baseURL, url.QueryEscape(ua))
	resp, err := clihttp.Get(u)
	if err != nil {
		return d, err
	}
	defer drainClose(resp.Body)
	if resp.StatusCode/100 != 2 {
		return d, httpStatusErr(resp)
	}
	err = json.NewDecoder(resp.Body).Decode(&d)
	return d, err
}

// ── rows and cells ──────────────────────────────────────────────────────────

func botsTopColumns() []tui.Column {
	return []tui.Column{
		{Title: "#", Width: 3, Align: tui.AlignRight},
		{Title: "UA", Flex: true, MinWidth: 16},
		{Title: "TREND", Width: 14, Optional: true},
		{Title: "RPS", Width: 8, Numeric: true, Align: tui.AlignRight},
		{Title: "REQS", Width: 7, Numeric: true, Align: tui.AlignRight},
		{Title: "IPS", Width: 6, Numeric: true, Align: tui.AlignRight},
		{Title: "VHOSTS", Width: 6, Numeric: true, Align: tui.AlignRight},
		{Title: "ACTIVE", Width: 20},
	}
}

func botsRuleColumns() []tui.Column {
	return []tui.Column{
		{Title: "UA", Flex: true, MinWidth: 16},
		{Title: "ACTION", Width: 10},
		{Title: "EXPIRES IN", Width: 18},
		{Title: "HITS", Width: 8, Numeric: true, Align: tui.AlignRight},
		{Title: "BY", Width: 16},
		{Title: "REASON", Flex: true, MinWidth: 10, Optional: true},
	}
}

func actionLevel(action string) tui.Level {
	if action == "block" {
		return tui.LevelCrit
	}
	return tui.LevelWarn
}

// activeCell is the ACTIVE column: the rule's action as a badge and its
// time left, "-" without a rule.
func activeCell(r UAEmergencyRule, ok bool) tui.CellFunc {
	if !ok {
		return faintCell
	}
	return func(c tui.Cell) string {
		return c.Pad(c.Theme.Badge(r.Action, actionLevel(r.Action)) + c.Base.Render(" "+leftDuration(r.ExpiresAt)))
	}
}

// trendCell draws the UA's RPS over the last reads.
func trendCell(vals []float64) tui.CellFunc {
	return func(c tui.Cell) string {
		if len(vals) < 2 {
			return c.Pad("")
		}
		return c.Pad(c.Theme.SparkOn(vals, c.Width, c.Theme.SparkLo, c.Theme.SparkHi, c.Base))
	}
}

func buildUATopRows(rows []UATopRow, ruleByUA map[string]UAEmergencyRule, trend map[string]*ringBuf) []tui.Row {
	out := make([]tui.Row, 0, len(rows))
	for i, r := range rows {
		rule, has := ruleByUA[r.UA]
		active := "-"
		if has {
			active = fmt.Sprintf("%s %s", rule.Action, leftDuration(rule.ExpiresAt))
		}
		var vals []float64
		if rb := trend[r.UA]; rb != nil {
			vals = rb.slice(ringSize)
		}
		uaDraw := boldCell
		if has {
			uaDraw = levelCell(actionLevel(rule.Action))
		}
		out = append(out, tui.Row{
			ID: r.UA,
			Cells: []string{strconv.Itoa(i + 1), r.UA, "", fmt.Sprintf("%.2f", r.RPS), strconv.Itoa(r.Reqs),
				strconv.Itoa(r.UniqueIPs), strconv.Itoa(r.Vhosts), active},
			Num:  []float64{float64(i + 1), 0, 0, r.RPS, float64(r.Reqs), float64(r.UniqueIPs), float64(r.Vhosts)},
			Draw: []tui.CellFunc{faintCell, uaDraw, trendCell(vals), nil, numCell(float64(r.Reqs)), numCell(float64(r.UniqueIPs)), numCell(float64(r.Vhosts)), activeCell(rule, has)},
		})
	}
	return out
}

// expiryCell: the time left, then a bar of how much of the rule's TTL is
// left.
func expiryCell(r UAEmergencyRule) tui.CellFunc {
	return func(c tui.Cell) string {
		left := time.Until(r.ExpiresAt)
		txt := c.Base.Render(tui.Fit(leftDuration(r.ExpiresAt), 9))
		total := r.ExpiresAt.Sub(r.CreatedAt)
		if c.Width < 12 || total <= 0 || left <= 0 {
			return c.Pad(txt)
		}
		frac := math.Min(float64(left)/float64(total), 1)
		return c.Pad(txt + c.Theme.Meter(frac, c.Width-9, c.Theme.SparkLo))
	}
}

func buildUARuleRows(rules []UAEmergencyRule) []tui.Row {
	out := make([]tui.Row, 0, len(rules))
	for _, r := range rules {
		reason := nonEmpty(r.Reason, "-")
		out = append(out, tui.Row{
			ID:    r.UA,
			Cells: []string{r.UA, r.Action, leftDuration(r.ExpiresAt), strconv.FormatInt(r.Hits, 10), r.CreatedBy, reason},
			Num:   []float64{0, 0, 0, float64(r.Hits)},
			Draw:  []tui.CellFunc{boldCell, badgeCell(actionLevel(r.Action)), expiryCell(r), numCell(float64(r.Hits)), mutedCell, mutedCell},
		})
	}
	return out
}

// botsOneLine is outside text for one screen line: control characters
// cleaned, newlines folded.
func botsOneLine(s string) string { return strings.Join(strings.Fields(tui.Clean(s)), " ") }

// ttlText is a TTL preset as typed: 30m, 1h.
func ttlText(d time.Duration) string {
	s := d.String()
	for _, z := range []string{"m0s", "h0m"} {
		if strings.HasSuffix(s, z) {
			s = strings.TrimSuffix(s, z[1:])
		}
	}
	return s
}

func nonEmpty(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}

// uaDrillText is the drilldown modal: what `cfm bots drill <ua>` prints,
// with the source IPs' country / ASN / PTR and the top paths when the
// daemon has them.
func uaDrillText(d UADetail) string {
	var b strings.Builder
	fmt.Fprintf(&b, "UA: %s\n", d.UA)
	fmt.Fprintf(&b, "window %.0fs   reqs %d   rps %.2f   unique IPs %d   vhosts %d\n", d.WindowSec, d.Reqs, d.RPS, d.UniqueIPs, d.Vhosts)
	if !d.IPTrackingActive {
		b.WriteString("\nIP tracking was off: this drilldown turned it on for 10 minutes,\nso the IPs and paths fill in over the next reads (close this and press d).\n")
	}
	if len(d.TopIPInfo) > 0 {
		b.WriteString("\nTop IPs\n")
		for _, ip := range d.TopIPInfo {
			extra := []string{}
			if ip.Country != "" {
				extra = append(extra, ip.Country)
			}
			if as := asText(asnString(ip.ASN), ip.ASNName); as != "" {
				extra = append(extra, as)
			}
			if ip.PTR != "" {
				extra = append(extra, ip.PTR)
			}
			fmt.Fprintf(&b, "  %-39s %6d  %s\n", ip.IP, ip.Count, strings.Join(extra, "  "))
		}
	} else {
		writeKVBlock(&b, "Top IPs", d.TopIPs)
	}
	writeKVBlock(&b, "Top vhosts", d.TopHosts)
	writeKVBlock(&b, "Raw UA variants", d.TopRawUAs)
	writeKVBlock(&b, "Top paths", d.TopPaths)
	return strings.TrimRight(b.String(), "\n")
}

func asnString(asn uint) string {
	if asn == 0 {
		return ""
	}
	return strconv.FormatUint(uint64(asn), 10)
}

func writeKVBlock(b *strings.Builder, title string, kvs []TopKV) {
	if len(kvs) == 0 {
		return
	}
	b.WriteString("\n" + title + "\n")
	for _, kv := range kvs {
		fmt.Fprintf(b, "  %7d  %s\n", kv.Count, kv.Key)
	}
}

// ── view ────────────────────────────────────────────────────────────────────

func (m *botsModel) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "cfm bots"
	return v
}

func (m *botsModel) render() string {
	w, h := m.w, m.h
	if w < 70 || h < 16 {
		return tui.Block(fmt.Sprintf("terminal too small (%dx%d, need 70x16) — q quits", w, h), w, h)
	}
	if m.modal != nil {
		return m.modal.View(m.th, w, h)
	}
	th := m.th

	left := th.Pill("◆ bots")
	if m.host != "" {
		left += " " + bold.Render(m.host)
	}
	left += "  " + muted(th).Render("box-wide UA rules") + "  " + th.Badge("TTL "+ttlText(botsTTLPresets[m.ttlIdx]), tui.LevelNormal)
	header := spreadLine(left, m.headerRight(), w)

	body := h - 3 // header, totals, help bar
	topH := max(body*60/100, 6)
	botH := body - topH

	tf := tui.Frame{Title: "Live UA top", Badge: fmt.Sprintf("%d · sort %s ▼", m.top.Total(), botsSortNames[m.sortIdx])}
	if m.top.Filtered() {
		tf.Badge = fmt.Sprintf("%d/%d · sort %s ▼ · filter=%q", m.top.Len(), m.top.Total(), botsSortNames[m.sortIdx], m.top.Filter())
	}
	if m.trackingState() == "off" {
		tf.Hint = "IPS stays 0 until a rule or a drilldown (d) turns IP tracking on"
	} else {
		tf.Hint = "↑↓ · t throttle · b block · d drill"
	}
	var topBody string
	switch {
	case m.top.Total() == 0 && m.lastErr == "" && m.lastUpdate.IsZero():
		topBody = th.LevelStyle(tui.LevelDim).Render("waiting for data…")
	case m.top.Total() == 0:
		topBody = th.LevelStyle(tui.LevelDim).Render("no UA traffic in the window")
	default:
		topBody = m.top.View(th, w-2, topH-2, true)
	}
	parts := []string{header, m.totalsLine(w), tui.FramedPanel(th, tf, topBody, w, topH, true)}

	if botH >= 3 {
		rf := tui.Frame{Title: "Active emergency rules", Badge: strconv.Itoa(len(m.ruleList)), Hint: "j/k · u undo"}
		var rb string
		switch {
		case m.rulesErr != "" && len(m.ruleList) == 0:
			rb = th.LevelStyle(tui.LevelCrit).Render("rules not read: " + botsOneLine(m.rulesErr))
		case len(m.ruleList) == 0:
			rb = th.LevelStyle(tui.LevelDim).Render("no active rules")
		default:
			rb = m.rules.View(th, w-2, botH-2, true) // j/k's cursor must show: u acts on it
		}
		if m.rulesErr != "" && len(m.ruleList) > 0 {
			rf.Hint = "last read failed: showing the previous list"
		}
		parts = append(parts, tui.FramedPanel(th, rf, rb, w, botH, len(m.ruleList) > 0))
	}
	if m.input.Active {
		parts = append(parts, m.input.View(th, w))
	} else {
		parts = append(parts, tui.HelpBar(th, w, botsHelpBar()))
	}
	return tui.Block(strings.Join(parts, "\n"), w, h)
}

// trackingState is whether the daemon tracks the UAs' IPs: on while a rule
// is active or for UAObserveTTL after a drilldown; "?" when the rules
// were not read.
func (m *botsModel) trackingState() string {
	switch {
	case len(m.ruleList) > 0 && m.rulesErr == "":
		return "on"
	case time.Now().Before(m.drillUntil):
		return "on (drilldown, " + time.Until(m.drillUntil).Round(time.Minute).String() + " left)"
	case m.rulesErr != "":
		return "?"
	}
	return "off"
}

func (m *botsModel) headerRight() string {
	th := m.th
	var right []string
	// Capped, so the TTL, the state and the time stay on the line.
	capW := max(m.w/3, 12)
	if m.flash != "" && time.Since(m.flashAt) < liveFlashFor {
		right = append(right, th.LevelStyle(m.flashLvl).Render(tui.Fit(m.flash, min(lipgloss.Width(m.flash), capW))))
	}
	if m.lastErr != "" {
		e := "err: " + botsOneLine(m.lastErr)
		right = append(right, th.LevelStyle(tui.LevelCrit).Render(tui.Fit(e, min(lipgloss.Width(e), capW))))
	}
	switch {
	case m.paused:
		right = append(right, th.Badge("PAUSED", tui.LevelWarn))
	case m.lastErr == "" && !m.lastUpdate.IsZero():
		right = append(right, tui.Fg(th.OK).Render("●")+muted(th).Render(" live"))
	}
	if !m.lastUpdate.IsZero() {
		right = append(right, bold.Render(m.lastUpdate.Format("15:04:05")))
	}
	return strings.Join(right, "  ")
}

// totalsLine sums the UA top and counts the rules.
func (m *botsModel) totalsLine(w int) string {
	th := m.th
	mu := muted(th)
	var rps float64
	reqs := 0
	for _, r := range m.rows {
		rps += r.RPS
		reqs += r.Reqs
	}
	nB, nT := 0, 0
	for _, r := range m.ruleList {
		if r.Action == "block" {
			nB++
		} else {
			nT++
		}
	}
	cnt := func(n int, l tui.Level) string {
		if n == 0 {
			return tui.Fg(th.Faint).Render("0")
		}
		return th.LevelStyle(l).Render(strconv.Itoa(n))
	}
	var tracking string
	switch st := m.trackingState(); {
	case st == "?":
		tracking = th.LevelStyle(tui.LevelWarn).Render("? (rules not read)")
	case st == "off":
		tracking = tui.Fg(th.Faint).Render("off")
	default:
		tracking = tui.Fg(th.OK).Render(st)
	}
	sep := tui.Fg(th.Border).Render(" │ ")
	line := strings.Join([]string{
		mu.Render("UAs ") + bold.Render(strconv.Itoa(len(m.rows))) + mu.Render("  rps ") + bold.Render(fmt.Sprintf("%.1f", rps)) +
			mu.Render("  reqs ") + bold.Render(strconv.Itoa(reqs)),
		mu.Render("rules ") + cnt(nB, tui.LevelCrit) + mu.Render(" block ") + cnt(nT, tui.LevelWarn) + mu.Render(" throttle"),
		mu.Render("IP tracking ") + tracking,
	}, sep)
	return tui.Fit(line, w)
}

func botsHelpBar() []tui.Binding {
	// The old status bar's keys first: the bar is cut on the right.
	return []tui.Binding{{Keys: "?", Desc: "help"}, {Keys: "q", Desc: "quit"},
		{Keys: "t", Desc: "throttle"}, {Keys: "b", Desc: "block"}, {Keys: "T", Desc: "google-confirm"},
		{Keys: "d", Desc: "drill"}, {Keys: "u", Desc: "undo"}, {Keys: "1-4", Desc: "TTL"},
		{Keys: "r", Desc: "refresh"}, {Keys: "j/k", Desc: "rule"}, {Keys: "s", Desc: "sort"}, {Keys: "/", Desc: "filter"}, {Keys: "p", Desc: "pause"}}
}

func botsHelpSections() []tui.HelpSection {
	return []tui.HelpSection{
		{Title: "UA top", Bindings: []tui.Binding{
			{Keys: "↑/↓ pgup/pgdn", Desc: "move in the UA top"},
			{Keys: "d / enter", Desc: "the UA's drilldown: IPs (country, ASN, PTR), vhosts, raw UA variants, paths"},
			{Keys: "s", Desc: "sort by the next key: " + strings.Join(botsSortNames, " ")},
			{Keys: "/", Desc: "filter the UAs (words AND-ed); esc clears"},
		}},
		{Title: "Rules (box-wide, every vhost)", Bindings: []tui.Binding{
			{Keys: "t", Desc: "throttle the UA (10 r/s, burst 20): asks first, y confirms"},
			{Keys: "b", Desc: "block the UA (444): asks first, y confirms"},
			{Keys: "T", Desc: "same as b (kept from the old screen): a verified Google crawler is asked with its warning and the API's confirm by t and b too"},
			{Keys: "1 2 3 4", Desc: "TTL of the next rule: 5m 15m 30m 60m"},
			{Keys: "j/k", Desc: "move in the active rules"},
			{Keys: "u", Desc: "undo the selected rule: asks first, y confirms"},
		}},
		{Title: "Columns", Bindings: []tui.Binding{
			{Keys: "IPS", Desc: "0 until IP tracking is on: an active rule, or a drilldown (10 minutes)"},
			{Keys: "TREND", Desc: "the UA's req/s over the last reads (every 2 s)"},
		}},
		{Title: "Other", Bindings: []tui.Binding{
			{Keys: "p / space", Desc: "pause / resume"},
			{Keys: "r", Desc: "refresh now"},
			{Keys: "? / h", Desc: "this help"},
			{Keys: "q", Desc: "quit"},
		}},
	}
}
