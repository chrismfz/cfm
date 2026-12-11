package mysql

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"
)

func liveFixture() liveDataMsg {
	st := GovernorState{
		Ts: time.Now(), MaxConn: 200, TotalConn: 150, ActiveConn: 6, SleepConn: 140, LockedConn: 1, ConnPct: 75,
		Flavor: "10.11.7-MariaDB", Mode: "monitor",
		PerUser: []UserStat{
			{User: "alice_wp", Total: 100, Active: 4, Sleeping: 95, Locked: 1, MaxSleepSec: 400},
			{User: "bob_shop", Total: 50, Active: 2, Sleeping: 45},
		},
		Running: []Process{
			{ID: 101, User: "alice_wp", Host: "localhost", DB: "alice_wp", Command: "Query", TimeSec: 42, State: "Sending data",
				Info: "SELECT option_name,\n  option_value FROM wp_options WHERE autoload = 'yes' AND " + strings.Repeat("x", 300) + " END_OF_QUERY"},
			{ID: 102, User: "alice_wp", DB: "alice_wp", Command: "Query", TimeSec: 3, State: "Waiting for table metadata lock", Info: "ALTER TABLE wp_posts ADD x INT"},
			{ID: 201, User: "bob_shop", DB: "bob_shop", Command: "Query", TimeSec: 1, State: "executing", Info: "UPDATE oc_cart SET qty=1"},
		},
		LockGraph: []LockGroup{{Blocker: Process{ID: 101, User: "alice_wp", DB: "alice_wp"}, Waiters: []Process{{ID: 102, User: "alice_wp"}}}},
		RecentKills: []KillRecord{
			{Ts: time.Now(), PID: 99, User: "bob_shop", DB: "bob_shop", Action: "SLEEP REAP", Reason: "idle 200s", Result: "OK", Runtime: 200 * time.Second},
		},
	}
	g := liveGlobalStatus{IntervalSec: 5, QPS: 1234, SelectPS: 900, InsertPS: 20, UpdatePS: 10, DeletePS: 3, SlowPS: 0.2,
		ThreadsRunning: 4, BufferPoolHitPct: 99.5, BytesInPS: 2048, BytesOutPS: 5 << 20}
	return liveDataMsg{
		at:    time.Now(),
		state: st,
		cpu: liveCPUResp{PerfSchemaOK: true, Users: []UserPerfDelta{
			{User: "alice_wp", CPUSec: 2.5, QueryCount: 900, AvgQueryMsec: 12.3},
			{User: "carol_idle", CPUSec: 0.1, QueryCount: 5, AvgQueryMsec: 1},
		}},
		hist:   &liveHistoryResp{Users: []UserHistoryStat{{User: "alice_wp", PeakConns: 120}}},
		status: liveStatusResp{Current: &g, Series: []liveGlobalStatus{{}, g, g}},
		digests: &liveDigestsResp{WindowSec: 60, Available: true, ReadOK: true, Digests: []DigestStat{
			{Schema: "alice_wp", Digest: "d1", Text: "SELECT * FROM `wp_options` WHERE `autoload` = ?", Calls: 600, TotalMs: 9000, AvgMs: 15, RowsExamined: 600000, RowsSent: 600, NoIndexUsed: 600},
			{Schema: "bob_shop", Digest: "d2", Text: "UPDATE `oc_cart` SET `qty` = ?", Calls: 50, TotalMs: 100, AvgMs: 2},
		}},
	}
}

func newTestLive(t *testing.T, w, h int) *liveModel {
	t.Helper()
	m := newLiveModel("http://127.0.0.1:1", "", "")
	m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	m.Update(liveFixture())
	return m
}

func press(m *liveModel, keys ...string) {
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
			r := []rune(k)[0]
			msg = tea.KeyPressMsg{Code: r, Text: k}
		}
		m.Update(msg)
	}
}

func assertScreen(t *testing.T, out string, w, h int) string {
	t.Helper()
	lines := strings.Split(out, "\n")
	if len(lines) != h {
		t.Fatalf("screen has %d lines, want %d", len(lines), h)
	}
	for i, l := range lines {
		if got := ansi.StringWidth(l); got > w {
			t.Fatalf("line %d is %d wide (> %d): %q", i, got, w, ansi.Strip(l))
		}
	}
	return ansi.Strip(out)
}

func TestLive_OverviewFitsEveryView(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {120, 40}, {200, 60}, {60, 15}} {
		m := newTestLive(t, size[0], size[1])
		for _, view := range []string{"1", "2", "3", "4"} {
			press(m, view)
			assertScreen(t, m.render(), size[0], size[1])
		}
	}
}

func TestLive_OverviewShowsTheData(t *testing.T) {
	m := newTestLive(t, 160, 40)
	s := assertScreen(t, m.render(), 160, 40)
	for _, want := range []string{"10.11.7-MariaDB", "150/200", "QPS 1.2k", "bp hit 99.5%", "alice_wp", "carol_idle", "LOCKED", "Sending data", "1 blocker(s)"} {
		if !strings.Contains(s, want) {
			t.Errorf("overview is missing %q", want)
		}
	}
}

func TestLive_EnterShowsTheFullQuery(t *testing.T) {
	m := newTestLive(t, 120, 40)
	// Focus starts on the queries panel; the first running row is pid 101.
	press(m, "enter")
	if m.modal == nil {
		t.Fatal("enter on a query must open the detail modal")
	}
	s := assertScreen(t, m.render(), 120, 40)
	if !strings.Contains(s, "Connection 101") || !strings.Contains(s, "blocking 1 waiter(s)") {
		t.Fatalf("modal content:\n%s", s)
	}
	m.modal.Scroll(1000)
	if s = ansi.Strip(m.render()); !strings.Contains(s, "END_OF_QUERY") {
		t.Fatalf("the whole statement must be reachable in the modal:\n%s", s)
	}
	press(m, "esc")
	if m.modal != nil {
		t.Fatal("esc must close the modal")
	}
}

func TestLive_FilterSortAndUserDrilldown(t *testing.T) {
	m := newTestLive(t, 120, 40)
	press(m, "/", "u", "p", "d", "enter")
	if m.queries.Len() != 1 || m.queries.Filter() != "upd" {
		t.Fatalf("filter 'upd': %d rows, filter=%q", m.queries.Len(), m.queries.Filter())
	}
	press(m, "esc")
	if m.queries.Filter() != "" || m.queries.Len() != 3 {
		t.Fatal("esc must clear the filter")
	}
	// Sort by PID (first column, numeric: descending first).
	press(m, "s")
	if r, _ := m.queries.Selected(); m.queries.Rows()[0].ID != "201" {
		t.Fatalf("sort by pid desc: first=%s selected=%s", m.queries.Rows()[0].ID, r.ID)
	}
	// Drill down from a user to its queries.
	press(m, "tab")
	if m.focus != panelUsers {
		t.Fatal("tab must move the focus to the users panel")
	}
	press(m, "down", "u") // bob_shop
	if m.focus != panelQueries || m.queries.ColumnFilter(queryColUser) != "bob_shop" || m.queries.Len() != 1 {
		t.Fatalf("u: focus=%v user=%q rows=%d", m.focus, m.queries.ColumnFilter(queryColUser), m.queries.Len())
	}
	if !strings.Contains(ansi.Strip(m.render()), `user="bob_shop"`) {
		t.Fatal("the panel title must say the queries are narrowed to one user")
	}
	press(m, "esc")
	if m.queries.Filtered() {
		t.Fatal("esc must clear the user filter too")
	}
}

func TestLive_HelpAndPause(t *testing.T) {
	m := newTestLive(t, 100, 30)
	press(m, "?")
	if m.modal == nil || !strings.Contains(ansi.Strip(m.render()), "filter rows") {
		t.Fatal("? must open the help")
	}
	press(m, "?")
	press(m, "p")
	if !m.paused || !strings.Contains(ansi.Strip(m.render()), "[PAUSED]") {
		t.Fatal("p must pause and say so")
	}
	// A paused UI does not fetch on the tick.
	m.inflight = false
	_, cmd := m.Update(liveTickMsg(time.Now()))
	if m.inflight || cmd == nil {
		t.Fatalf("paused tick: inflight=%v cmd=%v", m.inflight, cmd != nil)
	}
}

func TestLive_FailedFetchKeepsTheLastDataAndSaysSo(t *testing.T) {
	m := newTestLive(t, 120, 30)
	m.Update(liveDataMsg{at: time.Now(), stateErr: errString("connection refused")})
	s := ansi.Strip(m.render())
	if !strings.Contains(s, "err: connection refused") || !strings.Contains(s, "alice_wp") {
		t.Fatalf("screen after a failed fetch:\n%s", s)
	}
}

func TestLive_StatusEndpointMissingReadsNA(t *testing.T) {
	m := newTestLive(t, 120, 30)
	d := liveFixture()
	d.status = liveStatusResp{}
	d.statusErr = errString("HTTP 404")
	m.Update(d)
	if s := ansi.Strip(m.render()); !strings.Contains(s, "Server n/a (HTTP 404)") {
		t.Fatalf("status line without /status:\n%s", s)
	}
}

func TestLive_TooSmall(t *testing.T) {
	m := newTestLive(t, 40, 10)
	if s := assertScreen(t, m.render(), 40, 10); !strings.Contains(s, "too small") {
		t.Fatalf("small screen:\n%s", s)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestFmtRateAndBytes(t *testing.T) {
	for in, want := range map[float64]string{0.4: "0.4", 12: "12", 1234: "1.2k", 45000: "45k", 3.4e6: "3.4M"} {
		if got := fmtRate(in); got != want {
			t.Errorf("fmtRate(%v) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[float64]string{512: "512B", 1536: "1.5K", 5 << 20: "5.0M"} {
		if got := fmtBytes(in); got != want {
			t.Errorf("fmtBytes(%v) = %q, want %q", in, got, want)
		}
	}
}

// A tenant's statement can carry terminal escapes: they must never reach the
// operator's terminal, in a table cell, the lock graph or the detail modal.
func TestLive_StatementEscapesNeverReachTheTerminal(t *testing.T) {
	m := newTestLive(t, 140, 40)
	d := liveFixture()
	evil := "SELECT SLEEP(60), '\x1b]52;c;ZXZpbA==\x07' /* \x1b[2J */"
	d.state.Running[0].Info = evil
	d.state.LockGraph[0].Blocker.Info = evil
	m.Update(d)
	for _, view := range []string{"1", "2"} {
		press(m, view)
		if out := m.render(); strings.Contains(out, "\x1b]52") || strings.Contains(out, "\x1b[2J") || strings.Contains(out, "\x07") {
			t.Fatalf("view %s printed a tenant escape sequence", view)
		}
	}
	press(m, "1", "enter")
	if out := m.render(); strings.Contains(out, "\x1b]52") || strings.Contains(out, "\x07") {
		t.Fatal("the detail modal printed a tenant escape sequence")
	}
}

func TestBuildKillRows_StableIDs(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	a := KillRecord{Ts: t0, PID: 1, Action: "SLEEP REAP"}
	b := KillRecord{Ts: t0.Add(time.Second), PID: 2, Action: "KILL QUERY"}
	c := KillRecord{Ts: t0.Add(2 * time.Second), PID: 3, Action: "KILL QUERY"}
	before := buildKillRows([]KillRecord{a, b})
	after := buildKillRows([]KillRecord{b, c}) // the ring dropped a, appended c
	if before[0].ID != after[1].ID {
		t.Fatalf("the same action must keep its row id across a shift: %q vs %q", before[0].ID, after[1].ID)
	}
}

func TestLive_DigestsView(t *testing.T) {
	m := newTestLive(t, 140, 30)
	press(m, "4")
	s := assertScreen(t, m.render(), 140, 30)
	for _, want := range []string{"Top statements (2) last 60s", "alice_wp", "wp_options", "9000"} {
		if !strings.Contains(s, want) {
			t.Errorf("digests view is missing %q:\n%s", want, s)
		}
	}
	press(m, "enter")
	if s = ansi.Strip(m.render()); !strings.Contains(s, "1000 examined per row sent") || !strings.Contains(s, "literals are shown as ?") {
		t.Fatalf("digest modal:\n%s", s)
	}
}

func TestLive_DigestsUnavailableSaysWhy(t *testing.T) {
	m := newTestLive(t, 140, 30)
	d := liveFixture()
	d.digests = &liveDigestsResp{Available: false}
	m.Update(d)
	press(m, "4")
	if s := ansi.Strip(m.render()); !strings.Contains(s, "performance_schema off") {
		t.Fatalf("unavailable digests:\n%s", s)
	}
}

func TestLive_KillNeedsConfirmationAndGoesThroughTheDaemon(t *testing.T) {
	var got []string
	old := liveKillFunc
	liveKillFunc = func(_ string, p Process, connection bool, _, _ []string) (userKillResp, error) {
		got = append(got, p.User+"/"+map[bool]string{false: "query", true: "connection"}[connection])
		return userKillResp{OK: true}, nil
	}
	t.Cleanup(func() { liveKillFunc = old })

	run := func(m *liveModel, cmd tea.Cmd) {
		if cmd != nil {
			m.Update(cmd())
		}
	}
	m := newTestLive(t, 120, 40)

	// Cancel: any key but y / C.
	press(m, "K")
	if m.confirmKill == nil || !strings.Contains(ansi.Strip(m.render()), "Kill connection 101?") {
		t.Fatal("K must ask first")
	}
	// Scrolling to read the statement does not cancel.
	press(m, "down")
	if m.confirmKill == nil {
		t.Fatal("↓ must scroll the confirmation, not cancel it")
	}
	_, cmd := m.Update(tea.KeyPressMsg{Code: 'n', Text: "n"})
	if cmd != nil || len(got) != 0 || m.confirmKill != nil {
		t.Fatalf("n must cancel without killing: got=%v", got)
	}

	// y = KILL QUERY on the selected row.
	press(m, "K")
	_, cmd = m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	run(m, cmd)
	if len(got) != 1 || got[0] != "alice_wp/query" {
		t.Fatalf("y: %v", got)
	}
	if !strings.Contains(ansi.Strip(m.render()), "KILL QUERY pid 101 (alice_wp): OK") {
		t.Fatal("the outcome must be shown")
	}

	// C = KILL CONNECTION.
	press(m, "K")
	_, cmd = m.Update(tea.KeyPressMsg{Code: 'C', Text: "C"})
	run(m, cmd)
	if len(got) != 2 || got[1] != "alice_wp/connection" {
		t.Fatalf("C: %v", got)
	}

	// Not from the users panel.
	press(m, "tab", "K")
	if m.confirmKill != nil {
		t.Fatal("K on the users panel must not offer a kill")
	}
}

func TestLive_KillFailureIsShown(t *testing.T) {
	old := liveKillFunc
	liveKillFunc = func(string, Process, bool, []string, []string) (userKillResp, error) {
		return userKillResp{}, errString("user-kill failed: connection id now belongs to another user; refresh and retry")
	}
	t.Cleanup(func() { liveKillFunc = old })
	m := newTestLive(t, 160, 40)
	press(m, "K")
	_, cmd := m.Update(tea.KeyPressMsg{Code: 'y', Text: "y"})
	m.Update(cmd())
	if s := ansi.Strip(m.render()); !strings.Contains(s, "failed: user-kill failed: connection id now belongs") {
		t.Fatalf("failure not shown:\n%s", s)
	}
}

// --user/--db scope the panels too, not only the header and /cpu, /history.
func TestScopeLiveState(t *testing.T) {
	st := liveFixture().state
	st.Processes = append([]Process{{ID: 300, User: "bob_shop", DB: "bob_shop", Command: "Sleep"}}, st.Running...)
	st.LockGraph[0].Waiters[0].DB = "alice_wp"

	if got := scopeLiveState(st, "", ""); len(got.Running) != 3 || len(got.PerUser) != 2 {
		t.Fatalf("no scope must keep everything: %+v", got)
	}

	u := scopeLiveState(st, " Bob_Shop ", "")
	if len(u.Running) != 1 || u.Running[0].ID != 201 || u.Running[0].Info == "" {
		t.Fatalf("user scope: running %+v (query text must stay on the admin's terminal)", u.Running)
	}
	if len(u.PerUser) != 1 || u.PerUser[0].User != "bob_shop" || u.TotalConn != 50 {
		t.Fatalf("user scope: per-user %+v total %d", u.PerUser, u.TotalConn)
	}
	if len(u.LockGraph) != 0 || len(u.RecentKills) != 1 || u.RecentKills[0].Reason == "" {
		t.Fatalf("user scope: locks %+v kills %+v", u.LockGraph, u.RecentKills)
	}

	d := scopeLiveState(st, "", "alice_*")
	if len(d.Running) != 2 || len(d.PerUser) != 1 || d.PerUser[0].User != "alice_wp" || d.TotalConn != 100 {
		t.Fatalf("db scope: running %d per-user %+v total %d", len(d.Running), d.PerUser, d.TotalConn)
	}
	if len(d.LockGraph) != 1 || d.LockGraph[0].Blocker.Info != st.LockGraph[0].Blocker.Info {
		t.Fatalf("db scope: lock graph %+v", d.LockGraph)
	}

	m := newLiveModel("http://x", "bob_shop", "")
	m.w, m.h = 140, 40
	m.applyData(liveFixture())
	if v := ansi.Strip(m.View().Content); strings.Contains(v, "wp_options") {
		t.Fatalf("a --user scope still shows another user's query:\n%s", v)
	}
}
