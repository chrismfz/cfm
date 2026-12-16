package webdetector

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func formOutcomeRows(t *testing.T, hs *HistoryStore, host string) []HistoryEvent {
	t.Helper()
	rows, err := hs.QueryEvents(host, "", "challenge_form_arm", 50)
	if err != nil {
		t.Fatal(err)
	}
	var out []HistoryEvent
	for _, r := range rows {
		if r.Reason == "arm_outcome" {
			out = append(out, r)
		}
	}
	return out
}

func formOutcomeEngine(t *testing.T) (*Engine, *HistoryStore, func() string) {
	t.Helper()
	e, logText := formArmTestEngine(t)
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.sqlite"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hs.Close)
	e.history = hs
	// the outcome reads the package ledger: a fresh one per test
	old := formAbuse
	formAbuse = newFormLedger()
	t.Cleanup(func() { formAbuse = old })
	return e, hs, logText
}

func formPostUp(l *formLedger, ip, host, uri, up string, status int, at time.Time) {
	l.observe(LogRec{IP: ip, Host: host, Method: "post", URI: uri, Status: status, UA: formUA,
		Ref: "https://" + host + uri, UpstreamName: up, Upstream: true, Form: formRegOK}, host, at, nil)
}

// A lapsed arm writes its outcome: the POSTs of its hours from the ledger
// and the verify outcomes of the clients its rule challenged.
func TestFormArmOutcome_FinalAtLapse(t *testing.T) {
	e, hs, logText := formOutcomeEngine(t)
	host := "shop.gr"
	now := time.Now().Truncate(time.Hour).Add(5 * time.Minute)
	e.applyFormArms(now, []FormAbuseReading{formArmReading(host, "/register")})
	r := formAutoRules(e)[0]
	// POSTs during the arm: 6 challenged, 1 that reached the site
	for i := 0; i < 6; i++ {
		formPostUp(formAbuse, "185.77.77."+itoaT(10+i), host, "/register/", "cfm_challenge_resume", 303, now.Add(time.Duration(i+1)*time.Minute))
	}
	formPostUp(formAbuse, "62.1.1.1", host, "/register/", "cfm_apache", 302, now.Add(10*time.Minute))
	// verifies: two rejects (one client twice), one solve with input, one
	// without; a client no rule challenged, and one another rule did, count
	// nothing
	for _, ip := range []string{"185.77.77.10", "185.77.77.11", "62.1.1.1", "185.77.77.12"} {
		noteRuleChallenge(ip, host, r.ID)
	}
	noteRuleChallenge("185.77.77.13", host, "r_other")
	noteFormArmVerify("185.77.77.10", host, formArmRejected)
	noteFormArmVerify("185.77.77.10", host, formArmRejected)
	noteFormArmVerify("185.77.77.11", host, formArmRejected)
	noteFormArmVerify("62.1.1.1", host, formArmSolvedInput)
	noteFormArmVerify("185.77.77.12", host, formArmSolvedNoInput)
	noteFormArmVerify("185.77.77.13", host, formArmRejected)
	noteFormArmVerify("198.51.100.1", host, formArmRejected)

	if got := formOutcomeRows(t, hs, host); len(got) != 0 {
		t.Fatalf("an outcome before the arm ended: %+v", got)
	}
	e.applyFormArms(now.Add(3*time.Hour), nil)            // live: nothing yet
	e.applyFormArms(r.Match.untilAt.Add(-time.Hour), nil) // 23 h: still live, past 12 h -> interim
	if got := formOutcomeRows(t, hs, host); len(got) != 1 || got[0].Payload["period"] != "interim" {
		t.Fatalf("interim: %+v", got)
	}
	e.applyFormArms(r.Match.untilAt.Add(time.Minute), nil) // lapsed
	e.applyFormArms(r.Match.untilAt.Add(2*time.Minute), nil)
	rows := formOutcomeRows(t, hs, host)
	if len(rows) != 2 {
		t.Fatalf("outcome rows = %d, want 2 (interim, final)", len(rows))
	}
	// the arm's periods add up to what it did
	sum := map[string]float64{}
	var p map[string]interface{}
	for _, row := range rows {
		for k, v := range row.Payload {
			if f, ok := v.(float64); ok && k != "dur_sec" {
				sum[k] += f
			}
		}
		if row.Payload["period"] == "final" {
			p = row.Payload
		}
	}
	want := map[string]float64{"posts": 7, "challenged": 6, "origin": 1, "ok": 1, "edge": 0,
		"solved_input": 1, "solved_input_clients": 1, "solved_noinput": 1, "solved_noinput_clients": 1,
		"rejected": 3, "rejected_clients": 2, "partial": 0}
	for k, v := range want {
		if sum[k] != v {
			t.Errorf("%s = %v, want %v (%+v)", k, sum[k], v, rows)
		}
	}
	if p == nil {
		t.Fatalf("no final row: %+v", rows)
	}
	if p["period"] != "final" || p["rule_id"] != r.ID || p["path"] != "/register" {
		t.Fatalf("payload: %+v", p)
	}
	if !strings.Contains(logText(), `"action":"arm_outcome"`) {
		t.Fatalf("no arm_outcome line: %s", logText())
	}
	// after the end, a verify for that rule counts nothing and writes nothing
	noteFormArmVerify("185.77.77.10", host, formArmRejected)
	e.applyFormArms(r.Match.untilAt.Add(3*time.Minute), nil)
	if n := len(formOutcomeRows(t, hs, host)); n != 2 {
		t.Fatalf("rows after the end: %d", n)
	}
}

// A live arm reports every 12 h; the next period starts at zero.
func TestFormArmOutcome_InterimEvery12h(t *testing.T) {
	e, hs, _ := formOutcomeEngine(t)
	host := "shop.gr"
	now := time.Now()
	a := formArmReading(host, "/register")
	e.applyFormArms(now, []FormAbuseReading{a})
	id := formAutoRules(e)[0].ID
	noteRuleChallenge("185.77.77.10", host, id)
	noteFormArmVerify("185.77.77.10", host, formArmRejected)
	e.applyFormArms(now.Add(11*time.Hour), []FormAbuseReading{a}) // refreshed
	if n := len(formOutcomeRows(t, hs, host)); n != 0 {
		t.Fatalf("an interim row before 12 h: %d", n)
	}
	e.applyFormArms(now.Add(12*time.Hour+time.Minute), nil)
	rows := formOutcomeRows(t, hs, host)
	if len(rows) != 1 || rows[0].Payload["period"] != "interim" || rows[0].Payload["rejected"].(float64) != 1 {
		t.Fatalf("interim row: %+v", rows)
	}
	e.applyFormArms(now.Add(12*time.Hour+2*time.Minute), nil)
	if n := len(formOutcomeRows(t, hs, host)); n != 1 {
		t.Fatalf("a second interim row at once: %d", n)
	}
	// the operator removes it: the last period, with nothing counted since
	if !e.trafficRules.Remove(id) {
		t.Fatal("remove")
	}
	e.applyFormArms(now.Add(13*time.Hour), nil)
	rows = formOutcomeRows(t, hs, host)
	if len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	var final map[string]interface{}
	for _, r := range rows {
		if r.Payload["period"] == "final" {
			final = r.Payload
		}
	}
	if final == nil || final["rejected"].(float64) != 0 {
		t.Fatalf("final row: %+v", rows)
	}
}

// A live arm this process never saw armed (a restart) reports partial=1.
func TestFormArmOutcome_RestartIsPartial(t *testing.T) {
	e, hs, _ := formOutcomeEngine(t)
	host := "shop.gr"
	now := time.Now()
	e.applyFormArms(now, []FormAbuseReading{formArmReading(host, "/register")})
	r := formAutoRules(e)[0]
	formArms = newFormArmState() // a new process
	e.applyFormArms(now.Add(time.Minute), nil)
	e.applyFormArms(r.Match.untilAt.Add(time.Minute), nil)
	rows := formOutcomeRows(t, hs, host)
	if len(rows) != 1 || rows[0].Payload["partial"].(float64) != 1 {
		t.Fatalf("rows: %+v", rows)
	}
}

// The switch off takes the arm down with its last period.
func TestFormArmOutcome_SwitchOff(t *testing.T) {
	e, hs, _ := formOutcomeEngine(t)
	host := "shop.gr"
	now := time.Now()
	e.applyFormArms(now, []FormAbuseReading{formArmReading(host, "/register")})
	formArmOn.Store(false)
	e.applyFormArms(now.Add(time.Minute), nil)
	rows := formOutcomeRows(t, hs, host)
	if len(rows) != 1 || rows[0].Payload["period"] != "final" || len(formAutoRules(e)) != 0 {
		t.Fatalf("rows: %+v rules: %v", rows, formAutoRules(e))
	}
}

func formOutcomeByPeriod(rows []HistoryEvent) map[string]map[string]interface{} {
	m := map[string]map[string]interface{}{}
	for _, r := range rows {
		m[r.Payload["period"].(string)] = r.Payload
	}
	return m
}

// An hour counts in one period only: the interim counts the whole hours
// before its own, the next period starts at it.
func TestFormArmOutcome_BoundaryHourCountedOnce(t *testing.T) {
	e, hs, _ := formOutcomeEngine(t)
	host := "shop.gr"
	// in the past: the ledger never counts a POST ahead of the clock
	h0 := time.Now().Truncate(time.Hour).Add(-14 * time.Hour)
	a := formArmReading(host, "/register")
	e.applyFormArms(h0.Add(5*time.Minute), []FormAbuseReading{a})
	id := formAutoRules(e)[0].ID
	formPostUp(formAbuse, "185.77.77.10", host, "/register/", "cfm_challenge_resume", 303, h0.Add(6*time.Minute))
	e.applyFormArms(h0.Add(11*time.Hour), []FormAbuseReading{a}) // refreshed
	formPostUp(formAbuse, "185.77.77.11", host, "/register/", "cfm_challenge_resume", 303, h0.Add(11*time.Hour+30*time.Minute))
	// in the interim's own hour, before it
	formPostUp(formAbuse, "185.77.77.12", host, "/register/", "cfm_challenge_resume", 303, h0.Add(12*time.Hour+6*time.Minute))
	e.applyFormArms(h0.Add(12*time.Hour+10*time.Minute), nil)
	formPostUp(formAbuse, "185.77.77.13", host, "/register/", "cfm_challenge_resume", 303, h0.Add(12*time.Hour+20*time.Minute))
	if !e.trafficRules.Remove(id) {
		t.Fatal("remove")
	}
	e.applyFormArms(h0.Add(13*time.Hour), nil)
	p := formOutcomeByPeriod(formOutcomeRows(t, hs, host))
	if p["interim"] == nil || p["final"] == nil {
		t.Fatalf("rows: %+v", p)
	}
	if p["interim"]["posts"].(float64) != 2 || p["final"]["posts"].(float64) != 2 {
		t.Fatalf("posts interim=%v final=%v, want 2 and 2", p["interim"]["posts"], p["final"]["posts"])
	}
	if p["interim"]["posts_reported"].(float64) != 1 {
		t.Fatalf("posts_reported: %+v", p["interim"])
	}
}

// The shadow off: the ledger stops counting, so the POSTs are not reported
// (never a 0); the verify counts still are.
func TestFormArmOutcome_ShadowOffIsNotReported(t *testing.T) {
	e, hs, logText := formOutcomeEngine(t)
	host := "shop.gr"
	now := time.Now()
	e.applyFormArms(now, []FormAbuseReading{formArmReading(host, "/register")})
	id := formAutoRules(e)[0].ID
	noteRuleChallenge("185.77.77.10", host, id)
	noteFormArmVerify("185.77.77.10", host, formArmRejected)
	ConfigureFormAbuseShadow(false)
	t.Cleanup(func() { ConfigureFormAbuseShadow(true) })
	if !e.trafficRules.Remove(id) {
		t.Fatal("remove")
	}
	e.applyFormArms(now.Add(time.Hour), nil)
	rows := formOutcomeRows(t, hs, host)
	if len(rows) != 1 {
		t.Fatalf("rows: %+v", rows)
	}
	p := rows[0].Payload
	if p["posts_reported"].(float64) != 0 || p["rejected"].(float64) != 1 {
		t.Fatalf("payload: %+v", p)
	}
	for _, k := range []string{"posts", "challenged", "origin", "ok", "edge"} {
		if _, ok := p[k]; ok {
			t.Fatalf("%s reported while the ledger could not say: %+v", k, p)
		}
	}
	if lt := logText(); !strings.Contains(lt, `"posts_reported":0`) || strings.Contains(lt, `"posts":`) {
		t.Fatalf("log: %s", logText())
	}
}

// An operator's disable ends the period; a re-enable starts a new one, not
// partial (this process saw the arm), and a rule made permanent is the
// operator's: its last period, then nothing.
func TestFormArmOutcome_OperatorDisableEnableAndPermanent(t *testing.T) {
	e, hs, _ := formOutcomeEngine(t)
	host := "shop.gr"
	now := time.Now()
	e.applyFormArms(now, []FormAbuseReading{formArmReading(host, "/register")})
	r := formAutoRules(e)[0]
	r.Enabled = false
	if _, err := e.TrafficRuleUpdate(r.ID, r); err != nil {
		t.Fatal(err)
	}
	e.applyFormArms(now.Add(time.Minute), nil)
	if n := len(formOutcomeRows(t, hs, host)); n != 1 {
		t.Fatalf("rows after disable: %d", n)
	}
	r, _ = e.trafficRules.Get(r.ID)
	r.Enabled = true
	if _, err := e.TrafficRuleUpdate(r.ID, r); err != nil {
		t.Fatal(err)
	}
	e.applyFormArms(now.Add(2*time.Minute), nil)
	r, _ = e.trafficRules.Get(r.ID)
	r.Match.Until = ""
	if _, err := e.TrafficRuleUpdate(r.ID, r); err != nil {
		t.Fatal(err)
	}
	e.applyFormArms(now.Add(3*time.Minute), nil)
	rows := formOutcomeRows(t, hs, host)
	if len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	for _, row := range rows {
		if row.Payload["period"] != "final" || row.Payload["partial"].(float64) != 0 {
			t.Fatalf("row: %+v", row.Payload)
		}
	}
	// permanent: no new count, no more rows
	e.applyFormArms(now.Add(13*time.Hour), nil)
	if n := len(formOutcomeRows(t, hs, host)); n != 2 {
		t.Fatalf("rows for a permanent rule: %d", n)
	}
}

// A re-enable in the hour the last period ended starts after that hour: the
// hour's POSTs count in one row.
func TestFormArmOutcome_ReenableSameHourCountsOnce(t *testing.T) {
	e, hs, _ := formOutcomeEngine(t)
	host := "shop.gr"
	h0 := time.Now().Truncate(time.Hour).Add(-3 * time.Hour)
	e.applyFormArms(h0.Add(5*time.Minute), []FormAbuseReading{formArmReading(host, "/register")})
	r := formAutoRules(e)[0]
	formPostUp(formAbuse, "185.77.77.10", host, "/register/", "cfm_challenge_resume", 303, h0.Add(6*time.Minute))
	r.Enabled = false
	if _, err := e.TrafficRuleUpdate(r.ID, r); err != nil {
		t.Fatal(err)
	}
	e.applyFormArms(h0.Add(10*time.Minute), nil)
	r, _ = e.trafficRules.Get(r.ID)
	r.Enabled = true
	if _, err := e.TrafficRuleUpdate(r.ID, r); err != nil {
		t.Fatal(err)
	}
	e.applyFormArms(h0.Add(20*time.Minute), nil)
	if !e.trafficRules.Remove(r.ID) {
		t.Fatal("remove")
	}
	e.applyFormArms(h0.Add(2*time.Hour), nil)
	rows := formOutcomeRows(t, hs, host)
	if len(rows) != 2 {
		t.Fatalf("rows: %+v", rows)
	}
	sum := 0.0
	for _, row := range rows {
		sum += row.Payload["posts"].(float64)
	}
	if sum != 1 {
		t.Fatalf("posts summed over the rows = %v, want 1: %+v", sum, rows)
	}
}

// The shadow off at any tick of the period: its POSTs are short, so not
// reported, even when it is back on at the row.
func TestFormArmOutcome_ShadowOffMidPeriod(t *testing.T) {
	e, hs, _ := formOutcomeEngine(t)
	host := "shop.gr"
	now := time.Now()
	e.applyFormArms(now, []FormAbuseReading{formArmReading(host, "/register")})
	id := formAutoRules(e)[0].ID
	ConfigureFormAbuseShadow(false)
	t.Cleanup(func() { ConfigureFormAbuseShadow(true) })
	e.applyFormArms(now.Add(time.Hour), nil)
	ConfigureFormAbuseShadow(true)
	if !e.trafficRules.Remove(id) {
		t.Fatal("remove")
	}
	e.applyFormArms(now.Add(2*time.Hour), nil)
	rows := formOutcomeRows(t, hs, host)
	if len(rows) != 1 || rows[0].Payload["posts_reported"].(float64) != 0 {
		t.Fatalf("rows: %+v", rows)
	}
}

func itoaT(n int) string { return strconv.Itoa(n) }
