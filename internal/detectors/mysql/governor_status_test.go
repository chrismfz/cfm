package mysql

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func statusSample(uptime, questions, sel, bpReq, bpReads int64) map[string]int64 {
	return map[string]int64{
		"Uptime":                           uptime,
		"Questions":                        questions,
		"Com_select":                       sel,
		"Threads_running":                  3,
		"Innodb_buffer_pool_read_requests": bpReq,
		"Innodb_buffer_pool_reads":         bpReads,
	}
}

func TestGlobalStatusTracker_Rates(t *testing.T) {
	var tr globalStatusTracker
	t0 := time.Unix(1_700_000_000, 0)

	first := tr.observe(t0, statusSample(100, 1000, 500, 10_000, 100))
	if first.IntervalSec != 0 || first.QPS != 0 || first.BufferPoolHitPct != -1 {
		t.Fatalf("first sample must carry no rates: %+v", first)
	}
	if first.ThreadsRunning != 3 || first.UptimeSec != 100 {
		t.Fatalf("gauges must be read on the first sample: %+v", first)
	}

	second := tr.observe(t0.Add(5*time.Second), statusSample(105, 1500, 700, 11_000, 110))
	if second.IntervalSec != 5 {
		t.Fatalf("interval = %v, want 5", second.IntervalSec)
	}
	if second.QPS != 100 || second.SelectPS != 40 {
		t.Fatalf("rates: qps=%v select=%v, want 100/40", second.QPS, second.SelectPS)
	}
	if math.Abs(second.BufferPoolHitPct-99) > 1e-9 {
		t.Fatalf("hit pct = %v, want 99", second.BufferPoolHitPct)
	}
}

func TestGlobalStatusTracker_RestartAndFlushResetTheBaseline(t *testing.T) {
	var tr globalStatusTracker
	t0 := time.Unix(1_700_000_000, 0)
	tr.observe(t0, statusSample(1000, 50_000, 0, 0, 0))

	// Server restart: Uptime went down. No negative or huge rates.
	gs := tr.observe(t0.Add(5*time.Second), statusSample(3, 20, 0, 0, 0))
	if gs.IntervalSec != 0 || gs.QPS != 0 {
		t.Fatalf("restart must reset the baseline: %+v", gs)
	}
	// The next tick rates from the new baseline.
	gs = tr.observe(t0.Add(10*time.Second), statusSample(8, 70, 0, 0, 0))
	if gs.QPS != 10 {
		t.Fatalf("qps after restart = %v, want 10", gs.QPS)
	}
	// FLUSH STATUS: a counter went down with Uptime still growing.
	gs = tr.observe(t0.Add(15*time.Second), statusSample(13, 5, 0, 0, 0))
	if gs.IntervalSec != 0 || gs.QPS != 0 {
		t.Fatalf("a counter going down must reset the baseline: %+v", gs)
	}
}

// A quick restart while reads were failing: Uptime ends up a little above
// the old value, but it did not grow by the time between the samples.
func TestGlobalStatusTracker_QuickRestartIsARestart(t *testing.T) {
	var tr globalStatusTracker
	t0 := time.Unix(1_700_000_000, 0)
	tr.observe(t0, statusSample(30, 9000, 0, 0, 0))
	// 60 s later (reads failed meanwhile); the server restarted 40 s ago.
	gs := tr.observe(t0.Add(60*time.Second), statusSample(40, 9100, 0, 0, 0))
	if gs.IntervalSec != 0 || gs.QPS != 0 {
		t.Fatalf("uptime grew 10 s in 60 s: a restart, no rates: %+v", gs)
	}
	for grew, dt := range map[int64]float64{5: 5, 4: 5, 6: 5, 61: 60} {
		if !uptimeConsistent(grew, dt) {
			t.Errorf("uptimeConsistent(%d, %v) = false", grew, dt)
		}
	}
	if uptimeConsistent(-1, 5) || uptimeConsistent(20, 5) {
		t.Error("uptime going down or jumping ahead is not consistent")
	}
}

func TestGlobalStatusTracker_SeriesIsBounded(t *testing.T) {
	var tr globalStatusTracker
	t0 := time.Unix(1_700_000_000, 0)
	for i := 0; i < globalStatusSeriesLen+30; i++ {
		tr.observe(t0.Add(time.Duration(i)*5*time.Second), statusSample(int64(i*5), int64(i*10), 0, 0, 0))
	}
	all := tr.seriesTail(0)
	if len(all) != globalStatusSeriesLen {
		t.Fatalf("series len = %d, want %d", len(all), globalStatusSeriesLen)
	}
	if all[len(all)-1].UptimeSec != int64((globalStatusSeriesLen+29)*5) {
		t.Fatalf("series must keep the newest samples, last uptime=%d", all[len(all)-1].UptimeSec)
	}
	if got := tr.seriesTail(7); len(got) != 7 || got[6].UptimeSec != all[len(all)-1].UptimeSec {
		t.Fatalf("seriesTail(7) = %d samples", len(got))
	}
}

func TestCanonicalStatusName(t *testing.T) {
	if got := canonicalStatusName("THREADS_RUNNING"); got != "Threads_running" {
		t.Fatalf("got %q", got)
	}
	if got := canonicalStatusName("Not_a_var"); got != "Not_a_var" {
		t.Fatalf("got %q", got)
	}
}

// The server-wide rates are admin-only: a scoped (cPanel user) answer is
// rebuilt field by field and must never carry them.
func TestFilterGovernorState_DropsGlobalStatus(t *testing.T) {
	s := GovernorState{Global: &GlobalStatus{QPS: 1234}}
	if f := filterGovernorState(s, []string{"chris"}, nil); f.Global != nil {
		t.Fatalf("scoped state leaked the server-wide status: %+v", f.Global)
	}
}

func TestHandleStatus(t *testing.T) {
	g := &Governor{cfg: GovernorConfig{PollEvery: 5 * time.Second}}
	t0 := time.Now().Add(-5 * time.Second)
	g.globalStatus.observe(t0, statusSample(1, 10, 0, 0, 0))
	gs := g.globalStatus.observe(t0.Add(5*time.Second), statusSample(6, 60, 0, 0, 0))
	g.state.Global = &gs

	rec := httptest.NewRecorder()
	g.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mysql/status?n=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
	}
	var body struct {
		PollSec float64        `json:"poll_sec"`
		Current *GlobalStatus  `json:"current"`
		Series  []GlobalStatus `json:"series"`
		Error   string         `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.PollSec != 5 || body.Current == nil || body.Current.QPS != 10 || len(body.Series) != 1 || body.Error != "" {
		t.Fatalf("unexpected body: %s", rec.Body)
	}

	rec = httptest.NewRecorder()
	g.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mysql/status?n=-1", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("n=-1: HTTP %d, want 400", rec.Code)
	}
}

// MySQL down: poll() stops before the status read, so the published Global
// ages. /status must not serve it as current.
func TestHandleStatus_NeverServesAStaleSampleAsCurrent(t *testing.T) {
	g := &Governor{cfg: GovernorConfig{PollEvery: 5 * time.Second}}
	now := time.Now()
	g.globalStatus.observe(now.Add(-time.Minute), statusSample(1, 10, 0, 0, 0))
	gs := g.globalStatus.observe(now.Add(-55*time.Second), statusSample(6, 60, 0, 0, 0))
	g.state.Global = &gs

	get := func() (cur *GlobalStatus, errText string) {
		rec := httptest.NewRecorder()
		g.handleStatus(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mysql/status", nil))
		var body struct {
			Current *GlobalStatus `json:"current"`
			Error   string        `json:"error"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Current, body.Error
	}

	// Older than 3 ticks: stale.
	if cur, e := get(); cur != nil || e == "" {
		t.Fatalf("55 s old sample: current=%v error=%q", cur, e)
	}

	// Fresh sample but the poll failed since: the error, no current.
	gs.Ts = now
	g.globalStatus.setErr(errors.New("poll failed: dial tcp: connection refused"))
	if cur, e := get(); cur != nil || e != "poll failed: dial tcp: connection refused" {
		t.Fatalf("failed poll: current=%v error=%q", cur, e)
	}

	// A good read clears it.
	g.globalStatus.setErr(nil)
	if cur, e := get(); cur == nil || e != "" {
		t.Fatalf("after a good read: current=%v error=%q", cur, e)
	}
}
