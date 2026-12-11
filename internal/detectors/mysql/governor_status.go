// internal/detectors/mysql/governor_status.go
package mysql

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Server-wide rates from SHOW GLOBAL STATUS.
//
// The governor reads SHOW GLOBAL STATUS once per poll tick (the same 5 s tick
// that reads the processlist) and turns the cumulative counters into per-second
// rates between two ticks. Viewers (cfm mysqltop, cfm-admin) only read the
// published result, so ten open mysqltop windows still cost the database one
// small query per tick — never one per viewer per second.
//
// The numbers are server-global, so they are admin-only: filterGovernorState
// never copies them into a scoped (cPanel user) answer.

// globalStatusVars are the SHOW GLOBAL STATUS variables the governor reads.
// Every one exists on MySQL 5.7/8.x and MariaDB 10.x; a missing one is left 0.
var globalStatusVars = []string{
	"Uptime",
	"Threads_connected",
	"Threads_running",
	"Questions",
	"Com_select",
	"Com_insert",
	"Com_update",
	"Com_delete",
	"Slow_queries",
	"Bytes_received",
	"Bytes_sent",
	"Aborted_connects",
	"Aborted_clients",
	"Created_tmp_disk_tables",
	"Innodb_row_lock_waits",
	"Innodb_buffer_pool_read_requests",
	"Innodb_buffer_pool_reads",
}

const (
	globalStatusTimeout = 2 * time.Second
	// globalStatusSeriesLen is how many ticks the governor keeps for the
	// /status series: 120 ticks = 10 minutes at the default 5 s poll.
	globalStatusSeriesLen = 120
)

// GlobalStatus is one tick's view of SHOW GLOBAL STATUS: gauges as read and
// counters as per-second rates since the previous tick. Rates are 0 on the
// first tick and right after a server restart (IntervalSec == 0 says so).
type GlobalStatus struct {
	Ts          time.Time `json:"ts"`
	IntervalSec float64   `json:"interval_sec"` // seconds since the previous sample; 0 = no rates yet
	UptimeSec   int64     `json:"uptime_sec"`

	ThreadsConnected int64 `json:"threads_connected"`
	ThreadsRunning   int64 `json:"threads_running"`

	QPS      float64 `json:"qps"` // Questions/s (client statements)
	SelectPS float64 `json:"select_ps"`
	InsertPS float64 `json:"insert_ps"`
	UpdatePS float64 `json:"update_ps"`
	DeletePS float64 `json:"delete_ps"`

	SlowPS      float64 `json:"slow_ps"`
	SlowQueries int64   `json:"slow_queries"` // cumulative since server start

	BytesInPS  float64 `json:"bytes_in_ps"`
	BytesOutPS float64 `json:"bytes_out_ps"`

	AbortedConnectsPS float64 `json:"aborted_connects_ps"`
	AbortedClientsPS  float64 `json:"aborted_clients_ps"`
	TmpDiskTablesPS   float64 `json:"tmp_disk_tables_ps"`
	RowLockWaitsPS    float64 `json:"row_lock_waits_ps"`

	// BufferPoolHitPct is the InnoDB buffer pool hit ratio over the last
	// interval (100 = every page read came from memory). -1 when the interval
	// had no page requests (nothing to measure).
	BufferPoolHitPct float64 `json:"buffer_pool_hit_pct"`
}

// globalStatusTracker turns successive raw SHOW GLOBAL STATUS samples into
// GlobalStatus rates and keeps a short series. Written by the poll goroutine,
// read by the HTTP handlers.
type globalStatusTracker struct {
	mu     sync.RWMutex
	last   map[string]int64
	lastTs time.Time
	series []GlobalStatus // oldest first, at most globalStatusSeriesLen
	err    string         // last read error ("" after a good read)
}

func (t *globalStatusTracker) setErr(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err == nil {
		t.err = ""
		return
	}
	t.err = err.Error()
}

// lastErr is the last read error, "" when the last read succeeded.
func (t *globalStatusTracker) lastErr() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.err
}

// observe folds one raw sample in and returns the computed status.
func (t *globalStatusTracker) observe(ts time.Time, raw map[string]int64) GlobalStatus {
	t.mu.Lock()
	defer t.mu.Unlock()

	gs := GlobalStatus{
		Ts:               ts,
		UptimeSec:        raw["Uptime"],
		ThreadsConnected: raw["Threads_connected"],
		ThreadsRunning:   raw["Threads_running"],
		SlowQueries:      raw["Slow_queries"],
		BufferPoolHitPct: -1,
	}

	prev := t.last
	dt := ts.Sub(t.lastTs).Seconds()
	// A restart or FLUSH STATUS resets the baseline: no rates for this tick
	// rather than negative or wrong ones. A restart shows as Uptime not
	// having grown by the time between the samples (it went down, or a
	// quick restart during failed reads left it a little above the old
	// value); FLUSH STATUS as a counter going down.
	ok := prev != nil && dt > 0 && uptimeConsistent(raw["Uptime"]-prev["Uptime"], dt)
	if ok {
		for _, k := range []string{"Questions", "Com_select", "Com_insert", "Com_update",
			"Com_delete", "Slow_queries", "Bytes_received", "Bytes_sent"} {
			if raw[k] < prev[k] {
				ok = false
				break
			}
		}
	}
	if ok {
		rate := func(k string) float64 {
			d := raw[k] - prev[k]
			if d < 0 {
				return 0
			}
			return float64(d) / dt
		}
		gs.IntervalSec = dt
		gs.QPS = rate("Questions")
		gs.SelectPS = rate("Com_select")
		gs.InsertPS = rate("Com_insert")
		gs.UpdatePS = rate("Com_update")
		gs.DeletePS = rate("Com_delete")
		gs.SlowPS = rate("Slow_queries")
		gs.BytesInPS = rate("Bytes_received")
		gs.BytesOutPS = rate("Bytes_sent")
		gs.AbortedConnectsPS = rate("Aborted_connects")
		gs.AbortedClientsPS = rate("Aborted_clients")
		gs.TmpDiskTablesPS = rate("Created_tmp_disk_tables")
		gs.RowLockWaitsPS = rate("Innodb_row_lock_waits")
		req := raw["Innodb_buffer_pool_read_requests"] - prev["Innodb_buffer_pool_read_requests"]
		miss := raw["Innodb_buffer_pool_reads"] - prev["Innodb_buffer_pool_reads"]
		if req > 0 && miss >= 0 && miss <= req {
			gs.BufferPoolHitPct = 100 * (1 - float64(miss)/float64(req))
		}
	}

	t.last = raw
	t.lastTs = ts
	t.series = append(t.series, gs)
	if over := len(t.series) - globalStatusSeriesLen; over > 0 {
		t.series = append(t.series[:0], t.series[over:]...)
	}
	return gs
}

// uptimeConsistent reports whether Uptime grew by about the wall-clock time
// between two samples (whole seconds, so a tolerance of 2 s + 10%).
func uptimeConsistent(grew int64, dt float64) bool {
	if grew < 0 {
		return false
	}
	return math.Abs(float64(grew)-dt) <= 2+dt*0.1
}

// seriesTail returns a copy of the last n samples, oldest first (n <= 0: all).
func (t *globalStatusTracker) seriesTail(n int) []GlobalStatus {
	t.mu.RLock()
	defer t.mu.RUnlock()
	s := t.series
	if n > 0 && n < len(s) {
		s = s[len(s)-n:]
	}
	out := make([]GlobalStatus, len(s))
	copy(out, s)
	return out
}

// fetchGlobalStatus reads the variables in globalStatusVars. A read error is
// returned as an error (never an empty sample that would read as "idle").
func fetchGlobalStatus(ctx context.Context, db *sql.DB) (map[string]int64, error) {
	quoted := make([]string, len(globalStatusVars))
	for i, v := range globalStatusVars {
		quoted[i] = "'" + v + "'" // constants above, never user input
	}
	rows, err := db.QueryContext(ctx,
		"SHOW GLOBAL STATUS WHERE Variable_name IN ("+strings.Join(quoted, ",")+")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]int64, len(globalStatusVars))
	for rows.Next() {
		var name, val string
		if err := rows.Scan(&name, &val); err != nil {
			return nil, err
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil {
			out[canonicalStatusName(name)] = n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Uptime always exists: without it the read returned nothing usable,
	// and an all-zero sample would read as an idle server.
	if _, ok := out["Uptime"]; !ok {
		return nil, fmt.Errorf("SHOW GLOBAL STATUS returned no Uptime (%d of %d variables)", len(out), len(globalStatusVars))
	}
	return out, nil
}

// canonicalStatusName maps the server's spelling (MariaDB and old MySQL
// return names in upper case from some paths) onto globalStatusVars'.
func canonicalStatusName(name string) string {
	for _, v := range globalStatusVars {
		if strings.EqualFold(v, name) {
			return v
		}
	}
	return name
}

// globalStatusStaleAfter is how many poll ticks a published sample may age
// before /status stops calling it current (the poll failed since).
const globalStatusStaleAfter = 3

// pollGlobalStatus runs on the poll goroutine. It returns nil when the read
// failed, so the published state carries no stale numbers.
func (g *Governor) pollGlobalStatus(ctx context.Context) *GlobalStatus {
	if g.db == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, globalStatusTimeout)
	defer cancel()
	raw, err := fetchGlobalStatus(ctx, g.db)
	g.globalStatus.setErr(err)
	if err != nil {
		return nil
	}
	gs := g.globalStatus.observe(time.Now(), raw)
	return &gs
}
