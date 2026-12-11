// internal/detectors/mysql/governor_digests.go
package mysql

import (
	"context"
	"database/sql"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Top statement digests (performance_schema.events_statements_summary_by_digest).
//
// The governor reads the digest summary at a slow cadence (digestPollEvery,
// once a minute) on its own poll goroutine and keeps the per-digest deltas of
// the last window: which normalised statements took the most time, how often
// they ran, how many rows they examined, whether they used no index. Viewers
// read the stored result; nobody's window triggers a read of the table.
//
// A digest is keyed by schema: the admin view lists every schema, a scoped
// (cPanel user) caller sees only digests whose schema is inside its scope.
// DIGEST_TEXT is the server's normalised text: every literal is replaced by
// "?", so it carries no values (no passwords, no e-mail addresses), only the
// shape of the statement and the table names of the caller's own schemas.
// A digest with no default schema is admin-only (it cannot be attributed).

const (
	digestPollEvery    = 60 * time.Second
	digestActiveWithin = 180 // seconds: only digests that ran this recently are read
	digestQueryTimeout = 3 * time.Second
	digestReadLimit    = 1000 // recently active digests read per poll, heaviest first
	digestKeep         = 100  // digests kept per window (by time spent)
	digestTextMax      = 4096 // runes kept of DIGEST_TEXT
)

// DigestStat is one normalised statement's activity over the last window.
type DigestStat struct {
	Schema       string  `json:"schema"` // "" = no default schema (admin-only)
	Digest       string  `json:"digest"`
	Text         string  `json:"text"` // normalised: literals are "?"
	Calls        int64   `json:"calls"`
	TotalMs      float64 `json:"total_ms"`
	AvgMs        float64 `json:"avg_ms"`
	RowsExamined int64   `json:"rows_examined"`
	RowsSent     int64   `json:"rows_sent"`
	NoIndexUsed  int64   `json:"no_index_used"`
	Errors       int64   `json:"errors"`
}

// digestRaw is one row as read. The SUM_* columns are BIGINT UNSIGNED (the
// timer in picoseconds passes 2^63 after ~107 days of one statement's
// cumulative time), so they are read as uint64.
type digestRaw struct {
	text                                          string
	count, timer, rowsExam, rowsSent, noIdx, errs uint64
	firstAgeSec                                   int64 // seconds since FIRST_SEEN; -1 unknown
}

// digestTracker holds the last raw read and the computed window.
type digestTracker struct {
	mu        sync.RWMutex
	last      map[string]digestRaw
	lastTs    time.Time
	window    []DigestStat
	windowSec float64
	ts        time.Time
	available bool   // performance_schema is on (the table can be read)
	readOK    bool   // the last read succeeded (false: the window is empty because it failed)
	err       string // last read error
}

func digestKey(schema, digest string) string { return schema + "\x00" + digest }

// observe folds one read in. A digest's delta is taken against the previous
// read only. A digest the previous read did not return counts from zero when
// the server first saw it within this window (FIRST_SEEN), otherwise it only
// sets a baseline (its cumulative counters are not "this minute"). A counter
// that went down (TRUNCATE of the summary table, a restart) resets it.
func (t *digestTracker) observe(ts time.Time, raw map[string]digestRaw, schemas map[string]string, digests map[string]string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	dt := ts.Sub(t.lastTs).Seconds()
	var out []DigestStat
	if t.last != nil && dt > 0 {
		for k, cur := range raw {
			prev, ok := t.last[k]
			if !ok {
				if cur.firstAgeSec < 0 || float64(cur.firstAgeSec) > dt+1 {
					continue // older than the window: baseline only
				}
				prev = digestRaw{} // new this window: everything is this window's
			}
			if cur.count < prev.count || cur.timer < prev.timer {
				continue
			}
			calls := udelta(cur.count, prev.count)
			if calls == 0 {
				continue
			}
			totalMs := float64(cur.timer-prev.timer) / 1e9 // picoseconds → ms
			out = append(out, DigestStat{
				Schema:       schemas[k],
				Digest:       digests[k],
				Text:         cur.text,
				Calls:        calls,
				TotalMs:      totalMs,
				AvgMs:        totalMs / float64(calls),
				RowsExamined: udelta(cur.rowsExam, prev.rowsExam),
				RowsSent:     udelta(cur.rowsSent, prev.rowsSent),
				NoIndexUsed:  udelta(cur.noIdx, prev.noIdx),
				Errors:       udelta(cur.errs, prev.errs),
			})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].TotalMs != out[j].TotalMs {
				return out[i].TotalMs > out[j].TotalMs
			}
			return out[i].Calls > out[j].Calls
		})
		if len(out) > digestKeep {
			out = out[:digestKeep]
		}
		t.windowSec = dt
	}
	t.window = out
	t.ts = ts
	t.last = raw
	t.lastTs = ts
	t.available = true
	t.readOK = true
	t.err = ""
}

func (t *digestTracker) fail(err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.err = err.Error()
	t.readOK = false
	t.window = nil // never serve a stale window as current
}

func (t *digestTracker) unavailable(reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.available = false
	t.readOK = false
	t.err = reason
	t.window = nil
	t.last = nil
}

// digestSnapshot is what the handlers serve.
type digestSnapshot struct {
	digests   []DigestStat
	ts        time.Time
	windowSec float64
	available bool
	readOK    bool
	err       string
}

// snapshot returns the window filtered by keep (nil keeps everything).
func (t *digestTracker) snapshot(keep func(DigestStat) bool, top int) digestSnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	snap := digestSnapshot{ts: t.ts, windowSec: t.windowSec, available: t.available, readOK: t.readOK, err: t.err}
	for _, d := range t.window {
		if keep != nil && !keep(d) {
			continue
		}
		snap.digests = append(snap.digests, d)
		if top > 0 && len(snap.digests) >= top {
			break
		}
	}
	return snap
}

// udelta is cur-prev for monotonic unsigned counters, 0 if it went down,
// capped at MaxInt64 for the JSON int64 fields.
func udelta(cur, prev uint64) int64 {
	if cur < prev {
		return 0
	}
	d := cur - prev
	if d > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(d)
}

// pollDigests runs on the poll goroutine, at most every digestPollEvery.
func (g *Governor) pollDigests(ctx context.Context) {
	if g.db == nil || time.Since(g.lastDigestPoll) < digestPollEvery {
		return
	}
	g.lastDigestPoll = time.Now()
	if !g.perfSchemaOK.Load() {
		g.digests.unavailable("performance_schema is off or unreadable")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, digestQueryTimeout)
	defer cancel()
	raw, schemas, digests, err := fetchDigests(ctx, g.db)
	if err != nil {
		g.digests.fail(err)
		return
	}
	g.digests.observe(time.Now(), raw, schemas, digests)
}

func fetchDigests(ctx context.Context, db *sql.DB) (map[string]digestRaw, map[string]string, map[string]string, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT COALESCE(SCHEMA_NAME,''), DIGEST, COALESCE(DIGEST_TEXT,''),
		       COUNT_STAR, SUM_TIMER_WAIT, SUM_ROWS_EXAMINED, SUM_ROWS_SENT,
		       SUM_NO_INDEX_USED, SUM_ERRORS,
		       COALESCE(TIMESTAMPDIFF(SECOND, FIRST_SEEN, NOW()), -1)
		FROM performance_schema.events_statements_summary_by_digest
		WHERE DIGEST IS NOT NULL
		  AND LAST_SEEN >= NOW() - INTERVAL `+strconv.Itoa(digestActiveWithin)+` SECOND
		ORDER BY SUM_TIMER_WAIT DESC
		LIMIT `+strconv.Itoa(digestReadLimit))
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	raw := map[string]digestRaw{}
	schemas := map[string]string{}
	digests := map[string]string{}
	for rows.Next() {
		var schema, digest, text string
		var r digestRaw
		if err := rows.Scan(&schema, &digest, &text, &r.count, &r.timer, &r.rowsExam, &r.rowsSent, &r.noIdx, &r.errs, &r.firstAgeSec); err != nil {
			return nil, nil, nil, err
		}
		if rs := []rune(text); len(rs) > digestTextMax {
			text = string(rs[:digestTextMax]) + "…"
		}
		r.text = text
		k := digestKey(schema, digest)
		raw[k] = r
		schemas[k] = schema
		digests[k] = digest
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, err
	}
	return raw, schemas, digests, nil
}

// digestSchemaInScope reports whether a scoped caller may see a digest. The
// schema is matched against the db patterns, which the apiserver's scope
// filter always injects for user-digests (the token's databases, or its
// cPanel owners as "<owner>" and "<owner>_*"). Only a request with no db
// pattern at all (an admin passing ?user=) falls back to the user patterns.
// A digest with no schema never matches.
func digestSchemaInScope(schema string, users, dbs []string) bool {
	if strings.TrimSpace(schema) == "" {
		return false
	}
	if len(dbs) > 0 {
		return userDBMatch("", schema, nil, dbs)
	}
	return userDBMatch("", schema, nil, users)
}

func parseTopParam(r *http.Request, def int) (int, bool) {
	v := strings.TrimSpace(r.URL.Query().Get("top"))
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// digestResponse: "available" = performance_schema is on; "read_ok" = the
// last read succeeded. available && !read_ok means the empty list is a
// failed read, not an idle server.
func digestResponse(snap digestSnapshot) map[string]any {
	out := snap.digests
	if out == nil {
		out = []DigestStat{}
	}
	resp := map[string]any{
		"ts":         snap.ts,
		"window_sec": snap.windowSec,
		"poll_sec":   digestPollEvery.Seconds(),
		"available":  snap.available,
		"read_ok":    snap.readOK,
		"digests":    out,
	}
	if snap.err != "" {
		resp["error"] = snap.err
	}
	return resp
}

// handleDigests returns the top statement digests of the last window,
// every schema. Admin-only.
//
//	GET /api/v1/mysql/digests?top=20[&schema=chris_wp]
//
// top: how many (default 50, 0 = all kept); schema: the schemas to keep, a
// comma list (or repeated) with the same globs as ?db= elsewhere (chris_*),
// so mysqltop --db reads the same set here as in its other panels.
func (g *Governor) handleDigests(w http.ResponseWriter, r *http.Request) {
	top, ok := parseTopParam(r, 50)
	if !ok {
		writeGovernorJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ?top= (non-negative integer)"})
		return
	}
	var keep func(DigestStat) bool
	if schemas := parseMultiParam(r, "schema"); len(schemas) > 0 {
		keep = func(d DigestStat) bool { return digestSchemaInScope(d.Schema, nil, schemas) }
	}
	writeGovernorJSON(w, http.StatusOK, digestResponse(g.digests.snapshot(keep, top)))
}

// handleUserDigests returns the top statement digests of the caller's own
// schemas.
//
//	GET /api/v1/mysql/user-digests?user=chris&user=chris_*[&top=20]
//
// Guard level: Guard 2 (scoped or admin), registered behind
// scopedMySQLFilterHandler, which injects/validates the caller's user/db
// filter. Only digests whose schema matches it are returned
// (digestSchemaInScope); a digest with no schema never is.
func (g *Governor) handleUserDigests(w http.ResponseWriter, r *http.Request) {
	users, dbs, ok := parseUserDBParams(w, r)
	if !ok {
		return
	}
	top, ok := parseTopParam(r, 50)
	if !ok {
		writeGovernorJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ?top= (non-negative integer)"})
		return
	}
	keep := func(d DigestStat) bool { return digestSchemaInScope(d.Schema, users, dbs) }
	resp := digestResponse(g.digests.snapshot(keep, top))
	// A scoped caller learns nothing about the node's database setup (as the
	// lifecycle's scoped 503): "available" says whether there is data at all.
	delete(resp, "error")
	resp["filter"] = map[string]any{"users": users, "dbs": dbs}
	writeGovernorJSON(w, http.StatusOK, resp)
}
