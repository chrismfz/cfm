package mysql

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

type digestRow struct {
	schema, digest, text string
	count, timerPs       int64
	firstAge             int64 // seconds since FIRST_SEEN (0 = just now)
}

func digestRead(rows ...digestRow) (map[string]digestRaw, map[string]string, map[string]string) {
	raw, schemas, digests := map[string]digestRaw{}, map[string]string{}, map[string]string{}
	for _, r := range rows {
		k := digestKey(r.schema, r.digest)
		raw[k] = digestRaw{text: r.text, count: uint64(r.count), timer: uint64(r.timerPs), rowsExam: uint64(r.count * 10), firstAgeSec: r.firstAge}
		schemas[k], digests[k] = r.schema, r.digest
	}
	return raw, schemas, digests
}

func TestDigestTracker_DeltasNotCumulative(t *testing.T) {
	var tr digestTracker
	t0 := time.Unix(1_700_000_000, 0)
	raw, s, d := digestRead(
		digestRow{"alice_wp", "a1", "SELECT * FROM wp_options WHERE autoload = ?", 1000, 5e12, 86400},
		digestRow{"bob_shop", "b1", "UPDATE cart SET qty = ?", 10, 1e9, 86400},
	)
	tr.observe(t0, raw, s, d)
	if snap := tr.snapshot(nil, 0); len(snap.digests) != 0 || !snap.available || !snap.readOK {
		t.Fatalf("first read is a baseline only: %+v", snap)
	}

	raw, s, d = digestRead(
		digestRow{"alice_wp", "a1", "SELECT * FROM wp_options WHERE autoload = ?", 1100, 5e12 + 2e11, 86460}, // 100 calls, 200 ms
		digestRow{"bob_shop", "b1", "UPDATE cart SET qty = ?", 10, 1e9, 86460},                               // idle: no row
		digestRow{"carol", "c1", "SELECT ?", 999999, 9e15, 86400},                                            // old, not read before: baseline only
		digestRow{"bob_shop", "b2", "DELETE FROM cart WHERE id = ?", 20, 1e11, 30},                           // first seen 30 s ago: all of it is this window
	)
	tr.observe(t0.Add(time.Minute), raw, s, d)
	snap := tr.snapshot(nil, 0)
	got := snap.digests
	if snap.windowSec != 60 || len(got) != 2 {
		t.Fatalf("window=%v digests=%+v", snap.windowSec, got)
	}
	if got[1].Schema != "bob_shop" || got[1].Calls != 20 || got[1].TotalMs != 100 {
		t.Fatalf("a digest new this window counts from zero: %+v", got[1])
	}
	g := got[0]
	if g.Schema != "alice_wp" || g.Calls != 100 || g.TotalMs != 200 || g.AvgMs != 2 || g.RowsExamined != 1000 {
		t.Fatalf("delta = %+v", g)
	}

	// Summary table truncated (counters went down): no row, new baseline.
	raw, s, d = digestRead(digestRow{"alice_wp", "a1", "x", 5, 1e9, 86520})
	tr.observe(t0.Add(2*time.Minute), raw, s, d)
	if snap := tr.snapshot(nil, 0); len(snap.digests) != 0 {
		t.Fatalf("a reset counter must not produce a delta: %+v", snap.digests)
	}
}

func TestDigestTracker_FailDropsTheWindow(t *testing.T) {
	var tr digestTracker
	t0 := time.Unix(1_700_000_000, 0)
	raw, s, d := digestRead(digestRow{"a", "1", "q", 1, 1e9, 3600})
	tr.observe(t0, raw, s, d)
	raw, s, d = digestRead(digestRow{"a", "1", "q", 2, 2e9, 3660})
	tr.observe(t0.Add(time.Minute), raw, s, d)
	tr.fail(errors.New("timeout"))
	snap := tr.snapshot(nil, 0)
	if len(snap.digests) != 0 || snap.err != "timeout" || snap.readOK || !snap.available {
		t.Fatalf("after a failed read: %+v", snap)
	}
}

// SUM_TIMER_WAIT is BIGINT UNSIGNED: a digest past 2^63 ps must still delta.
func TestDigestTracker_UnsignedCounters(t *testing.T) {
	var tr digestTracker
	t0 := time.Unix(1_700_000_000, 0)
	big := uint64(1) << 63
	k := digestKey("a", "1")
	tr.observe(t0, map[string]digestRaw{k: {count: 10, timer: big + 5}}, map[string]string{k: "a"}, map[string]string{k: "1"})
	tr.observe(t0.Add(time.Minute), map[string]digestRaw{k: {count: 12, timer: big + 5 + 4e9}}, map[string]string{k: "a"}, map[string]string{k: "1"})
	snap := tr.snapshot(nil, 0)
	if len(snap.digests) != 1 || snap.digests[0].TotalMs != 4 || snap.digests[0].Calls != 2 {
		t.Fatalf("past 2^63: %+v", snap.digests)
	}
}

func TestDigestSchemaInScope(t *testing.T) {
	users := []string{"chris", "chris_*"}
	for schema, want := range map[string]bool{
		"chris_wp":   true,
		"chris":      true,
		"chrisx_wp":  false,
		"other_wp":   false,
		"":           false, // no schema: never attributable
		"CHRIS_SHOP": true,
	} {
		if got := digestSchemaInScope(schema, users, nil); got != want {
			t.Errorf("schema %q users=%v: got %v want %v", schema, users, got, want)
		}
	}
	// Explicit db patterns win over the user patterns.
	if digestSchemaInScope("chris_wp", users, []string{"chris_shop"}) {
		t.Error("db patterns given: chris_wp is outside chris_shop")
	}
}

func digestGovernor() *Governor {
	g := &Governor{}
	t0 := time.Unix(1_700_000_000, 0)
	rows := []digestRow{
		{"chris_wp", "a", "SELECT ?", 10, 1e9, 3600},
		{"other_wp", "b", "SELECT ?", 10, 1e9, 3600},
		{"", "c", "SET NAMES ?", 10, 1e9, 3600},
	}
	raw, s, d := digestRead(rows...)
	g.digests.observe(t0, raw, s, d)
	for i := range rows {
		rows[i].count += 5
		rows[i].timerPs += 1e10
	}
	raw, s, d = digestRead(rows...)
	g.digests.observe(t0.Add(time.Minute), raw, s, d)
	return g
}

func decodeDigests(t *testing.T, rec *httptest.ResponseRecorder) (out struct {
	Available bool         `json:"available"`
	ReadOK    bool         `json:"read_ok"`
	Digests   []DigestStat `json:"digests"`
	Error     *string      `json:"error"`
}) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	return out
}

func TestHandleUserDigests_OnlyTheCallersSchemas(t *testing.T) {
	g := digestGovernor()
	g.digests.err = "performance_schema is off" // must not reach a scoped caller

	rec := httptest.NewRecorder()
	g.handleUserDigests(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mysql/user-digests?user=chris&db=chris&db=chris_*", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
	}
	body := decodeDigests(t, rec)
	if len(body.Digests) != 1 || body.Digests[0].Schema != "chris_wp" {
		t.Fatalf("scoped digests = %+v", body.Digests)
	}
	if body.Error != nil {
		t.Fatalf("scoped answer leaked the error text %q", *body.Error)
	}

	// A failed read is not "nothing ran": read_ok says so, without the text.
	g.digests.fail(errors.New("Lost connection to MySQL server"))
	rec = httptest.NewRecorder()
	g.handleUserDigests(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mysql/user-digests?db=chris_*", nil))
	if body = decodeDigests(t, rec); body.ReadOK || body.Error != nil || len(body.Digests) != 0 {
		t.Fatalf("failed read, scoped: read_ok=%v error=%v", body.ReadOK, body.Error)
	}

	rec = httptest.NewRecorder()
	g.handleUserDigests(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mysql/user-digests", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("no filter: HTTP %d, want 400", rec.Code)
	}
}

func TestHandleDigests_AdminSeesEverySchema(t *testing.T) {
	g := digestGovernor()
	rec := httptest.NewRecorder()
	g.handleDigests(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mysql/digests", nil))
	if body := decodeDigests(t, rec); len(body.Digests) != 3 {
		t.Fatalf("admin digests = %d, want 3", len(body.Digests))
	}
	rec = httptest.NewRecorder()
	g.handleDigests(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mysql/digests?schema=other_wp&top=5", nil))
	if body := decodeDigests(t, rec); len(body.Digests) != 1 || body.Digests[0].Schema != "other_wp" {
		t.Fatalf("schema filter = %+v", body.Digests)
	}
	// mysqltop --db passes its patterns as they are: globs and comma lists
	// match like ?db= elsewhere (an exact compare emptied the tab).
	for q, want := range map[string]int{"*_wp": 2, "Chris_*": 1, "chris_wp,other_wp": 2, "nope_*": 0} {
		rec = httptest.NewRecorder()
		g.handleDigests(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mysql/digests?schema="+url.QueryEscape(q), nil))
		if body := decodeDigests(t, rec); len(body.Digests) != want {
			t.Fatalf("schema=%s: %d digests, want %d", q, len(body.Digests), want)
		}
	}
	rec = httptest.NewRecorder()
	g.handleDigests(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mysql/digests?top=x", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("top=x: HTTP %d", rec.Code)
	}
}
