package webdetector

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
)

// The two reads behind the WAF summary and the WAF counts. Both cover the
// waf_observe / waf_trigger rows of [from, to] (both ends included) and take
// the caller's vhost scope into the SQL: a cPanel user reads its own rows
// through the host index, not the node's.

// wafRow is one WAF event as stored. The payload stays the stored text:
// parsing it is most of what a row costs, and few rows need it (wafPayload).
type wafRow struct {
	TsUnix                       int64
	Type, Host, IP, Mode, Reason string
	Status                       int
	Payload                      string
}

// wafRowBlocked is what the summary and the counts both call "blocked".
func wafRowBlocked(mode string, status int) bool {
	return status == http.StatusForbidden || strings.EqualFold(mode, "block")
}

// maxScopeHostSpellings bounds the walk over the stored host names. Random
// Host headers can fill the history with names; past this many the scope is
// applied to the rows in Go alone.
const maxScopeHostSpellings = 20_000

// scopeHostSpellings returns the stored host names that scope allows. The one
// matcher is vhostAllowed: SQL would need a second one (its lower() knows
// ASCII only). ok is false when there are too many names to look through. One
// index seek per name, not per row.
func scopeHostSpellings(db *sql.DB, scope map[string]struct{}) (hosts []string, ok bool, err error) {
	rows, err := db.Query(`
WITH RECURSIVE h(x) AS (
  SELECT (SELECT MIN(host) FROM history_events)
  UNION ALL
  SELECT (SELECT MIN(host) FROM history_events WHERE host > h.x) FROM h WHERE h.x IS NOT NULL
)
SELECT x FROM h WHERE x IS NOT NULL LIMIT ?`, maxScopeHostSpellings+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	hosts = []string{}
	n := 0
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, false, err
		}
		if n++; n > maxScopeHostSpellings {
			return nil, false, nil
		}
		if vhostAllowed(h, scope) {
			hosts = append(hosts, h)
		}
	}
	return hosts, true, rows.Err()
}

// wafWindow is the FROM and WHERE of one event type's rows: by host through
// the host index when hosts is not nil, else through the type index.
func wafWindow(typ string, from, to int64, hosts []string) (string, []any) {
	if hosts == nil {
		return ` FROM history_events INDEXED BY idx_history_events_type_ts
WHERE event_type = '` + typ + `' AND ts_unix >= ? AND ts_unix <= ?`, []any{from, to}
	}
	list, _ := json.Marshal(hosts) // a JSON array: any number of hosts in one parameter
	return ` FROM history_events INDEXED BY idx_history_events_host_ts
WHERE host IN (SELECT value FROM json_each(?)) AND ts_unix >= ? AND ts_unix <= ? AND event_type = '` + typ + `'`,
		[]any{string(list), from, to}
}

// The host index costs a seek per row and a sort, the type index neither, so
// it only pays for a part of the window: up to about half of its rows
// (measured, BenchmarkWAFEngineSummary "reseller"). Below smallScopeRows it
// always does, and the window is not even counted.
const smallScopeRows = 5000

// readByHost says whether to read the hosts' rows of [from, to] through the host
// index, for a caller such as a reseller with most of a node. It counts rows and
// not names: a few sites can have most of the events, and random Host headers
// most of the names. Index entries only, and never more of the hosts' than half
// the window's.
func readByHost(db *sql.DB, from, to int64, hosts []string) (bool, error) {
	list, _ := json.Marshal(hosts)
	// Every event type: the host index hands over all of a host's rows.
	mine := func(limit int) (n int, err error) {
		err = db.QueryRow(`SELECT COUNT(*) FROM (
  SELECT 1 FROM history_events INDEXED BY idx_history_events_host_ts
  WHERE host IN (SELECT value FROM json_each(?)) AND ts_unix >= ? AND ts_unix <= ? LIMIT ?)`, string(list), from, to, limit).Scan(&n)
		return n, err
	}
	if n, err := mine(smallScopeRows); err != nil || n < smallScopeRows {
		return true, err
	}
	var window int
	if err := db.QueryRow(`SELECT COUNT(*) FROM history_events INDEXED BY idx_history_events_type_ts
WHERE event_type IN ('waf_observe', 'waf_trigger') AND ts_unix >= ? AND ts_unix <= ?`, from, to).Scan(&window); err != nil {
		return false, err
	}
	n, err := mine(window/2 + 1)
	return n <= window/2, err
}

// scopeHosts is the host list for a caller's scope: nil means "not narrowed in
// SQL" (an admin, too many names, or a scope that is most of the window), and
// the caller applies vhostAllowed to what it reads. none: no stored row is
// theirs.
func scopeHosts(db *sql.DB, from, to int64, scope map[string]struct{}) (hosts []string, none bool, err error) {
	if scope == nil {
		return nil, false, nil
	}
	if len(scope) == 0 {
		return nil, true, nil
	}
	hosts, ok, err := scopeHostSpellings(db, scope)
	if err != nil {
		return nil, false, err
	}
	if !ok {
		return nil, false, nil
	}
	if len(hosts) == 0 {
		return nil, true, nil
	}
	if by, err := readByHost(db, from, to, hosts); err != nil || !by {
		return nil, false, err
	}
	return hosts, false, nil
}

// scanWAFEvents calls fn for each WAF event of [from, to] that scope allows,
// newest first (ts_unix, then id). Rows are handed over one at a time and
// never collected.
//
// This MUST stay windowed and type-filtered in SQL. Its predecessors read the
// whole table, then every row of the window with its payload parsed: on a busy
// node a third of a core for as long as one Dashboard tab was open.
func (s *HistoryStore) scanWAFEvents(from, to int64, scope map[string]struct{}, fn func(*wafRow)) error {
	db, done := s.scan()
	defer done()
	hosts, none, err := scopeHosts(db, from, to, scope)
	if err != nil || none {
		return err
	}
	const cols = `SELECT id, ts_unix, event_type, host, ip, mode, reason, status_code, payload_json`
	obs, args := wafWindow("waf_observe", from, to, hosts)
	trg, args2 := wafWindow("waf_trigger", from, to, hosts)
	// One arm per type: through the type index each comes out in order and SQLite
	// merges the two, where `event_type IN (...)` sorted the whole window,
	// payloads included, through a temporary file. Rows read by host are few
	// enough to sort (readByHost).
	rows, err := db.Query(`SELECT * FROM (`+cols+obs+` UNION ALL `+cols+trg+`)
ORDER BY ts_unix DESC, id DESC`, append(args, args2...)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	var (
		id      int64
		r       wafRow
		payload sql.NullString
	)
	for rows.Next() {
		if err := rows.Scan(&id, &r.TsUnix, &r.Type, &r.Host, &r.IP, &r.Mode, &r.Reason, &r.Status, &payload); err != nil {
			return err
		}
		if !vhostAllowed(r.Host, scope) {
			continue
		}
		r.Payload = payload.String
		fn(&r)
	}
	return rows.Err()
}

// WAFEventCounts returns how many WAF events of [from, to] scope allows and
// how many of them were blocked: the summary's total_events and
// blocked_events, without reading a payload.
func (s *HistoryStore) WAFEventCounts(from, to int64, scope map[string]struct{}) (total, blocked int, err error) {
	db, done := s.scan()
	defer done()
	hosts, none, err := scopeHosts(db, from, to, scope)
	if err != nil || none {
		return 0, 0, err
	}
	// Grouped by the raw columns, so wafRowBlocked decides here too. The host
	// is a column only where Go still has to apply the scope.
	host := "''"
	if scope != nil && hosts == nil {
		host = "host"
	}
	for _, typ := range []string{"waf_observe", "waf_trigger"} {
		where, args := wafWindow(typ, from, to, hosts)
		err := func() error {
			rows, err := db.Query(`SELECT `+host+`, mode, status_code, COUNT(*)`+where+` GROUP BY 1, 2, 3`, args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var h, mode string
				var status, n int
				if err := rows.Scan(&h, &mode, &status, &n); err != nil {
					return err
				}
				if host == "host" && !vhostAllowed(h, scope) {
					continue
				}
				total += n
				if wafRowBlocked(mode, status) {
					blocked += n
				}
			}
			return rows.Err()
		}()
		if err != nil {
			return 0, 0, err
		}
	}
	return total, blocked, nil
}

// wafPayload is what the summary reads from a payload. The fields are `any`:
// a value of an unexpected type is ignored, as it is absent, and never costs
// the other fields.
type wafPayload struct {
	Method      any `json:"method"`
	URI         any `json:"uri"`
	UA          any `json:"ua"`
	Referer     any `json:"referer"`
	ContentType any `json:"ct"`
	Action      any `json:"action"`
	WAFRuleID   any `json:"waf_rule_id"`
	AlsoRuleIDs any `json:"also_rule_ids"`
	SiteModes   any `json:"site_modes"`
	Country     any `json:"country"`
	CountryISO  any `json:"country_iso"`
	ASN         any `json:"asn"`
	ASNName     any `json:"asn_name"`
}

func parseWAFPayload(text string) (p wafPayload) {
	if strings.TrimSpace(text) == "" {
		return p
	}
	if json.Unmarshal([]byte(text), &p) != nil {
		return wafPayload{}
	}
	return p
}

func (p *wafPayload) country() (name, iso string) {
	name, _ = p.Country.(string)
	iso, _ = p.CountryISO.(string)
	return nonBlank(name), strings.ToUpper(strings.TrimSpace(iso))
}

// nonBlank is s, or "" when s is only white space.
func nonBlank(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return s
}

// payloadCountry is parseWAFPayload(text).country() for the rows of which
// nothing else is needed, which is nearly all of them (top_countries counts
// every event). The store writes a payload with json.Marshal, so in a flat
// object the text `"country":"` can only be that key: inside a string a quote
// is written \". Anything that is not this plain case is parsed.
func payloadCountry(text string) (name, iso string) {
	if len(text) > 1 && text[0] == '{' && text[len(text)-1] == '}' && strings.IndexByte(text[1:], '{') < 0 {
		n, ok1 := plainJSONString(text, `"country":"`)
		i, ok2 := plainJSONString(text, `"country_iso":"`)
		if ok1 && ok2 {
			return nonBlank(n), strings.ToUpper(strings.TrimSpace(i))
		}
	}
	p := parseWAFPayload(text)
	return p.country()
}

// plainJSONString is the value after key when it holds no escape.
func plainJSONString(text, key string) (string, bool) {
	at := strings.Index(text, key)
	if at < 0 {
		return "", false
	}
	v := text[at+len(key):]
	end := strings.IndexAny(v, `"\`)
	if end < 0 || v[end] != '"' {
		return "", false
	}
	return v[:end], true
}
