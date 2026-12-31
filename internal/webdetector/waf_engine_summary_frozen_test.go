package webdetector

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"cfm/internal/enrich"
	"cfm/internal/enrich/mmdbtest"
)

// The WAF summary as it was before 2026-12-31 (every event of the window read
// into memory with its payload parsed into a map), kept to hold the one that
// streams to the same answers. Frozen: do not follow a change of the handler
// here; say in a test of its own what is to be answered otherwise.

func frozenReadWAFEvents(s *HistoryStore, fromUnix int64) ([]HistoryEvent, error) {
	rows, err := s.db.Query(`
SELECT id, ts_unix, event_type, host, ip, mode, reason, score, uniq_ip, rps, status_code, ttl_sec, payload_json
FROM history_events
WHERE event_type IN ('waf_observe', 'waf_trigger') AND ts_unix >= ?
ORDER BY ts_unix DESC, id DESC`, fromUnix)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanHistoryRows(rows)
}

func (e *Engine) frozenWAFEngineSummary(w http.ResponseWriter, r *http.Request, to time.Time) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	res := wafEngineSummary{}
	if e == nil || e.history == nil {
		writeJSON(w, http.StatusOK, res)
		return
	}

	q := r.URL.Query()
	hours, _ := strconv.Atoi(q.Get("hours"))
	if hours <= 0 {
		hours = 24
	}
	if hours > 24*30 {
		hours = 24 * 30
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 200
	}
	if limit > 2000 {
		limit = 2000
	}
	topN, _ := strconv.Atoi(q.Get("top"))
	if topN <= 0 {
		topN = 10
	}
	if topN > 100 {
		topN = 100
	}
	enrichEnabled := strings.EqualFold(strings.TrimSpace(q.Get("enrich")), "1") || strings.EqualFold(strings.TrimSpace(q.Get("enrich")), "true")

	// Optional filters, applied BEFORE aggregation so totals and every top-N
	// list reflect them — that's what makes them useful for false-positive
	// hunting ("show me everything rule X did to visitors from country Y").
	countryFilter := map[string]struct{}{}
	for _, c := range strings.Split(q.Get("country"), ",") {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c != "" {
			countryFilter[c] = struct{}{}
			res.CountryFilter = append(res.CountryFilter, c)
		}
	}
	ruleFilter := strings.ToLower(strings.TrimSpace(q.Get("rule")))
	res.RuleFilter = ruleFilter
	ruleIDFilter, numericRuleFilter := 0, false
	if ruleFilter != "" {
		if n, err := strconv.Atoi(ruleFilter); err == nil {
			if n <= 0 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "numeric rule ID must be positive"})
				return
			}
			ruleIDFilter, numericRuleFilter = n, true
		}
	}
	// also=1 widens a NUMERIC rule filter to the events where the rule matched
	// behind the headline (also_rule_ids). Opt-in so the WAF page and
	// waf_activity keep their headline-only meaning; waf_rule_detail asks for it.
	includeAlso := numericRuleFilter && q.Get("also") == "1"
	ipFilter := strings.TrimSpace(q.Get("ip"))
	hostFilter := strings.ToLower(cleanHost(q.Get("host")))
	pathFilter := strings.ToLower(strings.TrimSpace(q.Get("path")))
	uaFilter := strings.ToLower(strings.TrimSpace(q.Get("ua")))
	res.IPFilter = ipFilter
	res.HostFilter = hostFilter
	res.PathFilter = pathFilter
	res.UAFilter = uaFilter
	// Country filtering needs the country even when the caller didn't ask
	// for enriched rows.
	needCountry := enrichEnabled || len(countryFilter) > 0

	from := to.Add(-time.Duration(hours) * time.Hour)
	res.FromUnix = from.Unix()
	res.ToUnix = to.Unix()
	res.Hours = hours

	// Windowed + type-filtered in SQL (already ordered ts DESC) — see
	// readWAFEventsSinceLocked for why this must never become a full-table
	// read again.
	all, err := frozenReadWAFEvents(e.history, res.FromUnix)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	scope := vhostScopeFromContext(r.Context())

	hosts := map[string]struct{}{}
	ips := map[string]struct{}{}
	ruleCount := map[string]int{}
	ruleBaseCount := map[string]int{}
	hostCount := map[string]int{}
	ipCount := map[string]int{}
	countryCount := map[string]int{}
	// One bucket per hour across the window (hours is clamped to <=720).
	hist := make([]wafHistBucket, hours)
	for i := range hist {
		hist[i].TsUnix = res.FromUnix + int64(i)*3600
	}
	rows := make([]wafEngineEvent, 0, limit) // limit is clamped to a maximum of 2000 above before this allocation.
	enrichCache := map[string]wafEngineEvent{}

	for _, ev := range all {
		if ev.TsUnix < res.FromUnix || ev.TsUnix > res.ToUnix {
			continue
		}
		if ev.Type != "waf_observe" && ev.Type != "waf_trigger" {
			continue
		}
		if !vhostAllowed(ev.Host, scope) {
			continue
		}
		rule := strings.TrimSpace(ev.Reason)
		ruleBase := rule
		if i := strings.IndexByte(ruleBase, ':'); i >= 0 {
			ruleBase = ruleBase[:i]
		}
		if rule == "" {
			rule = "WAF_UNKNOWN"
			ruleBase = "WAF_UNKNOWN"
		}
		var method, uri, ua, referer, contentType, action string
		var wafRuleID int
		var alsoIDs []int
		alsoMatch := false
		if ev.Payload != nil {
			method, _ = ev.Payload["method"].(string)
			uri, _ = ev.Payload["uri"].(string)
			ua, _ = ev.Payload["ua"].(string)
			referer, _ = ev.Payload["referer"].(string)
			contentType, _ = ev.Payload["ct"].(string)
			action, _ = ev.Payload["action"].(string)
			if id, ok := ev.Payload["waf_rule_id"]; ok {
				switch v := id.(type) {
				case float64:
					wafRuleID = int(v)
				case int:
					wafRuleID = v
				}
			}
			alsoIDs = payloadIntSlice(ev.Payload["also_rule_ids"])
		}
		if action = strings.TrimSpace(action); action == "" {
			action = strings.TrimSpace(ev.Mode)
		}
		if action == "" && ev.Type == "waf_observe" && ev.Status == http.StatusForbidden {
			action = "block"
		}
		row := wafEngineEvent{
			TsUnix:    ev.TsUnix,
			EventType: ev.Type,
			Host:      ev.Host,
			IP:        ev.IP,
			URI:       uri,
			Method:    method,
			Status:    ev.Status,
			Reason:    rule,
			Rule:      rule,
			RuleBase:  ruleBase,
			WAFRuleID: wafRuleID,
			Action:    action,
			Result:    "observed",
		}
		row.AlsoRuleIDs = alsoIDs
		if scope == nil { // the operator's policy is not the site owner's to see
			row.SiteModes = payloadSiteModes(ev.Payload["site_modes"])
		}
		if ev.Type == "waf_trigger" {
			if mode := strings.TrimSpace(ev.Mode); mode != "" {
				row.Result = mode + "_triggered"
			} else {
				row.Result = "triggered"
			}
		} else if ev.Status == http.StatusForbidden {
			row.Result = "blocked"
		}
		if ev.Payload != nil {
			if c, ok := ev.Payload["country"].(string); ok && strings.TrimSpace(c) != "" {
				row.Country = c
			}
			if c, ok := ev.Payload["country_iso"].(string); ok && strings.TrimSpace(c) != "" {
				row.CountryISO = strings.ToUpper(strings.TrimSpace(c))
			}
			if n, ok := ev.Payload["asn_name"].(string); ok && strings.TrimSpace(n) != "" {
				row.ASNName = n
			}
			if av, ok := ev.Payload["asn"]; ok {
				switch v := av.(type) {
				case float64:
					row.ASN = uint(v)
				case int:
					row.ASN = uint(v)
				case uint:
					row.ASN = v
				}
			}
		}
		if needCountry && (row.Country == "" || row.CountryISO == "" || row.ASN == 0 || row.ASNName == "") {
			if info, ok := enrichCache[row.IP]; ok {
				mergeWAFEnrichment(&row, info)
			} else if row.IP != "" && e.enr != nil {
				// LookupGeoFast, NOT Lookup: this per-row branch reads only
				// Country/ASN/ASNName (mmdb, microseconds) and discards PTR, but
				// Lookup() does a blocking reverse-DNS (up to dnsTimeout=1s) per
				// distinct IP. Over a busy window that is hundreds of 1s rDNS
				// calls — the reason /api/v1/waf/engine/summary?enrich=1 timed out
				// (>60s) while the PTR-free CLI overview returned in ~1.5s. The
				// country filter and enriched rows come purely from the mmdb, so
				// the fast path is behaviour-identical here. (top_ips still uses
				// Lookup in toSortedTopIPs, where PTR IS shown and is bounded to N.)
				r := e.enr.LookupGeoFast(row.IP)
				info := wafEngineEvent{Country: r.Country, CountryISO: r.CountryISO, ASN: r.ASN, ASNName: r.ASNName}
				enrichCache[row.IP] = info
				mergeWAFEnrichment(&row, info)
			}
		}
		if len(countryFilter) > 0 {
			_, nameMatch := countryFilter[strings.ToUpper(strings.TrimSpace(row.Country))]
			_, isoMatch := countryFilter[strings.ToUpper(strings.TrimSpace(row.CountryISO))]
			if !nameMatch && !isoMatch {
				continue
			}
		}
		if ruleFilter != "" {
			if numericRuleFilter && wafRuleID != ruleIDFilter {
				if !includeAlso || !slices.Contains(alsoIDs, ruleIDFilter) {
					continue
				}
				alsoMatch = true
			}
			if !numericRuleFilter &&
				!strings.Contains(strings.ToLower(rule), ruleFilter) &&
				!strings.Contains(strings.ToLower(ruleBase), ruleFilter) {
				continue
			}
		}
		if ipFilter != "" && !sameIP(row.IP, ipFilter) {
			continue
		}
		if hostFilter != "" && !strings.EqualFold(cleanHost(row.Host), hostFilter) {
			continue
		}
		if pathFilter != "" && !strings.Contains(strings.ToLower(row.URI), pathFilter) {
			continue
		}
		if uaFilter != "" {
			filterUA := ua
			if len(filterUA) > accessMaxUA {
				filterUA = filterUA[:accessMaxUA]
			}
			if !strings.Contains(strings.ToLower(filterUA), uaFilter) {
				continue
			}
		}

		res.TotalEvents++
		if alsoMatch {
			res.AlsoMatches++
		}
		// Counted after the filters so a filtered summary's blocked count
		// matches the events it actually covers.
		blocked := ev.Status == http.StatusForbidden || strings.EqualFold(ev.Mode, "block")
		if blocked {
			res.BlockedEvents++
		}
		if bi := int((ev.TsUnix - res.FromUnix) / 3600); bi >= 0 && len(hist) > 0 {
			// An event at exactly ToUnix computes to index==len; it belongs
			// to the last bucket.
			if bi >= len(hist) {
				bi = len(hist) - 1
			}
			hist[bi].Count++
			if blocked {
				hist[bi].Blocked++
			}
		}
		if h := cleanHost(row.Host); h != "" {
			hosts[h] = struct{}{}
			hostCount[h]++
		}
		if ip := strings.TrimSpace(row.IP); ip != "" {
			ips[ip] = struct{}{}
			ipCount[ip]++
		}
		ruleCount[rule]++
		ruleBaseCount[ruleBase]++
		if c := strings.TrimSpace(row.Country); c != "" {
			countryCount[c]++
		} else if c := strings.ToUpper(strings.TrimSpace(row.CountryISO)); c != "" {
			countryCount[c]++
		}

		if len(rows) < limit {
			row.UA = boundStr(ua, accessMaxUA)
			row.Referer = boundStr(redactForensicQuery(referer), accessMaxRef)
			row.ContentType = boundStr(contentType, accessMaxUA)
			rows = append(rows, row)
		}
	}

	res.UniqueHosts = len(hosts)
	res.UniqueIPs = len(ips)
	res.TopRules = toSortedTop(ruleCount, topN)
	res.TopRuleBases = toSortedTop(ruleBaseCount, topN)
	res.TopHosts = toSortedTop(hostCount, topN)
	res.TopIPs = toSortedTopIPs(ipCount, topN, enrichEnabled, e)
	res.TopCountries = toSortedTop(countryCount, topN)
	res.Histogram = hist
	res.Rows = rows

	writeJSON(w, http.StatusOK, res)
}

// oddWAFEvents are rows that differ in everything the summary looks at, the
// shapes a node does not normally write included.
func oddWAFEvents(rng *rand.Rand, n int, now int64) (out []HistoryEvent) {
	pick := func(v ...any) any { return v[rng.IntN(len(v))] }
	str := func(v ...string) string { return v[rng.IntN(len(v))] }
	for range n {
		p := map[string]any{}
		set := func(k string, v ...any) {
			if x := pick(append(v, nil)...); x != nil {
				p[k] = x
			}
		}
		set("uri", "/", "/checkout?step=pay", `/x?q="country":"Mars"`, "/{a}/b", 7)
		set("method", "get", "post")
		set("ua", "Mozilla/5.0 Legit", strings.Repeat("ü", 400), `a"quote`, 5)
		set("referer", "https://a.example/?token=x&View=1", "")
		set("ct", "application/json")
		set("action", "block", " challenge ", "", true)
		set("waf_rule_id", 320, 302, 7.9, "320")
		set("also_rule_ids", []int{320, 101}, []any{"x", 302}, 5)
		set("site_modes", []string{"701:block"}, []string{"junk"})
		set("country", "Greece", "United States", " ", "", "C\u00f4te d'Ivoire", `a\b`, "<b>", 3)
		set("country_iso", "GR", "us", " ", "", 3)
		set("asn", 64500, "x")
		set("asn_name", "Net", " ")
		set("fingerprint", "a1b2c3d4")
		if rng.IntN(8) == 0 {
			p["sig"] = map[string]any{"country": "Nested", "country_iso": "NN"}
		}
		if rng.IntN(8) == 0 {
			p = nil
		}
		out = append(out, HistoryEvent{
			TsUnix: now - int64(rng.IntN(30*3600)) + 600, // some too old, some of the future
			Type:   str("waf_trigger", "waf_observe", "waf_observed", "challenge_issued"),
			Host:   str("a.example", "A.Example", "b.example", "b.example:8443", "", " ", "\u00c9.example", "\u00e9.example", "[2001:db8::1]:443", "c.example"),
			IP:     str("10.51.100.1", "fd00::1", "fd00:0:0:0:0:0:0:1", "", " 10.51.100.1 "),
			Mode:   str("block", "BLOCK", " block", "logonly", "", "challenge"),
			Reason: str("WAF_SQLI:42", "WAF_XSS", "", " WAF_SQLI ", ":x", "waf_sqli:7:8"),
			Status: []int{0, 200, 403}[rng.IntN(3)], Payload: p,
		})
	}
	return out
}

func TestWAFSummaryAnswersAsBefore(t *testing.T) {
	hs, err := NewHistoryStore(filepath.Join(t.TempDir(), "history.db"), 30, time.Hour, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer hs.Close()
	now := time.Now()
	for _, ev := range oddWAFEvents(rand.New(rand.NewPCG(1, 2)), 1500, now.Unix()) {
		hs.Append(ev)
	}
	// Payloads that are no object, or no JSON at all.
	for _, raw := range []string{"", "  ", "null", "[1]", "{", `{"country":"Cut`, `{"country":"X","country_iso":"XX"`, `"s"`} {
		if _, err := hs.db.Exec(`INSERT INTO history_events (ts_unix, event_type, host, ip, mode, reason, score, uniq_ip, rps, status_code, ttl_sec, payload_json)
VALUES (?, 'waf_trigger', 'a.example', '10.51.100.7', 'block', 'WAF_RAW', 0, 0, 0, 0, 0, ?)`, now.Unix()-5, raw); err != nil {
			t.Fatal(err)
		}
	}
	// Every address is in Testland; private ones, so that no PTR is asked for.
	dir := t.TempDir()
	mmdbtest.Write(t, dir, "GeoLite2-City.mmdb", mmdbtest.Build("GeoLite2-City", mmdbtest.CityRecord("TL", "Testland", "Test")), now)
	mmdbtest.Write(t, dir, "GeoLite2-ASN.mmdb", mmdbtest.Build("GeoLite2-ASN", mmdbtest.ASNRecord(64501, "Test Net")), now)
	enr, err := enrich.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if g := enr.LookupGeoFast("10.51.100.1"); g.CountryISO != "TL" || g.ASN != 64501 {
		t.Fatalf("the test database does not answer: %+v", g)
	}
	callers := map[string]context.Context{
		"admin": adminCtx(), "scoped a": scopedCtx("a.example"), "scoped b+accent": scopedCtx("b.example", "\u00e9.example"),
		"scoped with port": scopedCtx("b.example:8443", "[2001:db8::1]:443"), "scoped none": scopedCtxNoVhosts(), "scoped unknown": scopedCtx("nobody.example"),
	}
	queries := []string{
		"", "limit=1&top=1", "hours=1", "hours=900&limit=9999&top=9999", "limit=-1&top=x&hours=x", "enrich=1", "enrich=TRUE&limit=3", "country=gr", "country=GR,united+states&limit=2",
		"country=%3Cb%3E", "country=nested", "country=tl", "rule=waf_sqli", "rule=320", "rule=320&also=1", "rule=7", "rule=sqli&also=1", "rule=0", "rule=-4", "ip=FD00::1", "ip=10.51.100.1",
		"host=A.example", "host=b.example:1", "path=CHECKOUT", "ua=legit", "ua=%C3%BC&limit=2", "rule=302&also=1&ip=10.51.100.1&host=a.example&enrich=1&limit=5",
		"country=GR&enrich=1&limit=4&path=/",
	}
	for name, ctx := range callers {
		for _, q := range queries {
			e := &Engine{history: hs, enr: enr}
			r := httptest.NewRequest(http.MethodGet, "/api/v1/waf/engine/summary?"+q, nil).WithContext(ctx)
			want := httptest.NewRecorder()
			e.frozenWAFEngineSummary(want, r, now)

			vals := r.URL.Query()
			p, refused := parseWAFSummaryQuery(vals)
			if refused != "" {
				got := httptest.NewRecorder()
				e.handleWAFEngineSummary(got, r)
				if got.Code != want.Code || got.Body.String() != want.Body.String() {
					t.Errorf("%s ?%s: %d %s, want %d %s", name, q, got.Code, got.Body, want.Code, want.Body)
				}
				continue
			}
			sum, err := e.wafSummary(p, vhostScopeFromContext(ctx), now)
			if err != nil {
				t.Fatalf("%s ?%s: %v", name, q, err)
			}
			got, _ := json.Marshal(sum)
			if !bytes.Equal(got, bytes.TrimSpace(want.Body.Bytes())) {
				t.Errorf("%s ?%s differs\n got %.1500s\nwant %.1500s", name, q, got, want.Body)
			}

			// The Dashboard's two numbers, against the same frozen answer.
			if q == "" || q == "hours=1" {
				total, blocked, err := hs.WAFEventCounts(sum.FromUnix, sum.ToUnix, vhostScopeFromContext(ctx))
				var old wafEngineSummary
				_ = json.Unmarshal(want.Body.Bytes(), &old)
				if err != nil || total != old.TotalEvents || blocked != old.BlockedEvents {
					t.Errorf("%s ?%s: counts %d/%d (%v), the summary said %d/%d", name, q, total, blocked, err, old.TotalEvents, old.BlockedEvents)
				}
				if name != "scoped none" && name != "scoped unknown" && (old.BlockedEvents == 0 || old.BlockedEvents == old.TotalEvents) {
					t.Errorf("%s ?%s proves nothing: %d of %d blocked", name, q, old.BlockedEvents, old.TotalEvents)
				}
			}
		}
	}
}

// payloadCountry's short way says what parsing says.
func TestPayloadCountryAsParsed(t *testing.T) {
	short := 0
	for _, ev := range oddWAFEvents(rand.New(rand.NewPCG(3, 4)), 5000, 0) {
		b, _ := json.Marshal(ev.Payload)
		text := string(b)
		p := parseWAFPayload(text)
		wantName, wantISO := p.country()
		if name, iso := payloadCountry(text); name != wantName || iso != wantISO {
			t.Fatalf("%s: %q %q, want %q %q", text, name, iso, wantName, wantISO)
		}
		if _, ok := plainJSONString(text, `"country":"`); ok {
			short++
		}
	}
	if short < 500 {
		t.Fatalf("only %d payloads could take the short way", short)
	}
}
