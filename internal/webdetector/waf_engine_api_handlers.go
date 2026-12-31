package webdetector

import (
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type wafEngineEvent struct {
	TsUnix      int64  `json:"ts_unix"`
	EventType   string `json:"event_type"`
	Host        string `json:"host"`
	IP          string `json:"ip"`
	URI         string `json:"uri"`
	Method      string `json:"method"`
	Status      int    `json:"status"`
	Reason      string `json:"reason"`
	Rule        string `json:"rule"`
	RuleBase    string `json:"rule_base"`
	WAFRuleID   int    `json:"waf_rule_id,omitempty"`
	Action      string `json:"action,omitempty"`
	Result      string `json:"result"`
	Country     string `json:"country,omitempty"`
	CountryISO  string `json:"country_iso,omitempty"`
	ASN         uint   `json:"asn,omitempty"`
	ASNName     string `json:"asn_name,omitempty"`
	UA          string `json:"ua,omitempty"`
	Referer     string `json:"referer,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	// AlsoRuleIDs: the other rules that matched the same request behind the
	// headline (cfm_waf.also_rule_ids, record-only).
	AlsoRuleIDs []int `json:"also_rule_ids,omitempty"`
	// SiteModes: the hits whose rule does another thing on this site, each
	// "<rule>:<what it would have done>" (waf_site_mode.go).
	SiteModes []string `json:"site_modes,omitempty"`
}

type wafTopValue struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

type wafTopIPValue struct {
	Key     string `json:"key"`
	Count   int    `json:"count"`
	PTR     string `json:"ptr,omitempty"`
	Country string `json:"country,omitempty"`
	ASN     uint   `json:"asn,omitempty"`
	ASNName string `json:"asn_name,omitempty"`
}

type wafHistBucket struct {
	TsUnix  int64 `json:"ts_unix"` // bucket start
	Count   int   `json:"count"`
	Blocked int   `json:"blocked"`
}

type wafEngineSummary struct {
	FromUnix      int64           `json:"from_unix"`
	ToUnix        int64           `json:"to_unix"`
	Hours         int             `json:"hours"`
	TotalEvents   int             `json:"total_events"`
	UniqueHosts   int             `json:"unique_hosts"`
	UniqueIPs     int             `json:"unique_ips"`
	BlockedEvents int             `json:"blocked_events"`
	TopRules      []wafTopValue   `json:"top_rules"`
	TopRuleBases  []wafTopValue   `json:"top_rule_bases"`
	TopHosts      []wafTopValue   `json:"top_hosts"`
	TopIPs        []wafTopIPValue `json:"top_ips"`
	TopCountries  []wafTopValue   `json:"top_countries,omitempty"`
	// Histogram buckets the (filtered) events per hour across the window,
	// oldest first — feeds the hits-over-time chart in the UI.
	Histogram []wafHistBucket  `json:"histogram,omitempty"`
	Rows      []wafEngineEvent `json:"rows"`
	// Echo of the applied filters so the UI can show what the numbers cover.
	CountryFilter []string `json:"country_filter,omitempty"`
	RuleFilter    string   `json:"rule_filter,omitempty"`
	IPFilter      string   `json:"ip_filter,omitempty"`
	HostFilter    string   `json:"host_filter,omitempty"`
	PathFilter    string   `json:"path_filter,omitempty"`
	UAFilter      string   `json:"ua_filter,omitempty"`
	// AlsoMatches counts, for a NUMERIC rule filter with also=1, the events
	// included because the rule matched BEHIND the headline (its id is in the
	// event's also_rule_ids), not as the headline. TotalEvents includes them.
	// Lets a rule that never owns the headline (a logonly scanner behind a
	// challenge-tier rule) be measured; 0 without also=1.
	AlsoMatches int `json:"also_matches,omitempty"`
}

// wafSummaryQuery is one request to the summary, parsed: with the caller's
// scope it is all that the answer depends on, and so the key it is shared
// under (answerKey). A new parameter is a new field here.
type wafSummaryQuery struct {
	Hours, Limit, TopN int
	Enrich             bool
	Countries          []string
	Rule               string
	RuleID             int  // of a numeric rule filter, else 0
	Also               bool // with RuleID: match also_rule_ids too
	IP, Host, Path, UA string
}

// wafHours is the hours= parameter: 24 by default, 30 days at most.
func wafHours(q url.Values) int {
	hours, _ := strconv.Atoi(q.Get("hours"))
	if hours <= 0 {
		return 24
	}
	return min(hours, 24*30)
}

// parseWAFSummaryQuery returns the query, or why it is refused.
func parseWAFSummaryQuery(q url.Values) (p wafSummaryQuery, refused string) {
	p.Hours = wafHours(q)
	p.Limit, _ = strconv.Atoi(q.Get("limit"))
	if p.Limit <= 0 {
		p.Limit = 200
	}
	p.Limit = min(p.Limit, 2000)
	p.TopN, _ = strconv.Atoi(q.Get("top"))
	if p.TopN <= 0 {
		p.TopN = 10
	}
	p.TopN = min(p.TopN, 100)
	enrich := strings.TrimSpace(q.Get("enrich"))
	p.Enrich = enrich == "1" || strings.EqualFold(enrich, "true")
	for _, c := range strings.Split(q.Get("country"), ",") {
		if c = strings.ToUpper(strings.TrimSpace(c)); c != "" {
			p.Countries = append(p.Countries, c)
		}
	}
	p.Rule = strings.ToLower(strings.TrimSpace(q.Get("rule")))
	if n, err := strconv.Atoi(p.Rule); err == nil {
		if n <= 0 {
			return p, "numeric rule ID must be positive"
		}
		p.RuleID = n
	}
	// also=1 widens a NUMERIC rule filter to the events where the rule matched
	// behind the headline (also_rule_ids). Opt-in so the WAF page and
	// waf_activity keep their headline-only meaning; waf_rule_detail asks for it.
	p.Also = p.RuleID > 0 && q.Get("also") == "1"
	p.IP = strings.TrimSpace(q.Get("ip"))
	p.Host = strings.ToLower(cleanHost(q.Get("host")))
	p.Path = strings.ToLower(strings.TrimSpace(q.Get("path")))
	p.UA = strings.ToLower(strings.TrimSpace(q.Get("ua")))
	return p, ""
}

// wafSummaryTTL is how old a summary may be: long enough that pages opened
// together share one read of the window, short enough to go unnoticed.
const wafSummaryTTL = 5 * time.Second

// handleWAFEngineSummary: GET /api/v1/waf/engine/summary. Admin: the node's WAF
// events; scoped: those of its own vhosts (vhostAllowed), and without
// site_modes. Identical requests of the same scope within wafSummaryTTL share
// one answer (sharedAnswers).
func (e *Engine) handleWAFEngineSummary(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	if e == nil || e.history == nil {
		writeJSON(w, http.StatusOK, wafEngineSummary{})
		return
	}
	p, refused := parseWAFSummaryQuery(r.URL.Query())
	if refused != "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": refused})
		return
	}
	scope := vhostScopeFromContext(r.Context())
	key, err := answerKey("waf-summary", e.history.epoch.Load(), scope, p)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	e.wafAnswers.writeSharedJSON(w, key, wafSummaryTTL, func() (any, error) {
		return e.wafSummary(p, scope, time.Now())
	})
}

// wafEventCounts is the answer of /api/v1/waf/engine/counts: the fields of the
// summary's answer that need no row, under the same names.
type wafEventCounts struct {
	FromUnix      int64 `json:"from_unix"`
	ToUnix        int64 `json:"to_unix"`
	Hours         int   `json:"hours"`
	TotalEvents   int   `json:"total_events"`
	BlockedEvents int   `json:"blocked_events"`
}

// wafCountsTTL: a count over hours, on a page that asks every 30 s.
const wafCountsTTL = 10 * time.Second

// handleWAFEngineCounts: GET /api/v1/waf/engine/counts?hours= (default 24, max
// 720): the summary's total_events and blocked_events alone, counted in SQL,
// for a page that shows no more than that (the Dashboard). Scope as the
// summary: a scoped caller's own vhosts only.
func (e *Engine) handleWAFEngineCounts(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	if e == nil || e.history == nil {
		writeJSON(w, http.StatusOK, wafEventCounts{})
		return
	}
	hours := wafHours(r.URL.Query())
	scope := vhostScopeFromContext(r.Context())
	key, err := answerKey("waf-counts", e.history.epoch.Load(), scope, hours)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	e.wafAnswers.writeSharedJSON(w, key, wafCountsTTL, func() (any, error) {
		to := time.Now()
		c := wafEventCounts{FromUnix: to.Add(-time.Duration(hours) * time.Hour).Unix(), ToUnix: to.Unix(), Hours: hours}
		var err error
		c.TotalEvents, c.BlockedEvents, err = e.history.WAFEventCounts(c.FromUnix, c.ToUnix, scope)
		return c, err
	})
}

// wafSummary reads the window that ends at `to` and aggregates it.
func (e *Engine) wafSummary(p wafSummaryQuery, scope map[string]struct{}, to time.Time) (wafEngineSummary, error) {
	res := wafEngineSummary{
		FromUnix: to.Add(-time.Duration(p.Hours) * time.Hour).Unix(), ToUnix: to.Unix(), Hours: p.Hours,
		CountryFilter: p.Countries, RuleFilter: p.Rule, IPFilter: p.IP, HostFilter: p.Host, PathFilter: p.Path, UAFilter: p.UA,
	}
	ruleCount := map[string]int{}
	ruleBaseCount := map[string]int{}
	hostCount := map[string]int{}
	ipCount := map[string]int{}
	countryCount := map[string]int{}
	// One bucket per hour across the window (hours is clamped to <=720).
	res.Histogram = make([]wafHistBucket, p.Hours)
	for i := range res.Histogram {
		res.Histogram[i].TsUnix = res.FromUnix + int64(i)*3600
	}
	res.Rows = make([]wafEngineEvent, 0, p.Limit) // clamped to 2000 by parseWAFSummaryQuery

	// Country filtering needs the country even when the caller didn't ask
	// for enriched rows.
	needCountry := p.Enrich || len(p.Countries) > 0
	enrichCache := map[string]wafEngineEvent{}
	enrich := func(row *wafEngineEvent) {
		if !needCountry || row.IP == "" || e.enr == nil {
			return
		}
		info, ok := enrichCache[row.IP]
		if !ok {
			// LookupGeoFast, NOT Lookup: only Country/ASN/ASNName are read here
			// (mmdb, microseconds), while Lookup() does a blocking reverse-DNS
			// (up to dnsTimeout=1s) per distinct IP: enrich=1 once timed out on
			// it (>60s). top_ips still uses Lookup in toSortedTopIPs, where PTR
			// IS shown and is bounded to N.
			g := e.enr.LookupGeoFast(row.IP)
			info = wafEngineEvent{Country: g.Country, CountryISO: g.CountryISO, ASN: g.ASN, ASNName: g.ASNName}
			enrichCache[row.IP] = info
		}
		mergeWAFEnrichment(row, info)
	}
	// The few distinct hosts and addresses of a window, each cleaned / compared
	// once.
	cleaned := map[string]string{}
	ipMatches := map[string]bool{}
	filtersPayload := p.RuleID > 0 || p.Path != "" || p.UA != ""

	err := e.history.scanWAFEvents(res.FromUnix, res.ToUnix, scope, func(ev *wafRow) {
		// All filters apply BEFORE the aggregation, so totals and every top-N
		// list reflect them: that is what makes them useful for false-positive
		// hunting ("everything rule X did to visitors from country Y"). The
		// ones on columns come first: a row they drop costs no parsing.
		rule := strings.TrimSpace(ev.Reason)
		if rule == "" {
			rule = "WAF_UNKNOWN"
		}
		ruleBase, _, _ := strings.Cut(rule, ":")
		if p.Rule != "" && p.RuleID == 0 &&
			!strings.Contains(strings.ToLower(rule), p.Rule) &&
			!strings.Contains(strings.ToLower(ruleBase), p.Rule) {
			return
		}
		host, ok := cleaned[ev.Host]
		if !ok {
			host = cleanHost(ev.Host)
			cleaned[ev.Host] = host
		}
		if p.Host != "" && !strings.EqualFold(host, p.Host) {
			return
		}
		if p.IP != "" {
			match, ok := ipMatches[ev.IP]
			if !ok {
				match = sameIP(ev.IP, p.IP)
				ipMatches[ev.IP] = match
			}
			if !match {
				return
			}
		}

		// The whole payload only for a row that is returned or a filter that
		// looks into it; the country, which every event is counted under, is
		// read without parsing (payloadCountry).
		var pl wafPayload
		full := filtersPayload || len(res.Rows) < p.Limit
		row := wafEngineEvent{IP: ev.IP}
		if full {
			pl = parseWAFPayload(ev.Payload)
			row.Country, row.CountryISO = pl.country()
		} else {
			row.Country, row.CountryISO = payloadCountry(ev.Payload)
		}
		uri, _ := pl.URI.(string)
		ua, _ := pl.UA.(string)
		wafRuleID := 0
		if v, ok := pl.WAFRuleID.(float64); ok {
			wafRuleID = int(v)
		}
		alsoIDs := payloadIntSlice(pl.AlsoRuleIDs)
		alsoMatch := false
		if p.RuleID > 0 && wafRuleID != p.RuleID {
			if !p.Also || !slices.Contains(alsoIDs, p.RuleID) {
				return
			}
			alsoMatch = true
		}
		if p.Path != "" && !strings.Contains(strings.ToLower(uri), p.Path) {
			return
		}
		if p.UA != "" {
			filterUA := ua
			if len(filterUA) > accessMaxUA {
				filterUA = filterUA[:accessMaxUA]
			}
			if !strings.Contains(strings.ToLower(filterUA), p.UA) {
				return
			}
		}
		if full {
			if v, ok := pl.ASN.(float64); ok {
				row.ASN = uint(v)
			}
			row.ASNName, _ = pl.ASNName.(string)
			row.ASNName = nonBlank(row.ASNName)
		}
		if row.Country == "" || row.CountryISO == "" || full && (row.ASN == 0 || row.ASNName == "") {
			enrich(&row)
		}
		if len(p.Countries) > 0 &&
			!slices.Contains(p.Countries, strings.ToUpper(strings.TrimSpace(row.Country))) &&
			!slices.Contains(p.Countries, strings.ToUpper(strings.TrimSpace(row.CountryISO))) {
			return
		}

		res.TotalEvents++
		if alsoMatch {
			res.AlsoMatches++
		}
		blocked := wafRowBlocked(ev.Mode, ev.Status)
		if blocked {
			res.BlockedEvents++
		}
		// An event at exactly ToUnix computes to index==len; it belongs to the
		// last bucket.
		bucket := &res.Histogram[min(int((ev.TsUnix-res.FromUnix)/3600), len(res.Histogram)-1)]
		bucket.Count++
		if blocked {
			bucket.Blocked++
		}
		if host != "" {
			hostCount[host]++
		}
		if ip := strings.TrimSpace(ev.IP); ip != "" {
			ipCount[ip]++
		}
		ruleCount[rule]++
		ruleBaseCount[ruleBase]++
		if c := strings.TrimSpace(row.Country); c != "" {
			countryCount[c]++
		} else if c := strings.ToUpper(strings.TrimSpace(row.CountryISO)); c != "" {
			countryCount[c]++
		}

		if len(res.Rows) >= p.Limit {
			return
		}
		row.TsUnix, row.EventType, row.Host, row.Status = ev.TsUnix, ev.Type, ev.Host, ev.Status
		row.Reason, row.Rule, row.RuleBase = rule, rule, ruleBase
		row.URI, row.WAFRuleID, row.AlsoRuleIDs = uri, wafRuleID, alsoIDs
		row.Method, _ = pl.Method.(string)
		action, _ := pl.Action.(string)
		if row.Action = strings.TrimSpace(action); row.Action == "" {
			row.Action = strings.TrimSpace(ev.Mode)
		}
		if row.Action == "" && ev.Type == "waf_observe" && ev.Status == http.StatusForbidden {
			row.Action = "block"
		}
		if scope == nil { // the operator's policy is not the site owner's to see
			row.SiteModes = payloadSiteModes(pl.SiteModes)
		}
		row.Result = "observed"
		if ev.Type == "waf_trigger" {
			row.Result = "triggered"
			if mode := strings.TrimSpace(ev.Mode); mode != "" {
				row.Result = mode + "_triggered"
			}
		} else if ev.Status == http.StatusForbidden {
			row.Result = "blocked"
		}
		referer, _ := pl.Referer.(string)
		contentType, _ := pl.ContentType.(string)
		row.UA = boundStr(ua, accessMaxUA)
		row.Referer = boundStr(redactForensicQuery(referer), accessMaxRef)
		row.ContentType = boundStr(contentType, accessMaxUA)
		res.Rows = append(res.Rows, row)
	})
	if err != nil {
		return res, err
	}

	res.UniqueHosts = len(hostCount)
	res.UniqueIPs = len(ipCount)
	res.TopRules = toSortedTop(ruleCount, p.TopN)
	res.TopRuleBases = toSortedTop(ruleBaseCount, p.TopN)
	res.TopHosts = toSortedTop(hostCount, p.TopN)
	res.TopIPs = toSortedTopIPs(ipCount, p.TopN, p.Enrich, e)
	res.TopCountries = toSortedTop(countryCount, p.TopN)
	return res, nil
}

// payloadIntSlice reads an int list from a history payload: []int in memory,
// []any of float64 after a JSON round trip (the history store).
func payloadIntSlice(v any) []int {
	switch t := v.(type) {
	case []int:
		return t
	case []any:
		out := make([]int, 0, len(t))
		for _, x := range t {
			switch n := x.(type) {
			case float64:
				out = append(out, int(n))
			case int:
				out = append(out, n)
			}
		}
		return out
	}
	return nil
}

func sameIP(a, b string) bool {
	aIP, bIP := net.ParseIP(strings.TrimSpace(a)), net.ParseIP(strings.TrimSpace(b))
	if aIP != nil && bIP != nil {
		return aIP.Equal(bIP)
	}
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func mergeWAFEnrichment(row *wafEngineEvent, info wafEngineEvent) {
	if row.Country == "" {
		row.Country = info.Country
	}
	if row.CountryISO == "" {
		row.CountryISO = info.CountryISO
	}
	if row.ASN == 0 {
		row.ASN = info.ASN
	}
	if row.ASNName == "" {
		row.ASNName = info.ASNName
	}
}

// redactForensicQuery preserves the referer's case while hiding values whose
// parameter names look secret-bearing. Unlike the hot access-ingest helper,
// this runs only on bounded summary output, so it can favor robust mixed-case
// matching over an allocation-free fast path.
func redactForensicQuery(uri string) string {
	q := strings.IndexByte(uri, '?')
	if q < 0 || q == len(uri)-1 {
		return uri
	}
	parts := strings.Split(uri[q+1:], "&")
	for i, p := range parts {
		eq := strings.IndexByte(p, '=')
		if eq <= 0 {
			continue
		}
		key, err := url.QueryUnescape(p[:eq])
		if err != nil {
			key = p[:eq]
		}
		key = strings.ToLower(key)
		for _, hint := range secretParamHints {
			if strings.Contains(key, hint) {
				parts[i] = p[:eq+1] + "[redacted]"
				break
			}
		}
	}
	return uri[:q+1] + strings.Join(parts, "&")
}

func toSortedTopIPs(m map[string]int, n int, enrichEnabled bool, e *Engine) []wafTopIPValue {
	out := make([]wafTopIPValue, 0, len(m))
	for k, v := range m {
		ip := strings.TrimSpace(k)
		if ip == "" {
			continue
		}
		out = append(out, wafTopIPValue{Key: ip, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Key < out[j].Key
		}
		return out[i].Count > out[j].Count
	})
	if n > 0 && len(out) > n {
		out = out[:n]
	}
	// Enrich only the top-N survivors. PTR reverse-DNS is up to ~1s per IP, so
	// enriching before truncation paid that cost for every unique IP in the
	// window and then discarded most of the rows. top_ips genuinely displays the
	// PTR, so we keep the full Lookup here — but only for the handful we return.
	if enrichEnabled && e != nil && e.enr != nil {
		for i := range out {
			if net.ParseIP(out[i].Key) == nil {
				continue
			}
			geo := e.enr.Lookup(out[i].Key)
			if geo.PTR != "" {
				out[i].PTR = geo.PTR
			}
			if geo.Country != "" {
				out[i].Country = geo.Country
			}
			if geo.ASN != 0 {
				out[i].ASN = geo.ASN
			}
			if geo.ASNName != "" {
				out[i].ASNName = geo.ASNName
			}
		}
	}
	return out
}

func toSortedTop(m map[string]int, n int) []wafTopValue {
	out := make([]wafTopValue, 0, len(m))
	for k, v := range m {
		if strings.TrimSpace(k) == "" {
			continue
		}
		out = append(out, wafTopValue{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Key < out[j].Key
		}
		return out[i].Count > out[j].Count
	})
	if n <= 0 || len(out) <= n {
		return out
	}
	return out[:n]
}
