package mcpserver

// tools.go registers the read-only MCP tool set. Every tool maps to a hard-coded,
// allow-listed /api/v1 GET endpoint (the same one the CLI/web UI use) and passes
// user args through as typed query params — the path is never caller-controlled,
// so the surface stays read-only and bounded. Keep this list and MCP.md in sync.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"cfm/internal/firewall/netfilterdiag"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// overviewSectionBudget bounds how long any single security_overview section may
// take. The sections run concurrently (see registerSecurityOverview), so the
// tool's latency is ~the slowest section rather than the sum of all five; this
// caps a stuck/slow read so it degrades to an error object instead of blowing the
// MCP client's ~60s per-call timeout. A var so tests can shrink it.
var overviewSectionBudget = 25 * time.Second

var readOnly = &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: ptrTrue()}

func ptrTrue() *bool { b := true; return &b }

type emptyInput struct{}

// registerTools wires the full read-only tool set onto srv. Single choke point.
func registerTools(srv *mcp.Server, d Deps) {
	registerWhatsWrong(srv, d)
	registerSecurityOverview(srv, d)
	registerWAFActivity(srv, d)
	registerWAFRules(srv, d)
	registerWAFRuleDetail(srv, d)
	registerChallengeVhosts(srv, d)
	registerChallengeEvents(srv, d)
	registerChallengeGroups(srv, d)
	registerAsnReputation(srv, d)
	registerChallengeFlow(srv, d)
	registerSuspiciousHosts(srv, d)
	registerTopTalkers(srv, d)
	registerHotIPs(srv, d)
	registerHostDrilldown(srv, d)
	registerIPDrilldown(srv, d)
	registerDetectionHistory(srv, d)
	registerAlerts(srv, d)
	registerBotsTop(srv, d)
	registerTrafficMix(srv, d)
	registerFirewallBlocks(srv, d)
	registerFirewallCounters(srv, d)
	registerFirewallSelfTest(srv, d)
	registerBlocklistFeeds(srv, d)
	registerNetfilterPath(srv, d)
	registerIPLocate(srv, d)
	registerDetectorsStatus(srv, d)
	registerDetectorsConfig(srv, d)
	registerDetectorCoverage(srv, d)
	registerDetectorSources(srv, d)
	registerConfigDrift(srv, d)
	registerEdgeHealth(srv, d)
	registerEdgeStats(srv, d)
	registerSystemHealth(srv, d)
	registerProcessList(srv, d)
	registerProcessHealth(srv, d)
	registerListeningPorts(srv, d)
	registerDmesgTail(srv, d)
	registerServiceStatus(srv, d)
	registerEdgeAccessTail(srv, d)
	registerAuthCorpus(srv, d)
	registerIPForensics(srv, d)
	registerAccountForensics(srv, d)
	registerWPChecksums(srv, d)
	registerPersistenceAudit(srv, d)
	registerWPSweep(srv, d)
	registerHostAccessHistory(srv, d)
	registerEdgeErrorTail(srv, d)
	registerWAFFPHunt(srv, d)
	registerAbuseShadow(srv, d)
	registerChallengeAsks(srv, d)
	registerVisitorPatterns(srv, d)
	registerLSMDetections(srv, d)
	registerLSMStatus(srv, d)
	registerBackupStatus(srv, d)
	registerLVECPU(srv, d)
	registerMySQLPressure(srv, d)
	registerDBWebPressure(srv, d)
	registerCPUThrottle(srv, d)
	registerClamStatus(srv, d)
	registerNotifierStatus(srv, d)
	registerHTTP3Status(srv, d)
	registerSiteCacheStatus(srv, d)
	registerSiteCacheStats(srv, d)
	registerSiteCacheHistory(srv, d)
	registerSiteCacheCandidates(srv, d)
	registerMailRuntime(srv, d)
	registerMySQLLogTail(srv, d)
	registerMySQLSlowQueries(srv, d)
	registerCFMLogTail(srv, d)
	registerJournalTail(srv, d)
	registerMailQueueSummary(srv, d)
	registerMailLogTail(srv, d)
	registerMailTraffic(srv, d)
	registerMailDNSCheck(srv, d)
}

// ── query-param helpers ────────────────────────────────────────────────────────

func setInt(q url.Values, key string, v int) {
	if v > 0 {
		q.Set(key, strconv.Itoa(v))
	}
}

func setStr(q url.Values, key, v string) {
	if v != "" {
		q.Set(key, v)
	}
}

// ── overview ────────────────────────────────────────────────────────────────────

func registerSecurityOverview(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "security_overview",
		Description: "Headline security picture for this CFM node in one call: system health, recent WAF activity (last hour), active challenged vhosts, current firewall-block count, and top suspicious hosts. Deliberately compact — counts + top-N, not full lists; call firewall_blocks / waf_activity for the raw rows. Start here for \"what's going on right now?\", then drill in.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		secs := []struct {
			key, path string
			q         url.Values
		}{
			{"health", "/api/v1/health/snapshot", nil},
			{"waf_last_hour", "/api/v1/waf/engine/summary", url.Values{"hours": {"1"}, "top": {"10"}, "enrich": {"1"}}},
			{"challenge_vhosts", "/api/v1/challenge/vhosts", url.Values{"status": {"active"}, "mode": {"all"}, "limit": {"100"}}},
			{"firewall_blocks", "/api/v1/firewall/list", nil},
			{"suspicious_hosts", "/api/v1/webdet/suspicious", url.Values{"limit": {"20"}}},
		}
		// Run the sections concurrently and cap each with overviewSectionBudget, so
		// the composed call's latency is ~the slowest section (not the sum) and a
		// single slow endpoint degrades to a per-section error instead of blowing
		// the MCP client's ~60s timeout for the whole tool.
		out := make(map[string]any, len(secs))
		var mu sync.Mutex
		var wg sync.WaitGroup
		for _, s := range secs {
			wg.Add(1)
			go func(key, path string, q url.Values) {
				defer wg.Done()
				res := compactOverviewSection(key, sectionBudgeted(ctx, d, path, q))
				mu.Lock()
				out[key] = res
				mu.Unlock()
			}(s.key, s.path, s.q)
		}
		wg.Wait()
		b, err := marshal(out)
		if err != nil {
			return nil, nil, err
		}
		return textResult(b), nil, nil
	})
}

// overviewRowSample bounds how many rows any embedded list keeps in the
// composed security_overview (counts stay authoritative; the full list lives in
// the dedicated tool).
const overviewRowSample = 10

// compactOverviewSection trims a section body to headline size. The underlying
// endpoints embed full lists — firewall/list returns every active block (1000s),
// waf/engine/summary carries the raw per-hit rows — which turn the "headline"
// tool into hundreds of KB and blow the MCP response budget. We keep the
// summary (counts, top-N, histogram) and drop/sample the big arrays, pointing
// the caller to firewall_blocks / waf_activity for the raw rows. A non-object
// body (error stub, array) is passed through untouched.
func compactOverviewSection(key string, body json.RawMessage) any {
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return body
	}
	switch key {
	case "firewall_blocks":
		if rows, ok := m["rows"].([]any); ok {
			m["rows_total"] = len(rows)
			if len(rows) > overviewRowSample {
				m["rows"] = rows[:overviewRowSample]
				m["rows_truncated"] = true
				m["note"] = "sample only; call firewall_blocks for the full list"
			}
		}
	case "waf_last_hour":
		// top_rules/top_ips/top_countries/histogram are the summary; the raw
		// per-hit rows are what bloat it — drop them.
		if _, ok := m["rows"]; ok {
			delete(m, "rows")
			m["note"] = "summary only; call waf_activity for the raw hit rows"
		}
	}
	return m
}

// sectionBudgeted runs one composed-tool section under overviewSectionBudget,
// returning its body or an {"error":...} object if it overruns — so one slow read
// can't hold the whole composed call past the client timeout. The dispatch runs
// on a child context (best-effort cancellation for ctx-aware handlers); the
// buffered channel lets a late-returning dispatch finish without leaking a blocked
// goroutine.
func sectionBudgeted(ctx context.Context, d Deps, path string, q url.Values) json.RawMessage {
	cctx, cancel := context.WithTimeout(ctx, overviewSectionBudget)
	defer cancel()
	ch := make(chan json.RawMessage, 1)
	go func() { ch <- section(cctx, d, path, q) }()
	select {
	case res := <-ch:
		return res
	case <-cctx.Done():
		e, _ := json.Marshal(map[string]string{"error": "section timed out"})
		return e
	}
}

// section runs one read endpoint for a composed tool, returning its body as raw
// JSON or a small {"error":...} object so one failing section never sinks the call.
func section(ctx context.Context, d Deps, path string, q url.Values) json.RawMessage {
	status, body, err := d.Dispatch(ctx, path, q)
	if err != nil {
		e, _ := json.Marshal(map[string]string{"error": err.Error()})
		return e
	}
	if status < 200 || status >= 300 {
		msg := "HTTP " + strconv.Itoa(status)
		// Carry the endpoint's own short JSON error (e.g. the MySQL governor's
		// 503 "mysql governor not running") instead of a bare status. Only
		// `error`: detail fields such as the governor's `reason` (credential
		// file paths, driver text) stay on the admin HTTP API and in the log.
		var eb struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &eb) == nil && eb.Error != "" {
			msg += ": " + eb.Error
		}
		e, _ := json.Marshal(map[string]any{"error": msg})
		return e
	}
	if !json.Valid(body) {
		e, _ := json.Marshal(map[string]string{"error": "non-JSON response"})
		return e
	}
	return body
}

// ── WAF ───────────────────────────────────────────────────────────────────────

type wafActivityInput struct {
	Hours   int    `json:"hours,omitempty" jsonschema:"look-back window in hours; default 24"`
	Limit   int    `json:"limit,omitempty" jsonschema:"max recent hit rows to return; default server-side"`
	Top     int    `json:"top,omitempty" jsonschema:"how many top rules/IPs to rank; default server-side"`
	Country string `json:"country,omitempty" jsonschema:"ISO-2 country code filter; comma-separated for several, e.g. GR or GR,CY"`
	Rule    string `json:"rule,omitempty" jsonschema:"case-insensitive WAF reason/family substring or exact positive numeric rule ID, e.g. WAF_SQLI or 320"`
	IP      string `json:"ip,omitempty" jsonschema:"exact source IPv4 or IPv6 address"`
	Host    string `json:"host,omitempty" jsonschema:"exact virtual host"`
	Path    string `json:"path,omitempty" jsonschema:"case-insensitive URL/path substring"`
	UA      string `json:"ua,omitempty" jsonschema:"case-insensitive user-agent substring"`
}

func registerWAFActivity(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "waf_activity",
		Description: "WAF engine summary and false-positive evidence: recent in-path hits with timestamp, event type, IP, country/ISO/ASN, host, URL, method, action, WAF reason/rule ID and available UA/referer/content type; plus filtered totals, top rules/IPs and an hourly histogram. Filters combine, so country=GR with path/ua/rule narrows the same result set. Correlate a row with edge_access_tail using its ip/host/path (recent ring), or ip_forensics using its ip (older logs). Older observation rows may lack optional forensic fields; request bodies are never included, and secret-looking referer parameters are redacted.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in wafActivityInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{"enrich": {"1"}}
		setInt(q, "hours", in.Hours)
		setInt(q, "limit", in.Limit)
		setInt(q, "top", in.Top)
		setStr(q, "country", in.Country)
		setStr(q, "rule", in.Rule)
		setStr(q, "ip", in.IP)
		setStr(q, "host", in.Host)
		setStr(q, "path", in.Path)
		setStr(q, "ua", in.UA)
		return dispatchJSON(ctx, d, "/api/v1/waf/engine/summary", q)
	})
}

func registerWAFRules(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "waf_rules",
		Description: "The WAF rules currently loaded in the edge (id, name, what it looks for, reason family, tier: logonly/challenge/challenge_v2/challenge_click/block). Use to see what the WAF can detect and at what enforcement tier.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/waf/rules", nil)
	})
}

// ── Challenge engine ────────────────────────────────────────────────────────────

type challengeVhostsInput struct {
	Status string `json:"status,omitempty" jsonschema:"filter by challenge status, e.g. active; omit for all"`
	Mode   string `json:"mode,omitempty" jsonschema:"filter by how the challenge was set: manual, auto, or all; default all"`
	Limit  int    `json:"limit,omitempty" jsonschema:"max vhosts to return; default server-side"`
}

func registerChallengeVhosts(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "challenge_vhosts",
		Description: "Virtual hosts under an interactive challenge (proof-of-work / JS), showing whether each was set manually or automatically by the detector, plus its current state. A row with lockdown=true (lockdown_until) is a manual challenge in LOCKDOWN: no client exemption at all, so crawlers on the bypass list, verified good bots and exclude-file matches are challenged too, until lockdown_until. A row carries `arm` when the arm ledger holds an open automatic arm for its host (a manual arm on top of one included): what armed it (trigger score_on | uniqip_on | uniqip_max), the score and uniq_ip at the arm, and its counts so far (challenged, solved, rejects, asks, clicks; with rehydrated > 0 only since the restart); the row's own score / uniq_ip / rps are the reading at its last change (an arm carried over a restart keeps the one it armed on). Answers \"which sites are being challenged and why?\".",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in challengeVhostsInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setStr(q, "status", in.Status)
		setStr(q, "mode", in.Mode)
		setInt(q, "limit", in.Limit)
		return dispatchJSON(ctx, d, "/api/v1/challenge/vhosts", q)
	})
}

type challengeEventsInput struct {
	Limit int    `json:"limit,omitempty" jsonschema:"max events to return; default server-side"`
	Host  string `json:"host,omitempty" jsonschema:"restrict to one vhost; omit for all vhosts"`
}

func registerChallengeEvents(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "challenge_events",
		Description: "Recent challenge-engine events (arm / pass / fail) across vhosts, newest first. Answers \"are visitors solving the challenge, and when did challenges get armed?\".",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in challengeEventsInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "limit", in.Limit)
		setStr(q, "host", in.Host)
		return dispatchJSON(ctx, d, "/api/v1/challenge/events", q)
	})
}

type asnReputationInput struct {
	MinFarm    int  `json:"min_farm,omitempty" jsonschema:"only ASNs with at least this many farm clients in the window; default 1"`
	IncludeAll bool `json:"include_all,omitempty" jsonschema:"also the ASNs with no farm (people or early only; min_farm 0): what an ASN list would cost"`
	Limit      int  `json:"limit,omitempty" jsonschema:"max ASNs (most farm first); default 100, cap 5000"`
}

func registerAsnReputation(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "asn_reputation",
		Description: "This node's per-ASN challenge outcomes (asn_rep.go, since 2026-12-15; scored by nothing, its clean rule read by the segment arm): per ASN and UTC day over the last 7 days, the clients (ipkey.Client, once a day) that solved a challenge with real input (people: an upper bound, a farm can fake input; people_strong: of them, those whose input was more than a token event, i.e. movement or repeated touches / keys, counted since the node's upgrade, 2026-12-22 or later: absent or 0 on older days means not measured) and the clients rejected as bots (farm: the ChallengeV2 humanity gate, or a web verify with no token or PoW, the page's script never ran, not relayed by a proxy; a client rejected and later solved counts on both sides). A web verify with a bad token or PoW, which a person gets too (an address change, a stale tab), is early: reported (an early-only ASN with include_all), outside farm_share and suspect. Each row: asn, name, people, people_strong, farm, early, farm_share, suspect (>= 20 farm and >= 90 % farm: the node's own list, read by the seg= shadow on vhost-arm solves) and the days. An ASN is a population: nothing arms on it (the segment arm CHALLENGE_VHOST_SEGMENT, on by default, only lifts an automatic vhost challenge, for an ASN with 5+ people_strong and less farm). node=\"all\" gives the fleet's counts for cfm-web's ASN Reputation page to merge (an ASN suspect on several nodes is stronger evidence than on one). Answers \"which networks does this node's challenge meet as farm, and would an ASN list cost people?\"",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in asnReputationInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "min_farm", in.MinFarm)
		if in.IncludeAll {
			q.Set("min_farm", "0")
		}
		limit := in.Limit
		if limit <= 0 {
			limit = 100
		}
		setInt(q, "limit", limit)
		return dispatchJSON(ctx, d, "/api/v1/webdet/asn_rep", q)
	})
}

type challengeFlowInput struct {
	Hours  int  `json:"hours,omitempty" jsonschema:"how many hours back, the current one included; default 24, max 26"`
	Top    int  `json:"top,omitempty" jsonschema:"rows kept per mechanism and dimension when added up; default 10, max 500"`
	Hourly bool `json:"hourly,omitempty" jsonschema:"hour by hour instead of added up (large)"`
}

func registerChallengeFlow(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "challenge_flow",
		Description: "What each challenge mechanism did on this node, on which vhosts and from which countries and networks (challenge_flow.go; for reading only, nothing decides from it). mechanisms lists each one with its state now: on, log (only its shadow runs) or off, and the [webdetector] key that switches it. rows are mechanism (m) x dimension (d: total, host, cc, asn) x value (v): m is \"all\" (every challenge, once), vhost, group (the group challenge G3), crowd (one exact browser on one site, CHALLENGE_CROWD_ARM), os_lie, segment, ask (the Continue button), form, rule, waf, ip, fp, geo, list, unsolicited; \"family:id\" (group:0a0504d1d1, waf:401) is one member of its family, with total and host rows only. Counts are CLIENTS, once per hour, vhost, mechanism and outcome: met (got the challenge), rejected (failed the gate as a bot), strong (solved with real input: people, an upper bound), weak (solved with none or a token input: unknown), asked / clicked (the button), spared (left out by its own rule), would (what an off mechanism would have caught). Added up over hours they are client-hours, and rows of different mechanisms overlap, so never add them. An absent count is 0, except met for a mechanism with no_met and would for one with no_would: not counted, so unknown; an hour absent from hours was NOT counted (unknown, never zero); partial = the daemon started in it. Answers \"what is each challenge catching, where, and is it hitting people?\"",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in challengeFlowInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		if in.Hours <= 0 {
			in.Hours = 24
		}
		if in.Top <= 0 {
			in.Top = 10
		}
		setInt(q, "hours", in.Hours)
		if !in.Hourly {
			q.Set("sum", "1")
			setInt(q, "top", in.Top)
		}
		return dispatchJSON(ctx, d, "/api/v1/webdet/challenge_flow", q)
	})
}

type challengeGroupsInput struct {
	ID    string `json:"id,omitempty" jsonschema:"one group's id (from the list) to drill into, with its member clients; omit to list"`
	Limit int    `json:"limit,omitempty" jsonschema:"max groups to list (most rejects first); default 50, cap 200"`
}

func registerChallengeGroups(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "challenge_groups",
		Description: "The challenge's live reject GROUPS (G0, display only — nothing reads them to decide): ChallengeV2 rejects filed under one key, tls_fp | tells (no_input left out) | mobile/desktop | scr | fnt | cvh | tz region, which keeps each bot-farm image in one group while the fields a farm rotates (tz city, dm, UA major, lang, voices, h2fp, ja4, cc, ASN) are shown as sets. A key is a group once it has 20+ rejects from 5+ networks (/24, IPv6 /48) and lives 24 h after its last reject. Per group: the signature, rejects, clients (an IPv6 /64 is one; with clients_capped / nets_capped the count is a floor), networks, tz_mismatch_pct, UTC hours, the top host and path family with their share, the top-5 sets, and the solvers sharing the key in three parts: solvers_people_like (real input — the input rescue's bar or touch — or a path none of the group's rejects used; an ESTIMATE from client-reported readings), solvers_farm_through (no real input, on one of the group's paths: the farm that got through) and solvers_undetermined (no real input, and the path cannot place it: no path, the group's path set full (path_set_capped), or a group with more than 16 path families), solvers_capped saying the three parts are floors, each with its grains, v2_rescued and countries (a column only, never a criterion). A group is a population (cvh is a software renderer's hash, the tls_fp stock Chrome's), never one client. Omit id to list; pass id for one group with its member clients. node=\"all\" gives the fleet: the same farm has the same id on every node. Answers \"are these thousands of rejects a few groups, which, where, and did any of them get through?\" Each group also carries `stack` (its rejects only: relay share from tls_rtt, SYN family mismatch share from tcpfp against the UA OS, both at once, rejects with no TCP figure; pct of n rejects that carried the reading) and a `tcpfp` set (the SYN layouts).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in challengeGroupsInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		if in.ID != "" {
			setStr(q, "id", in.ID)
			return dispatchJSON(ctx, d, "/api/v1/challenge/group", q)
		}
		limit := in.Limit
		if limit <= 0 {
			limit = 50 // node="all" multiplies it by the fleet
		}
		setInt(q, "limit", limit)
		return dispatchJSON(ctx, d, "/api/v1/challenge/groups", q)
	})
}

// ── Traffic & attacks (web detector) ────────────────────────────────────────────

type limitInput struct {
	Limit int `json:"limit,omitempty" jsonschema:"max rows to return; default server-side"`
}

func registerSuspiciousHosts(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "suspicious_hosts",
		Description: "Long-window suspicious vhosts ranked by behavioural score — the scanners / attackers / abusive clients the log-driven detector is flagging. Answers \"who is attacking, and how badly?\".",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in limitInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "limit", in.Limit)
		return dispatchJSON(ctx, d, "/api/v1/webdet/suspicious", q)
	})
}

type topTalkersInput struct {
	Limit  int    `json:"limit,omitempty" jsonschema:"max hosts to return; default server-side"`
	Window string `json:"window,omitempty" jsonschema:"short (recent, default) or long (long-window) traffic window"`
}

func registerTopTalkers(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "top_talkers",
		Description: "Vhosts by request volume / rate — the busiest sites, i.e. where load and any request-rate spikes are. Use window=short for the recent window (spikes/RPS) or window=long for sustained volume.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in topTalkersInput) (*mcp.CallToolResult, any, error) {
		path := "/api/v1/webdet/top-short"
		if strings.EqualFold(strings.TrimSpace(in.Window), "long") {
			path = "/api/v1/webdet/long-top"
		}
		q := url.Values{}
		setInt(q, "limit", in.Limit)
		return dispatchJSON(ctx, d, path, q)
	})
}

func registerHotIPs(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "hot_ips",
		Description: "The hottest source IPs by recent request rate across all vhosts — the individual clients driving traffic right now.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in limitInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "limit", in.Limit)
		return dispatchJSON(ctx, d, "/api/v1/webdet/ip-short", q)
	})
}

type hostDrilldownInput struct {
	Host string `json:"host" jsonschema:"the vhost to drill into (from top_talkers / suspicious_hosts / challenge_vhosts)"`
	Top  int    `json:"top,omitempty" jsonschema:"how many top paths/IPs to include; default server-side"`
}

func registerHostDrilldown(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "host_drilldown",
		Description: "Per-vhost drilldown: the top request paths and top source IPs hitting one host, in both the short and long windows. The \"why is this host busy/suspicious?\" view.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in hostDrilldownInput) (*mcp.CallToolResult, any, error) {
		// The SDK's schema enforces `host` is PRESENT (no omitempty); this guard
		// additionally rejects present-but-empty ("host":"").
		if strings.TrimSpace(in.Host) == "" {
			return nil, nil, errRequired("host")
		}
		q := url.Values{"host": {in.Host}}
		setInt(q, "top", in.Top)
		return dispatchJSON(ctx, d, "/api/v1/webdet/drilldown", q)
	})
}

type ipDrilldownInput struct {
	IP string `json:"ip" jsonschema:"the source IP to drill into (from hot_ips / suspicious host drilldown / firewall_blocks)"`
}

type edgeAccessTailInput struct {
	IP     string `json:"ip,omitempty" jsonschema:"filter to one source IP (e.g. the IP from a WAF hit / firewall_blocks)"`
	Host   string `json:"host,omitempty" jsonschema:"filter to one vhost"`
	Method string `json:"method,omitempty" jsonschema:"filter by HTTP method (get/post/…)"`
	Status string `json:"status,omitempty" jsonschema:"filter by status: an exact code ('403') or a class digit ('4' = 4xx, '5' = 5xx)"`
	Path   string `json:"path,omitempty" jsonschema:"case-insensitive substring of the request URI (e.g. 'admin-ajax.php')"`
	Since  string `json:"since,omitempty" jsonschema:"only entries newer than now minus this duration (e.g. '10m', '2h')"`
	Limit  int    `json:"limit,omitempty" jsonschema:"max rows (default 50, max 500)"`
}

type authCorpusInput struct {
	Tag     string `json:"tag,omitempty" jsonschema:"one login tag, e.g. WP_LOGIN, JOOMLA_ADMIN, DRUPAL_LOGIN, MAGENTO_ADMIN, OPENCART_ADMIN, LOGIN_POST, PHPMYADMIN; omit for all"`
	Outcome string `json:"outcome,omitempty" jsonschema:"ok, fail, mfa (a 2FA password step), na or ? (the daemon's verdict; every CMS but WordPress is ?); omit for all"`
	Limit   int    `json:"limit,omitempty" jsonschema:"max shapes (default 100, max 1000), most frequent first"`
}

type ipForensicsInput struct {
	IP             string `json:"ip" jsonschema:"the source IP to look up (e.g. from a WAF hit / firewall_blocks / suspicious_hosts)"`
	Lines          int    `json:"lines,omitempty" jsonschema:"how many trailing access-log lines to scan (tail window); default 300000, max 2000000"`
	Limit          int    `json:"limit,omitempty" jsonschema:"max matching lines to return (default 200, max 1000)"`
	Source         string `json:"source,omitempty" jsonschema:"which edge access log to scan (basename or full path from the available list); omit for the default main access log"`
	IncludeRotated bool   `json:"include_rotated,omitempty" jsonschema:"also scan the rotated siblings of the resolved log (access.log.1, .2.gz, -YYYYMMDD.gz) newest-first, to reach evidence from before the last logrotate; default false (live file only)"`
	MaxFiles       int    `json:"max_files,omitempty" jsonschema:"when include_rotated is set, cap how many rotated siblings to scan (default 10, max 60)"`
}

func registerIPForensics(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "ip_forensics",
		Description: "On-demand: the raw edge access-log lines for one source IP — what it actually requested, for correlating an OLDER WAF hit (reaches back further than edge_access_tail's live ring; complements ip_drilldown's aggregate vhosts/rate/score). Runs the equivalent of `tail -n N access.log | grep <ip>`: bounded to the last N lines (default 300k) with a timeout and a capped result, so it costs nothing until called and never scans a multi-GB log whole. Returns raw log lines (and `files_scanned`). Set include_rotated=true to ALSO scan the resolved log's rotated siblings (access.log.1, .2.gz, -YYYYMMDD.gz) newest-first — evidence from before the last logrotate — still bounded (max_files siblings, default 10; a shared line budget; one timeout; gz streamed). For the aggregate 'how much / which vhosts' use ip_drilldown; for right-now traffic use edge_access_tail.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ipForensicsInput) (*mcp.CallToolResult, any, error) {
		if strings.TrimSpace(in.IP) == "" {
			return nil, nil, errRequired("ip")
		}
		q := url.Values{}
		setStr(q, "ip", in.IP)
		setInt(q, "lines", in.Lines)
		setInt(q, "limit", in.Limit)
		setStr(q, "source", in.Source)
		if in.IncludeRotated {
			q.Set("include_rotated", "1")
		}
		setInt(q, "max_files", in.MaxFiles)
		return dispatchJSON(ctx, d, "/api/v1/system/ip-forensics", q)
	})
}

type hostAccessHistoryInput struct {
	Host           string `json:"host" jsonschema:"the vhost to profile, exactly as logged in host=$host (e.g. example.gr); use merge_www to fold in the www./bare twin"`
	Hours          int    `json:"hours,omitempty" jsonschema:"trailing window ending now; default 168 (7 days), max 2160 (90 days)"`
	MergeWWW       bool   `json:"merge_www,omitempty" jsonschema:"also count the www./bare twin of host (e.g. example.gr together with www.example.gr); scoped tokens must have BOTH hosts in scope; detector history is then merged across twins with a per-host breakdown"`
	IncludeRotated *bool  `json:"include_rotated,omitempty" jsonschema:"scan rotated siblings too (access.log.1, .N.gz, -YYYYMMDD.gz) — DEFAULT TRUE here (archival reach is this tool's purpose); pass false for live log only"`
	Combine        *bool  `json:"combine,omitempty" jsonschema:"also join detector-side history for the same host/window (challenge issued/solved, block triggers, WAF observed + per-rule breakdown) — DEFAULT TRUE; pass false to skip the SQLite work"`
	MaxFiles       int    `json:"max_files,omitempty" jsonschema:"cap how many rotated siblings are scanned (default 40, max 60)"`
	Lines          int    `json:"lines,omitempty" jsonschema:"live-file tail window in lines (default 1000000)"`
	MaxLines       int    `json:"max_lines,omitempty" jsonschema:"shared line budget across ALL scanned files (default 8000000, max 60000000); when hit, truncated=true and coverage_* show what was actually reached"`
	Top            int    `json:"top,omitempty" jsonschema:"entries per top-list (default 20, max 50)"`
}

func registerHostAccessHistory(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "host_access_history",
		Description: "On-demand ARCHIVAL traffic profile of ONE VHOST: total requests, per-hour series with peaks-vs-median, status mix, top client IPs, top user-agents with a browser-envelope vs automation/bot-like UA split (heuristic UA normalization, not bot verification), top paths and method mix — reconstructed from the edge's FULL ACCESS log (log_format cfm, every vhost; the focused access.cfm.log is never used) plus its rotated siblings, so it reaches far beyond host_drilldown/edge_access_tail's short live retention. MALFORMED/ABORTED TRAFFIC IS NOT MISSED: statuses 400/408/414/431/494/499 are excluded by the edge from access.log and land in access.bad_request.log — that file is scanned as a SEPARATE provenance section (bad_requests.* incl. its own totals/status/top lists) and total_requests_with_bad gives the combined headline over ATTRIBUTABLE malformed requests; the sidecar always pairs with whichever engine the main log resolved to (same directory), and bad_requests=nil means that engine has no such live FILE (an existing but empty sidecar is a valid zero-current-entries source — its rotated archives are still scanned). Bounded like ip_forensics: a shared line budget across ALL files of both sections, one timeout, key-capped accumulators; gz streamed, never buffered whole; corrupt/unreadable siblings are listed in files_failed instead of failing the call; EVERY reach bound surfaces as truncated=true (line budget incl. mid-file exhaustion, max_files cap hiding siblings, and live_tail_truncated=true when the LIVE file alone was longer than its tail window — a silent mid-window hole is exactly what this prevents); log_changed_during_scan=true flags copytruncate/rotation/replacement observed mid-read or a rotation-set change after the live read (sibling scanning is then SKIPPED — treat as suspect and re-run). At most TWO archive scans run concurrently per node — beyond that you get an HTTP 429 + Retry-After, so retry shortly rather than hammering. Rotated reach is ON by default (include_rotated=false to limit to the live logs). HONEST COVERAGE: nodes keep limited rotation (days, not months), so always report window_from/window_to vs coverage_oldest_unix — data older than the oldest kept rotation simply is not in the logs anymore. bytes_total is present only on logs written after the bytes= format addition (2026-08). When combine=1 the reply also joins the detector history store over EXACTLY the same absolute [from,to) seconds as the access scan: challenge issued/solved, WAF observed hits with per-rule breakdown (detector_waf_by_rule counts OBSERVATION events only, so its total reconciles with detector_summary.waf_observed — a hit that also emitted a trigger is not double-counted), block triggers and suspicious events — access volume AND security events in one call; detector_coverage reports the store's real retention/oldest retained event so partial history never looks complete (coverage_proven=false means completeness cannot be proven from retained rows; detector_partial=true when a twin query failed; detector_unavailable=true when history could not be read at all); with merge_www the twins get a COMBINED view plus detector_by_host provenance. Companion tools: host_drilldown (live scored state, short window), ip_forensics (raw lines for ONE IP over the same archives).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in hostAccessHistoryInput) (*mcp.CallToolResult, any, error) {
		if strings.TrimSpace(in.Host) == "" {
			return nil, nil, errRequired("host")
		}
		q := url.Values{}
		setStr(q, "host", in.Host)
		setInt(q, "hours", in.Hours)
		if in.MergeWWW {
			q.Set("merge_www", "1")
		}
		if in.IncludeRotated != nil && !*in.IncludeRotated {
			q.Set("include_rotated", "0")
		}
		if in.Combine != nil && !*in.Combine {
			q.Set("combine", "0")
		}
		setInt(q, "max_files", in.MaxFiles)
		setInt(q, "lines", in.Lines)
		setInt(q, "max_lines", in.MaxLines)
		setInt(q, "top", in.Top)
		return dispatchJSON(ctx, d, "/api/v1/webdet/host-access-history", q)
	})
}

type edgeErrorTailInput struct {
	Grep   string `json:"grep,omitempty" jsonschema:"case-insensitive substring filter (e.g. 'logonly=would_enforce', 'cfm_decision', '[error]', a vhost); omit for the raw tail"`
	Lines  int    `json:"lines,omitempty" jsonschema:"how many trailing error-log lines to scan (tail window); default 5000, max 200000"`
	Limit  int    `json:"limit,omitempty" jsonschema:"max matching lines to return, NEWEST first-kept (default 200, max 1000)"`
	Source string `json:"source,omitempty" jsonschema:"which edge error log to scan (basename or full path from the available list); omit for the default"`
}

func registerEdgeErrorTail(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "edge_error_tail",
		Description: "Tail the edge (cfm-edge) ERROR log — where the in-path Lua writes ngx.log(): the panel LOGONLY decision verdicts ('[cfm_panel_decision] logonly=would_enforce …' — what the bridge WOULD challenge/block on panel human-entry), module-load failures, and Lua runtime errors. This is the companion to edge_access_tail (which is the ACCESS ring and cannot show error-log lines). Bounded on-demand tail (last N lines, default 5000) with an optional case-insensitive grep, returning the newest matches; costs nothing until called. For a specific IP's raw requests use ip_forensics; for right-now access traffic use edge_access_tail.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in edgeErrorTailInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setStr(q, "grep", in.Grep)
		setInt(q, "lines", in.Lines)
		setInt(q, "limit", in.Limit)
		setStr(q, "source", in.Source)
		return dispatchJSON(ctx, d, "/api/v1/system/edge-error-log", q)
	})
}

type wafFPHuntInput struct {
	Lines  int    `json:"lines,omitempty" jsonschema:"how many trailing edge error-log lines to scan (tail window); default 5000, max 200000"`
	Source string `json:"source,omitempty" jsonschema:"which edge error log to scan (basename or full path from the available list); omit for the default"`
}

func registerWAFFPHunt(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "waf_fp_hunt",
		Description: "Aggregate the panel LOGONLY burn-in signal from the edge ERROR log to answer 'is it safe to turn panel enforcement on?'. Scans the edge error log for the panel WAF would-be actions ('[cfm_panel_waf] logonly=would_block/would_challenge/…', Phase 2e) and the panel bridge-decision would-enforce verdicts ('[cfm_panel_decision] logonly=would_enforce …', Phase 2d) and returns aggregates that SEPARATE expected internet-scanner noise (Censys/Shodan/… by UA) from the customer-facing residue. The two numbers that gate enforcement: panel_waf.nonscanner_would_block (non-scanner clients a panel WAF BLOCK rule would have blocked) and panel_decision.ip_block_count (requests the bridge would ip-block on a panel port); both near-zero after excluding scanners ⇒ header/URI/args rules are safe to enforce. Also returns per-rule breakdowns, candidate false positives (worst first, with sample requests) and top user-agents. Bounded on-demand tail (last N lines, default 5000); costs nothing until called. NOTE the panel WAF reads no request body, so body-rule coverage is not represented here. Companion to edge_error_tail (raw lines) — this is the aggregated view.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in wafFPHuntInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "lines", in.Lines)
		setStr(q, "source", in.Source)
		return dispatchJSON(ctx, d, "/api/v1/system/waf-fp-hunt", q)
	})
}

type challengeAsksInput struct {
	Lines int `json:"lines,omitempty" jsonschema:"how many trailing challenges-log JSON lines to scan (tail window); default 50000, max 200000"`
}

func registerChallengeAsks(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "challenge_asks",
		Description: "The ChallengeV2 confirm step's asks (the Continue button), summed from the tail of the challenges log as JSON Lines (/var/log/cfm/cfm.challenges.json.log; C4, docs/challenge.md §7). Answers 'who did the would_ask rule ask, why, and did they click?' without reading raw lines. Returns: first_ts/last_ts of the window; by_confirm (each ask by the step that asked: would_ask = the would_ask rule, fallback = the Rung-1 reject fallback, attack = the under-attack step); for the would_ask rule's asks: by_rule (ask_by: ordinary = the members on a suspect vhost, noctx = members from two families with no ask_ctx under the unsolicited or all grain (CHALLENGE_V2_ASK_NOCTX), noctx_wide = the same under any other grain (CHALLENGE_V2_ASK_NOCTX_WIDE), group = a live challenge group's key (G2, CHALLENGE_V2_ASK_GROUP), ua_stack = a Safari UA on a non-Apple TLS stack (CHALLENGE_V2_ASK_UA_STACK); an ask can be several; '(unknown)' = a line from before 2026-12-11), by_member (each would_ask member on the asks it was on), by_input (none / key / ptr1: the input the solve reported), by_ctx (ask_ctx), by_country / by_asn / top_hosts; each bucket with asked (a reload or a second tab writes another confirm line: one ask per browser (ip, host, ref) while it is unclicked and within 6 minutes of its first line, the extra lines counted as reasked), clients, settled (asks whose confirm token can no longer be clicked: whose latest confirm line is older than settled_to), settled_clicked and click_pct (of the settled asks, -1 with none settled); clickers_by_country / clickers_by_asn (the clicks paired with a would_ask ask: the same browser's by ref, else the same ip and host's latest ask without one; clicked_unpaired = clicks whose ask fell before the window, clicked_repeat = a second click line on an ask already clicked); skipped_clk / skipped_clk_hosts (solves the C6 click-rate skip cleared unasked); shadow_members: each would_ask member read on the passes nothing asked (a member whose switch is off, e.g. ua_stack by default; a member on a vhost that is not suspect; a solve the C6 skip spared), with by_input / by_country / by_asn / by_tls_fp / by_host: the read before arming a member. Everything is per address as logged (an IPv6 client's addresses count apart). parsed / undecoded say how many ask and solve lines were read and how many failed to decode (a warning when none decoded). Empty summary (log_file \"\") when the JSON log is off (CHALLENGE_JSON_LOG = 0). Use node=\"all\" for the fleet. Raise lines to widen the window (a busy node writes 100k+ lines a day).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in challengeAsksInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "lines", in.Lines)
		return dispatchJSON(ctx, d, "/api/v1/system/challenge-asks", q)
	})
}

type abuseShadowInput struct {
	Lines int `json:"lines,omitempty" jsonschema:"how many trailing abuse-shadow log lines to scan (tail window); default 5000, max 200000"`
}

func registerAbuseShadow(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "abuse_shadow",
		Description: "Aggregate the abuse-shadow burn-in log (/var/log/cfm/cfm.abuse_shadow.log; three signals there feed a live decision, see the end) to answer 'what would the entity-abuse signals have challenged, and is it safe to enforce?'. Covers the shadow signals: (Signal C) rate_outlier — a per-IP request-rate OUTLIER against the vhost's own median (the concentrated shape — a few IPs doing many× the site's normal per-IP rate, e.g. a scraper melting one shop's backend — that hides UNDER the vhost-aggregate score and is missed by the uniqIP path); (facet_expansion) a vhost hit with far more distinct full URLs than base paths (faceted-URL floods — ?filter=/?sort= permutations); (cost_pressure) a vhost driven into sustained 5xx/slow-backend by a source (the expensive shape); (dc_fraction) a vhost whose traffic is dominated by UNVERIFIED datacenter IPs (verified good bots like Googlebot are excluded first); (origin_403_burst was retired 2026-12-04: an old line of it still counts in total, by_signal and by_verdict, nothing else). This tool tails those log lines and returns: would_challenge vs exempt_goodbot counts, unique hosts/IPs, the top would-challenge (host,ip) outliers by peak ratio (with hits, max reqs, datacenter provider tag), the by-provider (datacenter-ASN), by-country (ISO-2 of the source IP), and by-good-bot (FCrDNS-verified, e.g. Googlebot/Bingbot) splits, the rate_outlier cost tier (would_challenge_cost = would_challenge lines with tier=cost: the IP fetched no static asset in the window and its origin time over the window, as average concurrent origin requests, was >= ABUSE_SHADOW_RATE_COST; top_cost_tier ranks those (host,ip) by peak origin share with cost_hits, max_origin and the node's origin_busy on that line; each line also carries static=, host_static= (the vhost's static share: near 0 behind a CDN, where every visitor reads static=0) and origin=/origin_busy= ('-' = the log reports no upstream, unmeasured); both absent from daemons that predate the tier), PLUS per-vhost breakdowns for the three vhost-level signals: top_facet (hosts by URL/path expansion), top_cost (hosts by 5xx fraction), top_dc (hosts by unverified-datacenter fraction); PLUS a per-IP `challenge_score` breakdown (the fingerprint-anchored solver-abuse score): would_harden vs would_deny counts, distinct IPs and fingerprints, by_fp (each with a `convicted` flag — the fp was a convicted solver-farm fingerprint while scoring), and the top offenders by score. That section is the ONLY fleet-visible view of the would_harden SOFT rung: only the would_deny hard rung is persisted to detection_history / the fingerprint-reputation ledger (throttled to 1 row/hour/IP), so would_harden lives solely in this (rotated) log — raise `lines` to widen the window; PLUS a `humanity` section for the ChallengeV2 Rung-1 would_v2 lines (solves that WOULD have been rejected had a challenge_v2 arm covered them) — none while CHALLENGE_V2_ALL is on (every solve is armed since 2026-11-25), so an empty section there is the expected state: by_src_kind / by_src (what had challenged the client when it solved: waf:<rule id>, ip:<detector rule>, vhost:<manual|vhost_config|suspicious_vhost|uniqpaths_short>, rule:<traffic rule id>, fp, geo; '-' = none — on a web solve only from daemons before 2026-11-18, which arm that case as v2=unsolicited and write it to detection_history type=challenge_v2_reject instead; panel solves always read '-', '(unknown)' = a line from a daemon that predates src=), by_fp, by_tells, by_provider, by_country, by_ptr_domain, by_scope (the surface the solve was verified on: web, or panel:<port> for a panel port's human-entry challenge, where WAF/traffic-rule marks never count; '(unknown)' = a line from a daemon that predates scope=), a ua_bot count (UA self-declares a bot, unverified) and a rescued count (lines with v2_rescued=input: real pointer input, no certain tell and a score of at most 100, not counting linux_sw's / mac_sw's share (so at most 120 for a desktop Linux or Mac solve) nor os_lie's, so an armed gate would let them through after all — lines minus rescued is an upper bound on what an arm would reject, since the geo/vhost good-bot waiver clears verified crawlers too; 0 from daemons that predate it) — the sizing view before arming v2 on any source; PLUS a `form_abuse` section (since 2026-12-09, P9 F0: every 10 minutes one line per known form endpoint (registration, password reset, contact, newsletter) above 10 POSTs a day, saying whether a path-scoped challenge would be armed, and since 2026-12-11 a would_arm=1 line may also arm it (a skipped one may log an action=would_arm_skipped form line saying why, while the challenges log is on, at most hourly per endpoint and reason): the automatic form arm writes a 24 h POST challenge_v2 traffic rule on that endpoint (note auto:form_abuse, caps 20/node and 2/vhost, kill switch CHALLENGE_V2_AUTO_FORM = 0; its arms are detection_history type=challenge_form_arm and the challenges log's form lines: grep \"sub\":\"form\" in the default JSON log, [challenge][form] in the text one; the history rows are always written, the log lines only while the challenges log is on; CHALLENGE_V2_AUTO_FORM = 0 removes the live rules at the next tick, while ABUSE_SHADOW = 0 or FORM_ABUSE_SHADOW = 0 only stops new arms and the live ones run to their expiry); an endpoint learned from the vhost's own POSTs writes no line since 2026-12-10, only its daily row, and older lines still read kind=learned): lines, would_arm, and the top endpoints by peak 24h POSTs with their successes and the rule that read would_arm; the raw lines carry the readings (grep=\"signal=form_abuse\"), and the daily row is detection_history type=form_abuse. Not aggregated: `signal=would_enter_under_attack` (the under-attack automatic-entry shadow, one line per solver_farm finding with out_aud=/would_enter=) and `signal=post_solve` (one line per solved challenge with the client's next 5 minutes on the vhost: pages, distinct, assets, ref_same/ref_none, s4xx, first_s/last_s, plus the solve's dev_nets / v2_confirm_shadow, and cluster=suspect when its device-shape cluster qualified) and `signal=cluster_suspect` (Signal L: one device shape on a vhost solving with no input from >= 20 clients in an hour plus a second signal; state=suspect, then state=closed) and `signal=ref_join` (a solve whose challenge page's resources were fetched, with that page's signature, from another network: another /24 (IPv6 /48) and another ASN, or with an ASN unknown another /16 (/32); input=, away_ip=, lag_ms=; state=full lines when its ledger was full) and `signal=distributed` (once per clock hour, one line per browser-UA population the traffic mix's distributed tell flags over the closed hour: until ua (query-escaped) self_named ips est_ips req req_per_ip evidence nets origin_s hosts; each hour read ends with signal=distributed_hour until req human_req flagged written skipped=-|late: req=0 = an hour the node did not see, no such line = the hour was not read; a restart in an hour's first 5 minutes can repeat it, keep the line with the larger req) and `signal=distributed_vhost` (since 2026-12-22: per vhost and exact browser UA, while 30+ clients send under 3 requests each in 15 minutes with almost no static, POST or XHR: what a challenge on that pair would meet; state=on|run|off, a run line an hour; the window: ips req req_per_ip evidence host_ev, the last the vhost's other browser traffic; since the previous line: hit clients, met = challenged anyway, reached = served by the origin, browse = went on to load 3+ static files over 2+ dynamic requests, the rest answered by the edge another way, hit_req reached_req origin_s; no episode opens in the first 15 minutes a vhost is seen, after a start or a 15-minute silence; a `signal=distributed_vhost_caps` line, at most hourly, says a cap was reached: requests_uncounted > 0 = on the vhosts in top= (five at most) a missing episode is unknown, not quiet; pairs_evicted alone is ordinary on a busy shop, unless it is large over unknown names = rotated Hosts, and then any vhost can miss a slow crowd), `signal=url_crawl` (since 2026-12-26, shadow: per vhost and URL pattern, a query key family like ?filter_*, a section like /brand/* or the whole site /*, while 30+ browser clients ask for a URL each in 15 minutes and at most 1 request in 10 is from a client that loaded a page's file: filter, listing and product crawls on any CMS; state=on|run|off, run lines after 10 minutes and then hourly; the window: ips req uniq people_req host_people (the vhost's clients with a person's evidence); since the previous line: shape = the paths' common form, names = the exact query keys, hit clients, of them people, met = challenged anyway, reached = served by the origin, hit_req reached_req origin_s s404 s429 s5xx; patterns overlap, never add them up; on a vhost already challenged (met high) or whose host_people is 0 or a handful in every line, by day too (its files live on another name) people read as crawlers; `signal=url_crawl_caps`: requests_uncounted or unjudged > 0 = a missing episode on those vhosts is unknown) and `signal=vhost_profile` (every 10 minutes, one line per vhost with 50+ addresses, the 30 busiest, challenged or not: uniq rps score reasons chal trigger dc bot exempt bot_nc score_nc own score_no_own uniq_no_own uad pathd post err farm outl facet cost clients resolvers ask_clk ua_top net_top asn_top dc_all noasset(pct/n/static) direct head h1 h10 origin_s origin_nh; dc/outl/facet/cost are badges set only while that signal fires, '-' otherwise; up to 180 lines an hour, so they shorten the window the default 5000-line tail covers) and `signal=farm_ja4n` (since 2026-12-12, the solver-farm detector's JA4N shadow, [challenge_solver_farm] JA4N_SHADOW: one line per finding its per-host and cross-host tracks would make keyed on the solve's JA4N instead of the coarse tls_fp, same thresholds: host ja4n tracks solves ips subnets countries hosts share ('-' outside the cross-host track) spi tlsfp_flag (1 = the tls_fp detector flagged that host in the same run, on any track, subnet spread included) asn_top (AS? = no AS in the database) asn_n cluster n hs input input_grcy input_none (the rest of n did not report) cc_top; it alerts nothing) and `signal=farm_tlsfp` (while that shadow runs, the same line for every tls_fp finding, key tls_fp=, no flag: the other side of the comparison) and `signal=farm_ja4n_cov` (hourly: since solves ja4n missing no_tlsfp geo, how many solves the detector reads carried a JA4N, and how many of the rest carried no tls_fp either: mostly Cloudflare-proxied vhosts or plain HTTP) — read them raw with cfm_log_tail which=abuse_shadow. Three signals here feed a live decision: distributed_vhost (a crowd of one exact browser UA on one vhost is challenged there, CHALLENGE_CROWD_ARM, on by default since 2027-01-01; crowd_challenge= / crowd_spared= in the challenges log), form_abuse (its would_arm writes the automatic form arm above) and ref_join (since 2026-12-03 its joins feed the automatic confirm ask, CHALLENGE_V2_CONFIRM_ASK: a passing no-input solve's join counts toward the vhost's ask_ctx join, and a join completed at the verify is the would_ask member res_join). Every other signal is log-only — this is the measurement view to tune ABUSE_SHADOW_* and confirm FPs before promoting any signal to a real challenge (for rate_outlier, verified bots land in exempt_goodbot; dc_fraction excludes verified crawlers BEFORE counting; facet/cost have no good-bot carve-out). Empty summary when the feature is off / the log doesn't exist yet. Bounded on-demand tail (default 5000 lines); costs nothing until called. See docs/challenge.md §11.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in abuseShadowInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "lines", in.Lines)
		return dispatchJSON(ctx, d, "/api/v1/system/abuse-shadow", q)
	})
}

type lveCPUInput struct {
	Top int `json:"top,omitempty" jsonschema:"how many tenants (by CPU pressure) to return, hottest first; default 25, max 500"`
}

func registerLVECPU(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "lve_cpu",
		Description: "Per-tenant CPU pressure on CloudLinux (LVE) — which hosting account is burning CPU right now. Reads the in-memory collector that samples /proc/lve/list every ~15s and returns each tenant hottest-first with: uid + username (the resolved login — on cPanel/DirectAdmin the Linux user IS the hosting account, so this is WHO to look at; empty if the uid has no passwd entry, and the default/aggregate LVE uid 4294967295 is labelled '(default LVE / outside)', not a real account), cores (CPU cores consumed, 0.93 = 93% of one core), pct_of_limit (% of the account's LVE CPU cap; 100 = at its limit → being throttled), plus its lCPU/nCPU limits and current EP/NPROC. The per-tenant companion to mysql_pressure — use it for 'the box load is high, which account is responsible?' and correlate with vhost hit-rates (a tenant near 100% of its CPU cap with few requests = heavy/looping code, not traffic). `available:false` on non-CloudLinux hosts; `ready:false` briefly at startup (needs two samples).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in lveCPUInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "top", in.Top)
		return dispatchJSON(ctx, d, "/api/v1/system/lve-cpu", q)
	})
}

type mysqlPressureInput struct {
	Top int `json:"top,omitempty" jsonschema:"how many top users (by pressure) to return; default 25, max 200"`
}

func registerMySQLPressure(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "mysql_pressure",
		Description: "MySQL/MariaDB pressure right now (the mysqltop view): overall connection saturation (used/max, %), and per-user connection load MERGED with per-user CPU/busy/query deltas, ranked by pressure. This is where you catch the offender — a user with few connections but high CPU/busy-time/queries, or the correlation 'this account drives heavy MySQL load with little HTTP traffic'. The perf block says which numbers are real: on many CloudLinux MariaDB builds CPU_TIME is 0 but busy_sec (wall-clock busy time) is populated and is the CPU proxy — ranking falls back to it. If perf_schema/userstat are off, cpu/busy read 0 and ranking uses query volume.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in mysqlPressureInput) (*mcp.CallToolResult, any, error) {
		topN := in.Top
		if topN <= 0 {
			topN = 25
		}
		if topN > 200 {
			topN = 200
		}
		topBody := section(ctx, d, "/api/v1/mysql/top", nil)
		cpuBody := section(ctx, d, "/api/v1/mysql/cpu", nil)
		// Surface a section error (e.g. governor not running → HTTP 503) instead
		// of a misleading empty result.
		if e := sectionError(topBody); e != "" {
			return nil, nil, fmt.Errorf("mysql/top: %s", e)
		}
		b, err := marshal(mergeMySQLPressure(topBody, cpuBody, topN))
		if err != nil {
			return nil, nil, err
		}
		return textResult(b), nil, nil
	})
}

// mysqlUserRow is one merged per-user pressure row.
type mysqlUserRow struct {
	User         string  `json:"user"`
	Conns        int     `json:"conns"`
	Active       int     `json:"active"`
	Sleeping     int     `json:"sleeping"`
	Locked       int     `json:"locked"`
	MaxSleepSec  int64   `json:"max_sleep_sec,omitempty"`
	CPUSec       float64 `json:"cpu_sec,omitempty"`
	BusySec      float64 `json:"busy_sec,omitempty"` // wall-clock busy time; the CPU proxy when CPU_TIME is 0 (common on CloudLinux MariaDB)
	QueryCount   int64   `json:"query_count,omitempty"`
	AvgQueryMsec float64 `json:"avg_query_msec,omitempty"`
	RowsRead     int64   `json:"rows_read,omitempty"`
}

// mergeMySQLPressure joins the /mysql/top per-user connection view with the
// /mysql/cpu per-user CPU/query deltas by user, ranks by pressure (active conns,
// then CPU, then queries, then total conns) and keeps the top N. Separated from
// dispatch so it is unit-tested. Note UserStat has no json tags, so the top
// endpoint emits capitalized keys (User/Active/…) — matched below.
func mergeMySQLPressure(topBody, cpuBody json.RawMessage, topN int) map[string]any {
	var top struct {
		Ts      string  `json:"ts"`
		Flavor  string  `json:"flavor"`
		Mode    string  `json:"mode"`
		ConnPct float64 `json:"conn_pct"`
		Total   int     `json:"total"`
		Max     int     `json:"max"`
		PerUser []struct {
			User        string `json:"User"`
			Total       int    `json:"Total"`
			Active      int    `json:"Active"`
			Sleeping    int    `json:"Sleeping"`
			Locked      int    `json:"Locked"`
			MaxSleepSec int64  `json:"MaxSleepSec"`
		} `json:"per_user"`
	}
	_ = json.Unmarshal(topBody, &top)

	var cpu struct {
		PerfSchemaOK  bool `json:"perf_schema_ok"`
		PerfCPUActive bool `json:"perf_cpu_active"`
		UserstatOK    bool `json:"userstat_ok"`
		UserstatOff   bool `json:"userstat_off"`
		Users         []struct {
			User         string  `json:"user"`
			CPUSec       float64 `json:"cpu_sec"`
			BusySec      float64 `json:"busy_sec"`
			QueryCount   int64   `json:"query_count"`
			AvgQueryMsec float64 `json:"avg_query_msec"`
			RowsRead     int64   `json:"rows_read"`
		} `json:"users"`
	}
	_ = json.Unmarshal(cpuBody, &cpu)

	cpuByUser := make(map[string]int, len(cpu.Users))
	for i, u := range cpu.Users {
		cpuByUser[u.User] = i
	}

	rows := make([]mysqlUserRow, 0, len(top.PerUser))
	for _, u := range top.PerUser {
		r := mysqlUserRow{
			User: u.User, Conns: u.Total, Active: u.Active,
			Sleeping: u.Sleeping, Locked: u.Locked, MaxSleepSec: u.MaxSleepSec,
		}
		if i, ok := cpuByUser[u.User]; ok {
			c := cpu.Users[i]
			r.CPUSec, r.BusySec, r.QueryCount, r.AvgQueryMsec, r.RowsRead = c.CPUSec, c.BusySec, c.QueryCount, c.AvgQueryMsec, c.RowsRead
		}
		rows = append(rows, r)
	}
	// A user with CPU/query activity but no live connection row still matters
	// (short-lived queries) — fold those in too.
	seen := make(map[string]bool, len(rows))
	for _, r := range rows {
		seen[r.User] = true
	}
	for _, c := range cpu.Users {
		if !seen[c.User] {
			rows = append(rows, mysqlUserRow{User: c.User, CPUSec: c.CPUSec, BusySec: c.BusySec, QueryCount: c.QueryCount, AvgQueryMsec: c.AvgQueryMsec, RowsRead: c.RowsRead})
		}
	}

	// Rank by pressure: active conns, then CPU, then BUSY (the CPU proxy when
	// CPU_TIME is 0 — common on CloudLinux MariaDB), then query volume, then conns.
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Active != b.Active {
			return a.Active > b.Active
		}
		if a.CPUSec != b.CPUSec {
			return a.CPUSec > b.CPUSec
		}
		if a.BusySec != b.BusySec {
			return a.BusySec > b.BusySec
		}
		if a.QueryCount != b.QueryCount {
			return a.QueryCount > b.QueryCount
		}
		return a.Conns > b.Conns
	})
	truncated := false
	if len(rows) > topN {
		rows = rows[:topN]
		truncated = true
	}

	return map[string]any{
		"ts":     top.Ts,
		"flavor": top.Flavor,
		"mode":   top.Mode,
		"conn": map[string]any{
			"used": top.Total, "max": top.Max, "pct": top.ConnPct,
		},
		"perf": map[string]any{
			"perf_schema_ok": cpu.PerfSchemaOK, "perf_cpu_active": cpu.PerfCPUActive,
			"userstat_ok": cpu.UserstatOK, "userstat_off": cpu.UserstatOff,
		},
		"users_total":     len(top.PerUser),
		"users_truncated": truncated,
		"top_users":       rows,
	}
}

func registerCPUThrottle(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "cpu_throttle",
		Description: "Root-causes high CPU load: is the CPU being THROTTLED or is this genuine demand? Reads instantaneous cpufreq + thermal + loadavg from sysfs/proc and returns a `cause`: `genuine_demand` (cores at/near max freq under load — go find the workload, not a fault), `thermal_throttling` (slow under load + hot / kernel throttle counters set — check cooling), `frequency_capped` (slow under load but cool — powersave governor or a policy cap, switch to performance), `frequency_reduced` (slow under load, cause unclear — BIOS/host cap), `low_load` (not under pressure; reduced clock is normal idle downclock), or `no_cpufreq_data` (cpufreq/thermal not exposed — typical on VMs; check the hypervisor's CPU steal instead). The verdict is LOAD-GATED (a downclocked idle CPU is never called throttled). Each cause carries a plain-language summary + the freq ratio, governor, temperature, and throttle counters behind it.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/system/cpu-throttle", nil)
	})
}

type mysqlLogInput struct {
	Lines int    `json:"lines,omitempty" jsonschema:"how many trailing log lines to scan (tail window); default 200, max 5000"`
	Grep  string `json:"grep,omitempty" jsonschema:"case-insensitive substring filter (e.g. 'error', 'deadlock', a table/db name); omit for all"`
	Limit int    `json:"limit,omitempty" jsonschema:"max matching lines to return; default 200, max 2000"`
}

func registerMySQLLogTail(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "mysql_log_tail",
		Description: "Tail the MySQL/MariaDB ERROR log: crashes, aborted connections, deadlocks, InnoDB errors, 'too many connections', table corruption. The 'MySQL pressure is high / something's wrong — what's erroring?' companion to mysql_pressure. Bounded on-demand tail (last N lines) with optional grep; no DB connection needed.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in mysqlLogInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{"which": {"error"}}
		setInt(q, "lines", in.Lines)
		setInt(q, "limit", in.Limit)
		setStr(q, "grep", in.Grep)
		return dispatchJSON(ctx, d, "/api/v1/system/mysql-log", q)
	})
}

func registerMySQLSlowQueries(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "mysql_slow_queries",
		Description: "Tail the MySQL/MariaDB SLOW-QUERY log (where enabled): the actual slow statements behind high MySQL CPU — query time, rows examined, the SQL. The 'why is this account's MySQL pressure high?' drill-down after mysql_pressure. Bounded on-demand tail with optional grep (e.g. a db/table/user). If the slow log isn't configured, result.found is false (likely disabled).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in mysqlLogInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{"which": {"slow"}}
		setInt(q, "lines", in.Lines)
		setInt(q, "limit", in.Limit)
		setStr(q, "grep", in.Grep)
		return dispatchJSON(ctx, d, "/api/v1/system/mysql-log", q)
	})
}

type cfmLogInput struct {
	Which   string `json:"which,omitempty" jsonschema:"which CFM log: main|error|api|detector|challenges|challenges_text|smtp|mysql|waf|clam|socket|lsm|service|abuse_shadow (default main)"`
	Lines   int    `json:"lines,omitempty" jsonschema:"trailing lines to scan in the LIVE file (tail window); default 500, max 20000"`
	Grep    string `json:"grep,omitempty" jsonschema:"case-insensitive substring filter; omit for all"`
	Limit   int    `json:"limit,omitempty" jsonschema:"max matching lines to return; default 200, max 2000"`
	Rotated int    `json:"rotated,omitempty" jsonschema:"also scan this many rotated siblings (foo.log.1, foo.log.2.gz, …) newest-first to reach evidence from before the last logrotate; default 0 (live file only), max 60. Bounded: shared line budget across all siblings + one timeout; gz is streamed. files_scanned lists what was read and truncated=true flags any reach bound hit"`
}

func registerCFMLogTail(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "cfm_log_tail",
		Description: "Tail one of CFM's OWN logs (`/var/log/cfm/*`, with a few legacy `/var/log/cfm.*` fallbacks) — pick `which`: main (daemon), error, api, detector, challenges (JSON Lines since 2026-12-09, one object per line: grep a key as `\"host\":\"x\"`; history before the switch is in challenges_text with rotated=N; the text log only on a node with CHALLENGE_JSON_LOG = 0), challenges_text (the text log, CHALLENGE_TEXT_LOG = 1), smtp, mysql, waf, clam, socket, lsm, service, abuse_shadow (the entity-abuse / challenge_score burn-in log, log-only but for form_abuse and ref_join (see the `abuse_shadow` tool) — for aggregated counts use the `abuse_shadow` tool; use THIS for raw lines, e.g. grep=\"signal=challenge_score\"). This is 'what did the CFM daemon / a subsystem log?' when a symptom isn't explained by the edge access/error logs (which edge_access_tail / edge_error_tail cover) — e.g. why a detector acted, a socket/API error, a challenge-engine note. Bounded on-demand tail (last N lines) + optional grep; a log that isn't present returns result.found=false (feature off or relocated), not an error. result.window_full=true means the LIVE tail window was saturated (older lines exist — raise `lines`, or set `rotated` to reach past the last logrotate). Set `rotated=N` to ALSO scan the N newest rotated siblings (foo.log.1, foo.log.2.gz, …), gz-transparent — for evidence older than the live file; still bounded (a shared line budget across all siblings, one timeout, gz streamed). The reply is the NEWEST `limit` matches, newest-source-first; if the live window alone already fills `limit`, the (strictly older) siblings are skipped — narrow `grep` or raise `limit` to actually reach rotated history. files_scanned then lists every file read (live first) and truncated=true flags any reach bound — a saturated live tail window (raise `lines`), the `limit` cap dropping older matches, sibling-file cap, budget, timeout, or a corrupt gz — so a coverage hole is never silent.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in cfmLogInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setStr(q, "which", in.Which)
		setInt(q, "lines", in.Lines)
		setInt(q, "limit", in.Limit)
		setInt(q, "rotated", in.Rotated)
		setStr(q, "grep", in.Grep)
		return dispatchJSON(ctx, d, "/api/v1/system/cfm-log", q)
	})
}

type journalInput struct {
	Unit  string `json:"unit" jsonschema:"systemd unit to tail; MUST be allow-listed: cfm, cfm-edge, nginx, httpd, apache2, mysql, mysqld, mariadb, exim, dovecot, postfix, sshd, clamd, named"`
	Lines int    `json:"lines,omitempty" jsonschema:"trailing journal lines (journalctl -n); default 500, max 20000"`
	Grep  string `json:"grep,omitempty" jsonschema:"case-insensitive substring filter; omit for all"`
	Limit int    `json:"limit,omitempty" jsonschema:"max matching lines to return; default 200, max 2000"`
}

func registerJournalTail(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "journal_tail",
		Description: "Tail the systemd journal for an ALLOW-LISTED unit (cfm, cfm-edge/nginx/httpd/apache2, mysql/mysqld/mariadb, exim, dovecot, postfix, sshd, clamd, named). This is where a service's own startup/crash/restart output lives — 'did cfm/the edge/mysql restart or fail to start, and why?' — that the app-level logs don't carry. An arbitrary (non-allow-listed) unit is rejected; a non-systemd host returns result.available=false. Bounded (journalctl -n N) + optional grep.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in journalInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setStr(q, "unit", in.Unit)
		setInt(q, "lines", in.Lines)
		setInt(q, "limit", in.Limit)
		setStr(q, "grep", in.Grep)
		return dispatchJSON(ctx, d, "/api/v1/system/journal", q)
	})
}

func registerMailQueueSummary(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "mail_queue_summary",
		Description: "Mail-queue breakdown (exim or postfix, auto-detected): total/frozen/deferred counts, age distribution (<10m…>1d), top sender + recipient domains, top_senders (WHO filled the queue — per individual sender with the frozen/deferred split, '<>' = bounce backscatter), the oldest messages, `bounces` (null-sender '<>' messages: total, frozen, stuck = not frozen and older than 1h, with their top recipient domains: the backscatter view), AND the top deferral/freeze reasons (e.g. 'retry time not reached', 'Connection refused', a 550 mailbox-not-found bounce). The \"why is mail backing up / who's flooding it / why are messages stuck?\" view on top of the raw counts in system_health. Reads the report the queue detector publishes each poll — no per-request probe; `available:false` if no queue detector is enabled yet. (A single sender with many frozen messages is often a compromised account or a bounce storm.)",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/system/mail-queue", nil)
	})
}

type mailLogInput struct {
	Which string `json:"which,omitempty" jsonschema:"which mail log: exim (default), dovecot, or postfix"`
	Lines int    `json:"lines,omitempty" jsonschema:"how many trailing log lines to scan (tail window); default 500, max 20000"`
	Grep  string `json:"grep,omitempty" jsonschema:"case-insensitive substring filter (e.g. an email, a user, 'A=dovecot_login', 'cwd=/home', a recipient domain); omit for all"`
	Limit int    `json:"limit,omitempty" jsonschema:"max matching lines to return; default 200, max 2000"`
}

func registerMailLogTail(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "mail_log_tail",
		Description: "Tail a mail log — exim (exim_mainlog, default), dovecot, or postfix. The raw-log companion to mail_queue_summary: the exim mainlog is where outbound-abuse evidence lives — authenticated senders (grep 'A=dovecot_login:'), injecting scripts (grep 'cwd=/home'), and per-message sender/recipient/defer lines. Bounded on-demand tail (last N lines via `tail`, timeout, optional case-insensitive grep, capped output); no continuous overhead. Path is resolved from a fixed per-service candidate list, never caller-supplied. `result.found` is false when that service isn't logging at a known path (not installed / logs elsewhere).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in mailLogInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setStr(q, "which", in.Which)
		setInt(q, "lines", in.Lines)
		setInt(q, "limit", in.Limit)
		setStr(q, "grep", in.Grep)
		return dispatchJSON(ctx, d, "/api/v1/system/mail-log", q)
	})
}

type mailTrafficInput struct {
	Hours int `json:"hours,omitempty" jsonschema:"lookback window in hours (default 24, max 720/30d)"`
	Limit int `json:"limit,omitempty" jsonschema:"max rows per list (default 20, max 200)"`
}

func registerMailTraffic(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "mail_traffic",
		Description: "Mail traffic over a window (default 24h): top outbound senders, most-sent domains, top inbound mailboxes, local-script (PHP/cron) submitters keyed by unix user, plus rejected/throttled/over-quota/failed-login tallies. Carries an `anomalies` block — senders whose last-2h outbound is far above their OWN 7-day baseline (ratio), or brand-new senders suddenly blasting (kind=new-sender), with `peak` (kind=spike: the most the sender sent in any three hourly buckets over the 28 days before the recent window, the last 6 h left out) and `under_peak` (at or under it — with no tell of abuse, a run it has sent before, never an abuse finding): the earliest compromised-account signal, before a sender reaches the top list. For admins it also carries a `deliverability` block — per remote provider (Gmail/Microsoft/…) delivered/deferred/bounced, and the top defer/bounce reasons (spf-not-passed, unsolicited-rate-limited, unsolicited-blocked, over-quota, …) — the outbound reputation/deliverability view (pair it with mail_dns_check for the DNS-side why), and a `reputation` block — per provider by the MX that answered (microsoft_consumer = Outlook.com/Hotmail, microsoft_365, google, yahoo_aol, apple, telstra, other) its status over the last 2h, this clock hour and the previous one (ok / throttled / blocked), attempts AND distinct messages per reason class (delivered, block, throttle, auth = SPF/DKIM/DMARC, recipient, other), each split forwarded (relayed by a forwarder) vs direct, the top identities behind the block/throttle/auth answers (kind forwarder = the local address whose forwarder relayed it, sender, bounce = backscatter, dkim_domain = the domain Gmail throttles; with the cPanel user and the highest SpamAssassin score seen) and the latest remote answers (addresses redacted). The \"who is sending a lot / which account is compromised / is our mail even landing\" view — aggregated companion to mail_log_tail (raw lines) and mail_queue_summary (what's stuck now). Reads per-hour counters the Mail Monitor collector persists from the exim mainlog + syslog maillog, so there is NO per-request MTA probe; `available:false` until the collector has run. For an admin it also carries `abuse` — the node's current mail-abuse findings (refreshed every 5 min): mail_script_spike (a site's scripts — hacked site / abused contact form — far above the user's history), mail_outbound_spike (a mailbox far above its history; severity info and \"volume only\" in the message when nothing about it looks like abuse — no foreign or other-domain sender, contact-form pattern, bounces of its own, or 10+ addresses SENDING (SMTP AUTH) in the hour; logins from many countries are not a tell of the spike — a spike at warning or above is what confirms a mail_hijack), mail_hijack (a mailbox logging in — SMTP AUTH or IMAP/POP3 — from many countries/IPs), mail_bounce_spike (a sender whose mail bounces in bulk), mail_queue_hog (one sender holding most of a large queue), mail_rbl_listed (a server IP on Spamhaus ZEN / SpamCop / Barracuda / PSBL), mail_provider_blocked (a big provider refusing this server as blocked: critical; Microsoft 365 a warning), mail_provider_throttled (a provider rate-limiting it), mail_backscatter (bounces still retrying in the queue after 1h, with a suggested cleanup command that is never run), the sender findings with context: script directory, envelope sender (foreign_from = not a domain on this host, other_from = a mailbox sending as an address of ANOTHER domain, alias = as another address of its own domain, not a tell), top subjects, distinct recipients and top recipient domains, and copied_to (a contact form copying its owner on every message while each one goes to a new address). Use it to tell a newsletter from spam before acting.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in mailTrafficInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "hours", in.Hours)
		setInt(q, "limit", in.Limit)
		return dispatchJSON(ctx, d, "/api/v1/mail/traffic", q)
	})
}

type mailDNSInput struct {
	Domain       string `json:"domain" jsonschema:"the mail domain to check, e.g. axidwear.com (required)"`
	DKIMSelector string `json:"dkim_selector,omitempty" jsonschema:"DKIM selector(s) to probe at <selector>._domainkey.<domain>; comma-separated; default 'default'"`
}

func registerMailDNSCheck(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "mail_dns_check",
		Description: "Check a domain's mail-authentication DNS: SPF (present? does it list this server's sending IP? all-qualifier), DMARC (present? policy p=none/quarantine/reject), DKIM (key at the selector?), the sending IP's PTR/forward-confirmed rDNS, and MX — plus plain-language findings, worst first. The DNS half of a deliverability diagnosis: when mail_traffic / mail_log_tail show Gmail returning '421-4.7.27 SPF did not pass' or '550 unsolicited', this says WHY (missing/misaligned SPF, no DMARC, bad PTR). Live TXT lookups, read-only.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in mailDNSInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setStr(q, "domain", in.Domain)
		setStr(q, "dkim_selector", in.DKIMSelector)
		return dispatchJSON(ctx, d, "/api/v1/mail/dns", q)
	})
}

// sectionError returns the error string if body is a section error stub
// ({"error":"..."}), else "".
func sectionError(body json.RawMessage) string {
	var m struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &m) == nil {
		return m.Error
	}
	return ""
}

func registerEdgeAccessTail(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "edge_access_tail",
		Description: "Recent edge access-log lines (method, URI, status, bytes, response time, UA, referer), newest last — the raw request context around a WAF hit, for false-positive triage. Filter by ip/host/method/status/path/since. Pair it with waf_activity or a WAF hit: use the same ip= or host= to see what the client was actually requesting. Request bodies are never included; secret-looking query params are redacted. Bounded in-memory ring (recent traffic only).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in edgeAccessTailInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setStr(q, "ip", in.IP)
		setStr(q, "host", in.Host)
		setStr(q, "method", in.Method)
		setStr(q, "status", in.Status)
		setStr(q, "path", in.Path)
		setStr(q, "since", in.Since)
		setInt(q, "limit", in.Limit)
		return dispatchJSON(ctx, d, "/api/v1/webdet/access-recent", q)
	})
}

func registerAuthCorpus(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "auth_corpus",
		Description: "Login POSTs the edge saw since the daemon started, grouped by SHAPE: login tag (WP_LOGIN, JOOMLA_ADMIN, ...), the daemon's outcome (ok/fail/mfa/na for WordPress, mfa = a 2FA password step, and only when the site's origin answered; ? for every other CMS until a rule is measured), the logged-in-cookie bit, the upstream, method, status, normalised path, the response's Location path and Set-Cookie NAMES (hex/digit runs folded), with line count, distinct IPs and hosts (capped at 64) and example hosts. For deciding each CMS's success/failure signature from real traffic: a shape with many IPs on many hosts is a brute-force failure; a shape with a few IPs followed by admin pages is a success. Totals per tag/outcome included. In-memory, bounded (2000 shapes, 16 per /24 or IPv6 /64; the least-used shape is evicted for a new one; evicted/dropped/dropped_by_tag count the overflow), emptied by a restart or config reload. No cookie values, query strings or bodies.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in authCorpusInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setStr(q, "tag", in.Tag)
		setStr(q, "outcome", in.Outcome)
		setInt(q, "limit", in.Limit)
		return dispatchJSON(ctx, d, "/api/v1/webdet/auth-corpus", q)
	})
}

func registerIPDrilldown(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "ip_drilldown",
		Description: "Per-IP drilldown: which vhosts and paths one source IP is touching, its request pattern and score. The \"what is this IP doing?\" view.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ipDrilldownInput) (*mcp.CallToolResult, any, error) {
		// Schema enforces presence; this also rejects present-but-empty ("ip":"").
		if strings.TrimSpace(in.IP) == "" {
			return nil, nil, errRequired("ip")
		}
		return dispatchJSON(ctx, d, "/api/v1/webdet/ip-drilldown", url.Values{"ip": {in.IP}})
	})
}

type detectionHistoryInput struct {
	Limit int    `json:"limit,omitempty" jsonschema:"max event rows to return; default server-side"`
	Type  string `json:"type,omitempty" jsonschema:"filter by event type, e.g. waf_trigger, challenge_issued, challenge_solved, challenge_v2_reject, challenge_ask_missed (a would_ask click prompt left unclicked), clam_infected, hardware_ecc, login_spray, login_spray_net, login_dirty_success (shadow login brute-force signals), form_abuse (one row a day per form endpoint: shadow, would_arm), form_abuse_client (since 2026-12-10, on a day a known form endpoint reached 10 POSTs or read would_arm, one row per client in the network or ASN the endpoint read lifted (lift_net / lift_asn), or with 5+ POSTs, or 2+ successful registrations: per-IP evidence, shadow, nothing acted on it); omit for all"`
	Host  string `json:"host,omitempty" jsonschema:"restrict to one vhost; omit for all"`
	IP    string `json:"ip,omitempty" jsonschema:"restrict to ONE source IP — the events CFM recorded for it (WAF hits, challenge, autoblock), i.e. WHO/WHY this IP was acted on, plus shadow rows that acted on nothing (form_abuse_client); omit for all. Detector/WAF/challenge bans appear here; manual/blocklist bans do not."`
}

func registerDetectionHistory(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "detection_history",
		Description: "Durable, time-ordered log of detection events (WAF hits, challenge arm/pass/fail, ClamAV infections, autoblocks, memory ECC/hardware errors [type=hardware_ecc], flagged SSH key / crontab changes [type=persist_ssh_key / persist_cron / persist_more; the inventory and the change log are persistence_audit], likely account takeovers [type=account_takeover: a cPanel, ssh or FTP login from a country that login was never used from, with what it did — shadow, never blocked], …), GeoIP-enriched. The forensic timeline: \"what has CFM detected/done over time?\". Because it is persisted, it answers questions the live snapshot can't — e.g. a corrected DRAM ECC error recorded today is still here tomorrow even after a reboot resets the EDAC counters or the dmesg ring wraps. Pass ip=<addr> to attribute one IP — the WAF/detector/challenge events behind why CFM acted on it (a firewall_blocks ban with no comment: check here for its origin; note manual/blocklist bans leave no detection event). ChallengeV2 false-positive hunting: type=challenge_v2_reject lists the solves the Rung-1 humanity gate REFUSED clearance (valid PoW, score at/over the fail threshold, under an armed grain) — a v2=unsolicited row is a web solve no challenge covered at verify (src=-, a farm pre-solving the page for a cookie): it was WITHHELD, not refused, i.e. sent on to its page with no cookie (CHALLENGE_V2_UNSOLICITED); a v2=all row is a failing solve no other grain covered (a per-IP detector challenge, a plain traffic-rule or WAF challenge, an automatic vhost challenge CHALLENGE_V2_AUTO_VHOST leaves out, a panel port), refused since v2 everywhere (CHALLENGE_V2_ALL, 2026-11-25); the solver-farm detector and the challenge_score shadow scorer still count it, once per (ip, host) per hour (Under-Attack and cookie_discard do not); compare with type=challenge_solved, which carries the same payload keys. Both carry hs / tells / v2 (the arm grain; for v2=vhost also v2_via = manual | auto:<source> (pin only on rows before 2026-12-07) — what put the vhost at v2, e.g. auto:suspicious_vhost for the automatic CHALLENGE_V2_AUTO_VHOST arm; src= cannot say) / sig (raw readings) and the solver's network identity as resolved at solve time — country, country_iso, asn, asn_name, ptr (reverse DNS) — each key present only when resolved (scoped cPanel API callers get none of sig, ptr, src, scope, ms, the v2 / v2_* keys or a solver_farm row's ips / good_bots / humanity), plus scope = the surface the solve was verified on (web, or panel:<port> for a panel port's human-entry challenge; absent on rows written before it existed; not shown to scoped callers). A challenge_solved row with v2_waived=<name> is a failing solve under a geo or vhost arm, let through because the client is an FCrDNS-verified good bot (CHALLENGE_GOODBOT_EXEMPT), e.g. a Google special-case crawler (Google-Read-Aloud rows predate 2026-11-24, when its google-proxy-* PTR stopped verifying); a challenge_solved row with v2_rescued=input (always alongside v2) is a failing solve under an arm — any grain — let through because the client reported real pointer input (sig ptr >= 5 and mv >= 100), no certain tell (webdriver / headless_ua) and a score of at most 100, not counting linux_sw's / mac_sw's share (so at most 120 for a desktop Linux or Mac solve) nor os_lie's (the cap since 2026-10-20: a higher failing score is never rescued); hs/tells still show the failing score (kill switch CHALLENGE_V2_INPUT_RESCUE); a challenge_solved row with v2_confirm=clicked (and v2_confirm_ms) passed a confirm step: its first verify was answered with a Continue button and the visitor clicked it — either the under-attack step (no input; under an operator's attack on from any country, on the automatic entry only from outside CHALLENGE_V2_CONFIRM_AUDIENCE; vhost UNDER_ATTACK; CHALLENGE_V2_CONFIRM) or, since 2026-12-03, the would_ask rule on any vhost (CHALLENGE_V2_CONFIRM_ASK: no pointer/touch input (key-only too since 2026-12-04, CHALLENGE_V2_ASK_KEY), a would_ask member (re_solve among them: the third clearance on the vhost in 10 minutes, CHALLENGE_V2_ASK_RESOLVE; tz_off: the browser's time zone contradicts the address's country or reads UTC, CHALLENGE_V2_ASK_TZ; dev_nets_desk: one desktop device shape from 3+ networks, CHALLENGE_V2_ASK_DEVNETS; group: a live challenge group's key, CHALLENGE_V2_ASK_GROUP, and ua_stack: a Safari UA on a non-Apple TLS stack, CHALLENGE_V2_ASK_UA_STACK, both on any vhost with no ask_ctx), ask_ctx auto/farm/join, except on a vhost whose recent asks are clicked (20+ settled, 20 %+, from 5+ /16 or /32 networks: CHALLENGE_V2_ASK_CLK_SKIP, the solve clears with ask_skip=clk on its line); the row does not say which step asked: the result=v2_confirm … confirm=would_ask row in the challenges log, cfm.challenges.json.log, does); a challenge_solved row with v2_confirm_shadow=key_only is SHADOW only (since 2026-11-28): the solve's only trusted input was key events (no pointer, no touch) and the step either did not ask or let a re-post through without the button's click (v2_confirm_shadow=no_click: a re-post that passed on pointer/touch input without the click, which the page never sends); a v2_confirm=clicked row may carry v2_clk (log-only click readings of the Continue button: t ms shown-to-click, mv mouse moves, hv / dn ms since hover / pointer down, pt m/t/p/u or k = no pointer (key or assistive tech), dx/dy -100..100 from the button centre, sx/sy screen-minus-client; scored by nothing, spoofable); nothing was asked or refused; a challenge_solved row with v2_rescued=confirm (and v2_confirm=clicked) is a solve the gate was about to REJECT — no certain tell, from the audience (CHALLENGE_V2_CONFIRM_AUDIENCE, not a datacenter ASN), under a geo / vhost / all grain — that got the Continue button instead (the confirm fallback, CHALLENGE_V2_FALLBACK) and clicked it; a fallback ask that was never clicked leaves no row, only a result=v2_confirm … confirm=fallback row in the challenges log; a would_ask ask never clicked writes a challenge_ask_missed row once its latest confirm token has expired (host, ip = the first ask's address, payload asked_at, v2_ask_ctx, v2_would_ask), once per client and vhost per 30 minutes; a challenge_v2_reject row whose ptr claims a crawler carries v2_waiver_miss = why it was NOT waived: grain (the arm is a fingerprint policy or rule/WAF mark, never waived), mark (a geo/vhost arm, but a rule/WAF mark covers the client too), off (exemption disabled), spoofed (forward-confirm failed), timeout (no verify slot in time) or transient (resolver failure); a reject with no ptr has none either, which does NOT mean the client isn't a crawler (its PTR wasn't known at verify). For a v2=geo row, country/asn and the geo arm check both read the live database, so a country outside the armed set there is a bug to report. A type=solver_farm row's humanity object is evidence only, and PER VHOST: the ChallengeV2 humanity of the PASSED and WITHHELD (v2=unsolicited, or a would_ask ask; its click, if any, also comes on the solve stream) solves of the flagged cluster on the row's host — cluster (cross_host = the cross-host fingerprint's solves on this vhost, fp_concentration = the per-host fingerprint's, subnet_spread = every solve on the vhost), over window — with keys cluster, fingerprint, window, n, truncated (an evidence cap cut the window: the counts are a sample), hs (counts per bucket: none = hs=-, unscored, 0, 1-59, 60-99, 100+), tells [{tells, n}] and countries [{cc, n}], top 5 each; the same row's solves / distinct_* are NODE-WIDE on a cross_host row, so n need not match them. Rung-1 rejects under any other arm never reach it: read type=challenge_v2_reject for the rejected side. Use node=\"all\" for the fleet view.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in detectionHistoryInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{"enrich": {"1"}}
		setInt(q, "limit", in.Limit)
		setStr(q, "type", in.Type)
		setStr(q, "host", in.Host)
		setStr(q, "ip", in.IP)
		return dispatchJSON(ctx, d, "/api/v1/webdet/history/events", q)
	})
}

func registerBotsTop(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "bots_top",
		Description: "Top user-agents by request volume — the bots, crawlers and scrapers hitting the node. Answers \"which bots/UAs are most active?\".",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in limitInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "limit", in.Limit)
		return dispatchJSON(ctx, d, "/api/v1/webdet/ua-top", q)
	})
}

type trafficMixInput struct {
	Window   string `json:"window,omitempty" jsonschema:"how far back: a duration from 5m to 24h (e.g. 15m, 1h, 6h, 24h); default 1h"`
	Host     string `json:"host,omitempty" jsonschema:"limit every figure to ONE vhost (its class split and 5-minute series; no status mix, edge_served or clients per vhost); omit for the whole node with the top vhosts and clients"`
	MergeWWW bool   `json:"merge_www,omitempty" jsonschema:"with host: count example.com and www.example.com together"`
	Hosts    int    `json:"hosts,omitempty" jsonschema:"how many top vhosts (by origin time) to list; default 20, max 500"`
	Clients  int    `json:"clients,omitempty" jsonschema:"how many top clients to list; default 20, max 500"`
	Sort     string `json:"sort,omitempty" jsonschema:"which clients make the list and in what order: origin (default: origin time), requests, bytes, or ips (distinct IPs in the last hour, of the clients that keep them; a distributed population ranks by its est_ips)"`
	Until    int64  `json:"until,omitempty" jsonschema:"end the window at this unix time instead of now: a 5-minute boundary (multiple of 300) within the last 24 h, e.g. the hour 09:00-10:00 is window=1h until=<10:00>; omit for a window ending now"`
}

func registerTrafficMix(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "traffic_mix",
		Description: "WHO the node's web traffic is and WHAT IT COSTS the origin, over the last 5m..24h, from the daemon's in-memory counters (no log scan). Every request falls in one class: crawler (a known search/social crawler by UA family), bot (any other non-browser UA or none), automation (a browser UA from an IP making 20+ dynamic requests a minute with no static file, POST or XHR in 10 minutes: a browser-looking scraper), human (every other browser-UA request). Per class: requests, origin_sec (time the site's origin spent answering), bytes, status mix (2xx/3xx/4xx/403/429/5xx), edge_served (cache/block/challenge), rps_avg and rps_peak (the busiest peak_window_sec window and when: a minute node-wide, 5 minutes for one vhost). Plus a 5-minute series, the top vhosts by origin time with their class split (beyond the last hour, each 5-minute bucket keeps its top 256 vhosts and 64 clients per class; the rest are summed under _other), and the top clients (UA family, or the raw UA for the browser classes) with, for automation and bot clients, their top IPs over the last hour. A browser-UA ('human') client carries evidence_share (its last hour's share of static / POST / XHR requests) and its IP count; when the DISTRIBUTED tell fires on it (one exact browser UA from 50+ addresses in the last hour, under 3 requests each, under 10% static/XHR/POST: a scraper spread over residential proxies, below every per-IP limit) it carries `distributed` {ips (the addresses KEPT: 64 per 5 minutes, so an hour tops out near 768), est_ips (the pool behind them, an upper estimate: the hour's requests at the sample's requests per IP, which misses addresses' returns in a full 5 minutes), requests, req_per_ip, evidence_share, nets (/16 or IPv6 /32 networks of the kept addresses: for IPv4 a few = one operator's fleet, hundreds = a proxy pool; an IPv6 /32 is usually a whole ISP), hosts (top 5 vhosts by requests, _other last: where it lands)} and its addresses (up to 500); under ~1.5 req/IP (a lower bound) each address comes about once in the sample, so per-IP actions likely reach little of it. Every class, vhost (its total and per class) and client also carries `outcomes`: what the edge did with its requests {origin, cached, challenged, blocked (WAF, IP/edge ban, fingerprint/geo deny), rule_blocked, rate_limited (an edge 429), redirect, other_edge, verify_sent_on / verify_refused (the challenge's answers to a verify, by status: 303 sent on, nearly always a solve; 403 refused or asked the v2 confirm question; a subset of challenged)}; challenge pages and verifies count as edge work, never origin time; absent from an older build. Answers 'why is the load high / which bot is it / which vhost pays for it / what did the edge stop'. The classes are LABELS, never an enforcement decision; automation is a lower bound. Read-only.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in trafficMixInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		if in.Window != "" {
			q.Set("window", in.Window)
		}
		if in.Host != "" {
			q.Set("host", in.Host)
		}
		if in.MergeWWW {
			q.Set("merge_www", "1")
		}
		setInt(q, "hosts", in.Hosts)
		setInt(q, "clients", in.Clients)
		if in.Sort != "" {
			q.Set("sort", in.Sort)
		}
		if in.Until > 0 {
			q.Set("until", strconv.FormatInt(in.Until, 10))
		}
		return dispatchJSON(ctx, d, "/api/v1/webdet/traffic-mix", q)
	})
}

// ── Enforcement & platform ──────────────────────────────────────────────────────

type firewallBlocksInput struct {
	Country string `json:"country,omitempty" jsonschema:"drill down to blocks from ONE country — a value from the summary's by_country (case-insensitive, substring ok: 'greece', 'china', 'united states'); omit for the summary view"`
	ASN     int    `json:"asn,omitempty" jsonschema:"drill down to blocks in ONE ASN number (from the summary's by_asn); omit for the summary view"`
	Reason  string `json:"reason,omitempty" jsonschema:"drill down to blocks whose ban comment CONTAINS this text, case-insensitive (e.g. 'ssh','exim','waf'); only useful where autoblocks carry a comment (many bulk/blocklist bans have none). Omit for the summary view"`
	Limit   int    `json:"limit,omitempty" jsonschema:"in a drill-down, max ban rows to return; default 100, max 1000"`
}

func registerFirewallBlocks(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "firewall_blocks",
		Description: "Currently blocked IPs in the nftables firewall (WAF autoblocks, detector bans, blocklist/manual). The full ban list is often THOUSANDS of IPs, so with no args this returns a COMPACT SUMMARY: total + permanent/temporary counts, the top blocked countries (by_country), and the top blocked networks (by_asn — GeoIP ASN + name). To see the actual bans, DRILL DOWN with country=<name from by_country>, asn=<number from by_asn>, and/or reason=<comment substring>; the drill-down returns the matching rows plus a within-facet ASN breakdown, so you can judge likely false positives (a residential-ISP ASN is a more likely FP than a hosting/VPS network). e.g. country='greece' to review bans of your own country. Read-only.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in firewallBlocksInput) (*mcp.CallToolResult, any, error) {
		body := section(ctx, d, "/api/v1/firewall/list", nil)
		if e := sectionError(body); e != "" {
			return nil, nil, fmt.Errorf("firewall/list: %s", e)
		}
		b, err := marshal(summarizeFirewallBlocks(body, in))
		if err != nil {
			return nil, nil, err
		}
		return textResult(b), nil, nil
	})
}

// fwBlockRow mirrors the firewallListRow the /api/v1/firewall/list handler emits.
type fwBlockRow struct {
	IP           string `json:"ip"`
	Country      string `json:"country,omitempty"`
	ASN          uint   `json:"asn,omitempty"`
	ASNName      string `json:"asn_name,omitempty"`
	Comment      string `json:"comment,omitempty"`
	Permanent    bool   `json:"permanent"`
	ExpiresInSec int64  `json:"expires_in_sec,omitempty"`
}

const (
	fwSummaryTopN = 15   // countries/ASNs listed in the summary
	fwDrillTopN   = 10   // ASN breakdown within a drill-down
	fwDrillLimit  = 100  // default drill-down row cap
	fwDrillMax    = 1000 // hard drill-down row cap
)

// summarizeFirewallBlocks turns the full ban list (often thousands of rows) into
// either a compact summary (top countries + top ASNs + perm/temp counts) or, when
// a country/asn/reason facet is given, the matching rows with an ASN breakdown.
// Separated from dispatch so it is unit-tested.
func summarizeFirewallBlocks(body json.RawMessage, in firewallBlocksInput) map[string]any {
	var resp struct {
		Rows      []fwBlockRow `json:"rows"`
		Total     int          `json:"total"`
		Permanent int          `json:"permanent"`
	}
	_ = json.Unmarshal(body, &resp)

	country := strings.ToLower(strings.TrimSpace(in.Country))
	reason := strings.ToLower(strings.TrimSpace(in.Reason))
	drill := country != "" || in.ASN > 0 || reason != ""

	if !drill {
		perm, temp := splitPermTemp(resp.Rows)
		total := resp.Total
		if total <= 0 {
			total = len(resp.Rows)
		}
		return map[string]any{
			"view":            "summary",
			"total":           total,
			"permanent":       perm,
			"temporary":       temp,
			"countries_total": distinctCountries(resp.Rows),
			"by_country":      topCountries(resp.Rows, fwSummaryTopN),
			"by_asn":          topASNs(resp.Rows, fwSummaryTopN),
			"note":            "summary — drill down with country=<name>, asn=<number>, or reason=<comment substring> to get the actual ban rows (with GeoIP + ASN for FP judgement)",
		}
	}

	matched := make([]fwBlockRow, 0)
	for _, r := range resp.Rows {
		if country != "" && !strings.Contains(strings.ToLower(r.Country), country) {
			continue
		}
		if in.ASN > 0 && r.ASN != uint(in.ASN) {
			continue
		}
		if reason != "" && !strings.Contains(strings.ToLower(r.Comment), reason) {
			continue
		}
		matched = append(matched, r)
	}
	limit := in.Limit
	if limit <= 0 {
		limit = fwDrillLimit
	}
	if limit > fwDrillMax {
		limit = fwDrillMax
	}
	perm, temp := splitPermTemp(matched)
	rows := matched
	truncated := false
	if len(rows) > limit {
		rows = rows[:limit]
		truncated = true
	}
	filter := map[string]any{}
	if in.Country != "" {
		filter["country"] = in.Country
	}
	if in.ASN > 0 {
		filter["asn"] = in.ASN
	}
	if in.Reason != "" {
		filter["reason"] = in.Reason
	}
	return map[string]any{
		"view":      "drilldown",
		"filter":    filter,
		"matched":   len(matched),
		"returned":  len(rows),
		"truncated": truncated,
		"permanent": perm,
		"temporary": temp,
		"by_asn":    topASNs(matched, fwDrillTopN),
		"rows":      rows,
	}
}

func splitPermTemp(rows []fwBlockRow) (perm, temp int) {
	for _, r := range rows {
		if r.Permanent {
			perm++
		} else {
			temp++
		}
	}
	return perm, temp
}

func distinctCountries(rows []fwBlockRow) int {
	seen := map[string]bool{}
	for _, r := range rows {
		if r.Country != "" {
			seen[r.Country] = true
		}
	}
	return len(seen)
}

type fwCountRow struct {
	Country string `json:"country"`
	Count   int    `json:"count"`
}

func topCountries(rows []fwBlockRow, topN int) []fwCountRow {
	m := map[string]int{}
	for _, r := range rows {
		c := r.Country
		if c == "" {
			c = "(unknown)"
		}
		m[c]++
	}
	out := make([]fwCountRow, 0, len(m))
	for c, n := range m {
		out = append(out, fwCountRow{Country: c, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Country < out[j].Country
	})
	if len(out) > topN {
		out = out[:topN]
	}
	return out
}

type fwASNRow struct {
	ASN     uint   `json:"asn"`
	ASNName string `json:"asn_name,omitempty"`
	Count   int    `json:"count"`
}

func topASNs(rows []fwBlockRow, topN int) []fwASNRow {
	type agg struct {
		name  string
		count int
	}
	m := map[uint]*agg{}
	for _, r := range rows {
		a := m[r.ASN]
		if a == nil {
			a = &agg{name: r.ASNName}
			m[r.ASN] = a
		}
		if a.name == "" && r.ASNName != "" {
			a.name = r.ASNName
		}
		a.count++
	}
	out := make([]fwASNRow, 0, len(m))
	for asn, a := range m {
		out = append(out, fwASNRow{ASN: asn, ASNName: a.name, Count: a.count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ASN < out[j].ASN
	})
	if len(out) > topN {
		out = out[:topN]
	}
	return out
}

type ipLocateInput struct {
	IP string `json:"ip" jsonschema:"the source IP (or CIDR) to locate across every block source"`
}

func registerIPLocate(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "ip_locate",
		Description: "Where — and WHY — an IP is blocked across ALL sources on this node: nft, cfm.deny, fail2ban, imunify360. Each hit carries source, list/set/jail, action, the matched entry, and the REASON when the source records one — notably cfm.deny keeps the autoblock reason (e.g. \"autoblock: portscan (N distinct ports) … at <time>\"). This is the `cfm which/search <ip>` equivalent, and the tool that explains a firewall_blocks ban whose nft entry has no comment: the reason lives in cfm.deny, which this reads. (detection_history only covers WAF/challenge/webdet events — portscan/detector autoblocks written to cfm.deny won't show there, but will here.) no_ban names what puts the IP on the ignore list (cfm.ignore, feed:<name>, or \"unblock grace\" for 65 minutes after an unblock: never banned automatically; no port opened). Admin-only, read-only; accepts an IP or CIDR.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ipLocateInput) (*mcp.CallToolResult, any, error) {
		// Schema enforces presence; this also rejects present-but-empty ("ip":"").
		if strings.TrimSpace(in.IP) == "" {
			return nil, nil, errRequired("ip")
		}
		return dispatchJSON(ctx, d, "/search", url.Values{"ip": {in.IP}})
	})
}

type nftCountersInput struct {
	Nonzero bool `json:"nonzero,omitempty" jsonschema:"only return counters that have matched at least one packet (hide idle rules)"`
}

func registerFirewallCounters(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "nft_counters",
		Description: "nftables named-counter view (read-only): how much traffic each L3/L4 firewall RULE is matching in `table inet cfm`, grouped by family — portflood, connlimit, synflood (SYN rate), ppsflood (packet rate), hardening (badflags/icmp/new-conn-rate drops), smtpblock. This is the RULE-match volume, distinct from firewall_blocks (which lists the blocked-IP sets). Answers \"which firewall rules are actually firing, and how hard?\" — e.g. a spiking portflood_80_tcp or synrate counter points at an active L3/L4 flood. Note: this does NOT reflect panel/web WAF or bridge enforcement (those are edge-layer 403 denials, not nftables rules — use waf_activity / waf_fp_hunt for those). Reads on the default exec-nft backend; on the nftlib backend it returns available:false. Pass nonzero=true to hide idle counters.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in nftCountersInput) (*mcp.CallToolResult, any, error) {
		var q url.Values
		if in.Nonzero {
			q = url.Values{"nonzero": {"1"}}
		}
		return dispatchJSON(ctx, d, "/api/v1/firewall/counters", q)
	})
}

func registerFirewallSelfTest(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "firewall_selftest",
		Description: "nftlib firewall self-diagnostics (read-only): the recent EnsureBase calls with their time split into lock_wait_ms (contention on the backend mutex), nl_work_ms (netlink add+flush — kernel round-trip time) and cli_work_ms (the `nft` CLI part: a read of the input chain, plus one write when base rules are missing), the worst call in the window, and the latest per-set feed writes (elems, dur, error; self_v4/self_v6 too, which EnsureBase refreshes); plus `netlink`, which covers every netlink call the backend makes (reads like the heartbeat's DNAT probe and batch writes, not just EnsureBase; the nft CLI calls some paths make are not included): each call runs on its own socket, and READS carry a deadline (op_timeout_ms) so a stuck read fails and releases the backend lock instead of holding it forever — writes carry none, because the kernel may still commit a batch a deadline would report as failed. timeouts>0 means a read got no answer for that long; slow_recent/last_timeout name the call (GetRules, Flush, …) and when; errors also counts routine not-found lookups, so watch timeouts, not errors. Use to root-cause an nftlib node whose EnsureBase duration climbs over a run (rising lock_wait ⇒ contention from a slow/failed feed write; rising nl_work ⇒ the kernel side slowing down), a node whose firewall operations stall (netlink.timeouts), or a feed that never applies (a large set write erroring with 'message too long'). `available:false` on the exec-nft backend (it doesn't record this). Both engines add `host_probe`, `frag6_guard` and `icmp_err_guard` (same fields; the CVE-2026-157840 \"ConfusedTCP\" guard: ip cfm_icmp_err_guard, ICMP_ERR_GUARD, drops = ICMP errors that quoted 127.0.0.6, and any above 0 is an attack attempt worth a look). frag6_guard: the CVE-2026-139281 IPv6 fragment guard (ip6 cfm_frag6_guard, FRAG6_GUARD) — wanted (on/off/on by default), state at the last minute's check (current; absent; not_current; stuck = still not current right after the daemon wrote it, so it stopped rewriting it; unread), drops (fragments dropped since it was installed) and last_error. wanted on with any state but current means the node is exposed on an unpatched kernel.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/firewall/selftest", nil)
	})
}

func registerBlocklistFeeds(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "blocklist_feeds",
		Description: "The node's EXTERNAL blocklist feeds (cfm.blocklists: cfm-web's MYBLOCK/MYALLOW lists plus third-party lists like Spamhaus DROP) and whether each is actually refreshing: per feed its name, type (BLOCK/ALLOW/IGNORE), URL (query redacted), interval, last_fetch, last_ok (last successful download), last_apply (last write to nft: when the content changed, or the forced re-apply of unchanged content every 6h), last_http status, last_error, and last_v4/last_v6 entry counts; plus `failing` (feeds whose last attempt errored). `api_origin` marks a feed on the cfm.conf API_URL host, which the node pulls with its AUTH_TOKEN; `token_sent` says the last fetch really carried it (the token itself is never shown). api_origin reflects the CURRENT credential and token_sent the LAST fetch, so api_origin=true with token_sent=false means the feed has not been fetched yet (last_fetch zero), API_URL/AUTH_TOKEN changed since that fetch (the token goes out from the next one, up to one interval later), or token_rejected is set (the retry went out without it). `token_rejected` (with cfm-web's reason, e.g. 'Invalid token' / 'IP address mismatch' / a usage limit) means cfm-web REFUSED the node's AUTH_TOKEN and the list was pulled again without it — it still refreshes only through the IP-only fallback, so fix the token (cfm-web Tokens: value, IP pin, usage limit) before that fallback is turned off. The top-level `token_rejected` counts such feeds (they do NOT count in `failing` while the retry succeeds); a `last_error` starting 'retried without token:' means the retry failed too. A cfm-web feed with api_origin=false is on a different host, scheme or port than API_URL and so pulls without the token, relying on cfm-web's IP-only fallback; its 401/403 error says 'no Token sent' and why. URL query and userinfo are redacted in url and last_error; a key embedded in the URL PATH is not. Answers 'are the fleet blocklists still updating, and are the cfm-web feeds authenticated?'. Read-only; the entries themselves are in firewall_blocks.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/firewall/feeds", nil)
	})
}

type netfilterPathInput struct {
	Hook   string `json:"hook,omitempty" jsonschema:"optional hook filter: ingress,prerouting,input,forward,output,postrouting,egress"`
	Family string `json:"family,omitempty" jsonschema:"optional nftables family filter: ip,ip6,inet,bridge,arp,netdev"`
	Proto  string `json:"proto,omitempty" jsonschema:"optional NAT-rule protocol filter: tcp or udp"`
	DPort  *int   `json:"dport,omitempty" jsonschema:"optional destination-port filter (1-65535)"`
}

func registerNetfilterPath(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "netfilter_path",
		Description: "Host-wide nftables hook-order and NAT/redirect view (read-only), including CFM, Imunify/WebShield, iptables-nft and other tables. Returns base chains sorted by actual numeric priority, statically reachable NAT/DNAT/redirect rules, configured-vs-runtime CFM priority drift, equal-priority ambiguity, and ordered overlaps for selected traffic. Safety bounds or unsupported verdict maps are explicit warnings. Uses terse nft JSON, so large blocklist SET ELEMENTS are never returned. Use hook=prerouting and proto/dport (for example tcp/443) to explain which base redirect chain runs first.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in netfilterPathInput) (*mcp.CallToolResult, any, error) {
		filters := netfilterdiag.Filters{Hook: strings.ToLower(strings.TrimSpace(in.Hook)), Family: strings.ToLower(strings.TrimSpace(in.Family)), Proto: strings.ToLower(strings.TrimSpace(in.Proto))}
		if in.DPort != nil {
			if *in.DPort <= 0 {
				return nil, nil, fmt.Errorf("invalid destination port %d", *in.DPort)
			}
			filters.DPort = *in.DPort
		}
		if err := netfilterdiag.ValidateFilters(filters); err != nil {
			return nil, nil, err
		}
		q := url.Values{}
		setStr(q, "hook", filters.Hook)
		setStr(q, "family", filters.Family)
		setStr(q, "proto", filters.Proto)
		setInt(q, "dport", filters.DPort)
		return dispatchJSON(ctx, d, "/api/v1/firewall/path", q)
	})
}

func registerDetectorsStatus(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "detectors_status",
		Description: "Runtime status of CFM's detector framework (ssh/exim/dovecot/ftp/mysql/modsec/health/…): which detectors are enabled and running, and a summary of recent activity.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/detectors/status", nil)
	})
}

type systemHealthInput struct {
	Since string `json:"since,omitempty" jsonschema:"for the anomalies section: RFC3339 timestamp or duration like 1h; omit for the default window"`
}

func registerSystemHealth(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "system_health",
		Description: "System health snapshot (load, memory, disk, service/edge liveness, ingest) plus any recently detected health anomalies. The \"is the node/edge healthy?\" view.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in systemHealthInput) (*mcp.CallToolResult, any, error) {
		aq := url.Values{}
		setStr(aq, "since", in.Since)
		out := map[string]any{
			"snapshot":  section(ctx, d, "/api/v1/health/snapshot", nil),
			"anomalies": section(ctx, d, "/api/v1/health/anomalies", aq),
		}
		b, err := marshal(out)
		if err != nil {
			return nil, nil, err
		}
		return textResult(b), nil, nil
	})
}

type processListInput struct {
	Top     int    `json:"top,omitempty" jsonschema:"how many busiest matching processes to return; default 15, max 200. With no filters this is the original top-like process_list behaviour"`
	Match   string `json:"match,omitempty" jsonschema:"case-insensitive substring match on the process command name (COMM); applied before the top limit so idle matching processes are not lost"`
	PID     int    `json:"pid,omitempty" jsonschema:"exact positive process ID to inspect; applied before the top limit"`
	Details bool   `json:"details,omitempty" jsonschema:"include direct child PIDs plus bounded, best-effort sanitized argv for returned processes; default false. Raw cmdline is never returned"`
}

func registerProcessList(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "process_list",
		Description: "The busiest processes on the node right now (top-like: pid, ppid, user, state, %cpu, %mem, rss, threads, command name), newest CPU sample. With no filters it preserves the original process_list behaviour. Use match=<comm substring> or pid=<pid> to inspect a process even when it is idle; filters are applied before the top limit. Set details=true to add direct child PIDs and bounded, best-effort sanitized argv. The default view still exposes command NAME only; raw /proc/<pid>/cmdline is never returned.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in processListInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "top", in.Top)
		setStr(q, "match", in.Match)
		setInt(q, "pid", in.PID)
		if in.Details {
			q.Set("details", "1")
		}
		return dispatchJSON(ctx, d, "/api/v1/system/processes", q)
	})
}

func registerListeningPorts(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "listening_ports",
		Description: "Listening TCP/UDP sockets on the node and the process that owns each — the `ss -tlnp` view, grouped by (proto, port, process): each group has the owning command name + pid, a count of bind addresses, and a bounded address sample (just the wildcard when it binds 0.0.0.0/::). Use to confirm the edge/daemon/panel are actually listening, spot an unexpected open port, or see who owns :443. Owning command + bind addresses only; no connections or peers.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/system/listeners", nil)
	})
}

type dmesgTailInput struct {
	Lines int    `json:"lines,omitempty" jsonschema:"how many recent kernel-ring lines to return; default 80, max 1000"`
	Grep  string `json:"grep,omitempty" jsonschema:"case-insensitive substring filter (e.g. 'oom', 'segfault', 'I/O error', 'nft'); omit for all"`
}

func registerDmesgTail(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "dmesg_tail",
		Description: "Tail the kernel ring buffer (dmesg): OOM kills, I/O/disk errors, segfaults, nftables drops, hardware/driver messages. The \"why did it OOM/crash/reset?\" view that the health snapshot can't answer. Use grep to focus (e.g. 'oom', 'segfault', 'error').",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in dmesgTailInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setInt(q, "lines", in.Lines)
		setStr(q, "grep", in.Grep)
		return dispatchJSON(ctx, d, "/api/v1/system/dmesg", q)
	})
}

type serviceStatusInput struct {
	Units string `json:"units,omitempty" jsonschema:"comma-separated systemd units to check (e.g. 'cfm,mariadb,exim'); a bare name is treated as '.service'. Omit to get the curated CFM + hosting-stack set (cfm, edge, db, mail, dns, ftp, ssh, panel), with not-installed units elided."`
}

func registerServiceStatus(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "service_status",
		Description: "systemd unit status (structured `systemctl status`): for each unit whether it's loaded, active, enabled-at-boot, its sub-state, main pid, memory, restart count and how long it's been up. Use to confirm cfm/the edge/mysql/mail are actually running and to spot a flapping service (high restart count). Omit units for the curated CFM + hosting-stack set; pass units= to check specific ones (an explicitly named unit that isn't installed is reported as not-found).",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in serviceStatusInput) (*mcp.CallToolResult, any, error) {
		q := url.Values{}
		setStr(q, "units", in.Units)
		return dispatchJSON(ctx, d, "/api/v1/system/services", q)
	})
}
