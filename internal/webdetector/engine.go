// internal/webdetector/engine.go
package webdetector

import (
	"cfm/internal/ipkey"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"net"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/enrich"
	"cfm/internal/logging"
	"cfm/internal/proxyipfilter"
	"cfm/internal/telemetry"
	"cfm/internal/tlsfp"
	"cfm/internal/unblock"
)

// LogRec is one TSV log line parsed.
type LogRec struct {
	TS      float64
	IP      string
	Host    string
	Method  string
	URI     string
	Proto   string
	Status  int
	Bytes   int64
	RT, URT float64
	UA      string
	Ref     string
	// Upstream is true when the urt column held a value (not "-"): the edge
	// proxied the request and an upstream answered it — the site's origin OR
	// CFM's own challenge server (see UpstreamName). A request the edge
	// answered itself (WAF/IP block, cache hit) has no upstream.
	// Kept apart from URT because a fast origin logs "0.000" and a retried
	// one "0.1, 0.2" (which URT parses as 0). The combined format and the
	// Apache origin log never set it.
	Upstream bool
	// UpstreamName is the edge's $cfm_upstream (cfm-edge's line, column 12):
	// "cfm_apache*" is the site's origin, "cfm_challenge" CFM's own challenge
	// server (a challenged request HAS an upstream time),
	// "cfm_challenge_resume" a challenged POST the edge stored for replay and
	// answered with a 303 to the challenge (no upstream), "cfm_own" the
	// challenge page and the verify themselves (web listeners; a panel
	// listener's keeps its "cfm_panel_<port>"). "-" when the edge
	// routed nowhere it names; empty when the line had no such column (an
	// edge on the older 12-column module, the combined format).
	UpstreamName string
	// Bypass is the edge's $cfm_bypass_ip (cfm-edge's line, column 13): the client
	// is on challenge_waf_bypass.conf, which cfm.lua Step 0 passes before any
	// challenge ("1" a crawler, "2" a CDN; a vhost lockdown withdraws only the
	// "1" kind's, at the edge). False when the line had no such column (an
	// older module, a file tailer).
	Bypass bool
	// Auth is the edge's login-facts field (cfm-edge's line, column 14, sent on a
	// login POST only): "<TAG>;li=<0|1>[;a=<action>];l=<location path>;c=<
	// cookie names>". The daemon decides the outcome (authOutcome). Empty on
	// every other line, and on any line from an older module or a file
	// tailer. Read with parseAuthField.
	Auth string
	// Form is the edge's form-facts field (cfm-edge's line, column 15, the 16th
	// field, sent on a POST its form gate takes only): "b=<0|1>;ac=<0|1>;
	// aj=<0|1>;j=<0|1>;f=<field names>" (docs/form-abuse.md §4). Empty on every other line,
	// and on any line from an older module or a file tailer. Read with
	// parseFormField.
	Form string
	// Pixel is true on the daemon's own answer to the challenge page's pixel
	// (isPixelLine), to one of its other sub-resources (isResourceLine,
	// challenge_v2_resources.go) or to one of its traps (isTrapLine,
	// challenge_v2_traps.go), decided from the line's raw fields before they
	// are lower-cased: a log-only reading the engine does not count (the
	// traffic mix counts it as another edge answer, tmOutcome). Only the edge's socket line sets it (parseSocketTSV).
	Pixel bool
	// ConnReq / TLSResumed are from the edge's ingest extension column
	// (cfm-edge's line, column 16, the 17th field: a JSON object, ingest_ext.go):
	// $connection_requests (this request's number on its connection; 0 =
	// not reported) and $ssl_session_reused (1 resumed, 0 a full handshake,
	// -1 not reported: plain HTTP, an older module, a file tailer).
	ConnReq    int
	TLSResumed int8
	// JA4N / TLSRTT / TCPFP: the stack per request from the same column
	// (ingest_ext.go, step 2); "" = not reported.
	JA4N, TLSRTT, TCPFP string
	// QTP: the QUIC transport parameters' fingerprint from the same column
	// (ingest_ext.go; HTTP/3 only); "" = not reported.
	QTP string
	// Hdr / HdrKnown: the browser-header presence bits (header_readings.go,
	// step 3); HdrKnown false = not reported (the zero value of a LogRec
	// built elsewhere never reads as "no headers").
	Hdr      uint8
	HdrKnown bool
	// CookiesKnown / Cookies: the count of site cookie names the request
	// carried (header_readings.go, step 4); CookiesKnown false = not
	// reported (the zero value never reads as "no cookies").
	Cookies      int8
	CookiesKnown bool
	// Platform / AcceptLang / Accept / H2 / H2Known: the page hints and the
	// HTTP/2 fingerprint's hash (ingest_ext.go, 2026-12-14; the client
	// ledger reads them).
	Platform   byte
	AcceptLang string
	Accept     byte
	H2         uint32
	H2Known    bool
	// Proxied: the request reached the edge through a trusted proxy (the
	// ingest's "px"); its header bits and cookies are booked apart
	// (header_readings.go px_*).
	Proxied bool
	// distVhost: set by ingest from distributedVhost.observe, read by the
	// client ledger (dv).
	distVhost bool
	// urlCrawl: the pattern urlCrawl.observe returned, read by the client
	// ledger (uc).
	urlCrawl string
	// TCPRTT: $tcpinfo_rtt in microseconds on a connection's first request
	// (rtt_readings.go, step 5); 0 = not reported.
	TCPRTT uint32
	// CacheStatus / CacheWhy / CacheCookie / CacheWrote: the Site Cache's part
	// of the line (ingest_ext.go cs, cy, cn, cw; site_cache_history.go).
	CacheStatus byte
	CacheWhy    string
	CacheCookie string
	CacheWrote  int8
	// HdrOrder / HdrOrderN: the header order's hash and count on a GET for
	// a page (hdrorder_readings.go, step 6); HdrOrderN 0 = not reported.
	HdrOrder  uint32
	HdrOrderN uint8
}

// parseTSV reads the 12-column TSV of the file tailers (access_cfm_tsv.log,
// log_format cfm_tsv; httpd-cfm.conf): ts ip host method uri proto status
// bytes rt urt ref ua. Those formats log raw TABs from the Referer and UA
// (escape=none), so anything past column 11 is the UA, as it always was:
// no 13th column is ever read from a file.
func parseTSV(line string) (LogRec, bool) { return parseTSVCols(line, false) }

// parseSocketTSV reads a line of the edge's ingest socket (cfm-edge), which
// strips TABs from every field and may add a 13th column, the upstream name,
// taken as written, a 14th, the bypass flag, on a login POST a 15th, the
// login outcome (LogRec.Auth), and on a POST the edge's form gate takes a
// 16th, the form facts (LogRec.Form; the 15th is then "-" when the POST is
// not a login); an edge still on an older module sends 12, 13 or 15. A 17th,
// the extension column (a JSON object, ingest_ext.go), always at that place:
// the 15th and 16th are then "-" where they carry nothing. The socket hands over newline-terminated records only
// (serveConn), so a record cut off mid-send never reads as a shorter one.
func parseSocketTSV(line string) (LogRec, bool) { return parseTSVCols(line, true) }

func parseTSVCols(line string, upstreamCol bool) (LogRec, bool) {
	n := 12
	if upstreamCol {
		n = 18 // one more than read: a future 18th column stays out of the 17th
	}
	f := strings.SplitN(line, "\t", n)
	if len(f) < 12 {
		return LogRec{}, false
	}
	upName := ""
	if len(f) >= 13 {
		upName = f[12]
	}
	bypass := len(f) >= 14 && (f[13] == "1" || f[13] == "2")
	auth := ""
	if len(f) >= 15 && f[14] != "-" {
		auth = f[14]
		if len(auth) > maxAuthField {
			auth = auth[:maxAuthField]
		}
	}
	form := ""
	if len(f) >= 16 && f[15] != "-" {
		form = f[15]
		if len(form) > maxFormField {
			form = form[:maxFormField]
		}
	}
	ext := ingestExt{TLSResumed: -1, Cookies: -1}
	if len(f) >= 17 {
		ext = parseIngestExt(f[16])
	}
	ts, _ := strconv.ParseFloat(f[0], 64)
	st, _ := strconv.Atoi(f[6])
	by, _ := strconv.ParseInt(f[7], 10, 64)

	rt, _ := strconv.ParseFloat(zero(f[8]), 64)
	// If Apache wrote microseconds via %D, normalize to seconds.
	if rt > 10000 {
		rt = rt / 1_000_000.0
	}
	if ext.CacheStatus == 's' {
		// An old copy, given at once: nginx logs the request when the fetch
		// behind it ends, which its visitor did not wait for.
		rt = 0
	}
	ut := parseUpstreamTime(f[9])

	return LogRec{
		TS:     ts,
		IP:     f[1],
		Host:   strings.ToLower(f[2]),
		Method: strings.ToLower(f[3]),
		URI:    strings.ToLower(f[4]),
		Proto:  strings.ToLower(f[5]),
		Status: st,
		Bytes:  by,
		RT:     rt,
		URT:    ut,
		UA:     strings.ToLower(f[11]),
		Ref:    strings.ToLower(f[10]),

		Upstream:     f[9] != "" && f[9] != "-",
		UpstreamName: upName,
		Bypass:       bypass,
		Auth:         auth,
		Form:         form,
		CacheStatus:  ext.CacheStatus,
		CacheWhy:     ext.CacheWhy,
		CacheCookie:  ext.CacheCookie,
		CacheWrote:   ext.CacheWrote,
		Pixel:        upstreamCol && isVerifyBeaconLine(f[3], f[4], st, by),
		ConnReq:      ext.ConnReq,
		TLSResumed:   ext.TLSResumed,
		JA4N:         ext.JA4N,
		QTP:          ext.QTP,
		TLSRTT:       ext.TLSRTT,
		TCPFP:        ext.TCPFP,
		Hdr:          ext.Hdr,
		HdrKnown:     ext.HdrKnown,
		Cookies:      max(ext.Cookies, 0),
		CookiesKnown: ext.Cookies >= 0,
		Proxied:      ext.Proxied,
		Platform:     ext.Platform,
		AcceptLang:   ext.AcceptLang,
		Accept:       ext.Accept,
		H2:           ext.H2,
		H2Known:      ext.H2Known,
		TCPRTT:       ext.TCPRTT,
		HdrOrder:     ext.HdrOrder,
		HdrOrderN:    ext.HdrOrderN,
	}, true
}

// parseUpstreamTime reads the edge's $upstream_response_time: one value, or
// one per upstream tried ("0.100, 0.200" after a retry, "0.1 : 0.2" across an
// internal redirect), which it sums, so a retried request keeps its origin
// time instead of reading as 0. "-", unparsable, negative and infinite parts
// count 0.
func parseUpstreamTime(s string) float64 {
	var sum float64
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ':' || r == ' ' }) {
		if v, err := strconv.ParseFloat(part, 64); err == nil && v > 0 && !math.IsInf(v, 0) {
			sum += v
		}
	}
	return sum
}

func zero(s string) string {
	if s == "" || s == "-" {
		return "0"
	}
	return s
}

// isBotUA κάνει ένα απλό substring-based detection για bot-like UAs.
// Το χρησιμοποιούμε και στο short drilldown και στο short snapshot (MiniMetrics).
func isBotUA(ua string) bool {
	sub := []string{
		"bot", "spider", "crawl", "scanner",
		"ahrefs", "semrush",
		"python-requests", "curl", "wget",
		"headless", "puppeteer",
	}
	l := strings.ToLower(ua)
	for _, s := range sub {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

type bucketSW struct {
	from, to time.Time
	total    int

	c2xx int
	c3xx int
	c4xx int
	c5xx int
	c401 int
	c403 int
	c404 int
	c500 int
	c502 int
	c503 int
	c504 int
	c499 int

	// Method mix
	cGET   int
	cPOST  int
	cHEAD  int
	cOTHER int

	sumRT    float64 // of the timed requests
	timed    int     // every request but the WebSockets (101)
	sumBytes int64

	ips map[string]int

	// ipsExempt counts, per IP, the requests of a client a vhost-wide
	// challenge cannot reach (vhostChallengeExemptClient: the bypass list, a
	// verified good bot, the operator exclude file), or that an armed client
	// policy already holds (policyHoldsClient). An IP all of whose
	// requests in the window are exempt is left out of UniqueIPs
	// (countedUniqueIPs): it drives the vhost challenge on, yet passes it, so
	// only humans would see the challenge it set off. Everything else keeps
	// reading ips.
	ipsExempt map[string]int
	// exemptReq / exemptBot (P3 shadow, docs/challenge-arming.md §5.3): of the
	// requests counted in ipsExempt, all of them and those with a bot UA
	// (isBotUA, main ingest only: the uas map is filled there), so the bot
	// ratio can be read with the exempt crawlers left out (bot_nc /
	// score_nc). Read by nothing that decides.
	exemptReq int
	exemptBot int

	// ipsHeld counts, per IP, the requests of a client the group challenge
	// holds on this vhost, own and exempt ones aside (uniq_no_group=, shadow,
	// group_count_shadow.go).
	ipsHeld map[string]int

	// ipsDyn counts DYNAMIC requests per IP only — static assets (css/js/img/
	// fonts, isStaticAssetPath) excluded. Signal C (abuse_shadow rate outlier)
	// reads this, NOT ips: one human pageview on an asset-heavy theme is 40-60
	// static requests, so counting them made a normal shopper read as a rate
	// outlier (the 2026-08 FP — Greek residential IPs on small WooCommerce shops
	// logged at 300-900× the vhost median, almost entirely .css). The enforced
	// uniqIP path deliberately keeps using ips (all requests). Server-to-server
	// endpoints (isChallengeExemptEndpoint: WooCommerce REST, payment webhooks)
	// are left out too (countsTowardRateOutlier): an integration polling a quiet
	// shop read as a 24-31x outlier every hour (vol2.gr, 2026-11-18).
	ipsDyn map[string]int

	// Signal C's cost tier (abuse_shadow.go), maintained with ipsDyn and only
	// while it is: ipsStatic counts an IP's static-asset requests (a browser
	// fetches them, a scraper of HTML pages does not), ipsDynOrigin the origin
	// seconds its ipsDyn requests cost (originSeconds), and originSec the
	// origin seconds of every request in the bucket, for the node-wide
	// origin_busy the shadow line reports as the pressure context.
	ipsStatic    map[string]int
	ipsDynOrigin map[string]float64
	originSec    float64
	// staticTotal counts every static-asset request in the bucket (any IP),
	// for the vhost's own static share on the line (host_static=): a vhost
	// behind a CDN, or with its assets on another host, serves next to none
	// at the edge, so its visitors read static=0 too.
	staticTotal int
	// upstreamSeen is set once a request in the bucket reported where the
	// edge sent it (upstreamReported); without it origin time is unmeasured.
	upstreamSeen bool

	// Keep a few representative raw lines per IP for alert samples.
	// (We store the first line seen per IP per bucket.)
	ipSample map[string]string

	ips403     map[string]int
	ips404     map[string]int
	ipsAgent   map[string]int
	ipsMalPath map[string]int
	ipsMalRule map[string]map[int]int // ip -> ruleIndex -> count

	ips403WAF map[string]int // WAF-origin 403s (from the edge's cfm_waf.lua via observe)

	// Challenge paths counters (for "challenge-only" actions)
	ipsChalPath map[string]int
	ipsChalRule map[string]map[int]int // ip -> ruleIndex -> count

	// Lightweight per-IP counters for challenge thresholds
	ips4xx  map[string]int
	ips5xx  map[string]int
	ipsPOST map[string]int
	ipsNoUA map[string]int
	// ipsChalExempt: requests the per-IP challenge triggers leave out of the
	// IP's total (isWooAdminAPIPath), so they set no rate or ratio either.
	ipsChalExempt map[string]int
	// ipsUniqUA: UA churn (CHALLENGE_UNIQUA): ip -> its distinct UA hashes
	// (hash64 of the lowercased UA), at most CHALLENGE_UNIQUA_CAP each and
	// maxUAIPsPerBucket addresses a bucket. A slice, not a set: most
	// addresses send one UA, and a one-entry map costs several times more.
	ipsUniqUA map[string][]uint64

	// 40x combo support (403+404) for IP-level detectors
	ips40x     map[string]int
	ip40xPaths map[string]map[uint64]struct{}

	// NEW: unique signals (memory-safe via hash sets with cap)
	ipUniqPaths map[string]map[uint64]struct{} // ip -> set(hash(path))
	ipUniqHosts map[string]map[uint64]struct{} // ip -> set(hash(host))

	uas   map[string]int
	refs  map[string]int // capped at maxRefsPerBucket distinct (refsOtherKey past it; "(direct)" never)
	paths map[string]int

	// vhost_profile readings (abuse_shadow_vhost_profile_short.go), plain
	// counters on every request: dynamic requests (static assets excluded),
	// those with no Referer, those whose log line carried the protocol and
	// those over HTTP/1.x; requests with a protocol, those over HTTP/1.0,
	// those of them whose UA claims a browser (mozilla/, not a bot UA), and
	// the addresses that sent HTTP/1.0 (allocated on the first one).
	cDyn        int
	cDynDirect  int
	// cDynRefInt: dynamic requests whose Referer is the vhost itself (its
	// apex or www.): navigation inside the site (vhost_features ref_int).
	cDynRefInt int
	// The connection readings (ingest_ext.go, ABUSE_SHADOW): requests whose
	// line reported $connection_requests (connKnown) and those that opened
	// their connection (connNew, the first request on it); of those that
	// opened a TLS connection with $ssl_session_reused reported (tlsNew),
	// the resumed ones (tlsResumed); and the addresses that sent a request
	// on a reused connection (ipsReuse, allocated on the first one).
	connKnown, connNew  int
	tlsNew, tlsResumed  int
	ipsReuse            map[string]struct{}
	ipsConn             map[string]int // lines per address that reported it
	// The stack per new connection, tallied per address (stack_readings.go),
	// and the browser-header presence per address (header_readings.go).
	// Allocated on the first one, with ABUSE_SHADOW only.
	ipStack map[string]stackTally
	ipHdr   map[string]uint8
	ipRTT   map[string]uint32  // per address: its lowest TCP RTT, µs (rtt_readings.go)
	ipHO    map[string]hoTally // per address: its page header order (hdrorder_readings.go)
	ipCk    map[string]uint16  // page requests with "ck" (15 bits) | a site cookie seen (0x8000)
	// ipHdrPx / ipCkPx: the same for requests a trusted proxy relayed
	// (header_readings.go px_*), apart until a read shows the proxy passes
	// the headers intact.
	ipHdrPx map[string]uint8
	ipCkPx  map[string]uint16
	// The edge's own endpoints (isEdgeOwnEndpoint: the exact challenge page,
	// verify and admin auth check), counted so the vhost's crowd readings can
	// leave them out of what they read as the site's traffic: cOwn / cHeadOwn
	// their logged / HEAD requests, uasOwn their requests per UA, ipsOwn
	// their requests per address (inside ipsDyn, which Signal C keeps reading
	// whole). Kept only while some do arrive.
	cOwn, cHeadOwn int
	uasOwn         map[string]int
	ipsOwn         map[string]int
	// own: the own requests' status, method, bytes, addresses and paths,
	// which score_no_own, the automatic arm's reading, takes out
	// (own_score_shadow.go).
	own *ownTally
	cDynProto   int
	cDynH1      int
	cProto      int
	cH10        int
	cH10Browser int
	ipsH10      map[string]struct{}
	// ipsBotUA: the addresses that sent a bot UA (isBotUA) in this bucket,
	// at most maxBotUAIPsPerBucket (allocated on the first one): the
	// vhost_profile / auto_on ips_botua reading, how much of a vhost's
	// address count is self-declared bots (vhost_arm_ledger.go, P3).
	ipsBotUA map[string]struct{}
	// ipsUA: each address's UA in this bucket for the would_target / shift=
	// UA kind (abuse_shadow_vhost_target.go): hash64 of the lowercased UA
	// (the uas keys, which resolve it back), 0 once it sent a second one,
	// at most maxUAIPsPerBucket addresses. Kept with ABUSE_SHADOW only
	// (allocated on the first one), apart from the UA-churn rule's
	// ipsUniqUA, which CHALLENGE_UNIQUA_MIN alone keeps.
	ipsUA map[string]uint64

	// Facet (Signal F) accounting, maintained ONLY when the abuse-shadow facet
	// signal is enabled, over ONE consistent universe: dynamic requests with
	// static assets excluded. All three move together in the same ingest branch so
	// the emit's expansion ratio (fullURIs/facetPaths) and repeat ratio
	// (facetTotal/fullURIs) are internally consistent — the numerator, denominator
	// and total never straddle the static/dynamic boundary. Off by default → nil
	// maps, zero hot-path cost.
	//
	//   fullURIs   — distinct FULL URLs (path+query): what `paths` (base-path only)
	//                cannot see. A faceted-URL flood has few distinct base paths but
	//                a huge distinct-full-URL count. Capped, so it stays small on
	//                normal vhosts and only fills toward the cap under a real flood.
	//   facetPaths — distinct BASE paths over the SAME dynamic universe (NOT
	//                b.paths, which also counts static assets and would dilute the
	//                denominator by a per-vhost amount, shifting the effective
	//                expansion threshold between vhosts).
	//   facetTotal — dynamic request count (with repeats) for the repeat ratio.
	fullURIs   map[uint64]struct{}
	facetPaths map[uint64]struct{}
	facetTotal int

	// Normalized-UA aggregation for the bot-top / UA emergency surface.
	// Keys are NormalizeUA(rawUA). uasNormReqs is the per-bucket request
	// count; uasNormIPs is a capped IP set and uasNormPaths a capped
	// path-count map per normalized UA (both gated — see ingest).
	uasNormReqs  map[string]int
	uasNormIPs   map[string]map[string]struct{}
	uasNormPaths map[string]map[string]int

	// subnet behavioral aggregation (IPv4 /24 etc)
	subnetReqs      map[string]int                 // subnet -> req count
	subnetIPs       map[string]map[string]struct{} // subnet -> distinct IPs
	subnetUniqPaths map[string]map[uint64]struct{} // subnet -> uniq paths
	subnetUniqHosts map[string]map[uint64]struct{} // subnet -> uniq hosts
	subnetHostReqs  map[string]map[string]int      // subnet -> host -> req count

}

type hostState struct {
	buckets []bucketSW
	samples *core.SampleRing
}

// ShortRow is the short-window row for webtop.
type ShortRow struct {
	Host         string   `json:"host"`
	RPS          float64  `json:"rps"`
	R2xx         float64  `json:"rps_2xx"`
	R3xx         float64  `json:"rps_3xx"`
	R4xx         float64  `json:"rps_4xx"`
	R5xx         float64  `json:"rps_5xx"`
	R401         float64  `json:"rps_401"`
	R403         float64  `json:"rps_403"`
	R404         float64  `json:"rps_404"`
	R499         float64  `json:"rps_499"`
	UniqueIPs    int      `json:"unique_ips"`
	ErrRatio     float64  `json:"err_ratio"`
	Auth401Ratio float64  `json:"auth401_ratio"`
	ProcAvgSec   float64  `json:"proc_avg_sec"`
	Score        float64  `json:"score"`
	Reasons      []string `json:"reasons"`
	BytesRPS     float64  `json:"bytes_rps"`

	BotRatio      float64 `json:"bot_ratio"`
	UADiversity   float64 `json:"ua_diversity"`
	PathDiversity float64 `json:"path_diversity"`
	PostRatio     float64 `json:"post_ratio"`

	// SolverFarm is true while challenge_solver_farm currently sees a
	// distributed solver farm on this vhost. It is an external verdict stamped
	// onto the row, not an input to Score — see solverfarm_marks.go.
	SolverFarm bool `json:"solver_farm"`

	// ShadowOutliers is the live count of abuse_shadow rate-outlier IPs on this
	// vhost right now (concentration signal, shadow/log-only). Stamped onto the
	// row, not an input to Score — see abuse_shadow_marks.go. 0 when none/expired.
	ShadowOutliers int `json:"shadow_outliers"`

	// QueryCardinality is the live distinct-full-URL count (path+query) on this
	// vhost when the abuse_shadow facet signal has flagged it — the query-cardinality
	// expansion that PathDiversity is blind to (Signal F, shadow/log-only). Stamped
	// onto the row, not an input to Score — see abuse_shadow_facet_marks.go. 0 when
	// not flagged / expired.
	QueryCardinality int `json:"query_cardinality"`

	// AnomalyTells is the live anomaly badge (abuse_shadow_anomaly.go, P6 V0):
	// the tells that fired on the vhost's crowd. Stamped for ADMIN callers
	// only (decorateAnomaly*): the tells are operator policy. Empty when none.
	AnomalyTells []string `json:"anomaly_tells,omitempty"`

	// CostPressure is the live 5xx percent (1–100) on this vhost when the
	// abuse_shadow cost signal has flagged it — origin cost pressure, the symptom of
	// a flood (Signal G, shadow/log-only). Stamped onto the row, not an input to
	// Score — see abuse_shadow_cost_marks.go. 0 when not flagged / expired.
	CostPressure int `json:"cost_pressure"`

	// DCFraction is the live unverified-datacenter percent (1–100) on this vhost when
	// the abuse_shadow datacenter-fraction signal has flagged it (Signal H, verified-
	// gated, shadow/log-only). A corroborating feature, NEVER an adverse decision on
	// its own — see abuse_shadow_dcfrac_marks.go. 0 when not flagged / expired.
	DCFraction int `json:"dc_fraction"`
}

// TopKV for drilldown views.
type TopKV struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// HostDetail is the drill-down view for a single host over the short window.
type HostDetail struct {
	Host          string  `json:"host"`
	WindowSec     float64 `json:"window_sec"`
	TotalReq      int     `json:"total_req"`
	DirectPct     float64 `json:"direct_pct"`
	BotPct        float64 `json:"bot_pct"`
	PathDiversity float64 `json:"path_diversity"`
	UniquePaths   int     `json:"unique_paths"`
	UADiversity   float64 `json:"ua_diversity"`
	UniqueUAs     int     `json:"unique_uas"`
	PostRatio     float64 `json:"post_ratio"`
	ProcAvgSec    float64 `json:"proc_avg_sec"`

	// Short-window scoring for this vhost
	ShortScore   float64  `json:"short_score"`
	ShortReasons []string `json:"short_reasons"`

	TopIPs         []TopKV             `json:"top_ips"`
	TopAgents      []TopKV             `json:"top_agents"`
	TopReferrers   []TopKV             `json:"top_referrers"`
	TopPaths       []TopKV             `json:"top_paths"`
	EnrichedTopIPs []map[string]string `json:"enriched_top_ips,omitempty"`

	// Feature dump (για ML / debug)
	MedianPerIPRPS float64 `json:"median_per_ip_rps"`
	BytesRPS       float64 `json:"bytes_rps"`
	HotIPs         int     `json:"hot_ips"`
	FailureIndex   float64 `json:"failure_index"`
	UAEntropy      float64 `json:"ua_entropy"`
	PathEntropy    float64 `json:"path_entropy"`
	IPSkew         float64 `json:"ip_skew"`
}

// HotIPRow είναι global aggregated view per IP.
type HotIPRow struct {
	IP     string `json:"ip"`
	Req    int    `json:"req"`
	Vhosts int    `json:"vhosts"`
	// Client: the IPv6 /64 whose addresses Req adds up (IPSignals.Client).
	Client string `json:"client,omitempty"`

	PTR     string `json:"ptr,omitempty"`
	ASN     string `json:"asn,omitempty"`
	ASNName string `json:"asn_name,omitempty"`
	Country string `json:"country,omitempty"`
}

// IPDetail είναι short-window drilldown για ένα IP.
type IPDetail struct {
	IP        string  `json:"ip"`
	WindowSec float64 `json:"window_sec"`
	Req       int     `json:"req"`
	Vhosts    int     `json:"vhosts"`

	// per-vhost breakdown
	Hosts []TopKV `json:"hosts"`

	// απλό rate
	RPS float64 `json:"rps"`

	// 🔥 Long-window (EMA) view
	LongHorizonSec float64  `json:"long_horizon_sec,omitempty"`
	LongReq        int      `json:"long_req,omitempty"`
	LongVhosts     int      `json:"long_vhosts,omitempty"`
	LongRPS        float64  `json:"long_rps,omitempty"`
	LongScore      float64  `json:"long_score,omitempty"`
	LongReasons    []string `json:"long_reasons,omitempty"`

	// enrichment
	PTR     string `json:"ptr,omitempty"`
	ASN     string `json:"asn,omitempty"`
	ASNName string `json:"asn_name,omitempty"`
	Country string `json:"country,omitempty"`
}

// IPSignals είναι το "full" IP-level row με score & προτάσεις.
type IPSignals struct {
	IP string `json:"ip"` // an IPv6 client's busiest address
	// Client is the IPv6 /64 the row counts (firewall.CountKey), Addrs its
	// addresses in the window, busiest first (capped); empty for IPv4 and an
	// address counted on its own.
	Client  string   `json:"client,omitempty"`
	Addrs   []string `json:"addrs,omitempty"`
	Req     int      `json:"req"`
	Vhosts  int      `json:"vhosts"`
	RPS     float64  `json:"rps"`
	Score   float64  `json:"score"`
	Reasons []string `json:"reasons,omitempty"`

	PTR     string `json:"ptr,omitempty"`
	ASN     string `json:"asn,omitempty"`
	ASNName string `json:"asn_name,omitempty"`
	Country string `json:"country,omitempty"`

	Proposals []IPActionProposal `json:"proposals,omitempty"`
}

type IPActionProposal struct {
	Action     string  `json:"action"`                // "block", "notify", "watch", ...
	Reason     string  `json:"reason"`                // π.χ. "ip_score_high"
	Score      float64 `json:"score"`                 // το score που οδήγησε στην πρόταση
	TTLSeconds int     `json:"ttl_seconds,omitempty"` // (CLI compatibility; unused for now)
}

// ipLongAgg κρατά “μαλακά” averages για το long window.
type ipLongAgg struct {
	Req    float64
	Vhosts float64
	RPS    float64
}

// ipLongMem είναι το global IP long-window state.
type ipLongMem struct {
	mu         sync.RWMutex
	stats      map[string]*ipLongAgg
	lastUpdate time.Time
}

// Engine is the main web detector instance.
type Engine struct {
	cfg      Config
	src      core.LineSource
	state    *core.State
	stateKey string

	adapter  LogFormatAdapter
	malRules []malRule
	// malMatch / chalMatch find the first matching malRules / chalRules index
	// in one pass (path_matcher.go). They are the same matcher when both lists
	// compile to the same patterns (MALPATH_FILE == CHALLENGE_PATHS_FILE, the
	// default), and ingest then scans the path once for both checks.
	malMatch  *pathMatcher
	chalMatch *pathMatcher

	// accessRing retains the last N parsed access lines (edge_access_tail) for
	// WAF false-positive triage — the raw request context around a hit.
	accessRing *accessRing

	// postSolve holds Signal P's open solves (abuse_shadow_post_solve.go).
	postSolve *postSolveTracker
	clusters  *clusterLedger

	// authCorpus groups the edge's login-outcome lines by shape (auth_corpus.go;
	// docs/webdetector-signals-v2.md §2) for the per-CMS outcome rules.
	authCorpus *authCorpus
	// loginLedger counts failed logins into shadow login_spray /
	// login_spray_net / login_dirty_success history rows (login_ledger.go).
	loginLedger *loginLedger

	chalRules   []chalRule
	nginxBridge *NginxBridge // always set (edge mode is the only mode)
	manualChal  manualChalState
	// lockdownSync serializes syncVhostLockdowns (snapshot + publish), so two
	// concurrent lockdown changes cannot leave the older map published.
	lockdownSync sync.Mutex

	// autoV2Armed: the CHALLENGE_V2_AUTO_VHOST source set, read by the one
	// vhost-tier resolver (challengeV2VhostTier, challenge_v2_auto.go).
	autoV2Armed map[string]bool
	// gatePrev: the verify gate's previous vhost-tier hook (the engine this
	// one replaces), answered through until this engine's first vhost tick
	// has populated its own bridge — see NewEngine.
	gatePrev atomic.Pointer[func(string) (bool, string)]

	// bypassFunc: covers IGNORE_IPS / IGNORE_NETS — skip emit entirely for these IPs.
	// Set once at startup via SetBypassFunc (no lock needed).
	bypassFunc func(string) bool
	// wafTestFunc: [webdetector] WAF_TEST_IPS (SetWAFTestFunc). The engine
	// ingests nothing of theirs: a WAF test run (403s, 404 probes, malpath
	// samples) must not count toward any per-IP or per-vhost signal.
	wafTestFunc func(string) bool

	// chalExcludeFunc: covers ASN/UA/PTR challenge-exclude rules.
	// Signature mirrors ChallengeExclude.Match but returns only (action, matched).
	// Set once at startup via SetChalExcludeFunc (no lock needed).
	chalExcludeFunc func(ip, host, ua, asn, ptr, rule string) (string, bool)

	// chalGoodBotFunc: resolves an operator `verify_fcrdns=1` PTR rule to a
	// forward-confirmed good-bot NAME (registrable domain), for the solver-farm
	// finding good_bots exemption tag. Spoof-proof (only fcrdns ptr rules); the
	// *int budget bounds forward-confirm DNS across one finding. nil when no
	// exclude file is loaded. Set once at startup via SetChalGoodBotFunc.
	chalGoodBotFunc func(ip, ptr string, budget *int) (string, bool)

	// banPTRFn overrides the reverse-DNS source of the IP-ban good-bot check
	// (goodBotForBan; default the enricher). Tests only.
	banPTRFn func(ip string) (ptr string, ok bool)
	// banNotBot: IPs goodBotForBan found definitively not a crawler (no PTR,
	// or one no rule claims) — skipped for banNotBotTTL so a flooder still in
	// IPShort costs no reverse lookup on every cooldown.
	banNotBotMu sync.Mutex
	banNotBot   map[string]time.Time

	mu    sync.RWMutex
	hosts map[string]*hostState

	longwin *LongWindow
	scorer  Scorer
	enr     *enrich.Enricher
	// simulatePTRFn overrides the reverse-DNS resolver used by
	// TrafficRuleSimulateForAPI (tests only; nil = direct LookupAddr). ok=false
	// means the lookup did not complete (resolver failure).
	simulatePTRFn func(ip string) (ptr string, ok bool)

	lastFeed time.Time  // last time we fed long-window
	ipLong   *ipLongMem // long-window IP aggregates (EMA)

	// Emit rate-limit so we don't spam blocker every tick.
	emitMu     sync.Mutex
	ipLastEmit map[string]time.Time

	// Challenge emit cooldown separate from blocks
	ipLastChalEmit map[string]time.Time
	// ipLastPathsEmit: the malpath challenge's own last emit per IP
	// (CHALLENGE_PATHS). Sharing ipLastChalEmit, another rule's emit after a
	// malpath hit kept that hit from ever being emitted (it was not newer
	// than the last emit), so no mark, revoke or hold was set.
	ipLastPathsEmit map[string]time.Time
	// origin5xxFailing: the vhosts whose origin was failing at the last
	// per-IP threshold pass (challenge_origin5xx.go), under emitMu.
	origin5xxFailing map[string]struct{}
	// lockedClients: the clients (CountKey) on vhosts in lockdown, cached
	// for one emit pass (lockedVhostClients).
	lockedClientsMu   sync.Mutex
	lockedClients     map[string]bool
	lockedClientsPass bool

	// uniqUAWould: the last would_challenge line per client (CHALLENGE_UNIQUA
	// in log mode), one per CHALLENGE_UNIQUA_TTL; under emitMu, at most
	// uniqUAWouldMax clients.
	uniqUAWould map[string]time.Time
	// uniqUALastRun: the last run of the UA-churn section in log mode
	// (uniqUALogDue); under emitMu.
	uniqUALastRun time.Time

	// Subnet challenge emit cooldown
	subnetLastChalEmit map[string]time.Time
	// Per-member (ip|host) re-emit gate of the subnet challenge
	// (subnetIPEmitDue): a challenged member is refreshed at half its TTL,
	// not on every pair cooldown.
	subnetIPLastChalEmit map[string]time.Time
	// subnetGoodBot caches per-/24 FCrDNS good-bot verdicts for the subnet
	// challenge exemption (challenge_subnet_goodbot.go).
	subnetGoodBot subnetGoodBotState

	// last context for an IP that matched a challenge rule (host/uri/pattern)
	chalLast map[string]chalCtx

	// VHOST under-attack state (auto suspicious)
	vhostMu sync.Mutex

	vhostUnderAttack map[string]bool
	// The arm ledger's identity of this Engine and whether its first vhost
	// evaluation reconciled the ledger (vhost_arm_ledger.go). armReconciled
	// is touched by the evaluation goroutine only.
	armID         uint64
	armIDOnce     sync.Once
	armReconciled bool
	vhostLastChange  map[string]time.Time
	// vhostHold: a P4 backoff hold applied at an arm (vhost_arm_p4.go),
	// under vhostMu; absent = the plain holddown.
	vhostHold map[string]armHold
	// Throttle for the "suppressed_by_exclude" audit line (once per holddown
	// window per host), so a sustained excluded-under-attack vhost doesn't spam
	// the challenge log every reconcile cycle. Guarded by vhostMu. Also keyed
	// per (host, ip) by the abuse-shadow signals, so expired entries are swept
	// (vhostSuppressSwept: at most once a minute, once the map is large).
	vhostSuppressLoggedAt map[string]time.Time
	vhostSuppressSwept    time.Time

	// NEW: vhost uniqpaths state (phase 1) to avoid log spam + hysteresis
	vhostUniqPathsActive     map[string]bool
	vhostUniqPathsLastChange map[string]time.Time

	// Under-Attack Mode (I1): per-vhost efficacy detector state above CHALLENGED.
	// nil unless UNDER_ATTACK is enabled. Own mutex inside (under_attack.go).
	// Distinct from vhostUnderAttack above, which is the auto-challenge-armed flag.
	attack *underAttackTracker
	// attackOverrides persists the operator's `attack on` (and whether it
	// armed the vhost's challenge) across a reload; nil when UNDER_ATTACK=0.
	attackOverrides *attackOverrideStore
	attackOpMu      sync.Mutex // serializes ForceVhostAttackAs

	// Under-Attack Mode (I2): campaign fingerprinter state (rolling per-vhost
	// baselines). nil unless UNDER_ATTACK && UNDER_ATTACK_FINGERPRINT. Shadow-only.
	fp *fpState

	// --- ingest progress / stall logging (for "silent stops") ---
	progMu            sync.Mutex
	lastParsedAt      time.Time
	lastProgressLogAt time.Time
	parsedSinceLog    int64

	// --- periodic pruning of unbounded emit/cooldown maps ---
	lastEmitPrune time.Time

	// Challenge API state (vhost/ip/events)
	chalAPI         *ChallengeAPIStore
	chalExpiredSeen map[string]time.Time

	challengeExcludes *excludeStore
	// Rate limit of the path_exclude_skip log line (malpathExcluded), under mu.
	malpathExclLogAt  map[string]time.Time
	wafExcludes       *excludeStore
	clamScanOverrides *excludeStore
	clamModeOverrides *excludeStore
	clamSigIgnores    *clamSigIgnoreStore
	http3Overrides    *http3OverrideStore
	trafficRules      *trafficRuleStore
	challengeAccess   *challengeAccessStore
	siteCache         *siteCacheStore
	siteCacheStats    *siteCacheStatsStore
	history           *HistoryStore
	wafAnswers        sharedAnswers // the WAF summary and counts, shared by identical requests
	ipShortKept       ipShortMemo   // IPShort for the pages that poll it

	// uaEmergency holds box-wide emergency rules keyed by normalized UA.
	// Populated even when no rules are active; the API and Lua reader
	// pull from it. Pruner goroutine started by StartUAEmergencyPruner.
	// uaEmergencyMu serialises Start/Stop pairs; uaEmergencyStop signals
	// the goroutine; uaEmergencyDone is closed by the goroutine on exit
	// so Stop can synchronously join it (no overlap with a subsequent
	// Start).
	uaEmergency     *UAEmergencyStore
	uaEmergencyStop chan struct{}
	uaEmergencyDone chan struct{}
	uaEmergencyMu   sync.Mutex

	// uaObserveUntilUnix arms detailed per-UA tracking (unique IPs + top
	// paths) without an emergency rule; bumped (sliding) every time an
	// operator opens a UA drilldown. Read atomically on the ingest hot
	// path — see uaDetailTrackingEnabled in ua_top.go.
	uaObserveUntilUnix int64

	// Log ingest arbiter state (see ingest_socket.go).
	// ingestSock is set via SetIngestSocket after NewEngine; nil when the
	// socket listener is disabled (e.g. in tests).
	ingestSock    *IngestSocket
	activeSrcMu   sync.Mutex
	activeSrcName string
}

type malRule struct {
	sub   string // already lowercased
	count int
}

// NewEngine creates a webdetector Engine. It does NOT start any goroutines.
func NewEngine(cfg Config) *Engine {
	cfg.FillDefaults()

	e := &Engine{
		cfg:     cfg,
		hosts:   make(map[string]*hostState),
		scorer:  DefaultScorer(),
		longwin: NewLongWindow(cfg.LongHorizon(), cfg.Window, DefaultScorer()),
		//chris//
		adapter:    NewAutoDetectAdapter(),
		accessRing: newAccessRing(accessRingCap),
		postSolve:  newPostSolveTracker(),
		clusters:   newClusterLedger(),
		authCorpus: newAuthCorpus(authCorpusCap),

		ipLong: &ipLongMem{
			stats: make(map[string]*ipLongAgg),
		},
		ipLastEmit: make(map[string]time.Time),
	}

	// Challenge API store (ring buffer events + vhost/ip state)
	e.chalAPI = NewChallengeAPIStore(50000)
	e.chalExpiredSeen = make(map[string]time.Time)
	e.challengeExcludes = newExcludeStore(cfg.ChallengeExcludeStorePath)
	e.wafExcludes = nextWAFExcludeStore(cfg.WAFExcludeStorePath, wafExcludesNow.Load())
	wafExcludesNow.Store(e.wafExcludes)
	e.clamScanOverrides = newExcludeStore(cfg.ClamScanOverrideStorePath)
	e.clamModeOverrides = newExcludeStore(cfg.ClamModeOverrideStorePath)
	e.clamSigIgnores = newClamSigIgnoreStore(cfg.ClamSigIgnoreStorePath)
	e.http3Overrides = newHTTP3OverrideStore(cfg.HTTP3OverridesStorePath)
	e.trafficRules = newTrafficRuleStore(cfg.TrafficRulesStorePath)
	e.challengeAccess = newChallengeAccessStore(cfg.ChallengeAccessStorePath)
	e.siteCache = newSiteCacheStore(cfg.SiteCacheStorePath)
	siteCacheAuto.use(e.siteCache)
	e.siteCacheStats = siteCacheStatsAll
	e.uaEmergency = NewUAEmergencyStore(cfg.UAEmergencyStorePath, cfg.UAEmergencyAuditLog)
	// manual from api webtop challenge add// — init loads any persisted manual
	// challenges from disk (filtering expired); restoreManualChallenges below
	// re-pushes the survivors to the bridge once it is wired.
	e.manualChal.init(cfg.ChallengeManualStorePath)
	e.autoV2Armed = make(map[string]bool, len(cfg.ChallengeV2AutoVhost))
	for _, src := range cfg.ChallengeV2AutoVhost {
		e.autoV2Armed[src] = true
	}

	e.loginLedger = newLoginLedger(e.appendHistory)

	// Edge (cfm-edge) decision bridge — always on. Edge mode is the
	// only mode (docs/edge-unification-plan.md Phase 1); the old OPENRESTY_MODE
	// toggle is deprecated and ignored.
	e.nginxBridge = NewNginxBridge(cfg.OpenRestySock, cfg.OpenRestyToken, cfg.ChallengePathsTTL, cfg.OpenRestyOkIPTTL)
	e.nginxBridge.cfg.Trace = cfg.OpenRestyBridgeTrace
	e.nginxBridge.goodBotExempt = cfg.ChallengeGoodBotExempt
	e.nginxBridge.onClearanceRevoked = e.chalAPI.RestartSolvedChallenge
	e.nginxBridge.ListWAFExcludes = e.WAFExcludeList
	e.nginxBridge.WAFExcludesUnread = e.wafExcludes.Unread
	e.nginxBridge.WAFExcludesVersion = e.wafExcludes.Version
	e.nginxBridge.WAFExcludesSaveAgain = e.wafExcludes.SaveAgain
	e.nginxBridge.ListUAEmergency = e.uaEmergency.List
	e.nginxBridge.ListClamScanOverrides = e.ClamOverrideList
	e.nginxBridge.ListClamModeOverrides = e.ClamModeOverrideList
	e.nginxBridge.ListHTTP3Hosts = e.HTTP3OverrideHosts
	e.nginxBridge.HTTP3Known = e.HTTP3OverridesKnown
	e.nginxBridge.ListCachePolicy = e.SiteCachePolicyFeed
	e.nginxBridge.RuleDecision = e.TrafficRuleSimulate
	e.nginxBridge.RuleNeedsVerifiedBot = e.trafficRules.NeedsVerifiedBotFor
	// Challenge Access-Control: operator allow-list that downgrades a would-be
	// challenge to allow for matching requests (never a block, never the WAF).
	e.nginxBridge.ChallengeAccessExempt = e.challengeAccess.MatchExempt
	e.nginxBridge.ChallengeAccessNeedsVerifiedBot = e.challengeAccess.NeedsVerifiedBotFor
	// The crawler-file lift (isCrawlerFileRequest, crawlerFileLiftOK).
	e.nginxBridge.CrawlerFileLift = e.crawlerFileLiftHook()
	// The segment arm narrows the automatic arm only (vhost_segment.go).
	e.nginxBridge.AutoArmOnly = e.crawlerFileLiftOK
	// The group challenge leaves a Challenge-excluded vhost alone.
	e.nginxBridge.HostChallengeExcluded = e.hostChallengeExcluded

	// Re-assert manual vhost challenges that survived a restart (loaded from
	// disk in manualChal.init above) now that the bridge exists — push each with
	// its remaining window so a long manual TTL keeps enforcing across upgrades.
	e.restoreManualChallenges()

	// Register the bridge as the process-wide WAF cleaner so in-daemon
	// unblock paths (the /unblock endpoint and the agent's pending-unblock
	// queue) clear the edge WAF planes as part of a force unblock.
	unblock.SetWAFCleaner(e.nginxBridge)
	// Compile MALPATH rules. Supports "N:substring" override syntax.
	e.malRules = compileMalRules(cfg.MalPathList, cfg.MalPathCount)

	// Compile CHALLENGE rules (paths). Supports "N:substring" override syntax.
	if cfg.ChallengePathsEnabled {
		e.chalRules = compileChalRules(cfg.ChallengePathsList, cfg.ChallengePathsCount)
	}
	e.malMatch = newPathMatcher(ruleSubs(e.malRules))
	if chalSubs := ruleSubs(e.chalRules); e.malMatch.sameSubs(chalSubs) {
		e.chalMatch = e.malMatch
	} else {
		e.chalMatch = newPathMatcher(chalSubs)
	}

	e.ipLastChalEmit = make(map[string]time.Time)
	e.ipLastPathsEmit = make(map[string]time.Time)
	e.subnetLastChalEmit = make(map[string]time.Time)
	e.subnetIPLastChalEmit = make(map[string]time.Time)
	e.chalLast = make(map[string]chalCtx)

	e.vhostUnderAttack = make(map[string]bool)
	e.vhostLastChange = make(map[string]time.Time)
	e.vhostHold = make(map[string]armHold)
	e.vhostSuppressLoggedAt = make(map[string]time.Time)

	e.vhostUniqPathsActive = make(map[string]bool)
	e.vhostUniqPathsLastChange = make(map[string]time.Time)

	// Under-Attack Mode (I1): only allocated when the feature is on; the solve
	// subscription in the register is likewise gated, so nil == fully inert.
	if cfg.UnderAttack {
		e.attack = newUnderAttackTracker()
		// After restoreManualChallenges above: the challenges an `attack on`
		// armed are back; now its overrides.
		e.attackOverrides = newAttackOverrideStore(cfg.UnderAttackOverrideStorePath)
		e.restoreAttackOverrides()
		if cfg.UnderAttackFingerprint {
			e.fp = newFPState()
		}
	}

	if cfg.HistoryEnabled {
		if hs, err := NewHistoryStore(cfg.HistoryDBPath, cfg.HistoryRetentionDays, cfg.HistoryPruneEvery, cfg.HistoryMaxRows); err != nil {
			logging.Logf("[webdetector][history] disabled (init failed): %v", err)
		} else {
			e.history = hs
			logging.Logf("[webdetector][history] enabled sqlite db=%s retention_days=%d prune_every=%s max_rows=%d", cfg.HistoryDBPath, cfg.HistoryRetentionDays, cfg.HistoryPruneEvery, cfg.HistoryMaxRows)
		}
	}

	// Enrichment is optional.
	if cfg.UseEnrich {
		dirs := cfg.EnrichDirs
		if len(dirs) == 0 {
			dirs = enrich.DefaultDirs()
		}
		if enr, err := enrich.New(dirs...); err == nil {
			e.enr = enr
			logging.Logf("[webdetector] enrichment enabled (dirs=%v)", dirs)
		} else {
			logging.Logf("[webdetector] enrichment init failed: %v", err)
		}
	}

	// Wire the enricher into the bridge: the country fallback in
	// handleDecision, and the proxied IP filter's cc= / asn= log fields.
	if e.nginxBridge != nil && e.enr != nil {
		e.nginxBridge.SetEnricher(e.enr)
	} else if e.nginxBridge != nil {
		// No enricher on this engine: drop the previous engine's from the
		// proxied IP filter's log line (it would keep that one alive).
		proxyipfilter.SetGeo(nil)
	}

	// Geo resolver for the verify-side challenge_v2 gate (policy-kinds slice):
	// lets GeoPolicyActionForIP map a solving client's IP to country/ASN.
	// A LIVE mmdb read (LookupGeoFast: microseconds, no DNS) — the same source
	// the solve line's cc=/asn= come from, so the gate and the line agree.
	// "Live" = the database the enricher has loaded: a newer file is swapped
	// in by the refresh the lookups drive (at most statEvery, 5 min, behind
	// on any node seeing traffic). It
	// used to read through the enricher's cache, whose HITS an mmdb refresh does
	// not purge: a record up to cacheTTL (24h) stale — a v2=geo reject of a
	// client the current database places outside the armed set — or empty
	// when cached before the mmdb loaded. (A miss already read live.)
	// Set on EVERY engine build and cleared when this one has no enricher,
	// like the solve enricher below: the factory rebuilds the engine on each
	// reload, and a reload that turns enrichment off (ENRICH = 0 — enrich.New
	// itself never fails) must not leave the verify gate enforcing geo
	// policies through the PREVIOUS engine's enricher, which that closure also
	// kept alive.
	// The sources half tells the policy store which databases are loaded, so
	// it can warn when armed ASN / country challenge_v2 policies cannot work
	// here (fppolicy.go geoDegradationLocked).
	if e.enr != nil {
		enr := e.enr
		SetFingerprintPolicyGeo(func(ip string) (string, uint64) {
			r := enr.LookupGeoFast(ip)
			return r.CountryISO, uint64(r.ASN)
		}, func() (bool, bool) { return enr.HasASN(), enr.HasCountry() })
	} else {
		SetFingerprintPolicyGeo(nil, nil)
	}

	// Network identity for every solve and Rung-1 reject (challenge_geo.go):
	// country / ASN / PTR on the [challenge] lines and history rows, for
	// false-positive hunting. Neither half can block verify:
	//   - country/ASN from LookupGeoFast: a live mmdb read (microseconds, no
	//     DNS), exactly what the solved line's " - (AS…, Country)" tail always
	//     used. NOT the cached record — that is kept for up to cacheTTL (24h)
	//     and an mmdb refresh does not purge it, so it could show a day-stale
	//     or even empty answer (a Result cached before the mmdb arrived).
	//   - PTR from LookupCachedOrAsync: served from cache when warm, else
	//     resolved in the background for a later solve.
	// Set on EVERY engine build, cleared when this one has no enricher: the
	// factory rebuilds the engine on each reload, and a reload that turns
	// enrichment off must not keep stamping the previous engine's geo onto
	// solves. (The verify-side geo resolver above follows the same rule, so
	// with both cleared nothing here holds the previous engine's enricher.)
	if e.enr != nil {
		enr := e.enr
		SetChallengeSolveEnricher(func(ip string) enrich.Result {
			r := enr.LookupGeoFast(ip)
			r.PTR = enr.LookupCachedOrAsync(ip).PTR
			return r
		})
		// verify_reject lines: country and ASN only, never a reverse lookup.
		SetVerifyRejectGeo(enr.LookupGeoFast)
		// The ref join's ASN of a fetching address: the live mmdb read
		// (the ASN database alone), never a reverse lookup
		// (challenge_v2_refjoin.go).
		ConfigureRefJoin(e.cfg.AbuseShadow && e.cfg.AbuseShadowRefJoin, func(ip string) uint {
			asn, _ := enr.LookupASNFast(ip)
			return asn
		})
		// form_abuse: the posting address's ASN and the readers' (the live
		// mmdb read, never a reverse lookup); its rows go to this Engine.
		formAbuse.configure(func(ip string) uint {
			asn, _ := enr.LookupASNFast(ip)
			return asn
		}, e.appendHistory)
	} else {
		SetChallengeSolveEnricher(nil)
		SetVerifyRejectGeo(nil)
		ConfigureRefJoin(e.cfg.AbuseShadow && e.cfg.AbuseShadowRefJoin, nil)
		formAbuse.configure(nil, e.appendHistory)
	}

	// Vhost-arm lookup for the same verify gate: the resolved vhost tier
	// (challengeV2VhostTier — a manual arm, else an automatic challenge
	// whose source CHALLENGE_V2_AUTO_VHOST arms) puts solves on that host
	// (and its www variant) through the Rung-1 humanity check.
	// The previous engine's bridge still holds the live automatic sources
	// until this engine's first tick notes its own; answering from this
	// engine's still-empty bridge in between would drop every auto-v2 host
	// off the vhost grain on each config reload. So the gate answers through
	// the previous hook until then (a manual arm is loaded from disk, so the
	// previous engine gives the same answer for those).
	if prev := challengeV2HostTierHook(); prev != nil {
		e.gatePrev.Store(&prev)
	}
	SetChallengeV2HostTier(func(host string) (bool, string) {
		if p := e.gatePrev.Load(); p != nil {
			return (*p)(host)
		}
		return e.challengeV2GateTier(host)
	})

	// Good-bot waiver for the same verify gate: an FCrDNS-verified crawler is
	// not rejected by Rung 1, under the SAME knob (CHALLENGE_GOODBOT_EXEMPT)
	// and the SAME per-IP verdict cache the decision path uses to exempt it
	// from the challenge outright. It only matters when no verdict existed
	// when the challenge was served, so on a miss it forward-confirms a
	// crawler-looking PTR inline (verifiedBeforeReject: bounded; on a solve
	// about to be rejected or asked, or that a noctx switch still off would
	// have asked).
	if cfg.ChallengeGoodBotExempt && e.nginxBridge != nil && e.nginxBridge.goodBot != nil {
		gb := e.nginxBridge.goodBot
		SetChallengeV2GoodBot(func(ctx context.Context, ip, ptr string) (string, string) {
			return gb.verifiedBeforeReject(ctx, ip, ptr, time.Now())
		})
	} else {
		SetChallengeV2GoodBot(nil)
	}
	// A vhost in lockdown waives no good bot at verify either.
	if e.nginxBridge != nil {
		br := e.nginxBridge
		SetChallengeV2Lockdown(func(host string) bool { return br.vhostLockedDown(host, time.Now()) })
	} else {
		SetChallengeV2Lockdown(nil)
	}
	// The under-attack confirm step reads this engine's under-attack state
	// (challenge_confirm.go); a rebuilt engine re-wires it.
	// A www. host also follows its apex's state, as its v2 tier does (an
	// operator forces `attack on example.gr`; visitors arrive on www.).
	// A confirm-asked solve still counts toward the vhost's under-attack
	// solve rate (RecordUnderAttackSolve), or a farm that never clicks
	// would starve the automatic state that asks it.
	SetUnderAttackConfirmState(e.confirmAttackState, e.RecordUnderAttackSolve)

	return e
}

func subnetKeyV4(ip string, prefix int) string {
	if ip == "" {
		return ""
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	v4 := parsed.To4()
	if v4 == nil {
		return ""
	}
	if prefix <= 0 || prefix > 32 {
		prefix = 24
	}
	mask := net.CIDRMask(prefix, 32)
	netIP := v4.Mask(mask)
	return fmt.Sprintf("%s/%d", netIP.String(), prefix)
}

func addStringToSetWithCap(m map[string]map[string]struct{}, key, val string, capN int) {
	if key == "" || val == "" {
		return
	}
	if capN <= 0 {
		capN = 1024
	}
	set := m[key]
	if set == nil {
		set = make(map[string]struct{}, 8)
		m[key] = set
	}
	if len(set) >= capN {
		return
	}
	set[val] = struct{}{}
}

// ChallengeAPI returns the in-memory store used by the challenge JSON API.
func (e *Engine) ChallengeAPI() *ChallengeAPIStore {
	return e.chalAPI
}

// UAEmergency returns the box-wide UA emergency rule store. Used by the
// HTTP API handlers and the Lua-feed file writer.
func (e *Engine) UAEmergency() *UAEmergencyStore {
	return e.uaEmergency
}

// StartUAEmergencyPruner launches the background expiry sweep. Safe to call
// multiple times — only the first call starts a goroutine. Stop the loop
// via StopUAEmergencyPruner.
func (e *Engine) StartUAEmergencyPruner(every time.Duration) {
	if e.uaEmergency == nil {
		return
	}
	e.uaEmergencyMu.Lock()
	defer e.uaEmergencyMu.Unlock()
	if e.uaEmergencyStop != nil {
		return
	}
	e.uaEmergencyStop = make(chan struct{})
	e.uaEmergencyDone = make(chan struct{})
	go e.uaEmergency.RunPruneLoop(e.uaEmergencyStop, every, e.uaEmergencyDone)
}

// StopUAEmergencyPruner shuts down the expiry sweep started by
// StartUAEmergencyPruner. Safe to call from multiple goroutines (signal
// handler + apiserver graceful-stop) and across Start/Stop cycles — the
// nil-guard under uaEmergencyMu prevents a double close, and a fresh
// Start after a Stop installs a new channel that the next Stop can
// close just like the first.
//
// Synchronous: waits for the prune goroutine to actually exit before
// returning, so a subsequent Start cannot overlap with the previous
// goroutine. The wait is bounded only by the running PruneExpired call
// (microseconds in steady state; tens of ms on a slow disk during mass
// expiry).
func (e *Engine) StopUAEmergencyPruner() {
	e.uaEmergencyMu.Lock()
	stopCh := e.uaEmergencyStop
	doneCh := e.uaEmergencyDone
	e.uaEmergencyStop = nil
	e.uaEmergencyDone = nil
	e.uaEmergencyMu.Unlock()

	if stopCh == nil {
		return
	}
	close(stopCh)
	if doneCh != nil {
		<-doneCh
	}
}

// RecordChallengeSolved updates the store when a challenge is solved. The
// history row's payload comes from historyPayload, shared with
// RecordChallengeV2Reject.
func (e *Engine) RecordChallengeSolved(s ChallengeSolve) {
	if e == nil || e.chalAPI == nil {
		return
	}
	e.chalAPI.RecordSolved(s.IP, s.Host, s.URI, s.Scope, s.Diff, s.VerifyMS)
	e.appendHistory(HistoryEvent{TsUnix: time.Now().Unix(), Type: "challenge_solved", Host: s.Host, IP: s.IP, Payload: s.historyPayload()})
}

// RecordChallengeV2Reject persists a ChallengeV2 Rung-1 rejection: a valid PoW
// solve whose humanity score reached the fail threshold under an armed grain,
// so NO clearance was issued (the result=v2_reject line).
//
// It is its own history type, never challenge_solved: it cleared nothing, and
// counting it as a solve would mark the client solved in challenge-outcomes
// while it is still being served the challenge. It also deliberately skips
// chalAPI.RecordSolved for the same reason.
//
// Before this the log line was the reject's ONLY record, which left the rung's
// false-positive rate unmeasurable: nothing durable, nothing for MCP
// (detection_history type=challenge_v2_reject) to query, and no country/ASN/PTR
// without a manual lookup per address. The payload is the same builder the
// solved row uses, so the two populations are directly comparable.
func (e *Engine) RecordChallengeV2Reject(s ChallengeSolve) {
	if e == nil {
		return
	}
	e.appendHistory(HistoryEvent{TsUnix: time.Now().Unix(), Type: "challenge_v2_reject", Host: s.Host, IP: s.IP, Payload: s.historyPayload()})
}

// historyPayload is the ONE builder for a solve's history payload, shared by
// challenge_solved and challenge_v2_reject so rejected and passing solves carry
// the same keys and can be compared field for field.
//
// It carries the UA, the real solve latency and the UA-plausibility verdict
// alongside the legacy server-side `ms`, so the forensics view (which renders
// payload.ua) and any downstream solver-farm correlation have something to
// work with. Before this, a solve recorded none of them — which is why
// challenge_solved rows showed an empty UA column while waf_trigger rows were
// populated. solve_ms, ua_impossible and tls_fp are written only when
// known/true, so their absence is meaningful.
//
// tls_fp is the id of the client's TLS ClientHello as stamped by the edge; the
// full tuple behind it is in cfm.challenges.log, written once per distinct
// fingerprint.
//
// ChallengeV2 Rung 1 (challenge_v2.go). ALL of it hangs off HumanityScored,
// the same single gate HumanitySuffix uses, so the log line and this row
// can never disagree about whether the scorer ran — and a ChallengeSolve
// literal that never went through verify cannot persist "scored clean"
// (hs 0 is a real score, so the zero value had to stop meaning it).
//
//	hs           the score; 0 means scored-and-clean, i.e. a PASS
//	hs_nopayload no parseable humanity body arrived (see the doc below)
//	tells        which tells fired, comma-joined
//	v2           the arm grain covering the solve, absent when unarmed
//	v2_via       (v2=vhost) what put the vhost at v2: manual / auto:<source>
//	v2_waived    (solved) the verified good bot a failing solve was waived for
//	v2_rescued   (solved, under an arm) what let a failing solve through: input
//	v2_waiver_miss (reject) why a crawler-looking client was not waived
//	sig          the readings as reported, same numbers and rounding as
//	             the solve line's sig= field
//
// dm/dpr, ut/co/st/dj/mj/pd and rf (the software-renderer family,
// the one string-valued reading) are scored by nothing — corpus, so a future tell can be
// written from measured distributions instead of from memory; hc feeds the
// mobile_hw_lie / mac_hw_lie tells written that way; ptr/tch/key additionally
// feed the no_input amplifier, ptr+mv the real-input rescue (v2_rescued), and
// recording them is what makes both auditable. An individual signal the browser did
// not report is simply not a key — never a fabricated zero (D5b).
//
// hs_nopayload is NOT merely the durable spelling of the log's "hs=-":
// the log collapses to hs=- only when the score is also 0, so a
// HeadlessChrome UA that strips the body logs hs=100 tells=headless_ua
// while this row carries hs 100 AND hs_nopayload true. This row is the
// more precise of the two; don't "align" them by making it lossier.
//
// The client's network identity (country / country_iso / asn / asn_name /
// ptr, resolved once at verify) is added next, each key only when resolved —
// see addGeoPayload. Note payload.ptr is the client's reverse DNS; the
// humanity pointer-event count is sig.ptr, one level down.
//
// src is the challenge provenance snapshot (challenge_src.go), the same
// value as the log lines' src= field; absent when it was never resolved.
// scope is the surface the solve was verified on (web / panel:<port>), the
// lines' scope= field; absent when unset.
func (s ChallengeSolve) historyPayload() map[string]interface{} {
	payload := map[string]interface{}{"uri": s.URI, "diff": s.Diff, "ms": s.VerifyMS}
	if s.UA != "" {
		payload["ua"] = s.UA
	}
	if ms, ok := s.SolveLatencyMS(); ok {
		payload["solve_ms"] = ms
	}
	if s.UAImpossible {
		payload["ua_impossible"] = s.UAReason
	}
	if s.TLSFP != "" {
		payload["tls_fp"] = s.TLSFP
	}
	if s.HumanityScored {
		payload["hs"] = s.HumanityScore
		if s.HumanityNoPayload {
			payload["hs_nopayload"] = true
		}
		if s.HumanityTells != "" {
			payload["tells"] = s.HumanityTells
		}
		if s.V2Grain != "" {
			payload["v2"] = s.V2Grain
			if s.V2Via != "" {
				payload["v2_via"] = s.V2Via
			}
		}
		if s.V2Waived != "" {
			payload["v2_waived"] = s.V2Waived
		}
		if s.V2Rescued != "" && s.V2Grain != "" {
			payload["v2_rescued"] = s.V2Rescued
		}
		if s.V2WaiverMiss != "" {
			payload["v2_waiver_miss"] = s.V2WaiverMiss
		}
		if s.V2Confirm != "" {
			payload["v2_confirm"] = s.V2Confirm
			payload["v2_confirm_ms"] = s.V2ConfirmMS
		}
		if s.ConfirmArm != "" && s.V2Confirm != "" {
			payload["v2_confirm_arm"] = s.ConfirmArm // v2_*: withheld from scoped callers
		}
		if s.V2ConfirmShadow != "" {
			payload["v2_confirm_shadow"] = s.V2ConfirmShadow // v2_*: withheld from scoped callers
		}
		if s.V2Confirm != "" && s.V2Clk != "" {
			payload["v2_clk"] = s.V2Clk // v2_*: withheld from scoped callers
		}
		if sig := s.signalMap(); sig != nil {
			payload["sig"] = sig
		}
	}
	s.addGeoPayload(payload)
	if v := s.SrcValue(); v != "" {
		payload["src"] = v
	}
	if s.Scope != "" {
		payload["scope"] = s.Scope
	}
	return payload
}

// RecordIPChallenge updates the store when we emit a challenge for an IP.
func (e *Engine) RecordIPChallenge(ip, host, rule, uri, method string, status int, ttl time.Duration) {
	if e == nil || e.chalAPI == nil {
		return
	}
	isNew := e.chalAPI.RecordIPChallenge(ip, host, rule, uri, method, status, ttl)
	e.appendHistory(HistoryEvent{TsUnix: time.Now().Unix(), Type: "challenge_issued", Host: host, IP: ip, Reason: rule, TTLSec: int(ttl / time.Second), Status: status, Payload: map[string]interface{}{"uri": uri, "method": method, "expires_at": time.Now().Add(ttl).Unix()}})

	// Observability: a per-IP/subnet challenge that is issued but never solved
	// (non-JS API clients, prefetch proxies, scanners) otherwise left NO
	// greppable trace in cfm.challenges.log — only *solves* are logged there
	// (keyed by the solver), and vhost-wide trips log under host=, not the
	// client IP. The reason lived only in the webdetector history. Emit one
	// line per (ip,rule) window (isNew dedups refreshes) so `grep <ip>
	// /var/log/cfm/cfm.challenges.log` shows why an IP is being challenged.
	// Gated by ChallengeLog, like every other [challenge]* line.
	if isNew && e.cfg.ChallengeLog {
		luri, lmethod := uri, method
		if luri == "" {
			luri = "-"
		}
		if lmethod == "" {
			lmethod = "-"
		}
		logging.LogfCHALLENGES("[challenge_issued] ip=%s host=%s rule=%s uri=%s method=%s status=%d ttl=%s",
			logToken(ip), logToken(host), logToken(rule), LogURI(luri), logToken(lmethod), status, ttl)
	}
}

// RecordVhostAuto records auto_on/auto_off for vhosts (and current metrics).
//
// payload (may be nil) rides the history row: the trigger and thresholds of
// an auto_on, the off_reason of an auto_off (vhost_arm_ledger.go, L1/L2).
func (e *Engine) RecordVhostAuto(host string, active bool, row SuspiciousRow, on, off float64, hold time.Duration, payload map[string]interface{}) {
	if e == nil || e.chalAPI == nil {
		return
	}
	e.chalAPI.RecordVhostAuto(host, active, row, on, off, hold)
	typ := "challenge_vhost_auto_off"
	if active {
		typ = "challenge_vhost_auto_on"
	} else {
		payload = withArmTrigger(host, payload)
	}
	e.appendHistory(HistoryEvent{TsUnix: time.Now().Unix(), Type: typ, Host: host, Mode: "auto", Score: row.Score, UniqIP: row.UniqueIPs, RPS: row.RPS, Reason: strings.Join(row.Reasons, ","), Payload: payload})
}

func (e *Engine) appendHistory(ev HistoryEvent) {
	if e == nil || e.history == nil {
		return
	}
	e.history.Append(ev)
}

// RecordWAFTrigger persists a WAF trigger event emitted by edge Lua bridge
// so UI/CLI analytics can include logonly/challenge/block triggers from cfm.waf.log.
//
// wafRuleID is the cfm_waf RULE_IDS numeric handle (e.g. 101 = rule_traversal).
// Pass 0 when the source can't supply one.
//
// ua, referer, contentType are the per-request forensic fields already
// captured by the Lua bridge (see cfm.waf.log). They are persisted into
// payload_json only when non-empty so older rows stay compact.
func (e *Engine) RecordWAFTrigger(ip, host, uri, method, action, reason string, ttl time.Duration, asn uint, asnName, country, countryISO string, wafRuleID int, ua, referer, contentType, fingerprint string, alsoRuleIDs []int, cfWorker string, siteModes []string) {
	if e == nil {
		return
	}
	host = cleanHost(host)
	method = strings.ToLower(strings.TrimSpace(method))
	action = strings.ToLower(strings.TrimSpace(action))
	if action == "" {
		action = "triggered"
	}
	payload := map[string]interface{}{
		"uri":         uri,
		"method":      method,
		"action":      action,
		"asn":         asn,
		"asn_name":    strings.TrimSpace(asnName),
		"country":     strings.TrimSpace(country),
		"country_iso": strings.ToUpper(strings.TrimSpace(countryISO)),
	}
	if wafRuleID > 0 {
		payload["waf_rule_id"] = wafRuleID
	}
	// The other rules that matched behind the headline (record-only; already
	// sanitized by the bridge). Lets a rule that never owns the headline be
	// measured from history.
	if len(alsoRuleIDs) > 0 {
		payload["also_rule_ids"] = alsoRuleIDs
	}
	// The Cloudflare zone whose Worker made the request (rule 337; already a
	// sanitized hostname from the bridge). Record-only.
	if cfWorker != "" {
		payload["cf_worker"] = cfWorker
	}
	// The hits whose rule does another thing on this site, with what each would
	// have done without that (waf_site_mode.go; sanitized by the bridge).
	if len(siteModes) > 0 {
		payload["site_modes"] = siteModes
	}
	if ua = strings.TrimSpace(ua); ua != "" {
		payload["ua"] = ua
	}
	if referer = strings.TrimSpace(referer); referer != "" {
		payload["referer"] = referer
	}
	if contentType = strings.TrimSpace(contentType); contentType != "" {
		payload["ct"] = contentType
	}
	// The client TLS fingerprint. The edge sends the RAW ClientHello tuple
	// (cfm_tlsfp.value(), derived from the handshake, $cfm_tls_tuple — unspoofable, unlike a
	// client-supplied X-CFM-TLS header, which is NOT cleared on the WAF path). Parse
	// it to the canonical 8-hex id the challenge path uses (tlsfp.Parse also
	// re-validates charset+length), so a WAF block correlates with the other ledger
	// sources on ONE fingerprint and no unbounded/unsafe client bytes are ever
	// stored. Dropped when absent / unparseable. Shadow: recorded only — nothing
	// here keys enforcement on it (tlsfp.go §"Revisit before anything scores on it").
	if fp, ok := tlsfp.Parse(fingerprint); ok && fp.ID != "" {
		payload["fingerprint"] = fp.ID
	}
	e.appendHistory(HistoryEvent{
		TsUnix:  time.Now().Unix(),
		Type:    "waf_trigger",
		Host:    host,
		IP:      strings.TrimSpace(ip),
		Reason:  strings.TrimSpace(reason),
		Mode:    action,
		TTLSec:  int(ttl / time.Second),
		Payload: payload,
	})

	// Fan the per-hit event out to detector subscribers (e.g. waf_security,
	// which scores per-IP-per-family and can raise a persistent nft block).
	// This is the only per-hit choke point, so every edge trigger — logonly,
	// challenge, or block — reaches subscribers exactly once.
	signal := ""
	if wafRuleID > 0 {
		signal = strconv.Itoa(wafRuleID)
	}
	publishWAFHitEvent(WAFHitEvent{
		When:      time.Now(),
		Source:    "waf",
		Reason:    strings.TrimSpace(reason),
		Signal:    signal,
		Scope:     host,
		SrcIP:     strings.TrimSpace(ip),
		Method:    method,
		Path:      uri,
		Action:    action,
		SiteOnly:  action == "block" && siteModeOwn(action, wafRuleID, siteModes),
		UserAgent: ua,
	})
}

// RecordWAFInspected forwards a single (hour_unix, host, count) bucket from
// Lua's flush snapshot into the persistent store. Each row is an absolute
// count for the bucket — repeated pushes overwrite, so calling this many
// times for the same (hour, host) is safe.
func (e *Engine) RecordWAFInspected(rows []WAFInspected) {
	if e == nil || e.history == nil {
		return
	}
	if err := e.history.RecordWAFInspectedRows(rows); err != nil {
		// Non-fatal: the next flush will retry the same row. Log at debug
		// only to avoid spamming on transient SQLite locks.
		_ = err
	}
}

// WAFInspected returns the inspection-count denominator for hit-rate
// computations over the given window. host="" returns the global aggregate;
// non-empty filters to that vhost.
func (e *Engine) WAFInspected(host string, hours int) int {
	if e == nil || e.history == nil {
		return 0
	}
	n, err := e.history.WAFInspected(host, hours)
	if err != nil {
		return 0
	}
	return n
}

// chalExpiredRetention is how long an expired per-IP challenge row stays in
// the challenge store (and so in /challenge/ips?state=challenge) after its
// expiry was reported; then the sweep drops it. chalIdleRetention is the same
// for a row that is no challenge at all (a solve only).
const (
	chalExpiredRetention = time.Hour
	chalIdleRetention    = 24 * time.Hour
)

func (e *Engine) expireOldChallenges() { e.expireOldChallengesAt(time.Now()) }

// expireOldChallengesAt reports each per-IP challenge expiry ONCE
// (challenge_expired_unsolved) and drops the row chalExpiredRetention after
// its expiry. Before, nothing ever removed a row from the store while the
// seen-key was pruned every long horizon (~20 min), so every expired challenge
// since the daemon started was reported again on each prune, fleet-wide
// (2026-12-15: ~80k expired rows a day against a few hundred issued).
//
// chalExpiredSeen mirrors the expired rows exactly, keyed by IP like the
// store (a later solve on another host rewrites the row's Host, which must not
// read as a new expiry): a key whose row is gone or was re-armed (no longer
// expired, or expired again with another ExpiresAt) is deleted here, by this
// sweep only. Solve-only rows are pruned on the pruneEmitMaps cadence.
func (e *Engine) expireOldChallengesAt(now time.Time) {
	if e == nil || e.chalAPI == nil {
		return
	}
	if e.chalExpiredSeen == nil {
		e.chalExpiredSeen = make(map[string]time.Time)
	}
	live := make(map[string]struct{})
	forgetBefore := now.Add(-chalExpiredRetention)
	for _, st := range e.chalAPI.ExpiredIPChallenges(now) {
		key := st.IP
		// A challenge the IP solved (any host: a per-IP challenge covers them
		// all) did not expire unsolved; its row still ages out below.
		if st.challengeSolved() {
			e.chalExpiredSeen[key] = st.ExpiresAt
		} else if ts, ok := e.chalExpiredSeen[key]; !ok || !ts.Equal(st.ExpiresAt) {
			e.chalExpiredSeen[key] = st.ExpiresAt
			if e.history != nil {
				e.history.Append(HistoryEvent{
					TsUnix: now.Unix(),
					Type:   "challenge_expired_unsolved",
					Host:   st.Host,
					IP:     st.IP,
					Reason: st.Rule,
					Payload: map[string]interface{}{
						"expires_at": st.ExpiresAt.Unix(),
					},
				})
			}
		}
		if st.ExpiresAt.Before(forgetBefore) && e.chalAPI.ForgetExpiredIP(st.IP, st.ExpiresAt) {
			continue
		}
		live[key] = struct{}{}
	}
	for key := range e.chalExpiredSeen {
		if _, ok := live[key]; !ok {
			delete(e.chalExpiredSeen, key)
		}
	}
}

// --- integration with detectors framework ---

func (e *Engine) SetSource(src core.LineSource)       { e.src = src }
func (e *Engine) SetState(st *core.State, key string) { e.state = st; e.stateKey = key }
func (e *Engine) Every() time.Duration                { return e.cfg.Every }

// Enricher returns the optional MaxMind/DNS enricher instance (may be nil).
func (e *Engine) Enricher() *enrich.Enricher { return e.enr }

// NginxBridge returns the bridge instance (may be nil).
func (e *Engine) NginxBridge() *NginxBridge { return e.nginxBridge }

// Name implements core.PeriodicDetector.
func (e *Engine) Name() string {
	return "webdetector"
}

// sourceLabel returns the real ingest source for logs/debug messages.
// In file mode we show LogPath, in folder mode we show LogDir (+ glob).
func (e *Engine) sourceLabel() string {
	mode := strings.ToLower(strings.TrimSpace(e.cfg.Mode))
	switch mode {
	case "folder":
		dir := strings.TrimSpace(e.cfg.LogDir)
		if dir == "" {
			dir = "(unset)"
		}
		glob := strings.TrimSpace(e.cfg.Glob)
		if glob != "" {
			return fmt.Sprintf("%s (glob=%s recursive=%v)", dir, glob, e.cfg.Recursive)
		}
		return fmt.Sprintf("%s (recursive=%v)", dir, e.cfg.Recursive)
	default:
		p := strings.TrimSpace(e.cfg.LogPath)
		if p == "" {
			p = "(unset)"
		}
		return p
	}
}

func (e *Engine) ApplyPosition(p core.Position) {
	if ft, ok := e.src.(*core.FileTailer); ok {
		ft.ApplyResume(p.Inode, p.Offset)
	}
}
func (e *Engine) Position() core.Position {
	if e.src == nil {
		return core.Position{}
	}
	off, ino, ts := e.src.Position()
	return core.Position{Offset: off, Inode: ino, TS: ts}
}

// RunOnce reads new log lines, updates short-window state, and periodically
// feeds the long-window ring, then runs the per-tick evaluations, which emit
// the block and challenge Alerts on out.
func (e *Engine) RunOnce(ctx context.Context, out chan<- core.Alert) error {
	runStart := time.Now()
	var runErr error
	defer func() {
		telemetry.RecordWebdetRunOnce(time.Since(runStart), runErr != nil && runErr != context.Canceled)
	}()

	// Drain the attached file source, if any. In socket-ingest-only mode no
	// LOG_PATH file is present, so webdetector_register never calls SetSource
	// and e.src is nil here. We must NOT return early in that case: the Unix
	// ingest socket feeds records on its own goroutine, and ALL challenge/block
	// emission — per-IP challenges, autoblocks, AND the CHALLENGE_VHOST vhost
	// push — happens in the periodic reconcile below, not in the read loop.
	// Returning at `e.src == nil` (or on a transient Open failure, e.g. a log
	// that hasn't been created yet) left socket-only boxes with the forced-vhost
	// list loaded but never pushed to the edge (active_vhosts stayed empty), so
	// cpanel.*/webmail.*/whm.* were never challenged even though the in-path WAF
	// still fired.
	// srcDrained is true only when a file source was opened AND drained cleanly
	// this tick. It gates the resume-offset persistence below: on an Open
	// failure e.Position() is a zeroed/stale {off:0,inode:0} (the tailer never
	// seeked — ApplyResume sets only LastOffset/LastInode, which Position() does
	// NOT read), and persisting that clobbers the saved offset, so on recovery
	// the tailer seeks to end (START_AT_END) and silently skips every line
	// written meanwhile. The old code's early return skipped the Put on any
	// Open/read failure; preserve exactly that.
	srcDrained := false
	if e.src != nil {
		// resume pos
		if e.state != nil && e.stateKey != "" {
			if p, ok := e.state.Get(e.stateKey); ok {
				e.ApplyPosition(p)
			}
		}

		if err := e.src.Open(); err != nil {
			// This can happen during log rotation/atomic writes. Keep the
			// periodic reconcile alive (below) instead of returning, and log
			// enough context to diagnose "stuck" behavior.
			logging.Logf("[webdetector] tail open failed: %v (mode=%s source=%q)",
				err, e.cfg.Mode, e.sourceLabel())
			runErr = fmt.Errorf("webdetector: tail open failed: %w", err)
		} else {
			defer e.src.Close()
			if err := e.drainSource(ctx); err != nil {
				runErr = err
			} else {
				srcDrained = true
			}
		}
	}

	// Ensure buckets age out even when there are no new log lines.
	// (Without this, snapshots can look "stuck" until traffic resumes.)
	now := time.Now()
	e.pruneShort(now)
	// Republish the lockdowns every tick: a www. arm that lapses on its own
	// hands its host back to the apex's lockdown, and nothing else notices.
	e.syncVhostLockdowns()

	// Prune unbounded emit/cooldown maps periodically.
	// Rate-limited to once per long-horizon interval to keep cost negligible.
	horizon := e.cfg.LongHorizon()
	if horizon <= 0 {
		horizon = 20 * time.Minute
	}
	if e.lastEmitPrune.IsZero() || now.Sub(e.lastEmitPrune) >= horizon {
		e.pruneEmitMaps(now)
		e.lastEmitPrune = now
	}

	// Feed long-window approx once per short-window horizon.
	if e.lastFeed.IsZero() || now.Sub(e.lastFeed) >= e.cfg.Window {
		snap := e.snapshotMini(now)
		e.longwin.Tick(now, snap)
		e.updateIPLong(now) //  update EMA-based IP long view
		e.lastFeed = now
	}

	// Emit challenge-worthy IP alerts (before blocks)
	e.emitIPChallenges(now, out)
	e.gatePrev.Store(nil) // this engine's bridge now carries the sources

	// Emit block-worthy IP alerts (picked up by autosink blocker).
	e.emitIPBlocks(now, out)
	e.expireOldChallenges()
	// ask_miss: a history row for a client's would_ask asks on a vhost left
	// unclicked, at most one per 30-minute window (challenge_ask_missed.go),
	// whatever the challenge config. Decides nothing.
	e.emitAskMissed(now)

	// save pos — only after a fully-drained file source this tick, so an Open or
	// read failure never overwrites the saved resume offset with a zeroed/stale
	// Position() (see srcDrained). Socket-only mode has no file source and no
	// state, so this is a no-op there.
	if srcDrained && e.state != nil && e.stateKey != "" {
		e.state.Put(e.stateKey, e.Position())
	}

	// Long-window heartbeat: once per long horizon (e.g. 20m) log either:
	// - progress: last parsed timestamp + count since last log
	// - stall: no parsed lines for >= long horizon
	e.logIngestHeartbeat(now)

	return runErr
}

// drainSource reads all currently-available lines from the attached file
// source and ingests them (subject to the socket arbiter). Returns nil on a
// clean EOF, or a wrapped error on a tail read failure. Split out of RunOnce so
// the periodic reconcile can run even when there is no file source at all
// (socket-only ingest) or the source failed to open — see RunOnce.
func (e *Engine) drainSource(ctx context.Context) error {
	for {
		line, err := e.src.ReadNext(ctx)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			off, ino, ts := e.src.Position()
			logging.Logf("[webdetector] tail read failed: %v (off=%d ino=%d ts=%d mode=%s source=%q)",
				err, off, ino, ts, e.cfg.Mode, e.sourceLabel())
			return fmt.Errorf("webdetector: tail read failed: %w", err)
		}
		rec, ok := e.adapter.Parse(line)
		if !ok {
			telemetry.RecordWebdetParseFailure()
			continue
		}
		telemetry.RecordWebdetLineParsed()

		// progress marker: we successfully parsed a record
		e.progMu.Lock()
		e.lastParsedAt = time.Now()
		e.parsedSinceLog++
		e.progMu.Unlock()

		// Source arbiter: if the Unix ingest socket has been active within
		// SocketActiveWindow, socket lines are authoritative — we keep the
		// file tailer running (so its position stays current and it can
		// take over instantly on silence) but suppress its output to avoid
		// double-counting.
		if e.ingestSock != nil && e.ingestSock.Active(time.Now()) {
			continue
		}
		e.noteActiveSource("file")

		ingestStart := time.Now()
		e.ingest(rec, line)
		telemetry.RecordWebdetIngestDuration(time.Since(ingestStart))
	}
}

// logIngestHeartbeat emits a low-noise progress/stall log line at long-window cadence.
// This helps diagnose "silent stop" scenarios (tail stuck, goroutine hung, file rotated, etc.)
// without spamming every tick.
func (e *Engine) logIngestHeartbeat(now time.Time) {
	horizon := e.cfg.LongHorizon()
	if horizon <= 0 {
		return
	}

	e.progMu.Lock()
	defer e.progMu.Unlock()

	// throttle to once per horizon
	if !e.lastProgressLogAt.IsZero() && now.Sub(e.lastProgressLogAt) < horizon {
		return
	}
	e.lastProgressLogAt = now

	// If we never parsed anything, treat as stall-ish but explicit.
	if e.lastParsedAt.IsZero() {
		logging.Logf("[webdetector][stall] no parsed lines yet (horizon=%s mode=%s source=%q)",
			horizon, e.cfg.Mode, e.sourceLabel())
		e.parsedSinceLog = 0
		return
	}

	idle := now.Sub(e.lastParsedAt)
	if idle >= horizon {
		logging.Logf("[webdetector][stall] no parsed lines for %s (last=%s horizon=%s mode=%s source=%q)",
			idle.Truncate(time.Second), e.lastParsedAt.UTC().Format(time.RFC3339), horizon, e.cfg.Mode, e.sourceLabel())
		e.parsedSinceLog = 0
		return
	}

	// normal progress log
	logging.Logf("[webdetector][progress] parsed=%d last=%s idle=%s horizon=%s mode=%s source=%q",
		e.parsedSinceLog,
		e.lastParsedAt.UTC().Format(time.RFC3339),
		idle.Truncate(time.Second),
		horizon,
		e.cfg.Mode,
		e.sourceLabel(),
	)
	e.parsedSinceLog = 0
}

// Short-window bucket caps on client-chosen keys: distinct Referers (the rest
// count under refsOtherKey) and HTTP/1.0 addresses (vhost_profile's h10).
const (
	maxRefsPerBucket   = 256
	refsOtherKey       = "(other)"
	maxH10IPsPerBucket = 256
	// maxBotUAIPsPerBucket caps ipsBotUA; past it the reading is a lower
	// bound (vhost_profile marks it with a trailing "+").
	maxBotUAIPsPerBucket = 4096
	// maxUAIPsPerBucket caps ipsUA (the shadow UA kind's addresses per
	// bucket): an address past it reads no UA (never a key).
	maxUAIPsPerBucket = 4096
)

// ingest updates per-host buckets with one log record.
func (e *Engine) ingest(rec LogRec, rawLine string) {
	host := strings.ToLower(strings.TrimSpace(rec.Host))
	if host == "" {
		return
	}
	// The daemon's own question to the edge, every few seconds (edge_stats.go).
	if isEdgeStatsAsk(&rec) || isPanelFrontDoorAsk(&rec) {
		return
	}
	// A WAF test address (WAF_TEST_IPS) is not traffic: its run of attack
	// samples must feed no counter (403 / 404 / 40x, malpath, the vhost-wide
	// signals), or it ends in a ban or a vhost challenge for everyone.
	if e.isWAFTestIP(rec.IP) {
		e.noteWrote(rec.Host, rec.CacheWrote) // (but a save from there is one)
		return
	}
	// The traffic mix counts every request, before any exemption below
	// (traffic_mix.go: its own lock, a label only).
	{
		at := tsToTime(rec.TS)
		if at.IsZero() {
			at = time.Now()
		}
		trafficMix.observe(rec, host, NormalizeUA(rec.UA), at)
		edgeStatsLine(&rec, at)
		// The arm ledger: a request the edge answered with the challenge,
		// booked to the host's open automatic arm (vhost_arm_ledger.go).
		if strings.HasPrefix(rec.UpstreamName, "cfm_challenge") {
			vhostArms.noteChallenged(normalizeHost(host), rec.IP, rec.UA)
			e.noteFlowMet(host, rec.IP, at) // challenge_flow.go, counts only
		}
		// Signal P: a request from a client that just solved here (own lock).
		if e.cfg.AbuseShadow && e.cfg.AbuseShadowPostSolve {
			e.postSolve.observe(rec, normalizeHost(host), at)
		}
	}

	// /.well-known/ (ACME HTTP-01, CA DCV, RFC 8615 metadata) is fully excluded
	// from the challenge engine — before ANY per-host/per-IP accounting — so a
	// CA validator that legitimately hits many domains and many one-time token
	// paths never inflates a challenge signal (unique-hosts/paths, vhost
	// unique-IP, RPS, 40x, …) and never gets challenge-flagged. A flag
	// pollutes per-IP state (and, under the retired per-IP challenge-DNAT,
	// redirected the validator outright and broke SSL issuance — the incident
	// that earned this rule). Decision-side mirror of the in-path carve-out
	// (cfm.lua Step 0a1): a plain fetch only, as the edge exempts.
	if isWellKnownChallengeExempt(rec.Method, rec.URI) {
		return
	}
	// Retain the raw request in the access ring for edge_access_tail triage.
	// Own mutex, off the engine lock; bounded + truncated in newAccessEntry.
	if e.accessRing != nil {
		e.accessRing.add(newAccessEntry(rec))
	}
	// The challenge page's own pixel (GET /__cfm_verify?m=1,
	// challenge_v2_pixel.go), its other sub-resources
	// (challenge_v2_resources.go) and its traps' answers (challenge_v2_traps.go):
	// log-only readings. They must not feed the per-host / per-IP counts the
	// vhost and IP decisions read (a challenge storm would add one request
	// per page for the pixel, three for the resources, and up to five per
	// scraper page for the traps). They stay in the access ring
	// above for triage.
	if rec.Pixel {
		return
	}
	// What the Site Cache gave, and a save that empties a site's pages. Own locks.
	e.noteSiteCache(&rec)
	wpLogin := false
	if rec.Auth != "" {
		if af, ok := parseAuthField(rec.Auth); ok {
			outcome := authOutcome(rec, af)
			wpLogin = af.Tag == "WP_LOGIN" && outcome == "ok"
			if e.authCorpus != nil {
				e.authCorpus.addParsed(rec, host, af, outcome)
			}
			// A bypass client (a crawler, QUIC.cloud: rec.Bypass) is not
			// counted: through a CDN it is every visitor of the sites behind it.
			if !rec.Bypass && !e.isBypassed(rec.IP) {
				e.loginLedger.observeForm(rec, host, af.Tag, outcome, authFormFail(af))
			}
		}
	}
	// WordPress logins and what an admin does after one, for the
	// account_takeover detector (wp_admin_feed.go). Own lock.
	if (wpLogin || wpAdminLine(rec.URI)) && !rec.Bypass && !e.isBypassed(rec.IP) {
		at := time.Now()
		if rec.TS > 0 {
			at = tsToTime(rec.TS)
		}
		wpFeed.observe(rec, normalizeHost(host), wpLogin, at)
	}
	// The form_abuse signal (form_abuse.go; it feeds the form arm): a POST to a form
	// endpoint, and a tracked vhost's document GETs. Own lock.
	if e.cfg.AbuseShadow {
		// no time on the line (an unparsed TS reads 0): now
		at := time.Now()
		if rec.TS > 0 {
			at = tsToTime(rec.TS)
		}
		nh := normalizeHost(host)
		formAbuse.observe(rec, nh, at, e.isBypassed)
		// Would a challenge keyed on this exact UA on this vhost meet the
		// request (distributed_vhost.go, shadow)? Own lock.
		rec.distVhost = distributedVhost.observe(rec, nh, NormalizeUA(rec.UA) == "mozilla", at)
		// Which clients load the site's files, for the crowd challenge
		// (challenge_crowd_gate.go). Own lock.
		e.observeCrowdFiles(rec, nh, at)
		// Is it part of a crowd walking one part of the site, a URL each
		// (url_crawl.go, shadow)? Own lock.
		rec.urlCrawl = urlCrawl.observe(rec, nh, NormalizeUA(rec.UA) == "mozilla", at)
		// The client ledger (client_ledger.go, shadow): every client's
		// visit, challenged or not. Own sharded lock.
		clientLedger.observe(rec, nh, at)
		// vol_z / ref_ext (vhost_volume.go, shadow): the vhost's browser
		// clients per 5 minutes. Own lock.
		vhostVol.observe(rec, host, at)
	}

	// cPanel's own session API on a proxy subdomain (File Manager save/upload,
	// every XHR the cPanel UI makes). The edge passes it straight to cpsrvd
	// (cfm.lua Step 0d), so it must not feed the per-IP scoring either: a user
	// working in File Manager fires many unique /cpsess<N>/execute/... paths at
	// a high rate and would trip the scanner heuristics against their own IP.
	// It stays in the access ring above for triage. Gated on the same node
	// config as the edge (panel_session_api.go).
	if isPanelSessionAPIChallengeExempt(host, rec.URI) && panelProxyHostsReachPanel(time.Now()) {
		return
	}

	// Before the engine lock: the matcher reads the bridge's own caches.
	exempt := rec.IP != "" && e.cfg.ChallengeSuspiciousUniqIPExempt &&
		e.nginxBridge.vhostChallengeExemptClient(rec.IP, host, rec.UA, rec.Bypass, time.Now())
	// The per-request edge readings (conn / stack / headers / cookies / RTT /
	// header order, ABUSE_SHADOW) leave out a client the challenge never
	// reaches, by the same matcher (the bypass list, a verified crawler, an
	// exclude-file rule): its connections, stack and headers are a server's,
	// and the readings are read to decide who gets challenged. Computed even
	// when the uniqIP exemption is off.
	shadowExempt := exempt
	if e.cfg.AbuseShadow && !e.cfg.ChallengeSuspiciousUniqIPExempt && rec.IP != "" {
		shadowExempt = e.nginxBridge.vhostChallengeExemptClient(rec.IP, host, rec.UA, rec.Bypass, time.Now())
	}
	// A client an armed country / ASN / ip policy holds is not counted either.
	// After shadowExempt: those readings still want such a client.
	if !exempt && e.cfg.ChallengeSuspiciousUniqIPExempt {
		exempt = policyHoldsClient(rec.IP)
	}
	exemptBotUA := exempt && isBotUA(rec.UA) // P3 shadow, outside the lock

	// uniq_no_group= (shadow, group_count_shadow.go): own store, own lock.
	groupHeld := !exempt && !isEdgeOwnEndpoint(rec.URI) && groupHeldRequest(rec, host, time.Now())

	t := tsToTime(rec.TS)
	e.mu.Lock()
	defer e.mu.Unlock()

	hs := e.hosts[host]
	if hs == nil {
		hs = &hostState{
			buckets: make([]bucketSW, 0, 16),
			samples: core.NewSampleRing(e.cfg.SampleLimit),
		}
		e.hosts[host] = hs
	}

	// Append sample line (for debugging / future ML).
	hs.samples.Add(host, rawLine)

	bDur := e.cfg.Every
	if bDur <= 0 {
		bDur = 5 * time.Second
	}

	// rotate/prune old buckets
	cutoff := t.Add(-e.cfg.Window)
	i := 0
	for ; i < len(hs.buckets); i++ {
		if hs.buckets[i].to.After(cutoff) {
			break
		}
	}
	if i > 0 {
		hs.buckets = append([]bucketSW(nil), hs.buckets[i:]...)
	}

	// ensure current bucket
	var b *bucketSW
	if len(hs.buckets) == 0 {
		start := t.Truncate(bDur)
		hs.buckets = append(hs.buckets, newBucketSW(start, bDur))
		b = &hs.buckets[0]
	} else {
		b = bucketFor(hs, t, bDur)
	}

	// aggregate stats
	b.total++
	switch rec.Status / 100 {
	case 2:
		b.c2xx++
	case 3:
		b.c3xx++
	case 4:
		b.c4xx++
		switch rec.Status {
		case 401:
			b.c401++
		case 403:
			b.c403++
		case 404:
			b.c404++
		}
	case 5:
		b.c5xx++
		switch rec.Status {
		case 500:
			b.c500++
		case 502:
			b.c502++
		case 503:
			b.c503++
		case 504:
			b.c504++
		}
	}

	if rec.Status == 499 {
		b.c499++
	}

	// ownPath: one of the edge's own answers (the challenge page, the verify,
	// the admin auth check: isEdgeOwnEndpoint), never a page of the site. The
	// vhost's crowd readings (the per-address page / asset maps, the dynamic
	// Referer and protocol counts, the static share) leave it out: under an
	// automatic challenge every challenged client sent the challenge page
	// and the verify, and read as a visitor of two pages with no asset
	// (www.ekalogeropoulos.gr, 2026-12-06: 27 000 of 32 800 requests).
	ownPath := isEdgeOwnEndpoint(rec.URI)
	if ownPath {
		b.cOwn++
		if rec.Method == "head" {
			b.cHeadOwn++
		}
		if b.own == nil {
			b.own = &ownTally{}
		}
		ownKey, _, _ := strings.Cut(rec.URI, "?") // the paths key (p below)
		b.own.note(rec.Status, rec.Method, rec.IP, ownKey, rec.Bytes, exempt)
		if rec.UA != "" {
			if b.uasOwn == nil {
				b.uasOwn = make(map[string]int)
			}
			b.uasOwn[rec.UA]++
		}
	}

	// Method mix
	switch rec.Method {
	case "get":
		b.cGET++
	case "post":
		b.cPOST++
	case "head":
		b.cHEAD++
	default:
		b.cOTHER++
	}

	if b.ips == nil {
		b.ips = make(map[string]int)
	}
	if rec.IP != "" {
		b.ips[rec.IP]++
		if groupHeld {
			b.noteHeld(rec.IP)
		}
		if exempt {
			if b.ipsExempt == nil {
				b.ipsExempt = make(map[string]int)
			}
			b.ipsExempt[rec.IP]++
			b.exemptReq++
			if exemptBotUA {
				b.exemptBot++
			}
		}

		// Dynamic-only mirror for Signal C — maintained ONLY when the shadow
		// signal that reads it is enabled (off by default), so it adds no map
		// and no per-request work on the hot path otherwise. isStaticAssetPath
		// reads the path (the query cut off) for both splits.
		// Server-to-server endpoints (WooCommerce REST, payment webhooks: the
		// narrow isChallengeExemptEndpoint list) are left out: an integration's
		// steady sync out-rates a quiet shop's visitors by design (the vol2.gr
		// e|connect bridge read as a 24-31x outlier every hour, 2026-11-18).
		if e.cfg.AbuseShadow && e.cfg.AbuseShadowRateOutlier {
			path, _, _ := strings.Cut(rec.URI, "?")
			origin := originSeconds(rec)
			b.originSec += origin
			if upstreamReported(rec) {
				b.upstreamSeen = true
			}
			switch {
			case isStaticAssetPath(path):
				b.staticTotal++
				if b.ipsStatic == nil {
					b.ipsStatic = make(map[string]int)
				}
				b.ipsStatic[rec.IP]++
			case !isChallengeExemptEndpoint(path): // == countsTowardRateOutlier here
				if b.ipsDyn == nil {
					b.ipsDyn = make(map[string]int)
				}
				b.ipsDyn[rec.IP]++
				if ownPath { // still Signal C's; the crowd readings take it out
					if b.ipsOwn == nil {
						b.ipsOwn = make(map[string]int)
					}
					b.ipsOwn[rec.IP]++
				}
				if origin > 0 {
					if b.ipsDynOrigin == nil {
						b.ipsDynOrigin = make(map[string]float64)
					}
					b.ipsDynOrigin[rec.IP] += origin
				}
			}
		}

		if b.ipSample == nil {
			b.ipSample = make(map[string]string)
		}
		if _, ok := b.ipSample[rec.IP]; !ok {
			b.ipSample[rec.IP] = rawLine
		}
	}

	p := rec.URI
	if p == "" || p == "-" {
		p = "/"
	}
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}

	// skip: a 403 none of the error counters below count (skip403), worked
	// out once per record.
	skip := skip403(rec)
	// wooAPI: a WooCommerce authenticated REST call, which the per-IP
	// challenge counters below do not count (isWooAdminAPIPath).
	// The "wc" test keeps the full match off the hot path for almost every
	// record.
	wooAPI := (strings.Contains(p, "wc") || strings.Contains(p, "WC")) && isWooAdminAPIPath(p)

	// Per-IP error thresholds (optional)
	if rec.IP != "" {
		if rec.Status == 403 && e.cfg.IP403Count > 0 {
			// Static asset paths are excluded (as with the 404 and 40x-combo
			// counters below). Origin-emitted 403s on images/css/js — hotlink
			// protection, an origin security plugin, broken Elementor/theme
			// thumbnails — are not a scanner signal: a single image-heavy
			// WordPress/WooCommerce page fans out to dozens of asset requests,
			// so counting them let a customer browsing their OWN site cross
			// IP403_COUNT and self-block (WEB/403). Real 403-floods hit
			// forbidden non-static paths (wp-login, /.git, config files).
			// So is the app's own 403 to a client it knows and the edge's
			// 403 for a traffic rule's block (skip403).
			if !isStaticAssetPath(p) && !skip {
				if b.ips403 == nil {
					b.ips403 = make(map[string]int)
				}
				b.ips403[rec.IP]++
			}
		}
		if rec.Status == 404 && e.cfg.IP404Count > 0 {
			if !isStaticAssetPath(p) {
				if b.ips404 == nil {
					b.ips404 = make(map[string]int)
				}
				b.ips404[rec.IP]++
			}
		}
		if len(e.cfg.AgentList) > 0 && e.cfg.AgentCount > 0 && rec.UA != "" {
			if uaMatchAny(rec.UA, e.cfg.AgentList) {
				if b.ipsAgent == nil {
					b.ipsAgent = make(map[string]int)
				}
				b.ipsAgent[rec.IP]++
			}
		}
	}

	if b.uas == nil {
		b.uas = make(map[string]int)
	}
	if rec.UA != "" {
		b.uas[rec.UA]++
	}

	// Normalized-UA aggregation feeds the bot-top view. Two-tier cost
	// model so operators don't see an empty `cfm bots top` on a fresh
	// install:
	//
	//   - Request counts per normalized UA are ALWAYS aggregated (small
	//     map keyed on ~tens of UAs per window; ~KB memory; one
	//     NormalizeUA + one map increment per event, ~1µs). This gives
	//     the bot-top view real RPS / Reqs / Vhosts numbers without
	//     requiring a rule to be installed first.
	//
	//   - Unique-IP sets and top-path counts per UA are the dominant
	//     memory cost (capped at 2000 IPs / 200 distinct paths per UA per
	//     bucket × N buckets in window). We only populate them while
	//     detail tracking is enabled: at least one emergency rule is
	//     installed OR a drilldown observe window is armed (both one
	//     atomic load — see uaDetailTrackingEnabled). Until then the
	//     UniqueIPs column shows 0; the operator's signal is
	//     RPS + Reqs + Vhosts, and opening a drilldown arms tracking.
	{
		nu := NormalizeUA(rec.UA)
		if nu != "" && nu != "-" {
			if b.uasNormReqs == nil {
				b.uasNormReqs = make(map[string]int)
			}
			b.uasNormReqs[nu]++

			if e.uaDetailTrackingEnabled() {
				if rec.IP != "" {
					if b.uasNormIPs == nil {
						b.uasNormIPs = make(map[string]map[string]struct{})
					}
					ipSet := b.uasNormIPs[nu]
					if ipSet == nil {
						ipSet = make(map[string]struct{})
						b.uasNormIPs[nu] = ipSet
					}
					// Cap per UA per bucket so a misbehaving UA can't explode memory.
					if len(ipSet) < 2000 {
						ipSet[rec.IP] = struct{}{}
					}
				}
				if p != "" {
					if b.uasNormPaths == nil {
						b.uasNormPaths = make(map[string]map[string]int)
					}
					pm := b.uasNormPaths[nu]
					if pm == nil {
						pm = make(map[string]int)
						b.uasNormPaths[nu] = pm
					}
					// Same memory story as the IP set: count already-seen paths
					// freely, admit new distinct paths only under the cap.
					if _, seen := pm[p]; seen || len(pm) < 200 {
						pm[p]++
					}
				}
			}
		}
	}

	if b.refs == nil {
		b.refs = make(map[string]int)
	}
	ref := rec.Ref
	direct := ref == "" || ref == "-"
	if direct {
		ref = "(direct)"
	}
	// The Referer is the client's to choose: a cap keeps a bucket's map
	// bounded under unique referers.
	if _, ok := b.refs[ref]; !ok && !direct && len(b.refs) >= maxRefsPerBucket {
		ref = refsOtherKey
	}
	b.refs[ref]++

	// The connection readings (ingest_ext.go): only with the abuse shadow on,
	// so no map and no work on the hot path otherwise.
	if e.cfg.AbuseShadow && !shadowExempt {
		b.noteConn(rec)
		b.noteHdr(rec)
		b.noteCookies(rec)
		b.noteHdrOrder(rec)
	}

	// The edge writes "-" for a request line with no protocol: unknown, like "".
	proto := rec.Proto
	if proto == "-" {
		proto = ""
	}
	if !isStaticAssetPath(p) && !ownPath {
		b.cDyn++
		if direct {
			b.cDynDirect++
		} else if refSameSite(rec.Ref, host) {
			b.cDynRefInt++
		}
		if proto != "" {
			b.cDynProto++
			if strings.HasPrefix(proto, "http/1.") {
				b.cDynH1++
			}
		}
	}
	// The parsers lower-case the UA (parseTSV, the combined adapter).
	botUA := rec.UA != "" && isBotUA(rec.UA)
	if proto != "" {
		b.cProto++
		if proto == "http/1.0" {
			b.cH10++
			if strings.Contains(rec.UA, "mozilla/") && !botUA {
				b.cH10Browser++
			}
			if rec.IP != "" && len(b.ipsH10) < maxH10IPsPerBucket {
				if b.ipsH10 == nil {
					b.ipsH10 = make(map[string]struct{})
				}
				b.ipsH10[rec.IP] = struct{}{}
			}
		}
	}

	// The would_target / shift= UA kind: one UA per address, or 0 (several).
	// uaHash is computed once a record for both UA maps (this one and the
	// UA-churn rule's below).
	var uaHash uint64
	if rec.UA != "" && rec.UA != "-" && (e.cfg.AbuseShadow || e.cfg.ChallengeIPUniqUAMin > 0) {
		uaHash = hash64(rec.UA)
	}
	if e.cfg.AbuseShadow && rec.IP != "" && uaHash != 0 {
		noteBucketUA(b, rec.IP, uaHash)
	}

	// The P3 reading (vhost_arm_ledger.go): addresses with a bot UA.
	if rec.IP != "" && botUA {
		if _, ok := b.ipsBotUA[rec.IP]; !ok && len(b.ipsBotUA) < maxBotUAIPsPerBucket {
			if b.ipsBotUA == nil {
				b.ipsBotUA = make(map[string]struct{})
			}
			b.ipsBotUA[rec.IP] = struct{}{}
		}
	}

	if b.paths == nil {
		b.paths = make(map[string]int)
	}
	b.paths[p]++

	// Signal F (abuse-shadow facet): retain distinct FULL URLs (path+query), the
	// distinct base paths over the SAME universe, and the dynamic request count, so
	// the per-tick emit can measure query-cardinality expansion — the blind spot in
	// PathDiversity, which counts base paths only. Gated + capped; static assets are
	// excluded (the file variety of a page's asset fan-out is not a facet flood).
	// The static check keys on the query-stripped path `p` (isStaticAssetPath's
	// documented contract), so a dynamic endpoint whose query happens to end in a
	// static-looking tail — /api?redirect=/x.css — is NOT misdropped. Off by
	// default → no maps, no per-request work; when on, up to TWO hash64 per dynamic
	// request under cap (the URL and its base path).
	if e.cfg.AbuseShadow && e.cfg.AbuseShadowFacet && rec.URI != "" && !isStaticAssetPath(p) {
		capN := e.cfg.AbuseShadowFacetCap
		if capN <= 0 {
			capN = facetURICapDefault
		}
		b.facetTotal++
		if b.fullURIs == nil {
			b.fullURIs = make(map[uint64]struct{}, 16)
		}
		if len(b.fullURIs) < capN {
			b.fullURIs[hash64(rec.URI)] = struct{}{}
		}
		// facetPaths (the expansion denominator) shares fullURIs' cap ON PURPOSE:
		// distinctPaths ≤ distinctURLs always (each base path carries ≥1 URL), so
		// facetPaths can only reach the cap once fullURIs has too. In that regime
		// both are pinned at capN and the ratio collapses toward 1 — i.e. a dropped
		// base path can never inflate distinctURLs/distinctPaths into a spurious
		// facet flag. Keep the two caps equal if you ever retune capN.
		if b.facetPaths == nil {
			b.facetPaths = make(map[uint64]struct{}, 16)
		}
		if len(b.facetPaths) < capN {
			b.facetPaths[hash64(p)] = struct{}{}
		}
	}

	// ------------------------------------------------------------
	// NEW: unique-based challenge signals (phase 1)
	// ------------------------------------------------------------
	if rec.IP != "" {
		// Unique paths per IP (sneaky scraper)

		// Unique paths per IP (sneaky scraper)
		// IMPORTANT: count path-only (no query) and ignore static assets
		// to avoid false positives on WP admin / heavy asset pages.
		if e.cfg.ChallengeIPUniqPathsEnabled && e.cfg.ChallengeIPUniqPathsMin > 0 {
			if !isStaticAssetPath(p) && !wooAPI {
				if b.ipUniqPaths == nil {
					b.ipUniqPaths = make(map[string]map[uint64]struct{})
				}
				addHashToSetWithCap(b.ipUniqPaths, rec.IP, hash64(p), e.cfg.ChallengeIPUniqPathsCap)
			}
		}

		// Unique hosts per IP (scanner / vhost enumeration)
		if e.cfg.ChallengeIPUniqHostsEnabled && e.cfg.ChallengeIPUniqHostsMin > 0 {
			if b.ipUniqHosts == nil {
				b.ipUniqHosts = make(map[string]map[uint64]struct{})
			}
			addHashToSetWithCap(b.ipUniqHosts, rec.IP, hash64(host), e.cfg.ChallengeIPUniqHostsCap)
		}
	}

	// ------------------------------------------------------------
	// NEW: subnet-based challenge signals
	// ------------------------------------------------------------
	if e.cfg.ChallengeSubnetEnabled && rec.IP != "" {
		sub := subnetKeyV4(rec.IP, e.cfg.ChallengeSubnetPrefixV4)
		if sub != "" {
			if b.subnetReqs == nil {
				b.subnetReqs = make(map[string]int)
			}
			b.subnetReqs[sub]++

			if b.subnetIPs == nil {
				b.subnetIPs = make(map[string]map[string]struct{})
			}
			addStringToSetWithCap(b.subnetIPs, sub, rec.IP, e.cfg.ChallengeSubnetCap)

			if !isStaticAssetPath(p) {
				if b.subnetUniqPaths == nil {
					b.subnetUniqPaths = make(map[string]map[uint64]struct{})
				}
				addHashToSetWithCap(b.subnetUniqPaths, sub, hash64(p), e.cfg.ChallengeSubnetCap)
			}

			if host != "" {
				if b.subnetUniqHosts == nil {
					b.subnetUniqHosts = make(map[string]map[uint64]struct{})
				}
				addHashToSetWithCap(b.subnetUniqHosts, sub, hash64(host), e.cfg.ChallengeSubnetCap)

				if b.subnetHostReqs == nil {
					b.subnetHostReqs = make(map[string]map[string]int)
				}
				hm := b.subnetHostReqs[sub]
				if hm == nil {
					hm = make(map[string]int)
					b.subnetHostReqs[sub] = hm
				}
				hm[host]++
			}
		}
	}

	// Per-IP challenge counters (only allocate maps if a related threshold is enabled)
	if rec.IP != "" {
		if wooAPI && (e.cfg.ChallengeIPRPSMin > 0 || e.cfg.ChallengeIP4xxRPSMin > 0 ||
			e.cfg.ChallengeIP5xxRPSMin > 0 || e.cfg.ChallengeIPErrRatioMin > 0 ||
			e.cfg.ChallengeIPPostRatioMin > 0 || e.cfg.ChallengeIPNoUAMin > 0) {
			if b.ipsChalExempt == nil {
				b.ipsChalExempt = make(map[string]int)
			}
			b.ipsChalExempt[rec.IP]++
		}
		// status class counters. A skip403 403 is no client error here either:
		// on 2026-11-17 a traffic rule's refusals put a shopper's home IP
		// under CHALLENGE_ERR_RATIO next to the 403_flood ban (rigel).
		if (e.cfg.ChallengeIP4xxRPSMin > 0 || e.cfg.ChallengeIPErrRatioMin > 0) && rec.Status/100 == 4 && !skip && !wooAPI {
			if b.ips4xx == nil {
				b.ips4xx = make(map[string]int)
			}
			b.ips4xx[rec.IP]++
			e.chalLast[rec.IP] = chalCtx{Host: rec.Host, URI: p, Method: rec.Method, Status: rec.Status, UA: rec.UA, Sub: "4xx", TS: rec.TS}
		}
		if (e.cfg.ChallengeIP5xxRPSMin > 0 || e.cfg.ChallengeIPErrRatioMin > 0) && rec.Status/100 == 5 && !wooAPI {
			if b.ips5xx == nil {
				b.ips5xx = make(map[string]int)
			}
			b.ips5xx[rec.IP]++
			e.chalLast[rec.IP] = chalCtx{Host: rec.Host, URI: p, Method: rec.Method, Status: rec.Status, UA: rec.UA, Sub: "5xx", TS: rec.TS}
		}

		// method ratio
		if e.cfg.ChallengeIPPostRatioMin > 0 && rec.Method == "post" && !wooAPI {
			if b.ipsPOST == nil {
				b.ipsPOST = make(map[string]int)
			}
			b.ipsPOST[rec.IP]++
			e.chalLast[rec.IP] = chalCtx{Host: rec.Host, URI: p, Method: rec.Method, Status: rec.Status, UA: rec.UA, Sub: "post", TS: rec.TS}
		}

		// empty UA. A static file the site HAS (status < 400) does not count:
		// an integration fetching a shop's product images with no User-Agent
		// is a feed, not a scraper, and the challenge it earned 302'd its API
		// calls for 10 minutes (vol2.gr's e|connect stock bridge, twice a day,
		// 2026-11). A miss still counts: isStaticAssetPath also takes json,
		// xml and txt, and a no-UA scanner probing /composer.json or
		// /.vscode/sftp.json gets 404s. p is the path (the query cut off
		// above), so "/page?x=/a.jpg" stays a page.
		if e.cfg.ChallengeIPNoUAMin > 0 {
			if rec.UA == "" || rec.UA == "-" {
				staticHit := isStaticAssetPath(p) && rec.Status > 0 && rec.Status < 400
				if !isMachineStyleEndpointGo(p) && !staticHit {
					if b.ipsNoUA == nil {
						b.ipsNoUA = make(map[string]int)
					}
					b.ipsNoUA[rec.IP]++
					e.chalLast[rec.IP] = chalCtx{
						Host:   rec.Host,
						URI:    p,
						Method: rec.Method,
						UA:     rec.UA,
						Status: rec.Status,
						Sub:    "no_ua",
						TS:     rec.TS,
					}
				}
			}
		}

		// UA churn (CHALLENGE_UNIQUA, log-only by default): the distinct
		// User-Agents of each address. (The malformed-burst counter that
		// stood here went with CHALLENGE_MALFORMED, retired 2026-12-08.)
		if e.cfg.ChallengeIPUniqUAMin > 0 && uaHash != 0 {
			noteUniqUA(b, rec.IP, uaHash, e.cfg.ChallengeIPUniqUACap)
		}
	}

	// Malpath matching (CHALLENGE_PATHS + the MALPATH flood counter): one
	// lower-cased path, one scan per distinct matcher (path_matcher.go).
	pm := pathMatchOnce{p: p}

	// Challenge-only rule checks (paths)
	e.trackChallengePaths(rec, &pm, b)

	// Now that we have normalized path `p`, count malicious probes per IP.
	if rec.IP != "" && e.cfg.MalPathCount > 0 && len(e.cfg.MalPathList) > 0 {

		if rec.IP != "" && len(e.malRules) > 0 && !isCpanelSessionPath(p) {
			if ridx := pm.first(e.malMatch); ridx >= 0 && ridx < len(e.malRules) && !e.malpathExcluded(rec, &pm, "MALPATH") {
				if b.ipsMalPath == nil {
					b.ipsMalPath = make(map[string]int)
				}
				b.ipsMalPath[rec.IP]++ // total MALPATH hits (for stats)

				if b.ipsMalRule == nil {
					b.ipsMalRule = make(map[string]map[int]int)
				}
				m := b.ipsMalRule[rec.IP]
				if m == nil {
					m = make(map[int]int)
					b.ipsMalRule[rec.IP] = m
				}
				m[ridx]++ // only the first matching rule per request (prevents double-count inflation)
			}
		}

	}

	// 40x combo counters (403+404) per IP, with optional ignore prefixes + unique-path gating.
	// Static asset paths are excluded to reduce false positives from missing files.
	// The 403s 403_flood skips are skipped here too (skip403); a 404 there
	// still counts.
	if rec.IP != "" && e.cfg.IP40xComboCount > 0 && (rec.Status == 403 || rec.Status == 404) {
		if !isStaticAssetPath(p) && !hasAnyPrefix(p, e.cfg.Ignore40xPrefixes) && !skip {
			if b.ips40x == nil {
				b.ips40x = make(map[string]int)
			}
			b.ips40x[rec.IP]++

			if e.cfg.IP40xComboUniquePaths > 0 {
				if b.ip40xPaths == nil {
					b.ip40xPaths = make(map[string]map[uint64]struct{})
				}
				set := b.ip40xPaths[rec.IP]
				if set == nil {
					set = make(map[uint64]struct{})
					b.ip40xPaths[rec.IP] = set
				}
				set[hash64(p)] = struct{}{}
			}
		}
	}

	// A 101's time is how long the WebSocket stayed open (hours), not how long
	// the site took to answer: one would swamp the vhost's average.
	if rec.Status != 101 {
		b.sumRT += rec.RT
		b.timed++
	}
	b.sumBytes += rec.Bytes

}

// noteBucketUA records ip's UA hash h in the bucket's ipsUA: the first one,
// then 0 for good once another arrives (only "exactly one UA" is read).
func noteBucketUA(b *bucketSW, ip string, h uint64) {
	cur, ok := b.ipsUA[ip]
	if !ok {
		if len(b.ipsUA) >= maxUAIPsPerBucket {
			return
		}
		if b.ipsUA == nil {
			b.ipsUA = make(map[string]uint64)
		}
		b.ipsUA[ip] = h
		return
	}
	if cur != 0 && cur != h {
		b.ipsUA[ip] = 0
	}
}

// noteUniqUA adds h to ip's distinct UA hashes in the bucket: at most capN
// of them (past it the address is already over any bar), and at most
// maxUAIPsPerBucket addresses (a new one past it is not counted).
func noteUniqUA(b *bucketSW, ip string, h uint64, capN int) {
	if capN <= 0 {
		capN = 64
	}
	set, ok := b.ipsUniqUA[ip]
	if !ok && len(b.ipsUniqUA) >= maxUAIPsPerBucket {
		return
	}
	if len(set) >= capN {
		return
	}
	for _, x := range set {
		if x == h {
			return
		}
	}
	if b.ipsUniqUA == nil {
		b.ipsUniqUA = make(map[string][]uint64)
	}
	b.ipsUniqUA[ip] = append(set, h)
}

// bucketFor is the bucket of a line's own time. Most lines are the newest's; the edge gives the ones that waited while the
// daemon restarted when it is back (up to 2 minutes of them, each worker its own), and all of them in one bucket would be a
// flood that never was. The window has no more than a few dozen buckets. hs.buckets is not empty, and stays in order.
func bucketFor(hs *hostState, t time.Time, dur time.Duration) *bucketSW {
	if t.Unix() <= 0 { // a line without a time
		return &hs.buckets[len(hs.buckets)-1]
	}
	i := len(hs.buckets)
	for i > 0 && t.Before(hs.buckets[i-1].from) {
		i--
	}
	if i > 0 && t.Before(hs.buckets[i-1].to) {
		return &hs.buckets[i-1]
	}
	hs.buckets = slices.Insert(hs.buckets, i, newBucketSW(t.Truncate(dur), dur))
	return &hs.buckets[i]
}

func newBucketSW(start time.Time, dur time.Duration) bucketSW {
	return bucketSW{
		from:     start,
		to:       start.Add(dur),
		ips:      make(map[string]int),
		ipSample: make(map[string]string),
		uas:      make(map[string]int),
		refs:     make(map[string]int),
		paths:    make(map[string]int),
	}
}

func tsToTime(ts float64) time.Time {
	sec := int64(ts)
	nsec := int64((ts - float64(sec)) * float64(time.Second))
	return time.Unix(sec, nsec)
}

// pruneShort prunes per-host buckets older than the configured short window,
// even when there is no new traffic (so the view stays "live").
func (e *Engine) pruneShort(now time.Time) {
	win := e.cfg.Window
	if win <= 0 {
		return
	}
	cutoff := now.Add(-win)

	e.mu.Lock()
	defer e.mu.Unlock()

	for host, hs := range e.hosts {
		if hs == nil || len(hs.buckets) == 0 {
			delete(e.hosts, host)
			continue
		}
		i := 0
		for ; i < len(hs.buckets); i++ {
			if hs.buckets[i].to.After(cutoff) {
				break
			}
		}
		if i > 0 {
			hs.buckets = hs.buckets[i:]
		}
		if len(hs.buckets) == 0 {
			delete(e.hosts, host)
		}
	}
}

// pruneEmitMaps removes stale entries from all per-IP and per-subnet cooldown
// maps that would otherwise grow indefinitely on servers under sustained attack.
//
// Called from RunOnce at most once per long-horizon interval (~20 min default).
// The cutoff is 2× the long horizon — conservative enough to avoid evicting
// entries that are still within an active cooldown window.
func (e *Engine) pruneEmitMaps(now time.Time) {
	e.subnetGoodBot.prune(now)
	e.attack.prune(now)
	horizon := e.cfg.LongHorizon()
	if horizon <= 0 {
		horizon = 20 * time.Minute
	}
	cutoff := now.Add(-2 * horizon)

	// --- ipLastEmit, ipLastChalEmit, subnetLastChalEmit (under emitMu) ---
	e.emitMu.Lock()
	for ip, t := range e.ipLastEmit {
		if t.Before(cutoff) {
			delete(e.ipLastEmit, ip)
		}
	}
	if e.ipLastChalEmit != nil {
		for ip, t := range e.ipLastChalEmit {
			if t.Before(cutoff) {
				delete(e.ipLastChalEmit, ip)
			}
		}
	}
	for ip, t := range e.ipLastPathsEmit {
		if t.Before(cutoff) {
			delete(e.ipLastPathsEmit, ip)
		}
	}
	if e.subnetLastChalEmit != nil {
		for subnet, t := range e.subnetLastChalEmit {
			if t.Before(cutoff) {
				delete(e.subnetLastChalEmit, subnet)
			}
		}
	}
	// A member whose challenge has expired would be re-emitted anyway: drop it
	// once its TTL has passed (and on the shared cutoff), so the map holds only
	// live challenges.
	if e.subnetIPLastChalEmit != nil {
		subTTL := e.subnetChallengeTTL()
		for key, t := range e.subnetIPLastChalEmit {
			if t.Before(cutoff) || now.Sub(t) >= subTTL {
				delete(e.subnetIPLastChalEmit, key)
			}
		}
	}
	e.emitMu.Unlock()

	// --- chalLast (under e.mu write lock) ---
	// chalCtx holds the last matched host/uri/pattern per IP.
	// Safe to evict once the IP hasn't triggered a challenge in one long horizon.
	e.mu.Lock()
	if e.chalLast != nil {
		// chalCtx doesn't carry a timestamp, so we use ipLastChalEmit as proxy.
		// If no emit exists (already pruned above), the ctx is also stale.
		e.emitMu.Lock()
		for ip := range e.chalLast {
			if _, active := e.ipLastChalEmit[ip]; !active {
				delete(e.chalLast, ip)
			}
		}
		e.emitMu.Unlock()
	}
	e.mu.Unlock()

	// --- ipLong.stats (under ipLong.mu) ---
	// IPs that haven't appeared in the short window for a full long horizon
	// will have alpha≈1 on next update anyway — safe to evict early.
	if e.ipLong != nil {
		e.ipLong.mu.Lock()
		if e.ipLong.stats != nil && !e.ipLong.lastUpdate.IsZero() {
			for ip := range e.ipLong.stats {
				// Evict if we'd never see this IP in a fresh updateIPLong call,
				// i.e. it's not in any current short-window bucket.
				// Simple proxy: evict if not in ipLastEmit and not in ipLastChalEmit.
				e.emitMu.Lock()
				_, inEmit := e.ipLastEmit[ip]
				if !inEmit { // a grouped IPv6 client's emit is keyed on its /64
					_, inEmit = e.ipLastEmit[ipkey.Client(ip)]
				}
				_, inChal := e.ipLastChalEmit[ip]
				e.emitMu.Unlock()
				if !inEmit && !inChal {
					delete(e.ipLong.stats, ip)
				}
			}
		}
		e.ipLong.mu.Unlock()
	}

	if e.chalAPI != nil {
		e.chalAPI.PruneIdleIPs(now.Add(-chalIdleRetention))
	}
	// chalExpiredSeen is NOT pruned here: expireOldChallengesAt keeps it equal
	// to the store's expired rows. Pruning it by age while the row lived
	// re-reported every expiry each horizon.
}

// snapshotMiniLocked builds MiniMetrics per host from current short-window buckets.
// Προϋποθέτει ότι ο caller κρατά ήδη e.mu.RLock ή Lock.
// noOwn builds MiniMetrics.NoOwn (score_no_own, own_score_shadow.go): only
// the long-window feed reads it, and a snapshot built without it must never
// feed the long window (a nil NoOwn with own requests reads "only own").
func (e *Engine) snapshotMiniLocked(now time.Time, noOwn bool, only map[string]struct{}) map[string]MiniMetrics {
	out := make(map[string]MiniMetrics)
	for host, hs := range e.hosts {
		if len(hs.buckets) == 0 || !vhostAllowed(host, only) {
			continue
		}

		var tot, c2, c3, c4, c5, c401, c403, c404, c499 int
		var c500, c502, c503, c504 int
		var sumRT float64
		var sumBytes int64
		ipCounts := map[string]int{}
		exemptCounts := map[string]int{}
		// για diversity / bot signals / methods
		uaCounts := map[string]int{}
		pathsUnion := map[string]struct{}{}
		var cGET, cPOST, cHEAD, cOTHER int
		var exemptReq, exemptBot, ownReq int
		var own *ownTally         // summed own tallies (score_no_own)
		var ownUAs map[string]int // summed uasOwn
		var held map[string]int   // summed ipsHeld (uniq_no_group)

		first := hs.buckets[0].from
		last := hs.buckets[len(hs.buckets)-1].to
		winSec := last.Sub(first).Seconds()
		if winSec <= 0 {
			winSec = e.cfg.Window.Seconds()
		}
		if winSec <= 0 {
			winSec = 1
		}

		for i := range hs.buckets {
			b := &hs.buckets[i]
			tot += b.total
			c2 += b.c2xx
			c3 += b.c3xx
			c4 += b.c4xx
			c5 += b.c5xx
			c401 += b.c401
			c403 += b.c403
			c404 += b.c404
			c499 += b.c499
			c500 += b.c500
			c502 += b.c502
			c503 += b.c503
			c504 += b.c504
			sumRT += b.sumRT
			sumBytes += b.sumBytes
			for ip, n := range b.ips {
				ipCounts[ip] += n
			}
			for ip, n := range b.ipsExempt {
				exemptCounts[ip] += n
			}
			if noOwn {
				for ip, n := range b.ipsHeld {
					if held == nil {
						held = make(map[string]int)
					}
					held[ip] += n
				}
			}
			exemptReq += b.exemptReq
			exemptBot += b.exemptBot
			ownReq += b.cOwn
			if b.own != nil {
				if own == nil {
					own = &ownTally{}
				}
				own.add(b.own)
			}
			for ua, n := range b.uasOwn {
				if ownUAs == nil {
					ownUAs = make(map[string]int)
				}
				ownUAs[ua] += n
			}
			for ua, n := range b.uas {
				uaCounts[ua] += n
			}
			for p := range b.paths {
				pathsUnion[p] = struct{}{}
			}
			cGET += b.cGET
			cPOST += b.cPOST
			cHEAD += b.cHEAD
			cOTHER += b.cOTHER
		}

		if tot == 0 {
			continue
		}

		m := MiniMetrics{}
		m.RPSTotal = float64(tot) / winSec
		m.RPS2xx = float64(c2) / winSec
		m.RPS3xx = float64(c3) / winSec
		m.RPS4xx = float64(c4) / winSec
		m.RPS5xx = float64(c5) / winSec
		m.RPS401 = float64(c401) / winSec
		m.RPS403 = float64(c403) / winSec
		m.RPS404 = float64(c404) / winSec
		m.RPS499 = float64(c499) / winSec

		// 50x breakdown (χωρίς 504, που το κρατάμε ξεχωριστά)
		c50x := c500 + c502 + c503
		m.RPS50x = float64(c50x) / winSec
		m.RPS504 = float64(c504) / winSec

		m.ErrRatio = float64(c4+c5+c499) / float64(tot)
		if m.ErrRatio < 0 {
			m.ErrRatio = 0
		}
		if m.ErrRatio > 1 {
			m.ErrRatio = 1
		}

		m.Auth401Ratio = float64(c401) / float64(tot)

		// bytes/sec
		if winSec > 0 {
			m.BytesRPS = float64(sumBytes) / winSec
		}

		// median per-IP RPS (approx)
		if len(ipCounts) > 0 {
			m.UniqueIPs = countedUniqueIPs(ipCounts, exemptCounts)
			vals := make([]float64, 0, len(ipCounts))

			// μετράμε και “ζεστές” IPs
			hotCount := 0
			const hotRPS = 1.0 // TODO: κάν’ το tunable αν θέλεις

			for _, cnt := range ipCounts {
				rps := float64(cnt) / winSec
				vals = append(vals, rps)
				if rps >= hotRPS {
					hotCount++
				}
			}
			sort.Float64s(vals)
			m.MedianPerIPRPS = vals[len(vals)/2]
			m.HotIPs = hotCount
		}

		// UA diversity + bot ratio
		uniqueUAs := len(uaCounts)
		if uniqueUAs > 0 {
			m.UADiversity = float64(uniqueUAs) / maxf(float64(tot), 1)
		}
		var botHits int
		for ua, cnt := range uaCounts {
			if isBotUA(ua) {
				botHits += cnt
			}
		}
		if tot > 0 {
			m.BotRatio = float64(botHits) / float64(tot)
		}
		m.BotRatioNC = botRatioNoExempt(botHits, tot, exemptBot, exemptReq)
		m.ExemptFrac = float64(exemptReq) / float64(tot)
		m.OwnFrac = float64(ownReq) / float64(tot)

		// Path diversity
		uniquePaths := len(pathsUnion)
		if uniquePaths > 0 {
			m.PathDiversity = float64(uniquePaths) / maxf(float64(tot), 1)
		}

		// POST ratio (method mix)
		if tot > 0 {
			m.PostRatio = float64(cPOST) / float64(tot)
		}

		// score_no_own (own_score_shadow.go): the same inputs without the own requests;
		// with none, nil (the long window then sums the row's own metrics).
		if noOwn && ownReq > 0 {
			m.NoOwn = miniNoOwn(miniInputs{
				tot: tot, c2: c2, c3: c3, c4: c4, c5: c5, c401: c401, c403: c403, c404: c404,
				c499: c499, c50x: c50x, c504: c504, post: cPOST, sumBytes: sumBytes, winSec: winSec,
				ipCounts: ipCounts, exemptCounts: exemptCounts, uaCounts: uaCounts,
				uniquePaths: uniquePaths,
			}, own, ownReq, ownUAs)
		}
		// uniq_no_group (group_count_shadow.go): the count above without the
		// held clients; the same number when there are none.
		switch {
		case len(held) > 0:
			m.UniqNoGroup = uniqNoGroup(ipCounts, exemptCounts, held, own)
		case m.NoOwn != nil:
			m.UniqNoGroup = m.NoOwn.UniqueIPs
		case ownReq == 0:
			m.UniqNoGroup = m.UniqueIPs
		}

		out[host] = m
	}
	return out
}

// snapshotMini είναι safe wrapper για callers που δεν κρατούν το mutex: the
// long-window feed, so it builds NoOwn.
func (e *Engine) snapshotMini(now time.Time) map[string]MiniMetrics {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.snapshotMiniLocked(now, true, nil)
}

// updateIPLong ανανεώνει το EMA-based long window για IPs,
// βασισμένο στο τρέχον short-window state.
func (e *Engine) updateIPLong(now time.Time) {
	if e.ipLong == nil {
		return
	}

	// 1) Φτιάχνουμε ένα short snapshot per IP (χωρίς enrichment).
	type aggShort struct {
		req    int
		vhosts map[string]struct{}
	}

	stats := make(map[string]*aggShort)

	e.mu.RLock()
	func() {
		defer e.mu.RUnlock()
		for host, hs := range e.hosts {
			if hs == nil {
				continue
			}
			for i := range hs.buckets {
				b := &hs.buckets[i]
				for ip, n := range b.ips {
					a := stats[ip]
					if a == nil {
						a = &aggShort{vhosts: make(map[string]struct{})}
						stats[ip] = a
					}
					a.req += n
					a.vhosts[host] = struct{}{}
				}
			}
		}
	}()

	if len(stats) == 0 {
		return
	}

	winSec := e.cfg.Window.Seconds()
	if winSec <= 0 {
		winSec = 60
	}

	// 2) Υπολογίζουμε alpha σε σχέση με το long horizon.
	e.ipLong.mu.Lock()
	defer e.ipLong.mu.Unlock()

	if e.ipLong.stats == nil {
		e.ipLong.stats = make(map[string]*ipLongAgg)
	}

	var alpha float64
	if e.ipLong.lastUpdate.IsZero() {
		alpha = 1.0
	} else {
		horizon := e.cfg.LongHorizon()
		if horizon <= 0 {
			horizon = 10 * e.cfg.Window
		}
		delta := now.Sub(e.ipLong.lastUpdate)
		alpha = delta.Seconds() / horizon.Seconds()
		if alpha > 1 {
			alpha = 1
		} else if alpha < 0 {
			alpha = 0
		}
	}

	for ip, a := range stats {
		rps := float64(a.req) / winSec
		vhosts := float64(len(a.vhosts))
		req := float64(a.req)

		agg := e.ipLong.stats[ip]
		if agg == nil || alpha >= 1.0 || e.ipLong.lastUpdate.IsZero() {
			// πρώτη φορά ή μεγάλο gap → γράψε κατευθείαν
			if agg == nil {
				agg = &ipLongAgg{}
				e.ipLong.stats[ip] = agg
			}
			agg.Req = req
			agg.Vhosts = vhosts
			agg.RPS = rps
			continue
		}

		// EMA: new = (1-alpha)*old + alpha*current
		oneMinus := 1.0 - alpha
		agg.Req = oneMinus*agg.Req + alpha*req
		agg.Vhosts = oneMinus*agg.Vhosts + alpha*vhosts
		agg.RPS = oneMinus*agg.RPS + alpha*rps
	}

	e.ipLong.lastUpdate = now
}

// TopShort returns short-window stats + score for all hosts, sorted by RPS.
func (e *Engine) TopShort(limit int) []ShortRow { return e.topShortOf(limit, nil) }

// topShortOf is TopShort for the hosts `only` allows (vhostAllowed; nil: every
// host). The rest are not summed at all: a cPanel user's page, polled every few
// seconds, costs its own vhosts and not the node's.
func (e *Engine) topShortOf(limit int, only map[string]struct{}) []ShortRow {

	now := time.Now()

	e.mu.RLock()
	defer e.mu.RUnlock()
	snap := e.snapshotMiniLocked(now, false, only)

	rows := make([]ShortRow, 0, len(snap))
	for host, m := range snap {
		sig := Signals{
			RPS:  m.RPSTotal,
			R3xx: m.RPS3xx,
			R4xx: m.RPS4xx,
			R5xx: m.RPS5xx,

			R401: m.RPS401,
			R403: m.RPS403,
			R404: m.RPS404,

			R50x: m.RPS50x,
			R504: m.RPS504,

			ErrRatio:      m.ErrRatio,
			Auth401Ratio:  m.Auth401Ratio,
			UniqueIPs:     m.UniqueIPs,
			MedianPerIP:   m.MedianPerIPRPS,
			BytesRPS:      m.BytesRPS,
			HotIPs:        m.HotIPs,
			BotRatio:      m.BotRatio,
			PathDiversity: m.PathDiversity,
			UADiversity:   m.UADiversity,
			PostRatio:     m.PostRatio,
		}
		res := e.scorer.Score(sig)

		// derive proc avg sec from mini (we stored total RT / total req inside buckets)
		// we don't keep sumRT in MiniMetrics; approximate by using last bucket set:
		procAvg := 0.0
		if hs := e.hosts[host]; hs != nil && len(hs.buckets) > 0 {
			var sumRT float64
			var timed int
			for i := range hs.buckets {
				sumRT += hs.buckets[i].sumRT
				timed += hs.buckets[i].timed
			}
			if timed > 0 {
				procAvg = sumRT / float64(timed)
			}
		}

		rows = append(rows, ShortRow{
			Host: host,
			RPS:  m.RPSTotal,
			R2xx: m.RPS2xx,
			R3xx: m.RPS3xx,
			R4xx: m.RPS4xx,
			R5xx: m.RPS5xx,

			R401: m.RPS401,
			R403: m.RPS403,
			R404: m.RPS404,
			R499: m.RPS499,

			UniqueIPs:     m.UniqueIPs,
			ErrRatio:      m.ErrRatio,
			Auth401Ratio:  m.Auth401Ratio,
			ProcAvgSec:    procAvg,
			Score:         res.Score,
			Reasons:       res.Reasons,
			BytesRPS:      m.BytesRPS,
			BotRatio:      m.BotRatio,
			UADiversity:   m.UADiversity,
			PathDiversity: m.PathDiversity,
			PostRatio:     m.PostRatio,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].RPS == rows[j].RPS {
			return rows[i].Host < rows[j].Host
		}
		return rows[i].RPS > rows[j].RPS
	})
	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}
	return rows
}

// HostDetail returns top IPs/Agents/Referrers/Paths for a host in the short window.
func (e *Engine) HostDetail(host string, topN int) HostDetail {
	e.mu.RLock()
	defer e.mu.RUnlock()

	hs := e.hosts[host]
	if hs == nil {
		return HostDetail{Host: host, WindowSec: e.cfg.Window.Seconds()}
	}

	if len(hs.buckets) == 0 {
		return HostDetail{Host: host, WindowSec: e.cfg.Window.Seconds()}
	}

	var tot, direct int

	// status counters για scoring
	var c2, c3, c4, c5, c401, c403, c404, c499 int
	var sumBytes int64

	ipc := map[string]int{}
	exc := map[string]int{}
	uac := map[string]int{}
	rfc := map[string]int{}
	ptc := map[string]int{}
	var sumRT float64
	var timed int
	var postCount int

	first := hs.buckets[0].from
	last := hs.buckets[len(hs.buckets)-1].to
	winSec := last.Sub(first).Seconds()
	if winSec <= 0 {
		winSec = e.cfg.Window.Seconds()
	}
	if winSec <= 0 {
		winSec = 1
	}

	for i := range hs.buckets {
		b := &hs.buckets[i]
		tot += b.total
		sumRT += b.sumRT
		timed += b.timed
		sumBytes += b.sumBytes

		c2 += b.c2xx
		c3 += b.c3xx
		c4 += b.c4xx
		c5 += b.c5xx
		c401 += b.c401
		c403 += b.c403
		c404 += b.c404
		c499 += b.c499

		for k, v := range b.ips {
			ipc[k] += v
		}
		for k, v := range b.ipsExempt {
			exc[k] += v
		}
		for k, v := range b.uas {
			uac[k] += v
		}
		for k, v := range b.refs {
			rfc[k] += v
			if k == "(direct)" {
				direct += v
			}
		}
		for k, v := range b.paths {
			ptc[k] += v
		}
		postCount += b.cPOST
	}

	// --- Short-window scoring για αυτό το host ---
	// UniqueIPs + median per-IP RPS + hot IPs
	var uniqueIPs int
	var medianPerIP, bytesRPS float64
	var hotIPs int

	if len(ipc) > 0 {
		uniqueIPs = countedUniqueIPs(ipc, exc)
		vals := make([]float64, 0, len(ipc))
		const hotRPS = 1.0
		for _, cnt := range ipc {
			rps := float64(cnt) / winSec
			vals = append(vals, rps)
			if rps >= hotRPS {
				hotIPs++
			}
		}
		sort.Float64s(vals)
		medianPerIP = vals[len(vals)/2]
	}
	if winSec > 0 {
		bytesRPS = float64(sumBytes) / winSec
	}

	// υπολογισμός diversity & ratios
	uniquePaths := len(ptc)
	uniqueUAs := len(uac)
	pathDiv := float64(uniquePaths) / maxf(float64(tot), 1)
	uaDiv := float64(uniqueUAs) / maxf(float64(tot), 1)
	postRatio := float64(postCount) / maxf(float64(tot), 1)

	// bot ratio από UAs (όπως και παραπάνω helper)
	var botHits int
	for ua, cnt := range uac {
		if isBotUA(ua) {
			botHits += cnt
		}
	}
	botRatio := 0.0
	if tot > 0 {
		botRatio = float64(botHits) / float64(tot)
	}

	// Failure index ~ πόσο “αποτυγχάνει” η κίνηση
	failureIndex := 0.0
	if tot > 0 {
		failureIndex = float64(c4+c5+c401) / float64(tot)
	}

	// UA entropy (0–1, normalized)
	uaEntropy := entropyFromCounts(uac, tot)

	// Path entropy (0–1, normalized)
	pathEntropy := entropyFromCounts(ptc, tot)

	// IP skew = max_per_ip / mean_per_ip (>=1)
	ipSkew := 0.0
	if len(ipc) > 0 {
		maxCnt := 0
		for _, cnt := range ipc {
			if cnt > maxCnt {
				maxCnt = cnt
			}
		}
		mean := float64(tot) / float64(len(ipc))
		if mean > 0 {
			ipSkew = float64(maxCnt) / mean
		}
	}

	mini := MiniMetrics{
		RPSTotal:       float64(tot) / winSec,
		RPS2xx:         float64(c2) / winSec,
		RPS3xx:         float64(c3) / winSec,
		RPS4xx:         float64(c4) / winSec,
		RPS5xx:         float64(c5) / winSec,
		RPS401:         float64(c401) / winSec,
		RPS403:         float64(c403) / winSec,
		RPS404:         float64(c404) / winSec,
		RPS499:         float64(c499) / winSec,
		ErrRatio:       float64(c4+c5+c499) / maxf(float64(tot), 1),
		Auth401Ratio:   float64(c401) / maxf(float64(tot), 1),
		UniqueIPs:      uniqueIPs,
		MedianPerIPRPS: medianPerIP,
		BytesRPS:       bytesRPS,
		HotIPs:         hotIPs,
		BotRatio:       botRatio,
		PathDiversity:  pathDiv,
		UADiversity:    uaDiv,
		PostRatio:      postRatio,
	}

	sig := Signals{
		RPS:  mini.RPSTotal,
		R3xx: mini.RPS3xx,
		R4xx: mini.RPS4xx,
		R5xx: mini.RPS5xx,
		R401: mini.RPS401,
		R403: mini.RPS403,
		R404: mini.RPS404,
		// R50x / R504 παραμένουν 0 στο short
		ErrRatio:      mini.ErrRatio,
		Auth401Ratio:  mini.Auth401Ratio,
		UniqueIPs:     mini.UniqueIPs,
		MedianPerIP:   mini.MedianPerIPRPS,
		BytesRPS:      mini.BytesRPS,
		HotIPs:        mini.HotIPs,
		BotRatio:      mini.BotRatio,
		PathDiversity: mini.PathDiversity,
		UADiversity:   mini.UADiversity,
		PostRatio:     mini.PostRatio,
	}
	res := e.scorer.Score(sig)

	top := func(m map[string]int) []TopKV {
		out := make([]TopKV, 0, len(m))
		for k, v := range m {
			out = append(out, TopKV{Key: k, Count: v})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
		if topN > 0 && len(out) > topN {
			out = out[:topN]
		}
		return out
	}

	props := HostDetail{
		Host:       host,
		WindowSec:  winSec,
		TotalReq:   tot,
		DirectPct:  pct(direct, tot),
		ProcAvgSec: 0,

		PathDiversity: pathDiv,
		UniquePaths:   uniquePaths,
		UADiversity:   uaDiv,
		UniqueUAs:     uniqueUAs,
		PostRatio:     postRatio,

		// Score / reasons
		ShortScore:   res.Score,
		ShortReasons: res.Reasons,

		// Feature dump
		MedianPerIPRPS: medianPerIP,
		BytesRPS:       bytesRPS,
		HotIPs:         hotIPs,
		FailureIndex:   failureIndex,
		UAEntropy:      uaEntropy,
		PathEntropy:    pathEntropy,
		IPSkew:         ipSkew,

		// Top lists
		TopIPs:       top(ipc),
		TopAgents:    top(uac),
		TopReferrers: top(rfc),
		TopPaths:     top(ptc),
	}

	if timed > 0 {
		props.ProcAvgSec = sumRT / float64(timed)
	}

	// Bot% σε μορφή % για CLI
	props.BotPct = pct(botHits, tot)

	// Enrich top IPs via MaxMind if enabled.
	if e.enr != nil && len(props.TopIPs) > 0 {
		enriched := make([]map[string]string, 0, len(props.TopIPs))
		for _, kv := range props.TopIPs {
			ipStr := kv.Key
			if net.ParseIP(ipStr) == nil {
				continue
			}
			info := map[string]string{
				"ip":    ipStr,
				"count": strconv.Itoa(kv.Count),
			}
			enriched = append(enriched, info)

			// Async: top-N drilldown loop feeding an MCP tool (60s cap). Country/
			// ASN inline; PTR from cache when warm, resolved in the background
			// otherwise (no blocking reverse-DNS on the request path).
			geo := e.enr.LookupCachedOrAsync(ipStr)
			if geo.PTR != "" {
				info["ptr"] = geo.PTR
			}
			if geo.ASN != 0 {
				info["asn"] = strconv.FormatUint(uint64(geo.ASN), 10)
			}
			if geo.ASNName != "" {
				info["asn_name"] = geo.ASNName
			}
			if geo.Country != "" {
				info["country"] = geo.Country

			}
		}
		if len(enriched) > 0 {
			props.EnrichedTopIPs = enriched
		}
	}

	return props
}

func pct(a, b int) float64 {
	if b <= 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}

// entropyFromCounts υπολογίζει normalized entropy [0,1] πάνω σε counts.
func entropyFromCounts(m map[string]int, total int) float64 {
	if total <= 0 || len(m) == 0 {
		return 0
	}
	var h float64
	t := float64(total)
	for _, c := range m {
		if c <= 0 {
			continue
		}
		p := float64(c) / t
		h += -p * math.Log2(p)
	}
	maxH := math.Log2(float64(len(m)))
	if maxH <= 0 {
		return 0
	}
	return h / maxH
}

// Marshalable helper for debugging.
func (e *Engine) DebugDump() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	b, _ := json.MarshalIndent(e.TopShort(0), "", "  ")
	return string(b)
}

// isLocalInterfaceIP reports whether ip is one of this node's own addresses,
// by core.IsSelfIP, the list the ban sink asks too. Any other address to be
// left alone belongs on the ignore list (docs/ignore-list.md).
func isLocalInterfaceIP(ip net.IP) bool {
	return core.IsSelfIP(ip.String())
}

// scoreIPSimple: basic heuristic score για IPs.
// Χρησιμοποιεί μόνο RPS, total requests και πόσα vhosts χτυπάει.
func scoreIPSimple(rps float64, req int, vhosts int) (float64, []string) {
	score := 0.0
	reasons := []string{}

	// RPS contribution
	if rps >= 5 {
		score += 0.6
		reasons = append(reasons, "hi_rps")
	} else if rps >= 1 {
		score += 0.4
		reasons = append(reasons, "med_rps")
	} else if rps >= 0.1 {
		score += 0.2
		reasons = append(reasons, "low_rps")
	}

	// Vhost diversity contribution
	if vhosts >= 10 {
		score += 0.3
		reasons = append(reasons, "many_vhosts")
	} else if vhosts >= 3 {
		score += 0.2
		reasons = append(reasons, "multi_vhosts")
	}

	// Slow-but-persistent crawler hint (δεν αυξάνει score, απλά reason)
	if req >= 200 && rps < 0.1 {
		reasons = append(reasons, "slow_crawler_like")
	}

	if score > 1 {
		score = 1
	}
	return score, reasons
}

func (e *Engine) proposeIPActions(row IPSignals) []IPActionProposal {
	// Hard triggers (404/403/agent floods) should always propose a block.
	for _, r := range row.Reasons {
		switch {
		case strings.HasPrefix(r, "404_flood"):
			return []IPActionProposal{{Action: "block", Reason: "web_404_flood", Score: row.Score}}
		case strings.HasPrefix(r, "403_flood"):
			return []IPActionProposal{{Action: "block", Reason: "web_403_flood", Score: row.Score}}
		case strings.HasPrefix(r, "403waf_flood"):
			return []IPActionProposal{{Action: "block", Reason: "web_403waf_flood", Score: row.Score}}
		case strings.HasPrefix(r, "agent_flood"):
			return []IPActionProposal{{Action: "block", Reason: "web_agent_flood", Score: row.Score}}
		case strings.HasPrefix(r, "malpath_flood"):
			return []IPActionProposal{{Action: "block", Reason: "web_malpath_flood", Score: row.Score}}
		case strings.HasPrefix(r, "40x_combo"):
			return []IPActionProposal{{Action: "block", Reason: "web_40x_combo", Score: row.Score}}
		}
	}

	if len(e.cfg.IPScoreRules) == 0 {
		return nil
	}
	s := row.Score
	for _, r := range e.cfg.IPScoreRules {
		if s >= r.MinScore {
			return []IPActionProposal{{Action: r.Action, Reason: "ip_score_rule", Score: s}}
		}
	}
	return nil
}

// IPShort παράγει full IP signals (με score & proposals) από το short-window state.
func (e *Engine) IPShort(limit int) []IPSignals {
	e.mu.RLock()

	type agg struct {
		req     int
		vhosts  map[string]struct{}
		c403    int
		c403WAF int
		c404    int
		cAgent  int
		cMal    int
		mal     map[int]int
		c40x    int
		p40x    map[uint64]struct{}
	}

	stats := make(map[string]*agg)

	for host, hs := range e.hosts {
		if hs == nil {
			continue
		}
		for i := range hs.buckets {
			b := &hs.buckets[i]
			for ip, n := range b.ips {
				a := stats[ip]
				if a == nil {
					a = &agg{
						vhosts: make(map[string]struct{}),
					}
					stats[ip] = a
				}
				a.req += n
				a.vhosts[host] = struct{}{}
			}

			// Per-IP threshold counters (evaluated over the same short WINDOW)
			if b.ips403 != nil {
				for ip, n := range b.ips403 {
					a := stats[ip]
					if a == nil {
						a = &agg{vhosts: make(map[string]struct{})}
						stats[ip] = a
					}
					a.c403 += n
				}
			}

			if b.ips403WAF != nil {
				for ip, n := range b.ips403WAF {
					a := stats[ip]
					if a == nil {
						a = &agg{vhosts: make(map[string]struct{})}
						stats[ip] = a
					}
					a.c403WAF += n
				}
			}

			if b.ips404 != nil {
				for ip, n := range b.ips404 {
					a := stats[ip]
					if a == nil {
						a = &agg{vhosts: make(map[string]struct{})}
						stats[ip] = a
					}
					a.c404 += n
				}
			}
			if b.ipsAgent != nil {
				for ip, n := range b.ipsAgent {
					a := stats[ip]
					if a == nil {
						a = &agg{vhosts: make(map[string]struct{})}
						stats[ip] = a
					}
					a.cAgent += n
				}
			}

			if b.ipsMalPath != nil {
				for ip, n := range b.ipsMalPath {
					a := stats[ip]
					if a == nil {
						a = &agg{vhosts: make(map[string]struct{})}
						stats[ip] = a
					}
					a.cMal += n
				}
			}

			if b.ipsMalRule != nil {
				for ip, mm := range b.ipsMalRule {
					a := stats[ip]
					if a == nil {
						a = &agg{vhosts: make(map[string]struct{})}
						stats[ip] = a
					}
					if a.mal == nil {
						a.mal = make(map[int]int)
					}
					for ridx, n := range mm {
						a.mal[ridx] += n
					}
				}
			}

			if b.ips40x != nil {
				for ip, n := range b.ips40x {
					a := stats[ip]
					if a == nil {
						a = &agg{vhosts: make(map[string]struct{})}
						stats[ip] = a
					}
					a.c40x += n
				}
			}
			if b.ip40xPaths != nil {
				for ip, set := range b.ip40xPaths {
					a := stats[ip]
					if a == nil {
						a = &agg{vhosts: make(map[string]struct{})}
						stats[ip] = a
					}
					if a.p40x == nil {
						a.p40x = make(map[uint64]struct{})
					}
					for h := range set {
						a.p40x[h] = struct{}{}
					}
				}
			}

		}
	}
	e.mu.RUnlock()

	// An IPv6 client counts as its /64 (firewall.CountKey; per address where a
	// ban would not take the /64): its addresses' counts add up, the row names
	// its busiest address (Addrs: all of them, busiest first; Client: the /64).
	// Grouped after the lock: CountKey may read the guards on a cold cache.
	stats, addrs := groupIPAggs(stats, func(dst, src *agg) {
		dst.req += src.req
		for h := range src.vhosts {
			dst.vhosts[h] = struct{}{}
		}
		dst.c403 += src.c403
		dst.c403WAF += src.c403WAF
		dst.c404 += src.c404
		dst.cAgent += src.cAgent
		dst.cMal += src.cMal
		for r, n := range src.mal {
			if dst.mal == nil {
				dst.mal = make(map[int]int)
			}
			dst.mal[r] += n
		}
		dst.c40x += src.c40x
		for h := range src.p40x {
			if dst.p40x == nil {
				dst.p40x = make(map[uint64]struct{})
			}
			dst.p40x[h] = struct{}{}
		}
	}, func(a *agg) int { return a.req }, func() *agg { return &agg{vhosts: make(map[string]struct{})} })

	winSec := e.cfg.Window.Seconds()
	if winSec <= 0 {
		winSec = 60
	}

	rows := make([]IPSignals, 0, len(stats))
	for ip, a := range stats {
		rps := float64(a.req) / winSec
		vhosts := len(a.vhosts)

		score, reasons := scoreIPSimple(rps, a.req, vhosts)

		// Per-IP flood triggers (same WINDOW)
		hard := false

		// Success-share gate, shared by the 40x flood detectors (404_flood,
		// 403_flood, 40x_combo): spare an IP whose error responses are only a
		// small fraction of its (mostly 2xx) traffic — a legit heavy client
		// (content migration, headless frontend, dashboard), not a scanner.
		// a.req counts ALL requests incl. the errors, so cnt/req is the error
		// share. minShare<=0 disables it; req<=0 (can't happen when cnt>0) fails
		// open to preserve the ban. NOT applied to 403waf_flood: WAF-origin 403s
		// are a genuine attack signal, not incidental errors.
		minShare := e.cfg.IP40xFloodMinSharePct
		shareOK := func(cnt int) bool {
			return minShare <= 0 || a.req <= 0 || cnt*100 >= a.req*minShare
		}

		if e.cfg.IP404Count > 0 && a.c404 >= e.cfg.IP404Count && shareOK(a.c404) {
			hard = true
			reasons = append(reasons, fmt.Sprintf("404_flood(%d/%d share=%d%%/%d%%)",
				a.c404, e.cfg.IP404Count, pctOf(a.c404, a.req), minShare))
		}
		if e.cfg.IP403Count > 0 && a.c403 >= e.cfg.IP403Count && shareOK(a.c403) {
			hard = true
			reasons = append(reasons, fmt.Sprintf("403_flood(%d/%d share=%d%%/%d%%)",
				a.c403, e.cfg.IP403Count, pctOf(a.c403, a.req), minShare))
		}

		if e.cfg.IP403WAFCount > 0 && a.c403WAF >= e.cfg.IP403WAFCount {
			hard = true
			reasons = append(reasons, fmt.Sprintf("403waf_flood(%d/%d)", a.c403WAF, e.cfg.IP403WAFCount))
		}

		if e.cfg.AgentCount > 0 && a.cAgent >= e.cfg.AgentCount {
			hard = true
			reasons = append(reasons, fmt.Sprintf("agent_flood(%d/%d)", a.cAgent, e.cfg.AgentCount))
		}

		// Per-rule MALPATH thresholds (supports "N:pattern")
		if a.mal != nil && len(e.malRules) > 0 {
			for ridx, n := range a.mal {
				if ridx >= 0 && ridx < len(e.malRules) {
					thr := e.malRules[ridx].count
					if thr > 0 && n >= thr {
						hard = true
						reasons = append(reasons, fmt.Sprintf("malpath(%d/%d:%s)", n, thr, e.malRules[ridx].sub))
						break
					}
				}
			}
		}

		// Global MALPATH threshold (legacy/default)
		if !hard && e.cfg.MalPathCount > 0 && a.cMal >= e.cfg.MalPathCount {
			hard = true
			reasons = append(reasons, fmt.Sprintf("malpath_flood(%d/%d)", a.cMal, e.cfg.MalPathCount))
		}

		// 40x combo (403+404) with unique-path gating (safer)
		if e.cfg.IP40xComboCount > 0 && a.c40x >= e.cfg.IP40xComboCount {
			uniq := 0
			if a.p40x != nil {
				uniq = len(a.p40x)
			}
			// Success-share gate (shared with 404_flood/403_flood above): a path
			// scanner is almost all 40x, while a legit heavy client does bulk 2xx
			// with incidental 404s and stays under the share floor.
			pathsOK := e.cfg.IP40xComboUniquePaths <= 0 || uniq >= e.cfg.IP40xComboUniquePaths
			if pathsOK && shareOK(a.c40x) {
				hard = true
				reasons = append(reasons,
					fmt.Sprintf("40x_combo(%d/%d paths=%d/%d share=%d%%/%d%%)",
						a.c40x, e.cfg.IP40xComboCount, uniq, e.cfg.IP40xComboUniquePaths,
						pctOf(a.c40x, a.req), minShare),
				)
			}
		}

		if hard && score < 1.0 {
			score = 1.0
		}

		row := IPSignals{
			IP:      ip,
			Req:     a.req,
			Vhosts:  vhosts,
			RPS:     rps,
			Score:   score,
			Reasons: reasons,
		}
		if g := addrs[ip]; g.client != "" {
			row.Client, row.Addrs = g.client, g.addrs
		}
		rows = append(rows, row)
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Score == rows[j].Score {
			return rows[i].RPS > rows[j].RPS
		}
		return rows[i].Score > rows[j].Score
	})

	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}

	// 🔥 Enrichment + proposals ΜΟΝΟ για τις top-N
	for i := range rows {
		rows[i].Proposals = e.proposeIPActions(rows[i])

		if e.enr == nil {
			continue
		}

		ip := rows[i].IP
		if net.ParseIP(ip) == nil {
			continue
		}

		// Async: top-N drilldown loop feeding an MCP tool (60s cap). Country/ASN
		// inline; PTR from cache when warm, resolved in the background otherwise.
		geo := e.enr.LookupCachedOrAsync(ip)
		if geo.PTR != "" {
			rows[i].PTR = geo.PTR
		}
		if geo.ASN != 0 {
			rows[i].ASN = strconv.FormatUint(uint64(geo.ASN), 10)
		}
		if geo.ASNName != "" {
			rows[i].ASNName = geo.ASNName
		}
		if geo.Country != "" {
			rows[i].Country = geo.Country
		}
	}

	return rows

}

// hotIPRows υπολογίζει global "ζεστά" IPs από το short-window state.
// Τώρα βασίζεται πάνω στο IPShort και επιστρέφει μόνο το "παλιό" view για συμβατότητα.
func hotIPRows(sigs []IPSignals) []HotIPRow {
	rows := make([]HotIPRow, 0, len(sigs))
	for _, s := range sigs {
		rows = append(rows, HotIPRow{
			IP:      s.IP,
			Req:     s.Req,
			Vhosts:  s.Vhosts,
			Client:  s.Client,
			PTR:     s.PTR,
			ASN:     s.ASN,
			ASNName: s.ASNName,
			Country: s.Country,
		})
	}
	return rows
}

// IPDetail σκανάρει το short-window state και κάνει drilldown για ένα IP.
func (e *Engine) IPDetail(ip string) IPDetail {
	e.mu.RLock()
	defer e.mu.RUnlock()

	d := IPDetail{
		IP:        ip,
		WindowSec: e.cfg.Window.Seconds(),
	}

	if net.ParseIP(ip) == nil {
		return d
	}

	hostCounts := make(map[string]int)
	var firstSet bool
	var first, last time.Time

	for host, hs := range e.hosts {
		if hs == nil || len(hs.buckets) == 0 {
			continue
		}
		for i := range hs.buckets {
			b := &hs.buckets[i]
			n, ok := b.ips[ip]
			if !ok || n == 0 {
				continue
			}
			hostCounts[host] += n
			d.Req += n

			if !firstSet {
				first = b.from
				last = b.to
				firstSet = true
			} else {
				if b.from.Before(first) {
					first = b.from
				}
				if b.to.After(last) {
					last = b.to
				}
			}
		}
	}

	d.Vhosts = len(hostCounts)

	if firstSet {
		winSec := last.Sub(first).Seconds()
		if winSec <= 0 {
			winSec = d.WindowSec
		}
		if winSec <= 0 {
			winSec = 1
		}
		d.RPS = float64(d.Req) / winSec
	}

	if len(hostCounts) > 0 {
		hosts := make([]TopKV, 0, len(hostCounts))
		for h, c := range hostCounts {
			hosts = append(hosts, TopKV{Key: h, Count: c})
		}
		sort.Slice(hosts, func(i, j int) bool {
			return hosts[i].Count > hosts[j].Count
		})
		d.Hosts = hosts
	}

	// enrichment
	if e.enr != nil {
		geo := e.enr.Lookup(ip)
		if geo.PTR != "" {
			d.PTR = geo.PTR
		}
		if geo.ASN != 0 {
			d.ASN = strconv.FormatUint(uint64(geo.ASN), 10)
		}
		if geo.ASNName != "" {
			d.ASNName = geo.ASNName
		}
		if geo.Country != "" {
			d.Country = geo.Country
		}
	}

	// attach long-window EMA view
	if snap, ok := e.ipLongOne(ip); ok {
		d.LongHorizonSec = e.cfg.LongHorizon().Seconds()
		d.LongReq = snap.Req
		d.LongVhosts = snap.Vhosts
		d.LongRPS = snap.RPS
		d.LongScore = snap.Score
		d.LongReasons = snap.Reasons
	}

	return d
}

// IPLong επιστρέφει EMA-based long-window IP view με score & proposals.
func (e *Engine) IPLong(limit int) []IPSignals {
	if e.ipLong == nil {
		return nil
	}

	e.ipLong.mu.RLock()
	defer e.ipLong.mu.RUnlock()

	rows := make([]IPSignals, 0, len(e.ipLong.stats))
	for ip, agg := range e.ipLong.stats {
		req := int(agg.Req + 0.5)
		vhosts := int(agg.Vhosts + 0.5)
		rps := agg.RPS

		if req <= 0 {
			continue
		}

		score, reasons := scoreIPSimple(rps, req, vhosts)

		rows = append(rows, IPSignals{
			IP:      ip,
			Req:     req,
			Vhosts:  vhosts,
			RPS:     rps,
			Score:   score,
			Reasons: reasons,
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Score == rows[j].Score {
			return rows[i].RPS > rows[j].RPS
		}
		return rows[i].Score > rows[j].Score
	})

	if limit > 0 && len(rows) > limit {
		rows = rows[:limit]
	}

	// Enrichment + proposals για τις top-N
	for i := range rows {
		rows[i].Proposals = e.proposeIPActions(rows[i])

		if e.enr == nil {
			continue
		}

		ip := rows[i].IP
		if net.ParseIP(ip) == nil {
			continue
		}

		// Async: top-N drilldown loop feeding an MCP tool (60s cap). Country/ASN
		// inline; PTR from cache when warm, resolved in the background otherwise.
		geo := e.enr.LookupCachedOrAsync(ip)
		if geo.PTR != "" {
			rows[i].PTR = geo.PTR
		}
		if geo.ASN != 0 {
			rows[i].ASN = strconv.FormatUint(uint64(geo.ASN), 10)
		}
		if geo.ASNName != "" {
			rows[i].ASNName = geo.ASNName
		}
		if geo.Country != "" {
			rows[i].Country = geo.Country
		}
	}

	return rows
}

type ipLongSnapshot struct {
	Req     int
	Vhosts  int
	RPS     float64
	Score   float64
	Reasons []string
}

// ipLongOne επιστρέφει ένα EMA-based long snapshot για συγκεκριμένη IP.
func (e *Engine) ipLongOne(ip string) (ipLongSnapshot, bool) {
	if e.ipLong == nil {
		return ipLongSnapshot{}, false
	}

	e.ipLong.mu.RLock()
	defer e.ipLong.mu.RUnlock()

	agg, ok := e.ipLong.stats[ip]
	if !ok || agg == nil {
		return ipLongSnapshot{}, false
	}

	req := int(agg.Req + 0.5)
	vhosts := int(agg.Vhosts + 0.5)
	rps := agg.RPS

	if req <= 0 {
		return ipLongSnapshot{}, false
	}

	score, reasons := scoreIPSimple(rps, req, vhosts)

	return ipLongSnapshot{
		Req:     req,
		Vhosts:  vhosts,
		RPS:     rps,
		Score:   score,
		Reasons: reasons,
	}, true
}

func uaMatchAny(ua string, subs []string) bool {
	u := strings.ToLower(ua)
	for _, s := range subs {
		if s != "" && strings.Contains(u, s) {
			return true
		}
	}
	return false
}

// InjectObserved injects a synthetically-observed request outcome into the
// short-window state. Called via OnObserve hook when the edge's cfm_waf.lua
// reports a WAF-terminated request (e.g. 403) that never reached upstream and
// therefore never appeared in the access log.
//
// Thread-safe. Non-blocking.
func (e *Engine) InjectObserved(ip, host, uri, method string, status int, reason string, wafRuleID int, ua string) {
	if ip == "" || e.isWAFTestIP(ip) {
		return
	}
	// Normalize just like ingest() does
	if host == "" {
		host = "_waf" // sentinel vhost for WAF hits with no host header
	}
	host = strings.ToLower(host)
	if uri == "" {
		uri = "/"
	}
	p := uri
	if i := strings.IndexByte(p, '?'); i >= 0 {
		p = p[:i]
	}
	if e.wafObservationExcluded(host, p, reason) {
		return
	}
	method = strings.ToLower(method)

	now := time.Now()
	rawLine := fmt.Sprintf("[WAF403] ip=%s host=%s method=%s uri=%s reason=%s", ip, host, method, uri, reason)
	payload := map[string]interface{}{"uri": uri, "method": method}
	mode := ""
	if status == http.StatusForbidden {
		mode = "block"
		payload["action"] = mode
	}
	if wafRuleID > 0 {
		payload["waf_rule_id"] = wafRuleID
	}
	if ua = strings.TrimSpace(ua); ua != "" {
		payload["ua"] = boundStr(ua, accessMaxUA)
	}
	e.appendHistory(HistoryEvent{TsUnix: now.Unix(), Type: "waf_observe", Host: host, IP: ip, Reason: reason, Mode: mode, Status: status, Payload: payload})

	rec := LogRec{
		TS:     float64(now.UnixNano()) / 1e9,
		IP:     ip,
		Host:   host,
		Method: method,
		URI:    p,
		Status: status,
	}
	// The same vhost uniqIP exemption as ingest (no bypass flag here: a
	// bypass-listed client skips the WAF), or a WAF hit would make an exempt
	// client count.
	exempt := e.cfg.ChallengeSuspiciousUniqIPExempt &&
		(e.nginxBridge.vhostChallengeExemptClient(ip, host, strings.ToLower(strings.TrimSpace(ua)), false, now) ||
			policyHoldsClient(ip))
	// A WAF hit is no visit of its own: the request's log line says whether it
	// got through.
	groupHeld := !exempt && groupHoldsClient(ip, host, now)

	e.mu.Lock()
	defer e.mu.Unlock()

	hs := e.hosts[host]
	if hs == nil {
		hs = &hostState{
			buckets: make([]bucketSW, 0, 8),
			samples: core.NewSampleRing(e.cfg.SampleLimit),
		}
		e.hosts[host] = hs
	}
	hs.samples.Add(host, rawLine)

	bDur := e.cfg.Every
	if bDur <= 0 {
		bDur = 5 * time.Second
	}
	t := tsToTime(rec.TS)

	// prune stale buckets
	cutoff := t.Add(-e.cfg.Window)
	i := 0
	for ; i < len(hs.buckets); i++ {
		if hs.buckets[i].to.After(cutoff) {
			break
		}
	}
	if i > 0 {
		hs.buckets = append([]bucketSW(nil), hs.buckets[i:]...)
	}

	var b *bucketSW
	if len(hs.buckets) == 0 {
		start := t.Truncate(bDur)
		hs.buckets = append(hs.buckets, newBucketSW(start, bDur))
		b = &hs.buckets[0]
	} else {
		b = bucketFor(hs, t, bDur)
	}

	// Count in overall totals (so host appears in snapshots/webtop)
	b.total++
	b.c4xx++
	b.c403++

	if b.ips == nil {
		b.ips = make(map[string]int)
	}
	b.ips[ip]++
	if groupHeld {
		b.noteHeld(ip)
	}
	if exempt {
		if b.ipsExempt == nil {
			b.ipsExempt = make(map[string]int)
		}
		b.ipsExempt[ip]++
		b.exemptReq++
	}
	// Dynamic-only mirror for Signal C (a 403 is a dynamic response; static
	// assets almost never 403, but gate anyway for parity with the main ingest).
	// Only maintained when the shadow signal that reads it is enabled.
	if e.cfg.AbuseShadow && e.cfg.AbuseShadowRateOutlier && countsTowardRateOutlier(uri) {
		if b.ipsDyn == nil {
			b.ipsDyn = make(map[string]int)
		}
		b.ipsDyn[ip]++
		if isEdgeOwnEndpoint(uri) { // as in ingest: Signal C's, not the crowd's
			if b.ipsOwn == nil {
				b.ipsOwn = make(map[string]int)
			}
			b.ipsOwn[ip]++
		}
	}
	if b.ipSample == nil {
		b.ipSample = make(map[string]string)
	}
	if _, ok := b.ipSample[ip]; !ok {
		b.ipSample[ip] = rawLine
	}

	// WAF-specific 403 counter (separate threshold + kind)
	if status == 403 && e.cfg.IP403WAFCount > 0 {
		if b.ips403WAF == nil {
			b.ips403WAF = make(map[string]int)
		}
		b.ips403WAF[ip]++
	}

	// Also feed into the combined 40x combo counter if enabled.
	// Static asset paths are excluded to reduce false positives from missing files.
	if e.cfg.IP40xComboCount > 0 && !isStaticAssetPath(p) && !hasAnyPrefix(p, e.cfg.Ignore40xPrefixes) {
		if b.ips40x == nil {
			b.ips40x = make(map[string]int)
		}
		b.ips40x[ip]++
		if e.cfg.IP40xComboUniquePaths > 0 {
			if b.ip40xPaths == nil {
				b.ip40xPaths = make(map[string]map[uint64]struct{})
			}
			set := b.ip40xPaths[ip]
			if set == nil {
				set = make(map[uint64]struct{})
				b.ip40xPaths[ip] = set
			}
			set[hash64(p)] = struct{}{}
		}
	}
}

// emitIPBlocks emits core.Alert for IPs that should be blocked (per IPShort proposals).
// This is meant to be consumed by the existing autosink blocker pipeline.
func (e *Engine) emitIPBlocks(now time.Time, out chan<- core.Alert) {
	if out == nil {
		return
	}

	// how many candidates to consider per tick
	const topN = 50

	// rate-limit per IP
	const cooldown = 30 * time.Second

	// how many sample lines to attach
	const maxSamples = 8

	rows := e.IPShort(topN)
	if len(rows) == 0 {
		return
	}

	// One bounded budget per tick for the good-bot check's DNS (see
	// goodBotForBan): the forward-confirms of the operator file's rules, and a
	// deadline for the whole tick.
	goodBotCtx, cancelGoodBot := context.WithTimeout(context.Background(), goodBotBanTickBudget)
	defer cancelGoodBot()
	goodBotBudget := maxFindingFileConfirm

	for _, row := range rows {
		// find "block" proposal
		blockReason := ""
		action := ""
		for _, p := range row.Proposals {
			if p.Action == "block" || p.Action == "challenge" {
				action = p.Action
				blockReason = p.Reason
				break
			}
		}
		if action == "" {
			continue
		}

		// classify (so you can instantly see WHY it blocked)
		kind := "WEB/ABUSE"
		class := "abuse"
		limit := ""
		for _, r := range row.Reasons {
			switch {
			case strings.HasPrefix(r, "404_flood"):
				kind = "WEB/404"
				class = "404_flood"
				limit = r
			case strings.HasPrefix(r, "403_flood"):
				kind = "WEB/403"
				class = "403_flood"
				limit = r
			case strings.HasPrefix(r, "403waf_flood"):
				kind = "WEB/403WAF"
				class = "403waf_flood"
				limit = r
			case strings.HasPrefix(r, "agent_flood"):
				kind = "WEB/BOT"
				class = "agent_flood"
				limit = r
			case strings.HasPrefix(r, "malpath_flood"):
				kind = "WEB/MALPATH"
				class = "malpath_flood"
				limit = r
			case strings.HasPrefix(r, "40x_combo"):
				kind = "WEB/40X"
				class = "40x_combo"
				limit = r
			}
			if limit != "" {
				break
			}
		}
		if class == "abuse" && strings.HasPrefix(blockReason, "ip_score") {
			kind = "WEB/RPS"
			class = "score_high"
		}

		ip := net.ParseIP(row.IP)
		if ip == nil {
			continue
		}

		// don't block ourselves (any local interface address)
		if isLocalInterfaceIP(ip) {
			continue
		}

		// avoid blocking private/loopback/link-local (defensive)
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}

		// avoid blocking private/loopback/link-local (defensive)
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			continue
		}

		// cooldown check: per client (an IPv6 /64 row is one client whichever
		// of its addresses is the busiest this tick)
		emitKey := row.IP
		if row.Client != "" {
			emitKey = row.Client
		}
		skip := func() bool {
			e.emitMu.Lock()
			defer e.emitMu.Unlock()
			last, ok := e.ipLastEmit[emitKey]
			if ok && now.Sub(last) < cooldown {
				return true
			}
			e.ipLastEmit[emitKey] = now
			return false
		}()
		if skip {
			e.appendHistory(HistoryEvent{TsUnix: now.Unix(), Type: "block_trigger", IP: row.IP, Reason: blockReason, Score: row.Score, RPS: row.RPS, Payload: map[string]interface{}{"reasons": strings.Join(row.Reasons, ","), "outcome": "suppressed_by_cooldown", "req": row.Req, "vhosts": row.Vhosts, "action": action}})
			continue
		}

		// A verified good bot (FCrDNS: the canonical crawler list, plus the
		// operator exclude file's verify_fcrdns=1 PTR rules) is never banned or
		// challenged from here: its 403s / 404s / rate are the origin's answers
		// to a crawl (a shop 403ing ?add_to_wishlist= links banned Googlebot ten
		// times on orion, 2026-10-02..10, and the ban went to the fleet
		// blocklist). The cooldown above bounds this to one check per IP per
		// cooldown; the verdict is cached.
		if bot := e.goodBotForBan(goodBotCtx, row.IP, &goodBotBudget, now); bot != "" {
			e.appendHistory(HistoryEvent{TsUnix: now.Unix(), Type: "block_trigger", IP: row.IP, Reason: blockReason, Score: row.Score, RPS: row.RPS, Payload: map[string]interface{}{"reasons": strings.Join(row.Reasons, ","), "outcome": "exempt_goodbot", "good_bot": bot, "req": row.Req, "vhosts": row.Vhosts, "action": action}})
			continue
		}

		outcome := action
		noBan := noBanSource(row.IP) // docs/ignore-list.md
		if action == "challenge" && e.clientOnLockedVhost(row.IP, "") {
			noBan = "" // a lockdown withdraws it, as in challengeSkip
		}
		if noBan != "" {
			outcome = "exempt_noban"
		}
		if action == "challenge" && noBan == "" && e.nginxBridge != nil {
			ttl := e.cfg.ChallengeCooldown
			if ttl <= 0 {
				ttl = 10 * time.Minute
			}
			e.nginxBridge.ChallengeIPWithReason(row.IP, ttl, blockReason)
			// The edge challenges an address: every address of the client
			// seen in the window is (its busiest ones, maxClientAddrs). A new
			// one keeps the /64's count up and is challenged on the next emit.
			for _, other := range row.Addrs {
				if other != row.IP && !core.IsSelfIP(other) && (noBanSource(other) == "" || e.clientOnLockedVhost(other, "")) {
					e.nginxBridge.ChallengeIPWithReason(other, ttl, blockReason)
				}
			}
		}
		payload := map[string]interface{}{"reasons": strings.Join(row.Reasons, ","), "outcome": outcome, "req": row.Req, "vhosts": row.Vhosts, "action": action}
		if noBan != "" {
			payload["noban"] = noBan
		}
		if row.Client != "" {
			payload["client"] = row.Client
			payload["client_addrs"] = len(row.Addrs)
		}
		e.appendHistory(HistoryEvent{TsUnix: now.Unix(), Type: "block_trigger", IP: row.IP, Reason: blockReason, Score: row.Score, RPS: row.RPS, Payload: payload})
		e.appendHistory(HistoryEvent{TsUnix: now.Unix(), Type: "suspicious_snapshot", IP: row.IP, Reason: strings.Join(row.Reasons, ","), Score: row.Score, RPS: row.RPS, Payload: map[string]interface{}{"req": row.Req, "vhosts": row.Vhosts}})

		if action == "challenge" && noBan != "" {
			continue // the sink takes a webdetector challenge alert as decided
		}

		samples := e.ipSamples(row.IP, maxSamples)

		// IMPORTANT:
		// If your autosink blocker expects a different Kind, change this:

		extra := map[string]string{
			"detector": "webdetector",
			"ip":       row.IP,
			"class":    class,
			"score":    fmt.Sprintf("%.2f", row.Score),
			"rps":      fmt.Sprintf("%.3f", row.RPS),
			"vhosts":   strconv.Itoa(row.Vhosts),
			"req":      strconv.Itoa(row.Req),
			"reason":   strings.Join(row.Reasons, ","),
			"action":   action,
		}
		if row.Client != "" {
			extra["client"] = row.Client // the ban takes it (ExtendClientBlock)
		}
		if limit != "" {
			extra["limit"] = limit
		} else if blockReason != "" {
			extra["limit"] = blockReason
		} // e.g. "web_ip" or "webdetector.ip"
		a := core.Alert{
			When:    now,
			Kind:    core.AlertKind(kind),
			Key:     row.IP,
			Count:   row.Req,
			Samples: samples,
			Extra:   extra,
		}

		// non-blocking send: if channel is full, skip
		select {
		case out <- a:
		default:
		}
	}
}

// ipSamples collects representative raw log lines for an IP from the short-window buckets.
func (e *Engine) ipSamples(ip string, max int) []string {
	if max <= 0 {
		return nil
	}
	out := make([]string, 0, max)
	seen := make(map[string]struct{}, max)

	e.mu.RLock()
	defer e.mu.RUnlock()

	for _, hs := range e.hosts {
		if hs == nil {
			continue
		}
		for i := range hs.buckets {
			b := &hs.buckets[i]
			if b.ipSample == nil {
				continue
			}
			s, ok := b.ipSample[ip]
			if !ok || s == "" {
				continue
			}
			if _, dup := seen[s]; dup {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
			if len(out) >= max {
				return out
			}
		}
	}
	return out
}

// 40x combo helpers
func hash64(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

// pctOf returns cnt as an integer percentage of total (0 when total<=0), used
// only for observability in the 40x flood reason strings.
func pctOf(cnt, total int) int {
	if total <= 0 {
		return 0
	}
	return 100 * cnt / total
}

func addHashToSetWithCap(m map[string]map[uint64]struct{}, key string, h uint64, capN int) {
	if key == "" || h == 0 {
		return
	}
	if capN <= 0 {
		capN = 512
	}
	set := m[key]
	if set == nil {
		set = make(map[uint64]struct{}, 8)
		m[key] = set
	}
	// cap reached? stop tracking new uniques (count is already ">= cap")
	if len(set) >= capN {
		return
	}
	set[h] = struct{}{}
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if p == "" {
			continue
		}
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// isWellKnownChallengeExempt reports whether a request is a plain fetch in the
// reserved /.well-known/ namespace (RFC 8615) that must NOT feed the
// log-driven per-IP challenge heuristics.
//
// This mirrors the in-path serving carve-out in cfm.lua (Step 0a1,
// well_known_plain) on the decision side. A CA's ACME HTTP-01 / DCV validator
// legitimately hits many vhosts and many one-time token paths (e.g. Let's
// Encrypt / AutoSSL validating a whole shared server), which otherwise trips
// the scanner heuristics — CHALLENGE_UNIQHOSTS_IP / CHALLENGE_UNIQPATHS_IP —
// and challenge-flags the validator IP. The in-path carve-out still serves the
// token, but the flag pollutes per-IP state — and under the RETIRED per-IP
// challenge-DNAT the flagged IP was redirected before cfm.lua ran, so ACME
// validation failed (403 urn:ietf:params:acme:error:unauthorized) and
// certificate issuance broke outright: the incident that earned this
// both-sides rule.
//
// The same test as the edge (since 2026-10-09): GET / HEAD of a file (no
// trailing `/`) with no query and no script extension in the path, or CalDAV /
// CardDAV discovery (GET / HEAD / PROPFIND / OPTIONS on the two stubs). A POST, a query or a `.php` under the
// prefix — a scanner probing `/.well-known/x.php`, an app reached through it —
// is inspected at the edge and scored here. Both sides run
// scripts/tests/fixtures/wellknown_exempt.txt.
//
// Unlike the in-path guard — which runs on nginx-decoded, dot-segment-normalized
// input — this sees the RAW request target (rec.URI is lowercased but not
// percent-decoded). So we refuse to exempt any /.well-known/ path containing a
// literal `..` OR a `%` (percent-encoding): legitimate ACME/DCV/RFC-8615 names
// are unreserved (`[A-Za-z0-9._~-]`) and never percent-encoded, whereas
// `/.well-known/%2e%2e/x` would otherwise slip past a literal `..` check yet
// resolve to the real target on a backend that collapses it — blinding the
// behavioural challenge layer. Anything encoded/traversing is scored normally.
func isWellKnownChallengeExempt(method, p string) bool {
	if p == "" {
		return false
	}
	if strings.IndexByte(p, '?') >= 0 {
		return false // a query (even an empty `?`: the edge's raw target differs then)
	}
	lp := strings.ToLower(p)
	if !strings.HasPrefix(lp, "/.well-known/") {
		return false
	}
	// The edge exempts only a raw target equal to its normalised form; on
	// the raw side that means no escapes, dot segments, `//` or fragment.
	if strings.Contains(lp, "..") || strings.Contains(lp, "%") || strings.Contains(lp, "//") ||
		strings.Contains(lp, "#") || strings.Contains(lp, "/./") || strings.HasSuffix(lp, "/.") {
		return false
	}
	if strings.HasSuffix(lp, "/") {
		return false // a directory: DirectoryIndex would run its index.php
	}
	m := strings.ToUpper(method)
	switch lp {
	case "/.well-known/caldav", "/.well-known/carddav":
		if m == "GET" || m == "HEAD" || m == "PROPFIND" || m == "OPTIONS" {
			return true
		}
	}
	if m != "GET" && m != "HEAD" {
		return false
	}
	return !pathHasScriptExt(lp)
}

// scriptExt mirrors cfm.lua's SCRIPT_EXT: extensions a path segment can carry
// and still run as a script (PATH_INFO, or a multi-extension handler).
var scriptExt = map[string]bool{
	"php": true, "phtml": true, "pht": true, "phar": true, "phps": true,
	"cgi": true, "fcgi": true, "pl": true, "plx": true, "ppl": true, "perl": true, "py": true,
	"asp": true, "aspx": true, "jsp": true, "shtml": true,
}

func isScriptExt(ext string) bool {
	if scriptExt[ext] {
		return true
	}
	if len(ext) > 3 && ext[:3] == "php" {
		for _, c := range ext[3:] {
			if c < '0' || c > '9' {
				return false
			}
		}
		return true
	}
	return false
}

// pathHasScriptExt mirrors cfm.lua's path_has_script_ext on a lowercased
// path: an extension (a run of ASCII letters and digits after a dot) followed
// by `.` or `/`, or at the end, that names a script.
func pathHasScriptExt(lp string) bool {
	isAlnum := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
	}
	for i := 0; i < len(lp); i++ {
		if lp[i] != '.' {
			continue
		}
		j := i + 1
		for j < len(lp) && isAlnum(lp[j]) {
			j++
		}
		if j == i+1 {
			continue
		}
		if j == len(lp) || lp[j] == '.' || lp[j] == '/' {
			if isScriptExt(lp[i+1 : j]) {
				return true
			}
		}
	}
	return false
}

// originSeconds is what one request cost the site's origin, for Signal C's
// cost tier: its upstream time when the edge proxied it to the origin
// (UpstreamName "cfm_apache*", or empty on an edge whose log has no such
// column), 0 when the edge answered it itself or sent it to CFM's challenge
// server. URT is the origin's own time (every try summed, parseUpstreamTime);
// the request time is never used, as it adds the client's own transfer. 0 for
// a 101 too: its upstream time is how long the WebSocket stayed open.
func originSeconds(rec LogRec) float64 {
	if !rec.Upstream || rec.Status == 101 {
		return 0
	}
	if rec.UpstreamName != "" && !strings.HasPrefix(rec.UpstreamName, "cfm_apache") {
		return 0
	}
	if rec.URT > 0 {
		return rec.URT
	}
	return 0
}

// upstreamReported reports whether the log line says where the edge sent the
// request (an upstream time or an upstream name). The combined and Apache
// formats say neither, so there origin time is not measured at all, which
// the shadow line must show as such rather than as a zero.
func upstreamReported(rec LogRec) bool {
	return rec.Upstream || rec.UpstreamName != ""
}

// isStaticAssetPath returns true for common static asset URLs that should not
// contribute to "unique paths" counters (prevents WP admin false positives).
// Input MUST be the normalized path (no query string).
func isStaticAssetPath(p string) bool {
	if p == "" || p == "-" {
		return false
	}
	// Extension-based ignore (last path segment only)
	seg := p
	if i := strings.LastIndexByte(seg, '/'); i >= 0 && i+1 < len(seg) {
		seg = seg[i+1:]
	}
	// strip any accidental query (defensive)
	if i := strings.IndexByte(seg, '?'); i >= 0 {
		seg = seg[:i]
	}
	if j := strings.LastIndexByte(seg, '.'); j >= 0 && j+1 < len(seg) {
		ext := seg[j+1:]
		switch ext {
		case "css", "js", "mjs", "map",
			"png", "jpg", "jpeg", "gif", "webp", "ico", "svg",
			"woff", "woff2", "ttf", "eot", "otf",
			"mp4", "webm", "mp3", "wav",
			"pdf", "txt", "xml", "json":
			return true
		}
	}
	return false
}

func compileMalRules(list []string, def int) []malRule {
	if def <= 0 {
		def = 1
	}
	rules := make([]malRule, 0, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		c := def
		// Allow "N:pattern"
		if i := strings.IndexByte(s, ':'); i > 0 {
			if n, err := strconv.Atoi(strings.TrimSpace(s[:i])); err == nil {
				c = n
				s = strings.TrimSpace(s[i+1:])
			}
		}
		if s == "" || c <= 0 {
			continue
		}
		rules = append(rules, malRule{sub: strings.ToLower(s), count: c})
	}
	return rules
}

// ruleSubs lists the patterns of compiled MALPATH / CHALLENGE_PATHS rules,
// in rule order (the order pathMatcher's indices refer to).
func ruleSubs(rules []malRule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.sub
	}
	return out
}

// SetBypassFunc wires an IP-level predicate (IGNORE_IPS / IGNORE_NETS).
// Must be called before RunOnce.
func (e *Engine) SetBypassFunc(fn func(string) bool) {
	e.bypassFunc = fn
}

// SetChalExcludeFunc wires the challenge-exclude callback (ASN/UA/PTR rules).
// The function receives enriched asn/ptr (engine does the lookup) and returns
// (action, matched).  Must be called before RunOnce.
func (e *Engine) SetChalExcludeFunc(fn func(ip, host, ua, asn, ptr, rule string) (string, bool)) {
	e.chalExcludeFunc = fn
}

// SetChalExcludeHotFunc wires the DNS-free challenge-exclude matcher into the
// edge decision bridge (handleDecision), so the operator file's ua/asn/host
// rules exempt a matching request from a VHOST-WIDE challenge at serve time —
// not only from the log-driven per-IP emits (isExcluded) — and into the
// challenge page (challengePageExempt). Must be called before RunOnce and
// before the challenge server starts (both read the field without a lock).
func (e *Engine) SetChalExcludeHotFunc(fn func(ip, host, ua string, asn, ptr func() string, rule string) (action, matched string, ok bool)) {
	if e == nil || e.nginxBridge == nil {
		return
	}
	e.nginxBridge.ChalExcludeHot = fn
}

// SetChalGoodBotFunc wires the operator-file good-bot name resolver (forward-
// confirmed verify_fcrdns PTR rules → registrable-domain name), used to tag
// solver-farm finding IPs as block-exempt crawlers. Must be called before RunOnce.
func (e *Engine) SetChalGoodBotFunc(fn func(ip, ptr string, budget *int) (string, bool)) {
	e.chalGoodBotFunc = fn
}

// SetWAFTestFunc wires [webdetector] WAF_TEST_IPS (nil: none). Must be called
// before RunOnce.
func (e *Engine) SetWAFTestFunc(fn func(string) bool) {
	e.wafTestFunc = fn
}

// isWAFTestIP reports whether ip is one of [webdetector] WAF_TEST_IPS.
func (e *Engine) isWAFTestIP(ip string) bool {
	return e != nil && e.wafTestFunc != nil && e.wafTestFunc(ip)
}

// isBypassed reports whether ip is in the global IGNORE_IPS / IGNORE_NETS list.
func (e *Engine) isBypassed(ip string) bool {
	return e.bypassFunc != nil && e.bypassFunc(ip)
}

// isExcluded runs the challenge-exclude rules for ip.
// It resolves ASN / PTR via the engine's enricher if available.
// ua is best-effort (callers pass "" when unknown; ua=* rules still match).
func (e *Engine) isExcluded(ip, host, ua, rule string) bool {
	var lookup func(string) enrich.Result
	if e.enr != nil {
		lookup = e.enr.Lookup
	}
	return e.isExcludedWith(ip, host, ua, rule, lookup)
}

// isExcludedWith is isExcluded with the enricher read given: the one
// matcher (CLAUDE.md §5), for callers that must not resolve a fresh PTR
// (the UNIQUA would_challenge line passes LookupCachedOrGeo). lookup nil:
// no ASN / PTR.
func (e *Engine) isExcludedWith(ip, host, ua, rule string, lookup func(string) enrich.Result) bool {
	if e.challengeExcludes != nil && e.challengeExcludes.MatchChallenge(host) {
		//logging.Logf("[challenge][debug] exclude_store_match ip=%s host=%s ua=%q rule=%s", ip, host, ua, rule)
		return true
	}
	if e.chalExcludeFunc == nil {
		//logging.Logf("[challenge][debug] exclude_no_func ip=%s host=%s ua=%q rule=%s", ip, host, ua, rule)
		return false
	}
	asn, ptr := "", ""
	if lookup != nil {
		r := lookup(ip)
		if r.ASN > 0 {
			asn = fmt.Sprintf("AS%d", r.ASN)
		}
		ptr = r.PTR
	}
	_, matched := e.chalExcludeFunc(ip, host, ua, asn, ptr, rule)
	//logging.Logf("[challenge][debug] isExcluded ip=%s host=%s ua=%q rule=%s asn=%q ptr=%q matched=%v", ip, host, ua, rule, asn, ptr, matched)
	return matched
}

// logExcludeChange records every challenge/WAF exclude add/remove to cfm.log
// so the exclude lifecycle is observable — previously an operator (or the UI)
// could add/remove an exclude with no paper trail, and an exclude silently
// governs whether the challenge/WAF layer runs for a host or path. kind is
// "challenge" or "waf"; result is "ok" (state changed) or "noop" (already in
// that state, or invalid input). scope renders as "global" when unscoped, else
// the sorted host list; ruleIDs render as "all" for a whole-layer exclude.
// Single choke point: both the HTTP handlers and any CLI path go through these
// Engine wrappers, so one log call here covers every source.
func logExcludeChange(kind, action, typ, value string, scope map[string]struct{}, ruleIDs []int, ok bool) {
	logging.Logf("%s", formatExcludeChange(kind, action, typ, value, scope, ruleIDs, ok))
}

// formatExcludeChange builds the exclude-lifecycle log line. Split out from
// logExcludeChange so the field rendering (scope→global/host-list,
// ruleIDs→all/list, result→ok/noop) is unit-testable without a global logger.
func formatExcludeChange(kind, action, typ, value string, scope map[string]struct{}, ruleIDs []int, ok bool) string {
	result := "ok"
	if !ok {
		result = "noop"
	}
	sc := "global"
	if hs := scopeMapToHosts(scope); len(hs) > 0 {
		if typ == "host" { // the entry is on its value; this is the writer's whole token
			hs = clipHosts(hs)
		}
		sc = strings.Join(hs, ",")
	}
	rid := "all"
	if len(ruleIDs) > 0 {
		parts := make([]string, len(ruleIDs))
		for i, id := range ruleIDs {
			parts[i] = strconv.Itoa(id)
		}
		rid = strings.Join(parts, ",")
	}
	return fmt.Sprintf("[exclude] action=%s kind=%s type=%s value=%q scope=%s rule_ids=%s result=%s",
		action, kind, typ, value, sc, rid, result)
}

func (e *Engine) ChallengeExcludeAdd(typ, value string, scope map[string]struct{}) bool {
	if e == nil || e.challengeExcludes == nil {
		return false
	}
	ok := e.challengeExcludes.Add(typ, value, scope)
	logExcludeChange("challenge", "add", typ, value, scope, nil, ok)
	return ok
}

func (e *Engine) ChallengeExcludeRemove(typ, value string, scope map[string]struct{}) bool {
	if e == nil || e.challengeExcludes == nil {
		return false
	}
	ok := e.challengeExcludes.Remove(typ, value, scope)
	logExcludeChange("challenge", "remove", typ, value, scope, nil, ok)
	return ok
}

// ChallengePathExcludeRemoveHosts is a scoped caller's path-exclude remove:
// it takes the caller's hosts out of the entries on value
// (excludeStore.RemovePathHosts).
func (e *Engine) ChallengePathExcludeRemoveHosts(value string, hosts map[string]struct{}) bool {
	if e == nil || e.challengeExcludes == nil {
		return false
	}
	ok := e.challengeExcludes.RemovePathHosts(value, hosts)
	logExcludeChange("challenge", "remove", "path", value, hosts, nil, ok)
	return ok
}

func (e *Engine) ChallengeExcludeList() []excludeEntry {
	if e == nil || e.challengeExcludes == nil {
		return nil
	}
	return e.challengeExcludes.List()
}

func (e *Engine) WAFExcludeAdd(typ, value string, scope map[string]struct{}) bool {
	if e == nil || e.wafExcludes == nil {
		return false
	}
	ok := e.wafExcludes.Add(typ, value, scope)
	logExcludeChange("waf", "add", typ, value, scope, nil, ok)
	return ok
}

// WAFExcludeAddRules is the rule-scoped variant of WAFExcludeAdd. ruleIDs
// nil/empty falls through to the legacy whole-WAF semantics. Two entries on
// the same (typ, value, scope) tuple but different rule-id sets are
// independent.
func (e *Engine) WAFExcludeAddRules(typ, value string, scope map[string]struct{}, ruleIDs []int) bool {
	if e == nil || e.wafExcludes == nil {
		return false
	}
	ok := e.wafExcludes.AddWithRuleIDs(typ, value, scope, ruleIDs)
	logExcludeChange("waf", "add", typ, value, scope, ruleIDs, ok)
	return ok
}

// WAFExcludeAddEntry is WAFExcludeAddRules with the optional fields (who
// wrote it, keep-critical, expiry): excludeStore.AddEntry.
func (e *Engine) WAFExcludeAddEntry(typ, value string, scope map[string]struct{}, ruleIDs []int, opt excludeOpts) bool {
	if e == nil || e.wafExcludes == nil {
		return false
	}
	ok := e.wafExcludes.AddEntry(typ, value, scope, ruleIDs, opt)
	if opt.Mode != "" {
		value += "|mode=" + opt.Mode
	}
	logExcludeChange("waf", "add", typ, value+excludeClientKey(opt.CountryIn, opt.ASNIn), scope, ruleIDs, ok)
	return ok
}

func (e *Engine) WAFExcludeRemove(typ, value string, scope map[string]struct{}) bool {
	if e == nil || e.wafExcludes == nil {
		return false
	}
	ok := e.wafExcludes.Remove(typ, value, scope)
	logExcludeChange("waf", "remove", typ, value, scope, nil, ok)
	return ok
}

// WAFExcludeRemoveRules removes the rule-scoped entry matching (typ, value,
// scope, ruleIDs). nil/empty ruleIDs targets the legacy whole-WAF entry.
func (e *Engine) WAFExcludeRemoveRules(typ, value string, scope map[string]struct{}, ruleIDs []int) bool {
	return e.WAFExcludeRemoveEntry(typ, value, scope, ruleIDs, nil, nil)
}

// WAFExcludeRemoveEntry: excludeStore.RemoveEntry.
func (e *Engine) WAFExcludeRemoveEntry(typ, value string, scope map[string]struct{}, ruleIDs []int, countries []string, asns []uint32) bool {
	if e == nil || e.wafExcludes == nil {
		return false
	}
	ok := e.wafExcludes.RemoveEntry(typ, value, scope, ruleIDs, countries, asns)
	logExcludeChange("waf", "remove", typ, value+excludeClientKey(countries, asns), scope, ruleIDs, ok)
	return ok
}

func (e *Engine) WAFExcludeList() []excludeEntry {
	if e == nil || e.wafExcludes == nil {
		return nil
	}
	e.wafExcludes.PurgeExpired()
	return e.wafExcludes.List()
}

// wafObservationExcluded reports a WAF hit the edge observed on a request the
// excludes cover, which is therefore not recorded: the whole WAF is excluded
// there, or a tenant switched its site's WAF off and reason is not of a
// family that stays on (wafTenantKeptFamilies). A current edge sends neither;
// this is the daemon's own check of the same list.
func (e *Engine) wafObservationExcluded(host, path, reason string) bool {
	if e == nil || e.wafExcludes == nil {
		return false
	}
	if strings.Contains(path, "%") || strings.Contains(path, "//") || strings.Contains(path, "/.") {
		path = "/" // as it was sent; an entry on a path is for a plain one (cfm-edge's excludes.rs), one on the host stays
	}
	skipAll, _, criticalOnly := e.wafExcludes.MatchWAFDecision(host, path)
	return skipAll || (criticalOnly && !WAFFamilyKeptForTenant(reason))
}

// ---------------------------------------------------------------------------
// Per-vhost ClamAV upload-scan override. Unlike the WAF/Challenge excludes
// (which unconditionally disable), a `host` entry here FLIPS the vhost relative
// to the global CLAM_SCAN_DEFAULT: opt-out when the default is ON (the shipped
// default), opt-in when it is OFF. The XOR is applied at the edge; this store
// only holds the raw override set. cfm-edge hands the uploads over, by the policy
// that edge_uploads.go writes from this list.
// Host-only: there is no per-path or per-rule clam override (upload scanning is
// a whole-vhost on/off).

func (e *Engine) ClamOverrideAdd(typ, value string, scope map[string]struct{}) bool {
	if e == nil || e.clamScanOverrides == nil {
		return false
	}
	return e.clamScanOverrides.Add(typ, value, scope)
}

func (e *Engine) ClamOverrideRemove(typ, value string, scope map[string]struct{}) bool {
	if e == nil || e.clamScanOverrides == nil {
		return false
	}
	return e.clamScanOverrides.Remove(typ, value, scope)
}

func (e *Engine) ClamOverrideList() []excludeEntry {
	if e == nil || e.clamScanOverrides == nil {
		return nil
	}
	return e.clamScanOverrides.List()
}

// Per-vhost ClamAV scan-MODE override (async vs inline). Same XOR shape as
// the on/off override but in a deliberately SEPARATE store: a listed host is
// FLIPPED relative to the global CLAM_SCAN_MODE (inline opt-in when the
// default is async — the shipped default — async opt-out when it is inline).
// Host-only; the edge has it of edge_uploads.go.

func (e *Engine) ClamModeOverrideAdd(typ, value string, scope map[string]struct{}) bool {
	if e == nil || e.clamModeOverrides == nil {
		return false
	}
	return e.clamModeOverrides.Add(typ, value, scope)
}

func (e *Engine) ClamModeOverrideRemove(typ, value string, scope map[string]struct{}) bool {
	if e == nil || e.clamModeOverrides == nil {
		return false
	}
	return e.clamModeOverrides.Remove(typ, value, scope)
}

func (e *Engine) ClamModeOverrideList() []excludeEntry {
	if e == nil || e.clamModeOverrides == nil {
		return nil
	}
	return e.clamModeOverrides.List()
}

// Per-signature ClamAV excludes (sig-ignore). Registered as the scanner's
// runtime lookup via clam.SetSigIgnoreLookup — see clam_sigignore_store.go
// for semantics (global entry = admin-only, host entry = scoped-editable).

func (e *Engine) ClamSigIgnoreAdd(host, pattern string, scopeHosts []string) bool {
	if e == nil || e.clamSigIgnores == nil {
		return false
	}
	return e.clamSigIgnores.Add(host, pattern, scopeHosts)
}

func (e *Engine) ClamSigIgnoreRemove(host, pattern string) bool {
	if e == nil || e.clamSigIgnores == nil {
		return false
	}
	return e.clamSigIgnores.Remove(host, pattern)
}

func (e *Engine) ClamSigIgnoreList() []clamSigIgnoreEntry {
	if e == nil || e.clamSigIgnores == nil {
		return nil
	}
	return e.clamSigIgnores.List()
}

func (e *Engine) ClamSigIgnoreMatch(host, sig string) (bool, string) {
	if e == nil || e.clamSigIgnores == nil {
		return false, ""
	}
	return e.clamSigIgnores.Match(host, sig)
}

// ---------------------------------------------------------------------------
// HTTP/3 per-vhost opt-in. Default for every vhost is "H3 disabled" (no
// Alt-Svc header advertised). Entries here are the OPT-IN list — opposite
// of WAF/Challenge "exclude" semantics. See http3_overrides_store.go.

func (e *Engine) HTTP3OverrideAdd(host string, scope map[string]struct{}) bool {
	if e == nil || e.http3Overrides == nil {
		return false
	}
	return e.http3Overrides.Add(host, scope)
}

func (e *Engine) HTTP3OverrideRemove(host string, scope map[string]struct{}) bool {
	if e == nil || e.http3Overrides == nil {
		return false
	}
	return e.http3Overrides.Remove(host, scope)
}

func (e *Engine) HTTP3OverrideList() []http3OverrideEntry {
	if e == nil || e.http3Overrides == nil {
		return nil
	}
	return e.http3Overrides.List()
}

// HTTP3OverrideHosts returns just the host strings, sorted: what the edge gets
// (edge_http3.go).
func (e *Engine) HTTP3OverrideHosts() []string {
	if e == nil || e.http3Overrides == nil {
		return nil
	}
	return e.http3Overrides.Hosts()
}

// HTTP3OverridesKnown: nil, or why the store could not be read.
func (e *Engine) HTTP3OverridesKnown() error {
	if e == nil || e.http3Overrides == nil {
		return nil
	}
	return e.http3Overrides.Known()
}

func (e *Engine) HTTP3OverrideIsEnabled(host string) bool {
	if e == nil || e.http3Overrides == nil {
		return false
	}
	return e.http3Overrides.IsEnabled(host)
}

// HTTP3OverrideMatchInfo is the variant used by the cfm-admin per-vhost
// controls UI. It returns the matching pattern and whether the hit was
// exact, so the UI can render "toggleable" vs "matched-by-wildcard".
func (e *Engine) HTTP3OverrideMatchInfo(host string) (matched bool, pattern string, exact bool) {
	if e == nil || e.http3Overrides == nil {
		return false, "", false
	}
	return e.http3Overrides.MatchInfo(host)
}

func (e *Engine) HTTP3OverrideHasAny() bool {
	if e == nil || e.http3Overrides == nil {
		return false
	}
	return e.http3Overrides.HasAny()
}

// ---------------------------------------------------------------------------
// Site Cache per-vhost policy. Default for every vhost is "no caching"; entries
// here opt a vhost in (static and/or micro tier) or, with both tiers off, out
// of a broader armed wildcard. Written for the edge by edge_cache.go — see
// site_cache.go and docs/site-cache-design.md.

// SiteCacheApply merges a patch onto a vhost's stored policy (the /set API).
// scoped marks a scoped (tenant) caller, recorded on a new entry's audit trail.
func (e *Engine) SiteCacheApply(p SiteCachePatch, scoped bool) (SiteCacheEntry, error) {
	if e == nil || e.siteCache == nil {
		return SiteCacheEntry{}, errors.New("site cache unavailable")
	}
	if p.Trial != nil && *p.Trial {
		if err := siteCacheTrialEdge(); err != nil {
			return SiteCacheEntry{}, err
		}
	}
	if p.IgnoreViewed != nil && *p.IgnoreViewed {
		if err := siteCacheViewedEdge(); err != nil {
			return SiteCacheEntry{}, err
		}
	}
	return e.siteCache.Apply(p, scoped)
}

func (e *Engine) SiteCacheRemove(host string) bool {
	if e == nil || e.siteCache == nil {
		return false
	}
	return e.siteCache.Remove(host)
}

func (e *Engine) SiteCachePurge(host string) (SiteCacheEntry, bool) {
	if e == nil || e.siteCache == nil {
		return SiteCacheEntry{}, false
	}
	return e.siteCache.Purge(host)
}

// SiteCachePurgePath: path in the form siteCachePurgePath gives.
func (e *Engine) SiteCachePurgePath(host, path string) (SiteCacheEntry, bool) {
	if e == nil || e.siteCache == nil {
		return SiteCacheEntry{}, false
	}
	return e.siteCache.PurgePath(host, path)
}

func (e *Engine) SiteCachePurgeAll() int {
	if e == nil || e.siteCache == nil {
		return 0
	}
	return e.siteCache.PurgeAll()
}

func (e *Engine) SiteCacheGet(host string) (SiteCacheEntry, bool) {
	if e == nil || e.siteCache == nil {
		return SiteCacheEntry{}, false
	}
	return e.siteCache.Get(host)
}

// SiteCacheFrozenHosts lists the hosts of stored policies this build cannot
// load — a newer build's, or with a host this version no longer accepts —
// each treated as an opt-out at the edge (see siteCacheStore.frozen).
func (e *Engine) SiteCacheFrozenHosts() []string {
	if e == nil || e.siteCache == nil {
		return nil
	}
	return e.siteCache.FrozenHosts()
}

func (e *Engine) SiteCacheList() []SiteCacheEntry {
	if e == nil || e.siteCache == nil {
		return nil
	}
	return e.siteCache.List()
}

// SiteCachePolicyFeed is what the edge gets (edge_cache.go): armed vhosts
// plus the opt-out rows of all-off entries (exact hosts or narrower
// wildcards) under a broader armed wildcard (see siteCacheStore.PolicyFeed).
func (e *Engine) SiteCachePolicyFeed() []CachePolicyRow {
	if e == nil || e.siteCache == nil {
		return nil
	}
	return e.siteCache.PolicyFeed()
}

func (e *Engine) TrafficRuleAdd(rule TrafficRule) (TrafficRule, error) {
	if e == nil || e.trafficRules == nil {
		return TrafficRule{}, fmt.Errorf("traffic rules store unavailable")
	}
	if err := formArmCheckNote(rule.Note, ""); err != nil {
		return TrafficRule{}, err
	}
	return e.trafficRules.Add(rule)
}

func (e *Engine) TrafficRuleUpdate(id string, rule TrafficRule) (TrafficRule, error) {
	if e == nil || e.trafficRules == nil {
		return TrafficRule{}, fmt.Errorf("traffic rules store unavailable")
	}
	cur, _ := e.trafficRules.Get(id)
	if err := formArmCheckNote(rule.Note, cur.Note); err != nil {
		return TrafficRule{}, err
	}
	return e.trafficRules.Update(id, rule)
}

func (e *Engine) TrafficRuleRemove(id string) bool {
	if e == nil || e.trafficRules == nil {
		return false
	}
	return e.trafficRules.Remove(id)
}

func (e *Engine) TrafficRuleGet(id string) (TrafficRule, bool) {
	if e == nil || e.trafficRules == nil {
		return TrafficRule{}, false
	}
	return e.trafficRules.Get(id)
}

func (e *Engine) TrafficRuleList() []TrafficRule {
	if e == nil || e.trafficRules == nil {
		return nil
	}
	return e.trafficRules.List()
}

func (e *Engine) TrafficRuleSimulate(in TrafficRuleEvalInput) TrafficRuleEvalResult {
	if e == nil || e.trafficRules == nil {
		return TrafficRuleEvalResult{Matched: false}
	}
	if strings.TrimSpace(in.Country) == "" && strings.TrimSpace(in.IP) != "" && e.enr != nil {
		// ISO-2 code ("GR"), NOT the English name ("Greece"): rules compare
		// against country_in / country_not_in codes, and the bridge's live
		// path (handleDecision) uses CountryISO too. Geo only; avoid blocking
		// PTR rDNS.
		if geo := e.enr.LookupGeoFast(strings.TrimSpace(in.IP)); strings.TrimSpace(geo.CountryISO) != "" {
			in.Country = geo.CountryISO
		}
	}
	// verified_bot is NOT resolved here: this function is the nginx bridge's
	// RuleDecision (decision hot path), which fills in.VerifiedBot from the
	// cache-only good-bot check before calling. The inline FCrDNS resolution
	// for operators lives in TrafficRuleSimulateForAPI only.
	return e.trafficRules.Simulate(in)
}

// ── Challenge Access-Control (challenge exemption allow-list) ────────────────

func (e *Engine) ChallengeAccessAdd(in ChallengeAccessEntry) (ChallengeAccessEntry, error) {
	if e == nil || e.challengeAccess == nil {
		return ChallengeAccessEntry{}, fmt.Errorf("challenge access store unavailable")
	}
	return e.challengeAccess.Add(in)
}

func (e *Engine) ChallengeAccessUpdate(id string, in ChallengeAccessEntry) (ChallengeAccessEntry, error) {
	if e == nil || e.challengeAccess == nil {
		return ChallengeAccessEntry{}, fmt.Errorf("challenge access store unavailable")
	}
	return e.challengeAccess.Update(id, in)
}

func (e *Engine) ChallengeAccessRemove(id string) bool {
	if e == nil || e.challengeAccess == nil {
		return false
	}
	return e.challengeAccess.Remove(id)
}

func (e *Engine) ChallengeAccessGet(id string) (ChallengeAccessEntry, bool) {
	if e == nil || e.challengeAccess == nil {
		return ChallengeAccessEntry{}, false
	}
	return e.challengeAccess.Get(id)
}

func (e *Engine) ChallengeAccessList() []ChallengeAccessEntry {
	if e == nil || e.challengeAccess == nil {
		return nil
	}
	return e.challengeAccess.List()
}

// ChallengeAccessSimulate is the /api/v1/challenge/access/simulate entry point:
// resolve country/ASN from the IP (geo only, no PTR) when not supplied, resolve
// the verified_bot verdict inline (bounded FCrDNS) when an enabled entry for the
// host uses it and the caller did not override it, then report whether — and by
// which entry — the request would be exempted from the challenge.
func (e *Engine) ChallengeAccessSimulate(ctx context.Context, in ChallengeAccessSimInput) ChallengeAccessSimResult {
	if e == nil || e.challengeAccess == nil {
		return ChallengeAccessSimResult{}
	}
	host := normalizeControlHost(in.Host)
	ip := strings.TrimSpace(in.IP)
	country := strings.ToUpper(strings.TrimSpace(in.Country))
	asn := in.ASN
	if ip != "" && e.enr != nil && (country == "" || asn == 0) {
		geo := e.enr.LookupGeoFast(ip) // mmdb only; no reverse DNS
		if country == "" {
			country = strings.ToUpper(strings.TrimSpace(geo.CountryISO))
		}
		if asn == 0 {
			asn = uint32(geo.ASN)
		}
	}

	verifiedBot := strings.TrimSpace(in.VerifiedBot)
	override := verifiedBot != "" // caller said "treat as a crawler" — no FCrDNS done
	inconclusive := ""
	if verifiedBot == "" && ip != "" && e.challengeAccess.NeedsVerifiedBotFor(host) {
		switch {
		case e.nginxBridge == nil || e.nginxBridge.goodBot == nil:
			inconclusive = "no_bridge"
		default:
			ptrFn := e.simulatePTRLookup(ip)
			if ptrFn == nil {
				inconclusive = "no_resolver"
			} else {
				// Keeps the generic "google" verdict (challenge exemption), unlike
				// the traffic-rules simulate which filters it via verifiedBotForRules.
				verifiedBot, inconclusive = e.nginxBridge.goodBot.verifiedSync(ctx, ip, ptrFn, time.Now())
			}
		}
	}

	entry, ok := e.challengeAccess.matchExemptEntry(ChallengeAccessInput{
		Host:        host,
		IP:          ip,
		UA:          in.UA,
		Path:        in.Path,
		Method:      in.Method,
		Country:     country,
		QueryString: in.QueryString,
		VerifiedBot: verifiedBot,
	}, func() uint32 { return asn })

	res := ChallengeAccessSimResult{
		Exempted:                ok,
		Country:                 country,
		ASN:                     asn,
		VerifiedBot:             verifiedBot,
		VerifiedBotOverride:     override,
		VerifiedBotInconclusive: inconclusive,
	}
	if ok {
		res.Entry = &entry
	}
	return res
}

// TrafficRuleSimulateForAPI is the /api/v1/webdet/rules/simulate entry point:
// TrafficRuleSimulate plus an inline (bounded) FCrDNS resolution of the
// verified_bot verdict, so an operator testing a rule gets a definitive answer
// instead of "not verified yet". A caller-supplied verified_bot is honoured
// verbatim ("simulate as a crawler"). Gated on ANY verified_bot rule — a rule
// saved disabled must be testable too — and the PTR is resolved lazily, only on
// a good-bot cache miss. Never wire this as the bridge's RuleDecision.
func (e *Engine) TrafficRuleSimulateForAPI(ctx context.Context, in TrafficRuleEvalInput) TrafficRuleEvalResult {
	if e == nil || e.trafficRules == nil {
		return TrafficRuleEvalResult{Matched: false}
	}
	inconclusive := ""
	if strings.TrimSpace(in.VerifiedBot) == "" && strings.TrimSpace(in.IP) != "" {
		ip := strings.TrimSpace(in.IP)
		switch {
		case !e.trafficRules.HasVerifiedBotRules():
			inconclusive = "not_checked" // nothing to gain; say so rather than "no"
		case e.nginxBridge == nil || e.nginxBridge.goodBot == nil:
			inconclusive = "no_bridge"
		default:
			ptrFn := e.simulatePTRLookup(ip)
			if ptrFn == nil {
				// Enrichment off: no reverse DNS anywhere, so verified_bot rules
				// cannot match live traffic either — say so, not "not a crawler".
				inconclusive = "no_resolver"
			} else {
				in.VerifiedBot, inconclusive = e.nginxBridge.goodBot.verifiedSync(ctx, ip, ptrFn, time.Now())
			}
		}
	}
	res := e.TrafficRuleSimulate(in)
	if res.VerifiedBotExcluded == "" {
		// Kept even alongside a (stale) VerifiedBot: the UI must say "stale
		// verdict, re-verify did not complete", not "forward-confirmed now".
		res.VerifiedBotInconclusive = inconclusive
	}
	return res
}

// simulatePTRLookup returns the lazy reverse-DNS resolver the simulate API uses
// for the verified_bot check: the injectable hook when set (tests), else a
// direct, timeout-bounded LookupAddr — NOT the enrich cache, so an operator's
// (or a scoped tenant's) arbitrary test IPs never populate the shared enrich /
// persistent PTR stores, and a resolver failure is distinguishable from "no
// PTR" (ok=false vs ok=true with ""). nil when PTR enrichment is off.
func (e *Engine) simulatePTRLookup(ip string) func() (string, bool) {
	if e.simulatePTRFn != nil {
		return func() (string, bool) { return e.simulatePTRFn(ip) }
	}
	if e.enr == nil || !e.enr.PTREnabled() {
		return nil
	}
	return func() (string, bool) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		names, err := net.DefaultResolver.LookupAddr(ctx, ip)
		if err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				return "", true // completed: this IP has no PTR
			}
			return "", false // timeout / SERVFAIL / network: did not complete
		}
		if len(names) == 0 {
			return "", true
		}
		return strings.TrimSuffix(names[0], "."), true
	}
}
