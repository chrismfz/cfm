// internal/webdetector/nginx_bridge.go
//
// NginxBridge is the Go side of the cfm ↔ edge (cfm-edge) integration.
//
// cfm pushes decisions to a small unix-socket HTTP server that the edge
// Lua polls per-request. The bridge is always on — edge mode is the only
// mode (the old OPENRESTY_MODE toggle is deprecated and ignored).
//
// Two decision types:
//   - Per-IP:    challenge / block / clear  (from existing IP rules)
//   - Per-vhost: challenge / clear          (from CHALLENGE_VHOST + CHALLENGE_SUSPICIOUS_VHOST_SCORE)
//
// Wire format (all JSON):
//
//   POST /nginx/ip          { "ip":"1.2.3.4", "action":"challenge|block", "ttl_sec":600 }
//   POST /nginx/ip/clear    { "ip":"1.2.3.4" }
//   POST /nginx/vhost       { "host":"example.com", "action":"challenge", "ttl_sec":600 }
//   POST /nginx/vhost/clear { "host":"example.com" }
//   GET  /nginx/status      → NginxBridgeStatus (for cfm status / debug)
//   GET  /nginx/edgeban?epoch=E&seq=N → the edge-ban changes since N, or the
//                              whole list (cfm_edgeban.lua; edge_ban_feed.go)
//   GET  /nginx/clearance/revoked?v=V → the IPs whose clearance a malpath
//                              challenge revoked (cfm_clearance.lua; clearance_revoke.go)
//
// Lua polls these from the shared-dict server (cfm_decisions.lua) which
// subscribes to the same socket.

package webdetector

import (
	"bufio"
	"bytes"
	"cfm/internal/clam"
	"cfm/internal/edgeban"
	"cfm/internal/edgenative"
	"cfm/internal/enrich"
	"cfm/internal/logging"
	"cfm/internal/proxyipfilter"
	"cfm/internal/safefs"
	"cfm/internal/sslcollector"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// ── Config fields (add these to webdetector.Config) ──────────────────────────
//
//   OpenRestySock  string        // EDGE_SOCK (formerly OPENRESTY_SOCK)
//   OpenRestyToken string        // EDGE_TOKEN (formerly OPENRESTY_TOKEN)
//
// Already done in webdetector_config.go; referenced here for clarity.

// ── NginxBridge ───────────────────────────────────────────────────────────────

// NginxBridge is the push client that cfm uses to notify the edge.
// It is safe for concurrent use.
type NginxBridge struct {
	cfg    bridgeCfg
	client *http.Client
	// started bool

	mu      sync.RWMutex
	ipState map[string]bridgeIPEntry    // ip   → current decision
	vhState map[string]bridgeVhostEntry // host → current decision
	// vhAuto: writer host → AUTOMATIC vhost-challenge source (under_attack /
	// suspicious_vhost / uniqpaths_short / vhost_config) → expiry. The tick
	// re-notes every source that is active, each cycle, independently of the
	// single sticky Reason on the vhState entry (which a manual arm or the
	// config list relabels), so the auto-v2 resolver (challenge_v2_auto.go)
	// sees the real automatic sources. Cleared with the entry; guarded by mu
	// like vhState.
	vhAuto  map[string]map[string]time.Time
	okState map[okStateKey]time.Time // (ip,host,scope) → solved-ok expiry (bypasses matching vhost challenge)
	// bypassFn is IGNORE_IPS / IGNORE_NETS (SetBypassFunc; read through
	// bypassed). Atomic: a detectors.conf reload sets it again while the
	// handlers and the edge ban rebuild beside the polls read it.
	bypassFn atomic.Pointer[func(string) bool]
	// wafTestFn is [webdetector] WAF_TEST_IPS (SetWAFTestFunc; read through
	// IsWAFTestIP): an operator's own test addresses. Their decisions are the
	// IGNORE bypass's (no per-IP state), their pushes keep no state and their
	// observations are dropped, while the edge still runs the WAF for them
	// (unlike IGNORE, which the edge exempts from everything).
	wafTestFn      atomic.Pointer[func(string) bool]
	hostBypassFunc func(string) bool // host-level permanent allow (CHALLENGE_HOST_BYPASS); set once at startup, before serving starts
	stats          bridgeStatsState

	// clrRevoked: ip → until, the IPs whose clearance a malpath challenge
	// revoked (clearance_revoke.go); clrRevokeVer changes with it (the edge
	// polls the list by version). Guarded by mu.
	clrRevoked     map[string]time.Time
	clrPublished   map[string]time.Time // ip → the until last published (a version bump)
	clrRevokeVer   uint64
	clrRevokeEpoch string

	// onClearanceRevoked is told of each NEWLY recorded revocation (none was
	// live for the IP) and its end: the edge will challenge the cleared
	// client again until then, so the challenge store starts a new per-IP
	// challenge for an IP that had solved (ChallengeAPIStore.
	// RestartSolvedChallenge). Called under b.mu; the store never takes b.mu.
	// Set once by the Engine at construction.
	onClearanceRevoked func(ip string, until time.Time)

	// goodBotExempt: when set (CHALLENGE_GOODBOT_EXEMPT, default on), a would-be
	// challenge is downgraded to allow for an FCrDNS-verified good bot (it cannot
	// solve a challenge; challenging it breaks crawl). goodBot is the per-IP
	// verdict cache consulted on the hot path — see nginx_bridge_goodbot.go.
	// Written once at startup (before serving), so no lock needed for the flag.
	goodBotExempt bool
	goodBot       *bridgeGoodBotState
	// lockdown: the vhosts whose manual challenge is in LOCKDOWN (no client
	// exemption at all; vhost_lockdown.go). Fed by the engine.
	lockdown bridgeLockdown
	// crawlerBudget bounds the distinct crawler-file paths lifted per vhost.
	crawlerBudget crawlerFileBudget

	// decisionSem caps concurrent in-flight handleDecision goroutines.
	// Without it, the http.Server is goroutine-per-connection with no
	// upper bound; under attack or a thundering-herd burst it can spawn
	// thousands of goroutines and exhaust memory. When the semaphore is
	// saturated, the handler returns an immediate fail-open allow/allow
	// decision (matching the Lua-side fail_open default) and increments
	// stats.shedCount so the operator can see when it's tripping.
	// Sized at 8 * runtime.NumCPU() in NewNginxBridge.
	decisionSem chan struct{}

	// OnTrigger is called when an external push (e.g. cfm_waf.lua) sets a new
	// IP decision via POST /nginx/ip. The hook receives the IP, action
	// ("logonly"|"challenge"|"challenge_v2"|"block" — the verbatim edge tier,
	// even where ipState stores the normalized "challenge" for a
	// challenge_v2 push), reason (e.g. "WAF_XSS"), TTL, the per-request
	// forensic fields (UA / Referer / Content-Type) that Lua attaches to every
	// push, and the client TLS fingerprint (the raw cfm_tlsfp.value() tuple,
	// parsed to a canonical id by the daemon; empty on plain-HTTP), and the
	// OTHER rule ids that matched the same request behind the headline
	// (sanitizeAlsoRuleIDs; record-only, nothing enforces on them).
	// Set via SetTriggerHook. Called without b.mu held.
	OnTrigger func(ip, action, reason string, ttl time.Duration, host, uri, method string, wafRuleID int, ua, referer, contentType, fingerprint string, alsoRuleIDs []int, cfWorker string)

	// OnWAFStats is called once per row of the snapshot pushed by Lua.
	// Each call carries an absolute count for the (hour_unix, host) tuple;
	// the persister must use UPSERT semantics — repeated calls for the same
	// (hour, host) overwrite. Set via SetWAFStatsHook. Called without b.mu
	// held; dispatched async.
	OnWAFStats func(hourUnix int64, host string, count int)

	// OnCacheStats is called once per row of the Site Cache stats snapshot
	// pushed by Lua (cfm_cache.lua schedule_stats_flush_if_needed). Each row carries a per-vhost
	// map of cache status (HIT/MISS/BYPASS/…) to an ABSOLUTE count since the
	// edge dict was created; the persister UPSERTs (replaces) the vhost's
	// counts. Set via SetCacheStatsHook. Called without b.mu held; a push's
	// rows are delivered by ONE async hook event, in order.
	OnCacheStats func(host string, counts map[string]int)

	// OnObserve is called when the edge (or others) reports an observed request outcome.
	// Typical use: WAF returns 403, but we want webdetector to "see" that 403 and escalate.
	// Called without b.mu held.
	OnObserve func(ip, host, uri, method string, status int, reason string, wafRuleID int, ua string)

	// IsWAFExcluded is queried by Lua via /nginx/waf/excluded for per-request
	// pre-WAF bypass checks based on dynamic exclude rules.
	IsWAFExcluded func(host, uri string) bool

	// HasWAFExcludes reports whether any dynamic WAF exclude rules exist.
	HasWAFExcludes func() bool

	// ListWAFExcludes returns current dynamic WAF exclude entries.
	ListWAFExcludes func() []excludeEntry

	// ListClamScanOverrides returns the per-vhost ClamAV upload-scan opt-out list
	// (host entries). Polled by configs/lua/cfm_clamav.lua so the edge upload
	// hook can skip excluded vhosts.
	ListClamScanOverrides func() []excludeEntry

	// ListClamModeOverrides returns the per-vhost ClamAV scan-MODE flip list
	// (host entries; XOR against the global CLAM_SCAN_MODE). Polled by
	// cfm_clamav.lua to decide async vs inline per host.
	ListClamModeOverrides func() []excludeEntry

	// ListHTTP3Hosts returns the per-vhost HTTP/3 opt-in list. The Lua
	// worker polls this every ~60s to refresh its per-worker cache and
	// decide whether to emit the Alt-Svc header on responses. See
	// configs/lua/cfm_h3_config.lua and http3_overrides_store.go.
	ListHTTP3Hosts func() []string

	// ListCachePolicy returns the per-vhost Site Cache policy feed: every vhost
	// with an enabled tier, plus an opt-out row (no tier) for an all-off entry
	// — exact host or narrower wildcard — that a broader armed wildcard covers
	// (siteCacheStore.PolicyFeed). The Lua
	// worker polls this via /nginx/cache/config to refresh its per-worker
	// cache, which gates the edge's proxy_cache locations. See
	// configs/lua/cfm_cache.lua and site_cache.go.
	ListCachePolicy func() []CachePolicyRow

	// RuleDecision evaluates dynamic traffic rules for the current request
	// shape (host/ip/ua/path/method/country) and returns the matched action.
	RuleDecision func(TrafficRuleEvalInput) TrafficRuleEvalResult
	// RuleNeedsVerifiedBot reports whether an enabled traffic rule scoped to
	// host matches on verified_bot, so the FCrDNS good-bot cache is consulted
	// for the rule input only when a rule for THIS host can use it
	// (cache-only; see goodBot). Keeps a single verified_bot rule on one shop
	// from costing a PTR lookup per visitor IP fleet-wide.
	RuleNeedsVerifiedBot func(host string) bool

	// ListTrafficRules returns normalized, ordered traffic rules used for
	// local snapshot enforcement in edge Lua.
	ListTrafficRules func() []TrafficRule

	// ChallengeAccessExempt reports whether the request matches an operator
	// Challenge Access-Control entry (allow-list, see challenge_access.go).
	// When true, a would-be challenge is downgraded to allow — like
	// goodBotDowngrade it NEVER softens a block and leaves the WAF /
	// traffic-rule engine untouched. asnFn lazily resolves the origin ASN
	// (invoked only when a candidate entry uses asn_in). Set once at startup.
	ChallengeAccessExempt func(ChallengeAccessInput, func() uint32) bool

	// CrawlerFileLift reports whether the crawler-file lift may run for host:
	// CHALLENGE_CRAWLER_FILES on and the host not under attack (manual or
	// automatic, confirmAttackState). Nil = off.
	CrawlerFileLift func(host string) bool
	// AutoArmOnly reports whether host's vhost challenge is the automatic arm
	// alone, from the engine's state (crawlerFileLiftOK): the segment arm
	// (vhost_segment.go) may narrow only that one. Nil = never.
	AutoArmOnly func(host string) bool
	// HostChallengeExcluded reports whether host is in the Challenge excludes:
	// the group challenge (challenge_group_gate.go) leaves it alone. Nil = never.
	HostChallengeExcluded func(host string) bool
	// ChallengeAccessNeedsVerifiedBot reports whether an enabled challenge-access
	// entry scoped to host uses verified_bot, so the FCrDNS good-bot cache is
	// consulted only when an entry for THIS host can use it (same gate as
	// RuleNeedsVerifiedBot).
	ChallengeAccessNeedsVerifiedBot func(host string) bool

	// ChalExcludeHot is the operator challenge-exclude file
	// (webdetector_challenge_exclude.txt) evaluated WITHOUT DNS
	// (ChallengeExclude.MatchNoDNS): (client ip for nets= rules, host, ua,
	// asn "AS<n>", cached ptr,
	// rule name) → (action skip|skip_vhost_only, matched); asn / ptr are lazy.
	// A match lifts the VHOST-WIDE challenge only — never a per-IP challenge,
	// never a block, never the WAF / traffic rules. nil when no exclude file
	// is loaded. Set once at startup (SetChalExcludeHotFunc). Read by
	// handleDecision and by the challenge page (challengePageExempt).
	ChalExcludeHot func(ip, host, ua string, asn, ptr func() string, rule string) (action, matched string, ok bool)
	// chalExcludeASNFn overrides the ASN source for ChalExcludeHot (tests
	// only; nil = the enricher's mmdb read).
	chalExcludeASNFn func(ip string) uint32
	// chalExcludeLifts counts vhost-wide challenges lifted by ChalExcludeHot
	// (BridgeStats.ChallengeExcludeLifts); chalExcludeLogAt rate-limits the
	// per-host log line (chalExcludeLogMu; taken only on a lift).
	chalExcludeLifts atomic.Int64
	// challengePageExemptRedirects counts challenge-page visits sent to next
	// because challengePageExempt cleared the client
	// (BridgeStats.ChallengePageExemptRedirects).
	challengePageExemptRedirects atomic.Int64
	chalExcludeLogMu             sync.Mutex
	chalExcludeLogAt             map[string]time.Time
	// chalPageLogAt rate-limits the per-host exempt_redirect log line
	// (noteChallengePageExemptRedirect; under chalExcludeLogMu).
	chalPageLogAt map[string]time.Time

	// Clam
	// clam: the scanner wiring, replaced whole by SetClamManager (every
	// 15 s, and on reload) while the upload handlers read it.
	clam        atomic.Pointer[clamWiring]
	clamSetMu   sync.Mutex // serialises SetClamManager
	clamDirWarn string     // last dir refusal logged (under clamSetMu)

	// enricher maxmind
	// LookupCachedOrAsync is used on the request hot path so a cold IP's
	// PTR/mmdb lookup never blocks the decision response (deferred to a
	// background goroutine that warms the cache for next time). Lookup
	// remains for non-hot-path callers (admin/analysis).
	enr interface {
		Lookup(string) enrich.Result
		LookupCachedOrAsync(string) enrich.Result
	}

	// Asynchronous hook dispatcher. OnTrigger / OnObserve callbacks do
	// SQLite writes (history_store.Append) and disk logging which can
	// exceed the Lua-side decision_timeout_ms. They are dispatched onto
	// hookCh and processed by a single drainer goroutine so that the
	// bridge HTTP handlers never block on them. Buffered + drop-on-full
	// — under scanner floods we'd rather lose a few audit rows than
	// push backpressure into the enforcement path.
	hookCh      chan func()
	hookDropped atomic.Int64
	hookStopped atomic.Bool
	// hookMu orders the queue's close (stopHooks) after every send: a
	// retired bridge stays the listener's handler until its successor
	// attaches, so a handler can dispatch after the bridge stopped.
	hookMu sync.RWMutex
	// hooksMu guards OnTrigger / OnObserve / OnWAFStats / OnCacheStats: the
	// wrapper may clear them when its Engine stops while the retired bridge
	// still answers (bridge_listener.go). Handlers read them once, through
	// triggerHook etc., and call the copy they read.
	hooksMu sync.RWMutex
	// hookDone is the drainer's done channel (ServeDecisions), for retire.
	hookDone <-chan struct{}

	// edgeBanJournal backs /nginx/edgeban (edge_ban_feed.go).
	edgeBanJournal edgeBanJournal
}

func (b *NginxBridge) SetEnricher(e *enrich.Enricher) {
	b.enr = e
	// The proxied IP filter's log line names the client's country and ASN
	// (the bridge is where its verdict is asked).
	if e != nil {
		proxyipfilter.SetGeo(func(ip string) (string, uint, string) {
			r := e.LookupGeoFast(ip)
			return r.CountryISO, r.ASN, r.ASNName
		})
	}
}

// refreshSkew is the minimum remaining time before we bother to re-push
// an already-active decision (to avoid log spam / needless socket traffic).
// We only refresh when an entry is close to expiring.
const refreshSkew = 30 * time.Second

// nginxUploadAllowedDirs: where an upload path the edge hands over may live.
// Decided per edge engine, never derived (CLAUDE.md §5). cfm-edge adds none:
// nothing it needs reaches this list (CFM's conf sets the same
// client_body_temp_path on every engine, a directory this list does not
// name, and the ClamAV spool is checked separately, above). OpenResty's
// client_body_temp went with OpenResty support (2026-12-13).
var nginxUploadAllowedDirs = []string{
	"/tmp",
	"/var/tmp",
}

type bridgeCfg struct {
	Enabled    bool
	SockPath   string
	Token      string
	DefaultTTL time.Duration
	OkIPTTL    time.Duration // if 0 -> cookie-only (no IP ok-state)
	Trace      bool
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

type bridgeIPEntry struct {
	Action    string // "challenge" | "block" | "logonly"
	Expires   time.Time
	Reason    string
	WAFRuleID int // cfm_waf RULE_IDS handle (e.g. 302). 0 if unknown.
	// HoldUntil: a held challenge on this IP lives at least until here
	// (withMalpathHoldLocked): the malpath hold (challenge_v2_paths_ban.go)
	// or the unsolved-challenge hold (challenge_unsolved_hold.go). Carried
	// across every later challenge write, whatever its reason; a block
	// replaces it.
	HoldUntil time.Time
}

type bridgeVhostEntry struct {
	Action  string // "challenge"
	Expires time.Time
	Reason  string
}

type bridgeStatsState struct {
	mu sync.Mutex

	pushes     int64
	errors     int64
	lastError  string
	lastPushAt time.Time

	totalDurations     []time.Duration
	queueWaitDurations []time.Duration
	stageADurations    []time.Duration
	stageBDurations    []time.Duration
	stageCDurations    []time.Duration
	timeoutByMinute    map[int64]int64
	// shedCount is incremented every time handleDecision returns an immediate
	// fail-open response because the decision-handler concurrency semaphore
	// was saturated. Surfaced as BridgeStats.Timing.SheddedCount so the
	// operator can see when the bridge is actively shedding under burst
	// load (vs. mysterious silence). A nonzero value means the bridge is
	// protecting itself from goroutine explosion — not necessarily an
	// error, but worth attention if it grows fast.
	shedCount int64
}

// BridgeStats is exported for cfm status / JSON API.
type BridgeStats struct {
	Pushes     int64     `json:"pushes"`
	Errors     int64     `json:"errors"`
	LastError  string    `json:"last_error,omitempty"`
	LastPushAt time.Time `json:"last_push_at,omitempty"`

	ActiveIPs    int `json:"active_ips"`
	ActiveVhosts int `json:"active_vhosts"`

	// ChallengeExcludeLifts: decisions whose vhost-wide challenge was lifted
	// by a webdetector_challenge_exclude.txt rule (ChalExcludeHot).
	// Cumulative since bridge start.
	ChallengeExcludeLifts int64 `json:"challenge_exclude_lifts"`
	// ChallengePageExemptRedirects: challenge-page visits (/__cfm_challenge)
	// sent to next because the client is exempt by identity (verified good
	// bot, Challenge Access-Control entry, exclude rule; challengePageExempt).
	// Cumulative since bridge start.
	ChallengePageExemptRedirects int64 `json:"challenge_page_exempt_redirects"`

	Timing BridgeTimingStats `json:"timing"`
}

type BridgeTimingStats struct {
	TotalP50Ms     int64 `json:"total_p50_ms"`
	TotalP95Ms     int64 `json:"total_p95_ms"`
	TotalP99Ms     int64 `json:"total_p99_ms"`
	QueueWaitP95Ms int64 `json:"queue_wait_p95_ms"`
	StageAAvgMs    int64 `json:"stage_a_avg_ms"`
	StageBAvgMs    int64 `json:"stage_b_avg_ms"`
	StageCAvgMs    int64 `json:"stage_c_avg_ms"`
	TimeoutPerMin  int64 `json:"timeout_count_last_minute"`
	TimeoutCurrMin int64 `json:"timeout_count_current_minute"`
	SamplesTotal   int64 `json:"samples_total"`
	QueueSamples   int64 `json:"queue_wait_samples"`
	// SheddedCount: total decision requests that were fail-open shed
	// because the handler concurrency semaphore was saturated. See
	// bridgeStatsState.shedCount for context. Cumulative since process
	// start; resets only on bridge restart.
	SheddedCount int64 `json:"shedded_count"`
}

// NginxBridgeStatus is what GET /nginx/status returns.
type NginxBridgeStatus struct {
	Enabled      bool          `json:"enabled"`
	SockPath     string        `json:"sock_path"`
	ActiveIPs    []string      `json:"active_ips"`
	ActiveVhosts []string      `json:"active_vhosts"`
	Stats        BridgeStats   `json:"stats"`
	EdgeBan      EdgeBanStatus `json:"edge_ban"`
}

// Snapshot payload for Lua local enforcement.
type nginxSnapshotResp struct {
	IPs         []nginxSnapshotIP    `json:"ips"`
	Vhosts      []nginxSnapshotVhost `json:"vhosts"`
	Rules       []TrafficRule        `json:"rules"`
	WAFExcludes []excludeEntry       `json:"waf_excludes"`
	Version     string               `json:"version"`
	TSUnix      int64                `json:"ts_unix"`
}

type nginxSnapshotIP struct {
	IP     string `json:"ip"`
	Action string `json:"action"`
}

type nginxSnapshotVhost struct {
	Host   string `json:"host"`
	Action string `json:"action"`
}

func snapshotVersion(ips []nginxSnapshotIP, vhosts []nginxSnapshotVhost, rules []TrafficRule, wafExcludes []excludeEntry) string {
	h := sha256.New()
	enc := json.NewEncoder(h)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(struct {
		IPs         []nginxSnapshotIP    `json:"ips"`
		Vhosts      []nginxSnapshotVhost `json:"vhosts"`
		Rules       []TrafficRule        `json:"rules"`
		WAFExcludes []excludeEntry       `json:"waf_excludes"`
	}{
		IPs:         ips,
		Vhosts:      vhosts,
		Rules:       rules,
		WAFExcludes: wafExcludes,
	})
	return hex.EncodeToString(h.Sum(nil))
}

// ── Wire types (shared with Lua via JSON) ─────────────────────────────────────

type nginxIPMsg struct {
	IP     string `json:"ip"`
	Action string `json:"action"` // "challenge" | "block"
	TTLSec int    `json:"ttl_sec"`
	Reason string `json:"reason,omitempty"`

	Host   string `json:"host,omitempty"`
	URI    string `json:"uri,omitempty"` // prefer request_uri (includes query)
	Method string `json:"method,omitempty"`

	// WAFRuleID is the cfm_waf RULE_IDS numeric handle for the rule that
	// produced this trigger (e.g. 101 = rule_traversal, 320 = rule_rce).
	// Optional — older Lua clients won't send it; 0 means "unknown".
	// Distinct from the decision-engine rule_id field returned in
	// /nginx/decision (that one is for TrafficRuleEvalInput rules).
	WAFRuleID int `json:"waf_rule_id,omitempty"`

	// Forensic fields attached to every trigger by Lua. Logged with the
	// rest of the record into cfm.waf.log (one JSON object per line).
	// `Sample` is retained as a no-op for backward compatibility with
	// older Lua clients that may still set it; the field is unused.
	Sample      bool   `json:"sample,omitempty"`
	UA          string `json:"ua,omitempty"`
	Referer     string `json:"referer,omitempty"`
	ContentType string `json:"content_type,omitempty"`

	// Fingerprint is the client's TLS ClientHello summary as the raw cfm_tlsfp.value()
	// tuple (computed edge-side from the handshake $ssl_* — NOT a client-supplied
	// header, which the WAF path does not clear; the daemon parses it to the canonical
	// fp id via tlsfp.Parse). Attached so a WAF trigger becomes fingerprint-attributable
	// evidence downstream (the fleet reputation ledger, source #3). Empty on older Lua
	// clients / plain-HTTP.
	Fingerprint string `json:"fingerprint,omitempty"`

	// AlsoRuleIDs are the OTHER cfm_waf rule ids that matched this request,
	// behind the headline WAFRuleID (cfm_waf.also_rule_ids). A rule that only
	// ever matches behind a stronger one — a logonly scanner placed after a
	// challenge rule — is otherwise invisible in cfm.waf.log and history.
	// Record-only: nothing keys a decision on them. Sanitized on receipt, and
	// decoded leniently (alsoRuleIDList): a malformed value must never fail
	// the decode of the message that carries the enforcement decision.
	AlsoRuleIDs alsoRuleIDList `json:"also_rule_ids,omitempty"`

	// CFWorker is the request's CF-Worker header (the Cloudflare zone whose
	// Worker made it), sent by cfm.lua only when WAF rule 337 matched, i.e.
	// the edge placed the TCP peer in its trusted Cloudflare ranges. What an
	// abuse report to Cloudflare names. Record-only; kept only as a hostname
	// (sanitizeCFWorker), anything else is dropped.
	CFWorker string `json:"cf_worker,omitempty"`
}

// sanitizeCFWorker keeps a CF-Worker value only when it is a plausible
// hostname: lowercased, at most 253 bytes, [a-z0-9.-_] only. Anything else
// (header bytes, a quote, a space) is "", never a reworded value.
func sanitizeCFWorker(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if v == "" || len(v) > 253 {
		return ""
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			continue
		}
		return ""
	}
	return v
}

// alsoRuleIDList decodes also_rule_ids best-effort: integral numbers are kept,
// anything else (a string, a fraction, a non-array) is dropped without an
// error, so telemetry can never 400 the ip_push or drop a batch event.
type alsoRuleIDList []int

func (l *alsoRuleIDList) UnmarshalJSON(b []byte) error {
	var raw []json.RawMessage
	if json.Unmarshal(b, &raw) != nil {
		*l = nil
		return nil
	}
	out := make([]int, 0, len(raw))
	for _, r := range raw {
		var f float64
		if json.Unmarshal(r, &f) != nil || f != math.Trunc(f) || f < math.MinInt32 || f > math.MaxInt32 {
			continue
		}
		out = append(out, int(f))
	}
	*l = out
	return nil
}

// maxAlsoRuleIDs bounds the also_rule_ids carried per trigger (the edge sends
// at most 16). Rule ids are positive and below 100000 (the 10xxx CVE band).
const maxAlsoRuleIDs = 16

// sanitizeAlsoRuleIDs keeps the valid, distinct ids other than the headline —
// the first maxAlsoRuleIDs in input (evaluation) order, then sorted. The input
// is edge-supplied, so it is bounded before it reaches the log, the history
// store or a subscriber.
func sanitizeAlsoRuleIDs(in []int, headline int) []int {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[int]struct{}, len(in))
	out := make([]int, 0, len(in))
	for _, id := range in {
		if id <= 0 || id >= 100000 || id == headline {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
		if len(out) >= maxAlsoRuleIDs {
			break
		}
	}
	sort.Ints(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

// nginxWAFStatsMsg is the snapshot pushed by Lua's maybe_flush_waf_insp.
// Each row is an absolute count for the (hour_unix, host) tuple — Go upserts
// idempotently, so repeated pushes for the same hour are safe.
type nginxWAFStatsMsg struct {
	Rows []nginxWAFStatsRow `json:"rows"`
}

type nginxWAFStatsRow struct {
	HourUnix int64  `json:"hour_unix"`
	Host     string `json:"host"`
	Count    int    `json:"count"`
}

// nginxCacheStatsMsg is the Site Cache snapshot pushed by Lua's
// cfm_cache.lua schedule_stats_flush_if_needed. Each row is one armed vhost's absolute
// cache-verdict counts (status -> count); Go upserts idempotently
// so repeated pushes replace a vhost's counts.
type nginxCacheStatsMsg struct {
	Rows []nginxCacheStatsRow `json:"rows"`
}

type nginxCacheStatsRow struct {
	Host   string                    `json:"host"`
	Counts map[string]cacheStatCount `json:"counts"`
}

// cacheStatCount is one pushed counter. The edge encodes it with cjson, which
// writes a number of 1e14 or more in exponent form ("1e+14"): decoded into an
// int that failed the WHOLE push, so every vhost lost its stats for it. Any
// JSON number is accepted, clamped to [0, 2^53].
type cacheStatCount int

func (c *cacheStatCount) UnmarshalJSON(b []byte) error {
	var f float64
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	switch {
	case f < 0:
		f = 0
	case f > 1<<53:
		f = 1 << 53
	}
	*c = cacheStatCount(f)
	return nil
}

// ints returns the row's counts as the hook takes them.
func (r nginxCacheStatsRow) ints() map[string]int {
	out := make(map[string]int, len(r.Counts))
	for k, v := range r.Counts {
		out[k] = int(v)
	}
	return out
}

type nginxIPClearMsg struct {
	IP string `json:"ip"`
}

type nginxVhostMsg struct {
	Host   string `json:"host"`
	Action string `json:"action"` // "challenge"
	TTLSec int    `json:"ttl_sec"`
	Reason string `json:"reason,omitempty"`
}

type nginxVhostClearMsg struct {
	Host string `json:"host"`
}

type nginxOKTouchMsg struct {
	IP     string `json:"ip"`
	Host   string `json:"host"`
	Scope  string `json:"scope"`
	TTLSec int    `json:"ttl_sec"`
}

type okStateKey struct {
	IP    string
	Host  string
	Scope string
}

// Observation from the edge/WAF: "I returned status X for this request"
// POST /nginx/observe
// { "ip":"1.2.3.4", "host":"example.com", "uri":"/x?y=1", "method":"get", "status":403, "reason":"PAY_SHELL", "waf_rule_id":320, "ua":"Mozilla/5.0" }
type nginxObserveMsg struct {
	IP        string `json:"ip"`
	Host      string `json:"host,omitempty"`
	URI       string `json:"uri,omitempty"` // request_uri preferred (includes query)
	Method    string `json:"method,omitempty"`
	Status    int    `json:"status"`
	Reason    string `json:"reason,omitempty"`
	WAFRuleID int    `json:"waf_rule_id,omitempty"`
	UA        string `json:"ua,omitempty"`
}

// ─────────────────────────────────────────────────────────────────────────────
// NEW: SetBypassFunc wires a predicate that permanently allows an IP regardless
// of any ipState / vhState entry. Use for IGNORE_IPS / IGNORE_NETS.
// Must be called before ServeDecisions() starts.
func (b *NginxBridge) SetBypassFunc(fn func(string) bool) {
	if b == nil {
		return
	}
	if fn == nil {
		b.bypassFn.Store(nil)
	} else {
		b.bypassFn.Store(&fn)
	}
	// The edge ban list leaves IGNORE_IPS out: a new list (a config reload)
	// rebuilds it on the next poll.
	b.edgeBanResync()
}

// bypassed reports whether ip is on IGNORE_IPS / IGNORE_NETS.
func (b *NginxBridge) bypassed(ip string) bool {
	fn := b.bypassFn.Load()
	return fn != nil && (*fn)(ip)
}

// SetWAFTestFunc wires [webdetector] WAF_TEST_IPS (nil: none). Safe to call
// while serving (a detectors.conf reload).
func (b *NginxBridge) SetWAFTestFunc(fn func(string) bool) {
	if b == nil {
		return
	}
	if fn == nil {
		b.wafTestFn.Store(nil)
	} else {
		b.wafTestFn.Store(&fn)
	}
}

// IsWAFTestIP reports whether ip is one of [webdetector] WAF_TEST_IPS.
func (b *NginxBridge) IsWAFTestIP(ip string) bool {
	if b == nil {
		return false
	}
	fn := b.wafTestFn.Load()
	return fn != nil && (*fn)(ip)
}

// SetHostBypassFunc wires a host predicate that permanently allows any host
// that matches, regardless of any vhState / ipState entry.
// Designed for CHALLENGE_HOST_BYPASS (e.g. cpanel.*, webmail.*, whm.*).
// Must be called before ServeDecisions() starts.
func (b *NginxBridge) SetHostBypassFunc(fn func(string) bool) {
	if b == nil {
		return
	}
	b.hostBypassFunc = fn
}

// Clam Manager
// clamHealthReporter is the optional health surface of the wired clam manager
// (satisfied by *clam.Manager). Kept separate from clam.Enqueuer so the
// hot-path upload interface stays minimal.
type clamHealthReporter interface {
	Health() clam.HealthSnapshot
}

// clamSyncScanner is the optional inline-scan surface of the wired clam
// manager (satisfied by *clam.Manager). Same separation rationale.
type clamSyncScanner interface {
	ScanUploadSync(clam.Job) clam.SyncVerdict
}

// ClamHealth returns the scanner health snapshot when a clam manager is wired
// and exposes one. Non-blocking (reads cached breaker state; never dials clamd).
func (b *NginxBridge) ClamHealth() (clam.HealthSnapshot, bool) {
	if b == nil {
		return clam.HealthSnapshot{}, false
	}
	if hr, ok := b.clamWired().mgr.(clamHealthReporter); ok {
		return hr.Health(), true
	}
	return clam.HealthSnapshot{}, false
}

func (b *NginxBridge) SetClamManager(m clam.Enqueuer, pendingDir, infectedDir string) {
	if b == nil {
		return
	}
	// pending: root:cfm 0770 so the edge worker (cfm user) can write
	// upload spool files here directly from cfm_clamav.lua's write_temp
	// when the body is not already on disk as nginx's client body temp.
	// infected: root only (the edge never touches evidence). runDaemon() in
	// cmd/cfm/main.go pre-creates the default dirs; this redoes it for a
	// PendingDir/InfectedDir an admin overrode. On the opened dir, never by
	// name (safefs.SecureDir): this runs every 15 s, and by name a
	// symlink at the path had root chmod 0770 / chown root:cfm its target.
	// A dir that is a symlink disables what uses it: root copies uploads
	// into pending and evidence into infected, and must not do it through
	// a link the edge's user may have planted.
	b.clamSetMu.Lock()
	defer b.clamSetMu.Unlock()
	var msgs []string
	if pendingDir != "" {
		gid := -1
		if g := sslcollector.CfmGroupID(); g > 0 {
			gid = g
		}
		if err := safefs.SecureDir(pendingDir, 0o770, gid); err != nil {
			msgs = append(msgs, "clam pending dir refused, upload scanning disabled: "+err.Error())
			m, pendingDir = nil, ""
		}
	}
	if infectedDir != "" {
		if err := safefs.SecureDir(infectedDir, 0o700, clamInfectedGID); err != nil {
			msgs = append(msgs, "clam infected dir refused, no evidence kept: "+err.Error())
			infectedDir = ""
		}
	}
	if w := strings.Join(msgs, "; "); w != b.clamDirWarn {
		b.clamDirWarn = w // every 15 s: log a change, not each call
		if w != "" {
			logging.Logf("[nginx-bridge] WARNING %s", w)
		}
	}
	b.clam.Store(&clamWiring{mgr: m, pending: pendingDir, infected: infectedDir})
}

// clamInfectedGID is the infected dir's group (root:root). A var for tests,
// which do not run as root (-1: leave the group alone).
var clamInfectedGID = 0

// clamWiring is the scanner as the upload handlers see it.
type clamWiring struct {
	mgr      clam.Enqueuer
	pending  string
	infected string
}

func (b *NginxBridge) clamWired() clamWiring {
	if p := b.clam.Load(); p != nil {
		return *p
	}
	return clamWiring{}
}

type nginxUploadMsg struct {
	IP            string `json:"ip"`
	Host          string `json:"host,omitempty"`
	URI           string `json:"uri,omitempty"`
	Method        string `json:"method,omitempty"`
	Filename      string `json:"filename,omitempty"`
	BodyFile      string `json:"body_file"`
	Reason        string `json:"reason,omitempty"`
	WAF           string `json:"waf,omitempty"`         // clam.WAFOutcome.Action; absent from an older edge
	WAFRuleID     string `json:"waf_rule_id,omitempty"` // the rule behind it
	AlreadyCopied bool   `json:"already_copied,omitempty"`
}

func (b *NginxBridge) handleUpload(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4*1024)

	var msg nginxUploadMsg
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	ip := strings.TrimSpace(msg.IP)
	host := normalizeHost(msg.Host)
	uri := strings.TrimSpace(msg.URI)
	bodyFile := strings.TrimSpace(msg.BodyFile)
	reason := strings.TrimSpace(msg.Reason)
	filename := strings.TrimSpace(msg.Filename)

	waf := clam.NewWAFOutcome(msg.WAF, msg.WAFRuleID, reason)

	logging.LogfCLAM("[upload] ip=%s host=%s uri=%s filename=%q reason=%s waf=%s",
		ip, host, uri, filename, reason, waf.Token())

	cw := b.clamWired()
	if bodyFile == "" || cw.mgr == nil || !cw.mgr.Enabled() {
		w.WriteHeader(http.StatusOK)
		return
	}

	srcPath, ok := validateUploadSourcePath(bodyFile, msg.AlreadyCopied, cw.pending)
	if !ok {
		w.WriteHeader(http.StatusOK)
		return
	}

	fi, err := os.Stat(srcPath)
	if err != nil || fi.IsDir() || fi.Size() == 0 {
		w.WriteHeader(http.StatusOK)
		return
	}

	var scanPath string
	var tempOwned bool

	if msg.AlreadyCopied {
		scanPath = srcPath
		tempOwned = true
	} else {

		safeIP := sanitizeForFilename(ip)
		// A new file (O_EXCL), read without following a symlink: pending
		// is writable by the edge's user (safefs.CopyToNew).
		dst, err := safefs.CopyToNew(srcPath, cw.pending,
			fmt.Sprintf("upload_%d_%s_", time.Now().UnixNano(), safeIP))
		if err != nil {
			logging.LogfCLAM("[upload] copy_failed src=%q err=%v", srcPath, err)
			w.WriteHeader(http.StatusOK)
			return
		}
		scanPath = dst
		tempOwned = true
	}

	label := "UPLOAD"
	if reason != "" {
		label += ":" + reason
	}
	if filename != "" {
		label += ":" + filename
	}

	enqueued := cw.mgr.Enqueue(clam.Job{
		Path:        scanPath,
		IP:          ip,
		Host:        host,
		URI:         uri,
		FileName:    filename,
		Reason:      label,
		WAF:         waf,
		TempCopy:    true,
		InfectedDir: cw.infected,
	})

	if !enqueued && tempOwned && scanPath != "" {
		_ = os.Remove(scanPath)
		logging.LogfCLAM("[upload] enqueue dropped path=%s ip=%s host=%s", scanPath, ip, host)
	}

	w.WriteHeader(http.StatusOK)
}

func sanitizeForFilename(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') ||
			(r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') ||
			r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "unknown"
	}
	return out
}

// clamSyncResponse is the inline-scan verdict returned to cfm_clamav.lua.
// The edge obeys ONLY `block` — every policy decision (breaker, scope,
// sig-ignore, dry-run) already happened in clam.ScanUploadSync. Failure of
// any kind is expressed as block=false: the endpoint can never fail closed.
type clamSyncResponse struct {
	Block      bool   `json:"block"`
	Verdict    string `json:"verdict"`
	Signature  string `json:"signature,omitempty"`
	WouldBlock bool   `json:"would_block,omitempty"`
}

// handleUploadScanSync is the blocking counterpart of handleUpload for
// CLAM_SCAN_MODE=inline. Ownership: a Lua-written temp (already_copied) is
// consumed HERE (removed after the scan — quarantine copies, never moves);
// an nginx spool file belongs to nginx and is left alone. The response body
// carries an explicit Content-Length for the minimal Lua parser (same
// no-chunking guarantee as handleClamExcludes).
func (b *NginxBridge) handleUploadScanSync(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4*1024)

	allow := func(verdict string) clamSyncResponse { return clamSyncResponse{Verdict: verdict} }
	writeVerdict := func(resp clamSyncResponse) {
		buf, err := json.Marshal(resp)
		if err != nil {
			http.Error(w, "encode", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
		_, _ = w.Write(buf)
	}

	var msg nginxUploadMsg
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		writeVerdict(allow("bad_request"))
		return
	}
	ip := strings.TrimSpace(msg.IP)
	host := normalizeHost(msg.Host)
	uri := strings.TrimSpace(msg.URI)
	filename := strings.TrimSpace(msg.Filename)

	cw := b.clamWired()
	scanner, _ := cw.mgr.(clamSyncScanner)
	if cw.mgr == nil || !cw.mgr.Enabled() || scanner == nil {
		writeVerdict(allow("scanner_unavailable"))
		return
	}
	srcPath, ok := validateUploadSourcePath(msg.BodyFile, msg.AlreadyCopied, cw.pending)
	if !ok {
		writeVerdict(allow("bad_path"))
		return
	}
	if msg.AlreadyCopied {
		defer os.Remove(srcPath)
	}

	v := scanner.ScanUploadSync(clam.Job{
		Path:        srcPath,
		IP:          ip,
		Host:        host,
		URI:         uri,
		FileName:    filename,
		Reason:      "UPLOAD:inline",
		WAF:         clam.NewWAFOutcome(msg.WAF, msg.WAFRuleID, msg.Reason),
		InfectedDir: cw.infected,
	})
	logging.LogfCLAM("[upload_sync] ip=%s host=%s uri=%s verdict=%s block=%v sig=%q",
		ip, host, uri, v.Verdict, v.Block, v.Signature)
	writeVerdict(clamSyncResponse{
		Block:      v.Block,
		Verdict:    v.Verdict,
		Signature:  v.Signature,
		WouldBlock: v.WouldBlock,
	})
}

func validateUploadSourcePath(bodyFile string, alreadyCopied bool, clamPending string) (string, bool) {
	bodyFile = strings.TrimSpace(bodyFile)
	if bodyFile == "" || !filepath.IsAbs(bodyFile) {
		return "", false
	}
	srcPath, err := filepath.Abs(filepath.Clean(bodyFile))
	if err != nil {
		return "", false
	}
	// No control characters: the path (or a copy named after it) goes to
	// clamd in a newline-terminated SCAN command, and into log lines.
	if strings.IndexFunc(srcPath, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "", false
	}
	if alreadyCopied {
		// The edge's own spool (cfm_clamav.lua write_temp): a regular file
		// directly in pending, by the very path given. Root removes it after
		// the scan, and pending is writable by the edge's user: resolving
		// symlinks (or accepting a subdir it could later swap for one) let
		// a path like pending/x -> /etc/shadow be deleted as root.
		if clamPending == "" || filepath.Dir(srcPath) != filepath.Clean(clamPending) {
			return "", false
		}
		// One link: a hard link to a root file (fs.protected_hardlinks off)
		// is not the edge's spool.
		fi, err := os.Lstat(srcPath)
		if err != nil || !fi.Mode().IsRegular() {
			return "", false
		}
		if sys, ok := fi.Sys().(*syscall.Stat_t); ok && sys.Nlink != 1 {
			return "", false
		}
		return srcPath, true
	}
	for _, base := range nginxUploadAllowedDirs {
		if p, ok := validatePathWithinDir(srcPath, base); ok {
			return p, true
		}
	}
	return "", false
}

func validatePathWithinDir(path, base string) (string, bool) {
	base = strings.TrimSpace(base)
	if base == "" {
		return "", false
	}
	safeBase, err := filepath.Abs(filepath.Clean(base))
	if err != nil {
		return "", false
	}
	// Resolve symlinks on the base so the prefix check is against the real dir.
	if real, rerr := filepath.EvalSymlinks(safeBase); rerr == nil {
		safeBase = real
	}

	path = strings.TrimSpace(path)
	if path == "" {
		return "", false
	}
	pathAbs, err := filepath.Abs(filepath.Clean(path))
	if err != nil {
		return "", false
	}
	// Resolve symlinks on the target path. A symlink inside the allowed dir
	// that points outside it will produce a realPath outside the prefix and
	// be rejected. If the path doesn't exist (or can't be resolved) reject it.
	realPath, err := filepath.EvalSymlinks(pathAbs)
	if err != nil {
		return "", false
	}
	if realPath == safeBase {
		return "", false
	}
	prefix := safeBase + string(os.PathSeparator)
	if !strings.HasPrefix(realPath, prefix) {
		return "", false
	}
	return realPath, true
}

// ── Constructor ───────────────────────────────────────────────────────────────

// NewNginxBridge creates a bridge. If cfg.Enabled is false all methods are no-ops.
func NewNginxBridge(sockPath, token string, defaultTTL, okIPTTL time.Duration) *NginxBridge {
	if defaultTTL <= 0 {
		defaultTTL = 10 * time.Minute
	}

	// okIPTTL: default 1 minute if not specified (caller may pass 0 for cookie-only)
	if okIPTTL < 0 {
		okIPTTL = 0
	}

	b := &NginxBridge{
		cfg: bridgeCfg{
			Enabled:    sockPath != "",
			SockPath:   sockPath,
			Token:      token,
			DefaultTTL: defaultTTL,
			OkIPTTL:    okIPTTL,
		},
		ipState: make(map[string]bridgeIPEntry),
		vhState: make(map[string]bridgeVhostEntry),
		vhAuto:  make(map[string]map[string]time.Time),
		okState: make(map[okStateKey]time.Time),
		stats: bridgeStatsState{
			timeoutByMinute: make(map[int64]int64),
		},
		decisionSem: make(chan struct{}, decisionConcurrencyCap()),
		goodBot:     newBridgeGoodBotState(),

		clrRevokeEpoch: newClearanceRevokeEpoch(),
	}

	if b.cfg.Enabled {
		// Unix-socket HTTP client — no DNS, no TCP, very fast
		b.client = &http.Client{
			Timeout: 200 * time.Millisecond,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
				},
				DisableKeepAlives: false,
				MaxIdleConns:      4,
			},
		}
	}

	return b
}

// ── Public API (called from challenge_rules.go / engine.go) ──────────────────

// ChallengeIP tells the edge to intercept and challenge this IP.
// Safe to call even if the edge is not running (fails silently, logs warn).
func (b *NginxBridge) ChallengeIP(ip string, ttl time.Duration) {
	b.ChallengeIPWithReason(ip, ttl, "")
}

// ChallengeIPWithReason is ChallengeIP recording WHY (the detector rule, e.g.
// CHALLENGE_ERR_RATIO) on the in-process entry. The reason stays daemon-side
// (the edge message is unchanged): it is what a later solve's provenance
// (src=ip:<reason>, challengeSources) and the solved hook's reason= read back.
// An empty reason on a still-active challenge entry KEEPS the reason it has
// (a reason-less refresh, e.g. the section sink re-challenging an IP the
// webdetector just challenged with its own reason, must not erase it).
func (b *NginxBridge) ChallengeIPWithReason(ip string, ttl time.Duration, reason string) {
	if !b.cfg.Enabled {
		return
	}
	// ── NEW: honour static bypass (IGNORE_IPS / IGNORE_NETS) ──────────────────
	if b.bypassed(ip) {
		return
	}
	// ──────────────────────────────────────────────────────────────────────────

	if ttl <= 0 {
		ttl = b.cfg.DefaultTTL
	}

	now := time.Now()
	reason = strings.TrimSpace(reason)
	b.mu.Lock()
	wafRuleID := 0
	if cur, ok := b.ipState[ip]; ok && reason == "" && cur.Action == "challenge" && cur.Expires.After(now) {
		reason, wafRuleID = cur.Reason, cur.WAFRuleID
	}
	e := bridgeIPEntry{Action: "challenge", Expires: now.Add(ttl), Reason: reason, WAFRuleID: wafRuleID}
	if reason == challengeV2PathsReason {
		e.HoldUntil = e.Expires
	}
	b.ipState[ip] = b.withMalpathHoldLocked(ip, e, now)
	// A malpath challenge also revokes the IP's clearance (clearance_revoke.go):
	// a client holding a cfm_clearance cookie would otherwise never see it.
	if clearanceRevokeArms(reason) {
		b.revokeClearanceLocked(ip, now.Add(ttl), now)
	}
	b.mu.Unlock()

	// A malpath challenge runs at the v2 tier (challengeV2PathsArms), for as
	// long as the decision lives.
	if challengeV2PathsArms(reason) {
		markChallengeV2Path(ip, ttl)
	}

	b.post("/nginx/ip", nginxIPMsg{IP: ip, Action: "challenge", TTLSec: int(ttl.Seconds())})
}

// pushedIPEntryLocked builds the ipState entry for an /nginx/ip push. A push
// with no reason and no WAF rule id onto a live entry of the same action keeps
// that entry's reason and rule id: ChallengeIPWithReason posts its own
// decision to this same handler (b.post dials the bridge's own socket) with
// no reason, and that echo erased the detector's reason (src=ip instead of
// src=ip:CHALLENGE_PATHS, an empty reason for the solved hook). The same
// rule ChallengeIPWithReason applies to a reason-less refresh. Caller holds
// b.mu.
func (b *NginxBridge) pushedIPEntryLocked(ip, action string, expires time.Time, reason string, wafRuleID int) bridgeIPEntry {
	if reason == "" && wafRuleID == 0 {
		if cur, ok := b.ipState[ip]; ok && cur.Action == action && cur.Expires.After(time.Now()) {
			reason, wafRuleID = cur.Reason, cur.WAFRuleID
		}
	}
	return b.withMalpathHoldLocked(ip, bridgeIPEntry{Action: action, Expires: expires, Reason: reason, WAFRuleID: wafRuleID}, time.Now())
}

// withMalpathHoldLocked keeps a held challenge from being SHORTENED by a
// later challenge over it. Two holds ride on HoldUntil: the malpath one
// (CHALLENGE_PATHS, including the hour-long hold of challenge_v2_paths_ban.go)
// and the unsolved-challenge hold (challenge_unsolved_hold.go). For malpath: a WAF push or a detector's 10m
// re-challenge rewrote the entry to its own TTL, the hold's mark and
// revocation outlived the decision, and once it ran out the decision
// answered allow for the rest of the hour. The floor rides on HoldUntil,
// not on the reason, which a later write may replace (a first cut floored
// on the reason, and two WAF pushes in a row undid it). A challenge write
// inherits the live entry's HoldUntil and expires no earlier; a block (or
// any other action) replaces the entry as before. Caller holds b.mu.
func (b *NginxBridge) withMalpathHoldLocked(ip string, e bridgeIPEntry, now time.Time) bridgeIPEntry {
	if e.Action != "challenge" {
		e.HoldUntil = time.Time{}
		return e
	}
	if cur, ok := b.ipState[ip]; ok && cur.Action == "challenge" && cur.HoldUntil.After(now) && cur.HoldUntil.After(e.HoldUntil) {
		e.HoldUntil = cur.HoldUntil
	}
	if e.HoldUntil.After(e.Expires) {
		e.Expires = e.HoldUntil
	}
	return e
}

// HoldChallengeIP holds the malpath challenge on ip for at least ttl (the
// v2-reject hold, challenge_v2_paths_ban.go): the per-IP challenge, its v2
// mark and its clearance revocation, never shortened. A live block is left
// alone (a reject must not weaken it). No self-post: the decision lives in
// ipState, which this writes. It answers whether it held. A live
// challenge's reason is kept (what challenged the client).
func (b *NginxBridge) HoldChallengeIP(ip string, ttl time.Duration) bool {
	return b.holdMalpath(ip, ttl, false)
}

// SetMalpathDecision is HoldChallengeIP for a malpath hit the section sink
// receives inside another rule's challenge cooldown (2026-12-11): the same
// hold, mark and revocation, and the entry's reason becomes CHALLENGE_PATHS
// (the solve's src=ip:CHALLENGE_PATHS, the unsolved hold's reason test), as
// the normal malpath path writes it. Like a reject hold, it is restored
// after a config reload (malpathHolds).
func (b *NginxBridge) SetMalpathDecision(ip string, ttl time.Duration) bool {
	return b.holdMalpath(ip, ttl, true)
}

func (b *NginxBridge) holdMalpath(ip string, ttl time.Duration, setReason bool) bool {
	ip = strings.TrimSpace(ip)
	if b == nil || !b.cfg.Enabled || ip == "" || ttl <= 0 {
		return false
	}
	if b.bypassed(ip) {
		return false
	}
	now := time.Now()
	b.mu.Lock()
	cur, live := b.ipState[ip]
	live = live && cur.Expires.After(now)
	if live && cur.Action == "block" {
		b.mu.Unlock()
		return false
	}
	// The entry keeps what challenged the client (src=, the solved hook's
	// reason / rule id) when it is a live challenge; the hold only floors it.
	e := bridgeIPEntry{Action: "challenge", Expires: now.Add(ttl), Reason: challengeV2PathsReason, HoldUntil: now.Add(ttl)}
	if live && cur.Action == "challenge" {
		if !setReason && (cur.Reason != "" || cur.WAFRuleID != 0) {
			e.Reason, e.WAFRuleID = cur.Reason, cur.WAFRuleID
		}
		if cur.Expires.After(e.Expires) {
			e.Expires = cur.Expires
		}
	}
	e = b.withMalpathHoldLocked(ip, e, now)
	b.ipState[ip] = e
	// The malpath side effects run for THIS hold's ttl, not the merged
	// HoldUntil: that floor may come from an unsolved-challenge hold
	// (challenge_unsolved_hold.go, up to a day), which must not stretch the
	// revocation, the v2 mark or the stored malpath hold. Each of the three
	// keeps a longer live value, so an earlier, longer malpath hold is not
	// shortened either.
	until := now.Add(ttl)
	if clearanceRevokeArms(challengeV2PathsReason) {
		b.revokeClearanceLocked(ip, until, now)
	}
	b.mu.Unlock()
	// Kept outside the bridge too, so a config reload (a new Engine, a new
	// bridge, an empty ipState) restores it (RestoreMalpathHolds).
	malpathHolds.putFor(ip, struct{}{}, now, ttl)
	if challengeV2PathsArms(challengeV2PathsReason) {
		markChallengeV2Path(ip, ttl)
	}
	return true
}

// endMalpathHold ends ip's malpath episode outside the bridge entry: the
// v2-reject count, the stored hold (or a reload would restore it) and the
// malpath mark. A web solve (ClearIPScoped) and a manual /nginx/ip/clear
// share it.
func endMalpathHold(ip string) {
	forgetChallengeV2PathsRejects(ip)
	malpathHolds.delete(ip)
	challengeV2PathMarks.delete(ip)
}

// malpathHolds remembers the live v2-reject holds (and the malpath
// decisions the sink sets inside another rule's cooldown, SetMalpathDecision)
// by IP, outside any one bridge: a config reload builds a new Engine and bridge with an empty
// ipState, and the hold ("cannot be waited out") must survive it. The
// store's TTL is only the floor of a hold written through putFor.
var malpathHolds = pairTTLStore[struct{}]{
	m:       map[string]time.Time{},
	ttl:     time.Minute,
	maxKeys: v2PathsRejectMax,
	fullMsg: "[challenge_v2] malpath hold store full (%d) — new holds do not survive a config reload",
}

// RestoreMalpathHolds re-imposes the live v2-reject holds on this bridge
// (the detectors' webdetector wiring, after a reload, once the IGNORE bypass
// is set). A hold this bridge refuses (an IP now in IGNORE_IPS) is forgotten.
// It answers how many it restored.
func (b *NginxBridge) RestoreMalpathHolds() int {
	if b == nil {
		return 0
	}
	now := time.Now()
	n := 0
	for ip, until := range malpathHolds.live(now) {
		if b.HoldChallengeIP(ip, until.Sub(now)) {
			n++
		} else if b.cfg.Enabled {
			endMalpathHold(ip)
		}
	}
	return n
}

// BlockIP tells the edge to hard-block this IP (return 403, no challenge).
func (b *NginxBridge) BlockIP(ip string, ttl time.Duration) {
	if !b.cfg.Enabled {
		return
	}

	if b.bypassed(ip) {
		return
	}

	if ttl <= 0 {
		ttl = b.cfg.DefaultTTL
	}

	b.mu.Lock()
	b.ipState[ip] = bridgeIPEntry{Action: "block", Expires: time.Now().Add(ttl)}
	b.mu.Unlock()

	b.post("/nginx/ip", nginxIPMsg{IP: ip, Action: "block", TTLSec: int(ttl.Seconds())})
}

// ClearIP removes any active challenge/block for this IP (e.g. after PoW solved).
// GetReason returns the stored reason for the active challenge/block on an IP.
// Returns "" if the IP has no active entry or no reason was recorded.
// Call this BEFORE ClearIP (e.g. inside a solved hook) to capture the WAF/detector reason.
// SetTriggerHook registers a callback that fires whenever an external push
// (POST /nginx/ip) sets a new IP decision. Use this to log WAF trigger events
// to cfm.challenges.log with enrichment from the webdetector engine.
func (b *NginxBridge) SetTriggerHook(fn func(ip, action, reason string, ttl time.Duration, host, uri, method string, wafRuleID int, ua, referer, contentType, fingerprint string, alsoRuleIDs []int, cfWorker string)) {
	if b == nil {
		return
	}
	b.hooksMu.Lock()
	b.OnTrigger = fn
	b.hooksMu.Unlock()
}

// SetObserveHook registers a callback for observation events (WAF 403, etc).
func (b *NginxBridge) SetObserveHook(fn func(ip, host, uri, method string, status int, reason string, wafRuleID int, ua string)) {
	if b == nil {
		return
	}
	b.hooksMu.Lock()
	b.OnObserve = fn
	b.hooksMu.Unlock()
}

// SetWAFStatsHook registers a callback that fires once per row of the
// snapshot pushed by Lua. Rows carry absolute counts per (hour, host); the
// consumer should UPSERT into a sparse table.
func (b *NginxBridge) SetWAFStatsHook(fn func(hourUnix int64, host string, count int)) {
	if b == nil {
		return
	}
	b.hooksMu.Lock()
	b.OnWAFStats = fn
	b.hooksMu.Unlock()
}

// SetCacheStatsHook registers a callback that fires once per row of the Site
// Cache stats snapshot pushed by Lua. Rows carry a per-vhost map of cache
// status to absolute count; the consumer should UPSERT (replace) the vhost's
// counts.
func (b *NginxBridge) SetCacheStatsHook(fn func(host string, counts map[string]int)) {
	if b == nil {
		return
	}
	b.hooksMu.Lock()
	b.OnCacheStats = fn
	b.hooksMu.Unlock()
}

// hookQueueSize is the buffer depth for the async hook dispatcher. Sized so
// that a short scanner burst (a few thousand WAF triggers/sec for a second
// or two) can be absorbed without dropping; sustained overload will drop
// the overflow and count it in hookDropped.
const hookQueueSize = 4096

// startHookDispatcher spawns the single drainer goroutine that runs
// OnTrigger / OnObserve callbacks off the HTTP handler path. Returns a
// channel that closes when the drainer has exited after hookCh is closed.
func (b *NginxBridge) startHookDispatcher() <-chan struct{} {
	if b.hookCh == nil {
		b.hookCh = make(chan func(), hookQueueSize)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for fn := range b.hookCh {
			// A panicking hook must not kill the drainer; the bridge would
			// then silently stop dispatching every subsequent event.
			func() {
				defer func() {
					if r := recover(); r != nil {
						logging.Logf("[nginx_bridge] hook panic: %v", r)
					}
				}()
				fn()
			}()
		}
	}()
	return done
}

// dispatchHook schedules fn to run on the drainer goroutine. If the hook
// queue is full (rare — scanner flood) the event is dropped and a warn is
// logged at a throttled cadence. If the dispatcher is not running (tests,
// pre-Serve, post-shutdown) fn is executed inline so callers never silently
// lose events in the default case.
func (b *NginxBridge) dispatchHook(fn func()) {
	if b == nil || fn == nil {
		return
	}
	b.hookMu.RLock()
	if b.hookStopped.Load() || b.hookCh == nil {
		b.hookMu.RUnlock()
		fn()
		return
	}
	select {
	case b.hookCh <- fn:
		b.hookMu.RUnlock()
	default:
		b.hookMu.RUnlock()
		n := b.hookDropped.Add(1)
		// Log the first drop and then every 1000th — a noisy attacker
		// shouldn't be able to flood our own error log.
		if n == 1 || n%1000 == 0 {
			logging.Logf("[nginx_bridge] hook queue full; dropped %d events (buffer=%d)", n, cap(b.hookCh))
		}
	}
}

func (b *NginxBridge) triggerHook() func(ip, action, reason string, ttl time.Duration, host, uri, method string, wafRuleID int, ua, referer, contentType, fingerprint string, alsoRuleIDs []int, cfWorker string) {
	b.hooksMu.RLock()
	defer b.hooksMu.RUnlock()
	return b.OnTrigger
}

func (b *NginxBridge) observeHook() func(ip, host, uri, method string, status int, reason string, wafRuleID int, ua string) {
	b.hooksMu.RLock()
	defer b.hooksMu.RUnlock()
	return b.OnObserve
}

func (b *NginxBridge) wafStatsHook() func(hourUnix int64, host string, count int) {
	b.hooksMu.RLock()
	defer b.hooksMu.RUnlock()
	return b.OnWAFStats
}

func (b *NginxBridge) cacheStatsHook() func(host string, counts map[string]int) {
	b.hooksMu.RLock()
	defer b.hooksMu.RUnlock()
	return b.OnCacheStats
}

// HookDroppedCount returns the cumulative number of hook events dropped
// because the dispatcher queue was full. Exposed for status/telemetry.
func (b *NginxBridge) HookDroppedCount() int64 {
	if b == nil {
		return 0
	}
	return b.hookDropped.Load()
}

func (b *NginxBridge) GetReason(ip string) string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.ipState[ip].Reason
}

// GetWAFRuleID returns the numeric cfm_waf rule id that originally
// produced the active challenge/block for this IP (0 if unknown).
// Paired with GetReason so the solved hook can record the same rule
// id in cfm.challenges.log that fired into cfm.waf.log.
func (b *NginxBridge) GetWAFRuleID(ip string) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.ipState[ip].WAFRuleID
}

// Also adds the IP to the solved-ok set so it bypasses vhost-wide challenge
// for the next 60 minutes — matching the solved cookie TTL.
func (b *NginxBridge) ClearIP(ip string) {
	b.ClearIPScoped(ip, "", "web")
}

// ClearIPScoped removes ipState and records a solved-ok state only for the
// provided host/scope.
func (b *NginxBridge) ClearIPScoped(ip, host, scope string) {
	if !b.cfg.Enabled {
		return
	}
	ip = strings.TrimSpace(ip)
	host = normalizeHost(host)
	scope = strings.TrimSpace(scope)

	if scope == "web" {
		// A web solve (or a clear) starts the v2 reject count over: a person
		// who failed once and then passed is not one visit from a ban; and
		// ends the malpath hold and mark (a later, unrelated challenge must
		// not run at v2 and count toward the malpath ban for an hour).
		endMalpathHold(ip)
	}
	// Any scope: the entry is deleted below, so the stored unsolved hold must
	// go too, or a config reload would re-impose a challenge the live state
	// no longer has (challenge_unsolved_hold.go).
	endUnsolvedHold(ip)
	// The okstate probe remembers the solve whatever EDGE_OK_IP_TTL is
	// (okstate_probe.go): its mode=would lines are the cost of a 0.
	noteOKProbeSolved(ip, host, scope, time.Now())
	b.mu.Lock()
	delete(b.ipState, ip)
	b.unrevokeClearanceLocked(ip)
	if b.cfg.OkIPTTL > 0 {
		if ip != "" && host != "" && scope != "" {
			b.okState[okStateKey{IP: ip, Host: host, Scope: scope}] = time.Now().Add(b.cfg.OkIPTTL)
		}
	} else {
		for k := range b.okState {
			if k.IP == ip {
				delete(b.okState, k)
			}
		}
	}
	b.mu.Unlock()

	// No self-post of /nginx/ip/clear: it dialled this same bridge to delete
	// the entry deleted above, and a hold written by a concurrent reject in
	// between (two tabs, a NAT neighbour) was wiped by it.
}

// vhostVariantsForBridge returns the exact host variants we want to mirror
// into the edge bridge.
//
// Rules:
//   - bare apex host:       example.com     -> [example.com, www.example.com]
//   - already-www host:     www.example.com -> [www.example.com]
//   - wildcard host:        *.example.com   -> [*.example.com]
//   - empty/invalid host:   -> nil
//
// We intentionally do NOT expand to *.example.com because that would also
// catch api.example.com, cdn.example.com, etc.
func vhostVariantsForBridge(host string) []string {
	host = normalizeHost(host)
	if host == "" {
		return nil
	}

	if strings.HasPrefix(host, "*.") {
		return []string{host}
	}

	// prefix-label wildcard: "cpanel.*" — store as-is, no www expansion
	if strings.HasSuffix(host, ".*") {
		return []string{host}
	}

	if strings.HasPrefix(host, "www.") {
		return []string{host}
	}

	return []string{
		host,
		"www." + host,
	}
}

// ChallengeVhost puts an entire vhost into challenge mode.
// Every request to that vhost will be challenged regardless of IP.
// Called when CHALLENGE_VHOST fires or CHALLENGE_SUSPICIOUS_VHOST_SCORE turns on.
func (b *NginxBridge) ChallengeVhost(host string, ttl time.Duration) {
	b.ChallengeVhostWithReason(host, ttl, "")
}

// ChallengeVhostWithReason puts an entire vhost into challenge mode and
// records/logs the source reason when available.
func (b *NginxBridge) ChallengeVhostWithReason(host string, ttl time.Duration, reason string) {
	if !b.cfg.Enabled {
		return
	}
	if ttl <= 0 {
		ttl = b.cfg.DefaultTTL
	}

	hosts := vhostVariantsForBridge(host)
	if len(hosts) == 0 {
		return
	}

	now := time.Now()
	exp := now.Add(ttl)
	reason = strings.TrimSpace(reason)

	for _, host := range hosts {
		needPush := false
		logEnter := false
		entryReason := reason

		b.mu.Lock()
		cur, ok := b.vhState[host]
		// Only push/log on state transition, or when we're close to expiry.
		if !ok || cur.Action != "challenge" || cur.Expires.Before(now) {
			b.vhState[host] = bridgeVhostEntry{Action: "challenge", Expires: exp, Reason: entryReason}
			needPush = true
			logEnter = true
		} else {
			// Keep it sticky without spamming: extend locally, push only near expiry.
			if exp.After(cur.Expires) {
				if entryReason == "" {
					entryReason = cur.Reason
				}
				b.vhState[host] = bridgeVhostEntry{Action: "challenge", Expires: exp, Reason: entryReason}
			}
			if cur.Expires.Sub(now) < refreshSkew {
				needPush = true
			}
		}
		b.mu.Unlock()

		if needPush {
			b.post("/nginx/vhost", nginxVhostMsg{
				Host:   host,
				Action: "challenge",
				TTLSec: int(ttl.Seconds()),
				Reason: entryReason,
			})
		}
		if logEnter {
			if entryReason != "" {
				// %q: reason can be scoped-customer free text (see the
				// manual_on audit line) — never let it forge log entries.
				logging.Logf("[nginx_bridge] vhost_challenge host=%s ttl=%s reason=%q", host, ttl, entryReason)
			} else {
				logging.Logf("[nginx_bridge] vhost_challenge host=%s ttl=%s", host, ttl)
			}
		}
	}
}

// ClearVhost removes vhost-wide challenge mode. reason names WHY the clear
// happened (auto_off / excluded / ignored / host_bypass / manual_off / …) and
// is stamped on the vhost_clear log line — without it a bare "vhost_clear"
// gave no way to tell an auto cool-down from an exclude/bypass/operator clear.
// Pass "" only when there is genuinely no reason to record.
func (b *NginxBridge) ClearVhost(host, reason string) {
	if !b.cfg.Enabled {
		return
	}

	hosts := vhostVariantsForBridge(host)
	if len(hosts) == 0 {
		return
	}

	reason = strings.TrimSpace(reason)
	for _, host := range hosts {
		wasSet := false

		b.mu.Lock()
		if _, ok := b.vhState[host]; ok {
			wasSet = true
			delete(b.vhState, host)
		}
		delete(b.vhAuto, host)
		b.mu.Unlock()

		if wasSet {
			b.post("/nginx/vhost/clear", nginxVhostClearMsg{Host: host})
			if reason != "" {
				logging.Logf("[nginx_bridge] vhost_clear host=%s reason=%s", host, reason)
			} else {
				logging.Logf("[nginx_bridge] vhost_clear host=%s", host)
			}
		}
	}
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	if h == "" {
		return ""
	}
	if hh, _, err := net.SplitHostPort(h); err == nil && hh != "" {
		h = hh
	}
	return h
}

// Status returns a snapshot for debugging / cfm status output.
func (b *NginxBridge) Status() NginxBridgeStatus {
	if !b.cfg.Enabled {
		return NginxBridgeStatus{Enabled: false}
	}

	b.mu.RLock()
	ips := make([]string, 0, len(b.ipState))
	vhs := make([]string, 0, len(b.vhState))
	now := time.Now()
	for ip, e := range b.ipState {
		if e.Expires.After(now) {
			ips = append(ips, ip)
		}
	}
	for h, e := range b.vhState {
		if e.Expires.After(now) {
			vhs = append(vhs, h)
		}
	}
	b.mu.RUnlock()

	st := b.snapshotBridgeStats(len(ips), len(vhs))

	return NginxBridgeStatus{
		Enabled:      true,
		SockPath:     b.cfg.SockPath,
		ActiveIPs:    ips,
		ActiveVhosts: vhs,
		Stats:        st,
		EdgeBan:      b.EdgeBanStatus(),
	}
}

func (b *NginxBridge) snapshotBridgeStats(activeIPs, activeVhosts int) BridgeStats {
	b.stats.mu.Lock()
	defer b.stats.mu.Unlock()
	nowMin := time.Now().UTC().Unix() / 60
	lastMin := nowMin - 1

	return BridgeStats{
		Pushes:       b.stats.pushes,
		Errors:       b.stats.errors,
		LastError:    b.stats.lastError,
		LastPushAt:   b.stats.lastPushAt,
		ActiveIPs:    activeIPs,
		ActiveVhosts: activeVhosts,

		ChallengeExcludeLifts:        b.chalExcludeLifts.Load(),
		ChallengePageExemptRedirects: b.challengePageExemptRedirects.Load(),
		Timing: BridgeTimingStats{
			TotalP50Ms:     percentileDurationMsLocked(b.stats.totalDurations, 0.50),
			TotalP95Ms:     percentileDurationMsLocked(b.stats.totalDurations, 0.95),
			TotalP99Ms:     percentileDurationMsLocked(b.stats.totalDurations, 0.99),
			QueueWaitP95Ms: percentileDurationMsLocked(b.stats.queueWaitDurations, 0.95),
			StageAAvgMs:    avgDurationMsLocked(b.stats.stageADurations),
			StageBAvgMs:    avgDurationMsLocked(b.stats.stageBDurations),
			StageCAvgMs:    avgDurationMsLocked(b.stats.stageCDurations),
			TimeoutPerMin:  b.stats.timeoutByMinute[lastMin],
			TimeoutCurrMin: b.stats.timeoutByMinute[nowMin],
			SamplesTotal:   int64(len(b.stats.totalDurations)),
			QueueSamples:   int64(len(b.stats.queueWaitDurations)),
			SheddedCount:   b.stats.shedCount,
		},
	}
}

const bridgeTimingWindowSamples = 4096

func appendDurationSample(dst []time.Duration, d time.Duration) []time.Duration {
	dst = append(dst, d)
	if len(dst) > bridgeTimingWindowSamples {
		copy(dst, dst[len(dst)-bridgeTimingWindowSamples:])
		dst = dst[:bridgeTimingWindowSamples]
	}
	return dst
}

func avgDurationMsLocked(samples []time.Duration) int64 {
	if len(samples) == 0 {
		return 0
	}
	var sum int64
	for _, s := range samples {
		sum += s.Milliseconds()
	}
	return sum / int64(len(samples))
}

func percentileDurationMsLocked(samples []time.Duration, p float64) int64 {
	if len(samples) == 0 {
		return 0
	}
	cp := append([]time.Duration(nil), samples...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	idx := int(float64(len(cp)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx].Milliseconds()
}

// RunExpireLoop cleans up expired local state.
// Call as: go bridge.RunExpireLoop(ctx)
func (b *NginxBridge) RunExpireLoop(ctx context.Context) {
	if !b.cfg.Enabled {
		return
	}
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			b.mu.Lock()
			for ip, e := range b.ipState {
				if e.Expires.Before(now) {
					delete(b.ipState, ip)
				}
			}
			for h, e := range b.vhState {
				if e.Expires.Before(now) {
					delete(b.vhState, h)
					delete(b.vhAuto, h) // notes never outlive their entry
				}
			}
			for h, srcs := range b.vhAuto {
				for src, exp := range srcs {
					if exp.Before(now) {
						delete(srcs, src)
					}
				}
				if len(srcs) == 0 {
					delete(b.vhAuto, h)
				}
			}
			for ip, exp := range b.okState {
				if exp.Before(now) {
					delete(b.okState, ip)
				}
			}
			b.mu.Unlock()
		}
	}
}

// ── Internal ──────────────────────────────────────────────────────────────────

func (b *NginxBridge) post(path string, payload interface{}) {
	body, err := json.Marshal(payload)
	if err != nil {
		b.recordErr(fmt.Sprintf("marshal %s: %v", path, err))
		return
	}

	req, err := http.NewRequest(http.MethodPost, "http://unix"+path, bytes.NewReader(body))
	if err != nil {
		b.recordErr(fmt.Sprintf("newreq %s: %v", path, err))
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if b.cfg.Token != "" {
		req.Header.Set("X-CFM-Token", b.cfg.Token)
	}

	resp, err := b.client.Do(req)
	if err != nil {
		// Socket not yet up, or the edge restarting — warn but don't crash.
		b.recordErr(fmt.Sprintf("post %s: %v", path, err))
		return
	}
	resp.Body.Close()

	if resp.StatusCode >= 400 {
		b.recordErr(fmt.Sprintf("post %s: http %d", path, resp.StatusCode))
		return
	}

	b.stats.mu.Lock()
	b.stats.pushes++
	b.stats.lastPushAt = time.Now()
	b.stats.mu.Unlock()
}

func (b *NginxBridge) recordErr(msg string) {
	logging.Logf("[nginx_bridge] WARN: %s", msg)
	b.stats.mu.Lock()
	b.stats.errors++
	b.stats.lastError = msg
	b.stats.mu.Unlock()
}

// ── ServeHTTP: the unix-socket server that Lua reads from ─────────────────────
//
// This is the *server* side — edge Lua connects here to get the current
// decision state. Run as: go bridge.ServeDecisions(ctx). The socket itself
// belongs to the daemon (bridge_listener.go), not to the bridge.

// slowHandlerThreshold is the "anything above this is worth investigating"
// bar for bridge HTTP handlers. Under normal conditions all handlers finish
// in well under a millisecond (pure in-memory state mutation + async hook
// dispatch); anything over this threshold suggests GC pressure, mutex
// contention, or a regression in a handler. Logged once per offending call
// with the method+path so the culprit is unambiguous.
const slowHandlerThreshold = 30 * time.Millisecond

// instrument wraps an http.HandlerFunc with a wall-clock timer and emits a
// warn-level log line when the handler exceeds slowHandlerThreshold. This
// is the diagnostic hook for "why is the Lua client still timing out?" —
// it tells us which bridge endpoint is actually slow instead of speculating.
func (b *NginxBridge) instrument(name string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		enqueueAt := start
		if hdr := strings.TrimSpace(r.Header.Get("X-CFM-Enqueued-At")); hdr != "" {
			if unixNano, err := strconv.ParseInt(hdr, 10, 64); err == nil && unixNano > 0 {
				enqueueAt = time.Unix(0, unixNano)
			}
		}
		stageA := time.Since(start)
		sw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		stageBStart := time.Now()
		h(sw, r)
		stageB := time.Since(stageBStart)
		dur := time.Since(start)
		stageC := dur - stageA - stageB
		if stageC < 0 {
			stageC = 0
		}
		queueWait := start.Sub(enqueueAt)
		if queueWait < 0 {
			queueWait = 0
		}
		b.recordTiming(stageA, stageB, stageC, dur, queueWait, errors.Is(r.Context().Err(), context.DeadlineExceeded))
		if dur >= slowHandlerThreshold {
			logging.Logf("[nginx_bridge] slow handler %s %s took %s", r.Method, name, dur)
		}
		if !b.cfg.Trace {
			return
		}
		reqID := strings.TrimSpace(r.Header.Get("X-Request-Id"))
		if reqID == "" {
			reqID = fmt.Sprintf("bridge-%d", start.UnixNano())
		}
		host := strings.TrimSpace(r.Host)
		uri := r.URL.RequestURI()
		action := "ok"
		if sw.status >= 400 {
			action = "error"
		}
		// handleDecision sets X-CFM-Bridge-Shed=1 on its concurrency-cap shed
		// path so [bridge_trace] lines are greppable: action=shed cleanly
		// distinguishes "we returned allow under load" from a normal allow.
		if sw.Header().Get("X-CFM-Bridge-Shed") == "1" {
			action = "shed"
		}
		errClass := ""
		if errors.Is(r.Context().Err(), context.Canceled) {
			errClass = "context_canceled"
		} else if errors.Is(r.Context().Err(), context.DeadlineExceeded) {
			errClass = "timeout"
		} else if sw.status == http.StatusBadRequest {
			errClass = "json_error"
		} else if sw.status == http.StatusServiceUnavailable {
			errClass = "queue_overflow"
		}
		logging.LogfSOCKET("[bridge_trace] timestamp=%s request_id=%s remote_addr=%q host=%q uri=%q method=%s action=%s duration_ms=%d status_code=%d error_class=%s stage_a_ms=%d stage_b_ms=%d stage_c_ms=%d queue_wait_ms=%d auth_header=%s",
			start.UTC().Format(time.RFC3339Nano), reqID, strings.TrimSpace(r.RemoteAddr), host, uri, r.Method, action, dur.Milliseconds(), sw.status, errClass, stageA.Milliseconds(), stageB.Milliseconds(), stageC.Milliseconds(), queueWait.Milliseconds(), "[REDACTED]")
	}
}

func (b *NginxBridge) recordTiming(stageA, stageB, stageC, total, queueWait time.Duration, timedOut bool) {
	b.stats.mu.Lock()
	defer b.stats.mu.Unlock()
	b.stats.stageADurations = appendDurationSample(b.stats.stageADurations, stageA)
	b.stats.stageBDurations = appendDurationSample(b.stats.stageBDurations, stageB)
	b.stats.stageCDurations = appendDurationSample(b.stats.stageCDurations, stageC)
	b.stats.totalDurations = appendDurationSample(b.stats.totalDurations, total)
	if queueWait > 0 {
		b.stats.queueWaitDurations = appendDurationSample(b.stats.queueWaitDurations, queueWait)
	}
	nowMin := time.Now().UTC().Unix() / 60
	for k := range b.stats.timeoutByMinute {
		if k < nowMin-10 {
			delete(b.stats.timeoutByMinute, k)
		}
	}
	if timedOut {
		b.stats.timeoutByMinute[nowMin]++
	}
}

// ServeDecisions starts a unix-socket HTTP server that Lua queries.
// It serves a simple decision API:
//
//	GET /nginx/decision?ip=1.2.3.4&host=example.com
//	→ { "ip_action": "challenge|block|allow", "vhost_action": "challenge|allow" }
//
//	GET /nginx/status
//	→ NginxBridgeStatus
func (b *NginxBridge) ServeDecisions(ctx context.Context) error {
	edgenative.SetToken(b.cfg.Token) // edge_health reads /cfm-admin/native-stats with it
	if !b.cfg.Enabled {
		return nil
	}

	sockPath := b.cfg.SockPath

	mux := http.NewServeMux()
	mux.HandleFunc("/nginx/decision", b.instrument("/nginx/decision", b.handleDecision))
	mux.HandleFunc("/nginx/ip", b.instrument("/nginx/ip", b.handleIPPush))
	mux.HandleFunc("/nginx/ip/clear", b.instrument("/nginx/ip/clear", b.handleIPClear))
	mux.HandleFunc("/nginx/vhost", b.instrument("/nginx/vhost", b.handleVhostPush))
	mux.HandleFunc("/nginx/vhost/clear", b.instrument("/nginx/vhost/clear", b.handleVhostClear))
	mux.HandleFunc("/nginx/ok/touch", b.instrument("/nginx/ok/touch", b.handleOKTouch))
	mux.HandleFunc("/nginx/observe", b.instrument("/nginx/observe", b.handleObserve))
	mux.HandleFunc("/nginx/waf/excluded", b.instrument("/nginx/waf/excluded", b.handleWAFExcluded))
	mux.HandleFunc("/nginx/waf/excluded/meta", b.instrument("/nginx/waf/excluded/meta", b.handleWAFExcludedMeta))
	mux.HandleFunc("/nginx/waf/excludes", b.instrument("/nginx/waf/excludes", b.handleWAFExcludes))
	mux.HandleFunc("/nginx/clam/overrides", b.instrument("/nginx/clam/overrides", b.handleClamExcludes))
	mux.HandleFunc("/nginx/clam/mode_overrides", b.instrument("/nginx/clam/mode_overrides", b.handleClamModeOverrides))
	mux.HandleFunc("/nginx/h3/config", b.instrument("/nginx/h3/config", b.handleHTTP3Config))
	mux.HandleFunc("/nginx/cache/config", b.instrument("/nginx/cache/config", b.handleCacheConfig))
	mux.HandleFunc("/nginx/waf/stats", b.instrument("/nginx/waf/stats", b.handleWAFStats))
	mux.HandleFunc("/nginx/cache/stats", b.instrument("/nginx/cache/stats", b.handleCacheStats))
	mux.HandleFunc("/nginx/snapshot", b.instrument("/nginx/snapshot", b.handleSnapshot))
	mux.HandleFunc("/nginx/status", b.instrument("/nginx/status", b.handleStatus))
	mux.HandleFunc("/nginx/upload", b.instrument("/nginx/upload", b.handleUpload))
	mux.HandleFunc("/nginx/upload/scan", b.instrument("/nginx/upload/scan", b.handleUploadScanSync))
	mux.HandleFunc("/nginx/events/batch", b.instrument("/nginx/events/batch", b.handleEventsBatch))
	mux.HandleFunc("/nginx/fppolicy", b.instrument("/nginx/fppolicy", b.handleFpPolicy))
	mux.HandleFunc("/nginx/ippolicy", b.instrument("/nginx/ippolicy", b.handleIPPolicy))
	mux.HandleFunc("/nginx/clientdeny", b.instrument("/nginx/clientdeny", b.handleClientDeny))
	mux.HandleFunc("/nginx/edgeban", b.instrument("/nginx/edgeban", b.handleEdgeBan))
	mux.HandleFunc("/nginx/lockdown", b.instrument("/nginx/lockdown", b.handleLockdownFeed))
	mux.HandleFunc("/nginx/clearance/revoked", b.instrument("/nginx/clearance/revoked", b.handleClearanceRevoked))

	hookDone := b.startHookDispatcher()
	b.hookDone = hookDone // read by retire, when a successor replaces this bridge

	// The listener outlives this bridge (bridge_listener.go): attaching makes
	// this bridge the one that answers, and a reload never leaves the socket
	// absent. The socket is created (and a crashed daemon's leftover removed)
	// only when the path has no listener yet.
	if err := attachBridge(ctx, sockPath, b, mux); err != nil {
		b.stopHooks(hookDone)
		if errors.Is(err, errBridgeRetired) {
			return nil // a reload ended it first: nothing to serve
		}
		return err
	}
	logging.Logf("[nginx_bridge] decision handler attached on unix:%s", sockPath)

	<-ctx.Done()
	// Retired: this bridge stays the listener's handler until its successor
	// attaches (the edge keeps getting answers from the last state CFM had),
	// or RetainEdgeSockets closes the listener. Its hook queue keeps running
	// until then (retire, called by the listener when it lets the bridge go):
	// stopped now, every hook of a request in that window (a WAF trigger's
	// geo lookup, log line and SQLite write) would run inline on the edge's
	// request path. The wrapper clears the hooks only when a RunOnce is in
	// flight at the cancel, which is rare.
	return nil
}

// retire stops the hook queue of a bridge the listener no longer hands
// requests to (replaced by its successor, or the listener closed). In the
// background: draining the queue may take SQLite writes, and the caller may
// hold the manager's lock. Requests still running on it then run their hooks
// inline, as after the old server's drain.
func (b *NginxBridge) retire() {
	if b == nil {
		return
	}
	done := b.hookDone
	go b.stopHooks(done)
}

// stopHooks stops the hook queue: later hooks run inline (dispatchHook), and
// the drainer finishes what was queued. Safe while handlers still run on this
// bridge: the close and every send hold hookMu.
func (b *NginxBridge) stopHooks(hookDone <-chan struct{}) {
	b.hookMu.Lock()
	if b.hookStopped.Load() {
		b.hookMu.Unlock()
		return
	}
	b.hookStopped.Store(true)
	ch := b.hookCh
	if ch != nil {
		close(ch)
	}
	b.hookMu.Unlock()
	if ch != nil && hookDone != nil {
		<-hookDone
	}
}

// Bridge HTTP-server timeouts (F51). Without ReadTimeout/WriteTimeout/IdleTimeout
// the server is goroutine-per-connection with no upper bound on how long a
// connection may pin a goroutine: a token-holding caller that sends valid headers
// then trickles the body pins one indefinitely. These are sized so they can only
// ever fire on a misbehaving connection, never on the real edge.
const (
	// bridgeReadHeaderTimeout: the edge sends full request headers immediately.
	bridgeReadHeaderTimeout = 2 * time.Second

	// bridgeReadTimeout / bridgeWriteTimeout bound reading the whole request and
	// writing the whole response. The edge times ITSELF out at decision_timeout_ms
	// (~300ms) on every RPC (cfm.lua http_unix: settimeouts(300,300,300)), so it
	// abandons any call long before these multi-second deadlines — they only bite
	// a stalled/trickled body or an abandoned half-open connection. All handlers
	// are non-blocking (hooks dispatch async) and no endpoint streams, so
	// WriteTimeout has no legitimate long response to cut off.
	bridgeReadTimeout  = 15 * time.Second
	bridgeWriteTimeout = 15 * time.Second

	// bridgeIdleTimeout bounds how long an idle keep-alive connection is held
	// between requests. It MUST exceed the edge's keepalive idle so the server
	// never reaps a connection the edge still has pooled (which would churn the
	// edge's pool); 75s leaves margin over the shipped 60s default. It is also set
	// EXPLICITLY because Go falls back to ReadTimeout as the idle timeout when
	// IdleTimeout==0 — which would tear the pool down after ReadTimeout.
	//
	// Operator constraint: the edge idle is CFG.keepalive_idle_ms, tunable via
	// CFM_BRIDGE_KA_IDLE_MS (default 60000). This value is hardcoded by design (no
	// runtime knob), so if that override is ever raised to at/above 75000 this
	// constant must be raised in lockstep — otherwise the server starts reaping
	// pooled edge connections (pool churn + occasional fail-open RPC errors).
	bridgeIdleTimeout = 75 * time.Second

	// edgeBridgeKeepaliveIdle is the edge's DEFAULT keepalive idle — cfm.lua
	// http_unix setkeepalive(CFG.keepalive_idle_ms, ...), default 60000.
	// TestBridgeServerTimeouts asserts bridgeIdleTimeout > this shipped default, so
	// a change to the Go-side timeouts can't silently drop below it. This mirrors
	// the DEFAULT only: it can't observe a runtime CFM_BRIDGE_KA_IDLE_MS override
	// on the edge, so the test guards the shipped-default relationship, not
	// operator retunes (see the operator constraint on bridgeIdleTimeout).
	edgeBridgeKeepaliveIdle = 60 * time.Second
)

// newBridgeHTTPServer builds the bridge's http.Server with the F51 timeouts.
// Factored out so the timeout wiring is unit-testable without standing up the
// full ServeDecisions() listener path (see TestBridgeServerTimeouts).
func newBridgeHTTPServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: bridgeReadHeaderTimeout,
		ReadTimeout:       bridgeReadTimeout,
		WriteTimeout:      bridgeWriteTimeout,
		IdleTimeout:       bridgeIdleTimeout,
	}
}

// decisionConcurrencyCap returns the size of the per-bridge decision-handler
// semaphore. Defaults to 8 × runtime.NumCPU() with a floor of 32 (so even on
// a 1-core test box / container the cap is a useful number, not 8). This is
// roomy enough that legitimate traffic from a busy host (a few hundred req/s)
// never trips it, but tight enough that a goroutine flood from a thundering
// herd or attack does get capped.
func decisionConcurrencyCap() int {
	n := runtime.NumCPU() * 8
	if n < 32 {
		n = 32
	}
	return n
}

// ── HTTP handlers (server side, called by Lua) ────────────────────────────────

// handleDecision: Lua asks "what do I do with this IP / vhost?"
// GET /nginx/decision?ip=1.2.3.4&host=example.com
// writeEdgeBan answers ip_action=block for a web-scope decision whose client
// is in the edge ban store (internal/edgeban) and reached the edge through a
// trusted proxy (px=1, set by cfm_decision.lua when realip replaced the TCP
// peer), and reports whether it did. A direct client is nft's alone: its ban
// drops it before the edge, and nft's allow sets (the fleet whitelist,
// allow nets, dyndns) decide for it; an older edge that sends no px gets
// nothing from here. A panel-scope decision is left alone: the panel ports
// get their own, separately rolled-out check.
//
// listed: the client is on one of nft's block lists (internal/proxyipfilter)
// and no allow cancels it, but it is not answered block (log mode). The caller
// then marks its own answer rule_action=observe, which the edge treats as an
// allow it must not cache (cfm_decision.lua caches only a clean allow with no
// rule_action; cfm.lua acts on block / challenge / throttle only), so every
// request of a listed client is decided and counted, as enforce would be.
func (b *NginxBridge) writeEdgeBan(w http.ResponseWriter, r *http.Request) (handled, listed bool) {
	q := r.URL.Query()
	if q.Get("px") != "1" {
		return false, false
	}
	if sc := strings.TrimSpace(q.Get("scope")); sc != "" && sc != "web" {
		return false, false
	}
	ip := strings.TrimSpace(q.Get("ip"))
	if b.bypassed(ip) {
		return false, false
	}
	if ok, _ := edgeban.IsBanned(ip); !ok {
		// Not one of this node's web bans: the verdict nft's IP filter would
		// give the visitor if it came direct (fleet blacklist, local bans,
		// every allow first; internal/proxyipfilter). Logged in log mode,
		// answered only in enforce mode.
		enforce, onList := proxyipfilter.Decide(ip, q.Get("host"))
		if !enforce {
			return false, onList
		}
		w.Header().Set("X-CFM-Proxied-IPFilter", "1")
	} else {
		w.Header().Set("X-CFM-Edge-Ban", "1")
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"ip_action":    "block",
		"vhost_action": "allow",
	})
	return true, false
}

// ruleActionObserve marks an allow the edge must not cache: the client is on
// one of nft's block lists in log mode (writeEdgeBan).
const ruleActionObserve = "observe"

func (b *NginxBridge) handleDecision(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Concurrency gate. If we're already at the cap of in-flight handlers,
	// shed by returning an immediate fail-open allow/allow response. Counts
	// in stats.shedCount so operators can see when this trips.
	//
	// CRITICAL: rule_action is set to "shed" in the response so cfm.lua's
	// decision cache filter (which only caches when ip_action+vhost_action
	// are both "allow" *and* rule_action is unset, see cfm.lua:675) skips
	// caching this entry. Without this, a 1-second saturation event would
	// cache "allow/allow" per-(IP,host,URL) for the full 90s
	// decision_cache_ttl_ms — turning a brief overload into 90 seconds of
	// degraded enforcement for affected requests. With rule_action set, each
	// shed forces the next request to retry the bridge fresh, so as soon
	// as the cap clears, normal enforcement resumes.
	//
	// Lua treats rule_action="shed" as fall-through-to-allow (cfm.lua only
	// hard-codes "block"/"challenge"/"throttle" at lines 1075/1084/1102),
	// so the user-visible behavior remains identical to a normal allow.
	//
	// Trade-off accepted: during shed, the handler does NOT consult ipState
	// (so a blocked IP slips through for that request), vhState, or run
	// traffic rules. An nft ban drops a direct client before it reaches
	// nginx, and the edge ban store (internal/edgeban) is still answered for
	// one behind a trusted proxy (writeEdgeBan), so the leak is bounded to
	// the bridge's own soft blocks during burst saturation. Operators should alert
	// on SheddedCount > 0 sustained — it indicates the bridge is overloaded
	// or its dependencies (geoip, rule engine) are stalled.
	select {
	case b.decisionSem <- struct{}{}:
		defer func() { <-b.decisionSem }()
	default:
		b.stats.mu.Lock()
		b.stats.shedCount++
		b.stats.mu.Unlock()
		// An edge ban is a map lookup: it holds even while the bridge sheds.
		// (A shed answer is never cached: rule_action=shed.)
		if handled, _ := b.writeEdgeBan(w, r); handled {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-CFM-Bridge-Shed", "1")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"ip_action":    "allow",
			"vhost_action": "allow",
			"rule_action":  "shed",
		})
		return
	}

	// The query is parsed once (the decision RPC carries the client's TLS tuple
	// as fp= since the G1 shadow; not re-parsed per field).
	q := r.URL.Query()
	ip := strings.TrimSpace(q.Get("ip"))
	host := strings.ToLower(strings.TrimSpace(q.Get("host")))
	uri := strings.TrimSpace(q.Get("uri"))
	// Query string transport. The edge (cfm.lua) sends the DECODED path in "uri"
	// and the raw query in a separate "qs" param — passing them structured
	// avoids the ambiguity of concatenating and re-splitting on '?' (a decoded
	// path can itself contain a literal '?' from %3F). When the "qs" param is
	// present (even empty) we trust it and never split "uri". Absent "qs" is the
	// legacy contract (older edge / other callers embed "?qs" in "uri"): fall
	// back to splitting on the first '?'.
	var qs string
	if qsVals, ok := q["qs"]; ok {
		if len(qsVals) > 0 {
			qs = qsVals[0]
		}
	} else if idx := strings.IndexByte(uri, '?'); idx >= 0 {
		qs = uri[idx+1:]
		uri = uri[:idx]
	}
	method := strings.ToUpper(strings.TrimSpace(q.Get("method")))
	ua := strings.TrimSpace(q.Get("ua"))
	country := strings.ToUpper(strings.TrimSpace(q.Get("country")))
	b.seeNativeASN(ip, q.Get("asn"), q.Get("asnb"))
	// The ASN cfm-edge's own table gave, where it decides: then no check below
	// looks another one up.
	edgeASN, edgeASNOK := decidingEdgeASN(q)

	// Memoized enrich lookup, shared by the country fallback here and the
	// Challenge Access-Control asn_in check further down, so a challenged fresh
	// IP that needs both resolves the mmdb read ONCE. LookupCachedOrAsync does
	// not cache a partial miss, so two separate calls would repeat the cold
	// read + async dispatch; this closure collapses them.
	var geoResult enrich.Result
	geoLoaded := false
	lookupGeo := func() enrich.Result {
		if !geoLoaded {
			if b.enr != nil && ip != "" {
				geoResult = b.enr.LookupCachedOrAsync(ip)
			}
			geoLoaded = true
		}
		return geoResult
	}
	asnOf := func() uint32 {
		if edgeASNOK {
			return edgeASN
		}
		return uint32(lookupGeo().ASN)
	}
	// the same, but its own lookup starts no async enrich (segmentASN)
	asnInline := func() uint32 {
		if edgeASNOK {
			return edgeASN
		}
		return segmentASN(geoLoaded, geoResult, b, ip)
	}

	if country == "" && ip != "" && b.enr != nil {
		// LookupCachedOrAsync returns immediately: cache hit gives the real
		// CountryISO, cache miss returns "" and warms the cache async. We
		// trade off "first request from a fresh IP has no country" against
		// "every request blocks up to ~1s on PTR DNS + mmdb cold reads".
		// Subsequent requests from that IP (typically the next one, ms
		// later under load) will see the populated cache.
		if geo := lookupGeo(); geo.CountryISO != "" {
			country = geo.CountryISO // "GR" not "Greece"
		}
	}

	if hh, _, err := net.SplitHostPort(host); err == nil && hh != "" {
		host = hh
	}
	now := time.Now()

	// ── NEW: static bypass — always allow, ignores ipState/vhState entirely ──
	// A WAF test address (WAF_TEST_IPS) is answered the same way: what the
	// test measures is the WAF, which the edge runs before this decision, and
	// a per-IP state an earlier test request left must not decide the next.
	if b.bypassed(ip) || b.IsWAFTestIP(ip) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"ip_action":    "allow",
			"vhost_action": "allow",
		})
		return
	}
	// ── Edge ban (internal/edgeban): a web ban the nft drop cannot enforce on
	// a client behind a trusted proxy. After the IGNORE_IPS bypass above (an
	// ignored address stays ignored), before every allow below: the host
	// bypass, the solved-ok state, the exemptions and the traffic rules never
	// lift a ban, as nft's drop would not.
	handledBan, pxListed := b.writeEdgeBan(w, r)
	if handledBan {
		return
	}
	// ── NEW: host-level static bypass (CHALLENGE_HOST_BYPASS) ─────────────────
	// Wins over all ipState / vhState entries — cPanel/webmail/WHM must never
	// be challenged regardless of what the IP is doing on other vhosts.
	if b.hostBypassFunc != nil && b.hostBypassFunc(host) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"ip_action":    "allow",
			"vhost_action": "allow",
		})
		return
	}
	// ──────────────────────────────────────────────────────────────────────────

	// G1 shadow (challenge_groups_shadow.go): would a live challenge group
	// have caught this client before its challenge? Log only, rate-limited,
	// from a read-only snapshot; fp is the edge's cfm_tlsfp tuple, rtt / tcp
	// the connection's tls_rtt / tcpfp (G1c; sent only with fp).
	groupIDs := noteGroupPreStack(ip, host, uri, qs, ua, q.Get("fp"), q.Get("rtt"), q.Get("tcp"), now)
	// The group challenge (CHALLENGE_GROUP_ARM, default on;
	// challenge_group_gate.go): such a client showing both stack tells meets
	// this vhost as challenged when it asks for a page, armed or not. Web
	// scope only.
	groupArm, groupSpared, groupASN := false, "", uint32(0)
	if sc := strings.TrimSpace(q.Get("scope")); len(groupIDs) > 0 && groupArmOn.Load() && (sc == "" || sc == "web") &&
		groupArmPage(method, uri, qs) {
		groupASN = asnInline()
		groupSpared = b.groupArmSpares(host, groupASN)
		groupArm = groupSpared == ""
	}

	ipAction := "allow"
	vhAction := "allow"

	// Geo-policy challenge FLOOR (policy-kinds slice): a fleet-armed country/
	// ASN / ip policy (a deny: see policyDeny below) raises
	// this request's baseline to challenge. Ordering is deliberate:
	//   - after the static/host bypasses above (they always win);
	//   - BEFORE the state read below, so an existing ipState entry (a real
	//     per-IP block/challenge) simply overrides, and the solved-ok check
	//     clears it — a client that solves passes, exactly like the
	//     fingerprint challenge floor at the edge;
	//   - before the good-bot / Challenge Access exemptions, which downgrade
	//     a would-be challenge (a verified crawler from an armed country is
	//     never challenged).
	// country is already resolved above (edge geo or enrich); the ASN lookup
	// runs only when ASN policies are armed and the country missed.
	// geoFloored tracks that the challenge is ONLY the geo floor (no per-IP
	// suspicion): the M2M endpoint carve-out below must still clear it, or an
	// armed country breaks every payment/webhook/API callback originating
	// there (machine clients cannot solve a JS challenge — review finding).
	//
	// Since 2026-12-15 the same store carries the ip kind (an address or a
	// CIDR) and a deny on every client kind (an operator's emergency lever
	// from cfm-web, always with an expiry): policyDeny makes this decision a
	// block that no per-IP entry, solved-ok state or exemption below softens
	// (it is re-applied after them). The static/host bypasses above still
	// win, as for every block here.
	geoFloored, policyDeny := false, false
	denySet := clientDenySet()
	switch ph := ClientPolicy(ip, country, func() uint64 { return uint64(asnOf()) }); ph.Action {
	case "":
	case "deny":
		ipAction = "block"
		policyDeny = true
	default:
		ipAction = "challenge"
		geoFloored = true
	}
	// CHALLENGE feeds of cfm.blocklists (Tor exits; internal/proxyipfilter,
	// [webdetector] LIST_CHALLENGE): the same floor, for every web client,
	// direct or behind a trusted proxy (ip is the visitor's address either
	// way). Population suspicion like the geo floor, so it takes the same
	// path: a per-IP entry overrides it, a solve clears it, the M2M carve-out
	// and the good-bot / Challenge Access exemptions lift it. Every allow
	// set cancels it. In log mode (the default) it only logs, and the allow
	// below is not cached (rule_action=observe), so every request is counted.
	// Web scope only: the panel probe is observe-only for challenge tiers.
	if sc := q.Get("scope"); sc == "" || sc == "web" {
		chalEnforce, chalListed := proxyipfilter.DecideChallenge(ip, host)
		if chalEnforce && ipAction == "allow" {
			ipAction = "challenge"
			geoFloored = true
		}
		if chalListed {
			pxListed = true
		}
	}

	b.mu.RLock()
	if e, ok := b.ipState[ip]; ok && e.Expires.After(now) {
		ipAction = e.Action
		geoFloored = false // a real per-IP entry owns the action now
	}

	vhReason := ""
	if h, ok := b.vhostEntryLocked(host, now); ok {
		vhAction = h.Action
		vhReason = h.Reason
	}
	if groupArm && vhAction == "allow" {
		vhAction = "challenge"
	}

	scope := strings.TrimSpace(q.Get("scope"))
	if scope == "" {
		scope = "web"
	}
	// Answered on every full decision (clearance_revoke.go): an edge that
	// still lists the IP after a solve drops its copy on a 0, at once,
	// instead of on its next poll.
	clrRevoked := 0
	if scope == "web" && b.clearanceRevokedLocked(ip, now) {
		clrRevoked = 1
	}
	// Solved-ok: IP passed PoW recently for same host/scope. Not while a
	// malpath challenge revokes the IP's (web) clearance: the solved-ok state
	// predates it and answered "allow" over that challenge (clearance_revoke.go).
	// The okstate probe (okstate_probe.go) reads what okState overrode.
	preOKVh, preOKIP, okOverrode, solvedOK := vhAction, ipAction, false, false
	if b.cfg.OkIPTTL > 0 && clrRevoked == 0 {
		k := okStateKey{IP: ip, Host: host, Scope: scope}
		if exp, ok := b.okState[k]; ok && exp.After(now) {
			solvedOK = true
			okOverrode = vhAction != "allow" || ipAction != "allow"
			vhAction = "allow"
			ipAction = "allow"
		}
	}
	b.mu.RUnlock()
	if policyDeny {
		// An armed deny outranks a per-IP challenge entry and a solved-ok
		// state (both read above); the exemptions below never soften a block.
		ipAction = "block"
	}

	// Machine-to-machine API endpoints (WooCommerce REST, payment webhooks,
	// known plugin integrations) are hit by non-browser clients that cannot
	// solve an interactive JS challenge. When a vhost is under a vhost-wide
	// challenge (auto-suspicious score / CHALLENGE_VHOST) we would otherwise
	// challenge EVERY request to the host regardless of path and silently break
	// those integrations (e.g. the v-track order sync gets the HTML challenge
	// instead of JSON). Exempt them — but ONLY the vhost-wide challenge, and
	// ONLY when the IP itself is clean: a per-IP challenge/block (ipAction) and
	// the WAF rule engine still apply, so an attacker on these paths is still
	// caught. isChallengeExemptEndpoint is deliberately narrow (see there).
	if vhAction == "challenge" && ipAction == "allow" && isChallengeExemptEndpoint(uri) {
		vhAction = "allow"
	}
	// A vhost in LOCKDOWN (vhost_lockdown.go) has no client exemption: the
	// crawler-file lift here and the good-bot, Access-Control and exclude-file
	// lifts below all stand down.
	locked := b.vhostLockedDown(host, now)
	// The site-root files crawlers read first (robots.txt, sitemaps, llms.txt,
	// ads.txt; isCrawlerFileRequest): a crawler cannot solve the challenge.
	// Lifted only for a plain target (the edge's plain=1: raw == decoded, no
	// query), web scope only, only under an AUTOMATIC vhost arm and / or a
	// population floor (geo policy, LIST_CHALLENGE), only for a client nothing
	// else singles out, never in lockdown, on a CHALLENGE_VHOST host, under a
	// manual arm or while the host is under attack (CrawlerFileLift, the
	// engine's state: the entry's Reason only screens the common case), behind
	// CHALLENGE_CRAWLER_FILES, and within the per-vhost budget of distinct
	// names (crawlerFileBudget). The WAF and the per-IP rules still see it.
	if (vhAction == "challenge" || (geoFloored && ipAction == "challenge")) && scope == "web" &&
		!locked && b.CrawlerFileLift != nil && q.Get("plain") == "1" &&
		isCrawlerFileRequest(method, uri, qs) {
		ipClean := ipAction == "allow" || (geoFloored && ipAction == "challenge")
		vhOK := vhAction != "challenge" || automaticVhostArmReason(vhReason)
		// The budget is charged LAST, by a request about to be lifted only: a
		// challenged client, a manual / CHALLENGE_VHOST host (wildcard entries
		// match invented Host headers) or a host under attack spends nothing.
		// A population floor alone (no vhost arm) lifts only the free names,
		// so no budget window is opened for it.
		if ipClean && vhOK && b.CrawlerFileLift(host) &&
			(crawlerFileBudgetFree[uri] || (vhAction == "challenge" && b.crawlerBudget.allow(host, uri, now))) {
			if vhAction == "challenge" {
				vhAction = "allow"
			}
			if geoFloored && ipAction == "challenge" {
				ipAction = "allow"
			}
		}
	}
	// Same carve-out for a GEO-FLOOR-only challenge: the floor is population
	// suspicion (country/ASN), not per-IP suspicion, so a machine-to-machine
	// endpoint (payment webhooks, WooCommerce REST, courier callbacks — see
	// isChallengeExemptEndpoint) from an armed country must keep working; a
	// real per-IP challenge/block cleared geoFloored above and is unaffected.
	if geoFloored && ipAction == "challenge" && isChallengeExemptEndpoint(uri) {
		ipAction = "allow"
	}

	// Verified good-bot challenge exemption (per-IP scope; mirrors the subnet
	// exemption in challenge_subnet_goodbot.go). Mirrored on the challenge page
	// by challengePageExempt, with the two blocks below: change both. Never serve a challenge to an
	// FCrDNS-verified crawler: it cannot solve one, so challenging it silently
	// breaks legitimate crawl/SEO/social (observed live: real Googlebot getting
	// CHALLENGE_ERR_RATIO; Meta vhost-challenged on shop vhosts). Cache-only on
	// this hot path — a miss for a good-bot-suffix PTR kicks a bounded async
	// forward-confirm that exempts the crawler on a later request. Runs only when
	// a challenge would otherwise be served, so the verify work is limited to
	// challenged clients. Downgrades "challenge" only; a per-IP "block" is never
	// softened, and the WAF / traffic-rule engine below still applies.
	// The good-bot and exclude-file lifts below are mirrored on the count side
	// by vhostChallengeExemptClient (uniqip_exempt.go): change both.
	// verifiedBot is computed at most once per decision and shared by the
	// challenge exemption below and the verified_bot traffic rules further
	// down. ptrFn is lazy: the enrich/PTR lookup happens only on a good-bot
	// cache miss, so a verified crawler (cache hit) adds just one RLock.
	verifiedBot, verifiedBotChecked := "", false
	ptrFn := func() string {
		if b.enr == nil {
			return ""
		}
		return b.enr.LookupCachedOrAsync(ip).PTR
	}
	if !locked && b.goodBotExempt && b.goodBot != nil && ip != "" && b.enr != nil &&
		ipAction != "block" && (ipAction == "challenge" || vhAction == "challenge") {
		// Skipped entirely when the IP is already blocked (block wins regardless).
		verifiedBot, verifiedBotChecked = b.goodBot.verified(ip, ptrFn, now), true
		if verifiedBot != "" {
			ipAction, vhAction = goodBotDowngrade(ipAction, vhAction, verifiedBot)
		}
	}

	// Challenge Access-Control (operator allow-list): downgrade a would-be
	// challenge to allow for a matching request (country/path/UA/IP/ASN/
	// verified-bot, per-vhost or global). Mirrored by challengePageExempt. Mirrors goodBotDowngrade: NEVER
	// softens a per-IP block, and the WAF / traffic-rule engine below still
	// applies. Runs only when a challenge would otherwise be served.
	if !locked && b.ChallengeAccessExempt != nil && ipAction != "block" &&
		(ipAction == "challenge" || vhAction == "challenge") {
		// verified_bot dimension: reuse the verdict the good-bot exemption
		// already fetched; else consult the cache only when an entry scoped to
		// THIS host uses it. A challenge exemption keeps the generic "google"
		// verdict, so it is passed through unfiltered (no verifiedBotForRules).
		if !verifiedBotChecked && b.goodBot != nil && ip != "" && b.enr != nil &&
			b.ChallengeAccessNeedsVerifiedBot != nil && b.ChallengeAccessNeedsVerifiedBot(host) {
			verifiedBot, verifiedBotChecked = b.goodBot.verified(ip, ptrFn, now), true
		}
		if b.ChallengeAccessExempt(ChallengeAccessInput{
			Host:        host,
			IP:          ip,
			UA:          ua,
			Path:        uri,
			Method:      method,
			Country:     country,
			QueryString: qs,
			VerifiedBot: verifiedBot,
		}, asnOf) {
			if ipAction == "challenge" {
				ipAction = "allow"
			}
			if vhAction == "challenge" {
				vhAction = "allow"
			}
		}
	}

	// Operator challenge-exclude file (webdetector_challenge_exclude.txt)
	// against the VHOST-WIDE challenge, per request (mirrored by
	// challengePageExempt for the challenge page itself, and by
	// vhostChallengeExemptClient for the vhost uniqIP count). Before this, a vhost-wide
	// challenge (auto suspicious_vhost / under_attack / manual) consulted the
	// file only through BypassIPTemp for IPs already seen in the vhost's
	// window, and with an EMPTY UA — so ua-gated rules never matched there.
	// Observed live 2026-10-01: Meta's meta-externalads / meta-webindexer /
	// facebookexternalhit (AS32934, IPv6 with no PTR, so the FCrDNS exemption
	// above never verifies them) got the challenge page, and shared links
	// previewed as "Just a moment…".
	// Only vhAction is lifted (skip and skip_vhost_only alike): a per-IP
	// challenge in ipState can be a WAF challenge-tier push or the geo policy
	// floor, which the file never governed, and the log-driven per-IP emits
	// already consult the file before they arm. No inline DNS: ASN / PTR are
	// resolved lazily, only for a rule whose host / UA conditions have not
	// decided it — the ASN reuses this request's geo lookup if one already
	// ran, else an inline mmdb read; the PTR comes from the enrich cache (a
	// cache miss there warms it in the background, bounded by the enricher's
	// async slots, and the rule simply does not match this request).
	if !locked && b.ChalExcludeHot != nil && ipAction != "block" && vhAction == "challenge" {
		asnFn := func() string {
			var n uint32
			switch {
			case edgeASNOK:
				n = edgeASN
			case geoLoaded:
				n = uint32(geoResult.ASN)
			default:
				n = b.chalExcludeASN(ip)
			}
			if n > 0 {
				return fmt.Sprintf("AS%d", n)
			}
			return ""
		}
		ptrFn := func() string { return lookupGeo().PTR }
		if _, rule, ok := b.ChalExcludeHot(ip, host, ua, asnFn, ptrFn, "CHALLENGE_VHOST"); ok {
			vhAction = "allow"
			b.noteChalExcludeLift(host, ip, ua, rule, now)
		}
	}

	// The segment arm (CHALLENGE_VHOST_SEGMENT, default off;
	// vhost_segment.go): under an automatic vhost arm only, a client whose
	// ASN the node does not read as suspect meets the vhost as unarmed. It
	// lifts the vhost-wide challenge only; a per-IP challenge or block stays.
	// The ASN is the inline mmdb read (chalExcludeASN), never the async
	// enrich: a cache miss there reads no ASN, and a new client would meet the
	// challenge on its first page.
	// Cheapest test first: the ASN reading before the engine-state read
	// (AutoArmOnly copies the manual-arm table). A client the group challenge
	// covers is never spared.
	if !locked && vhAction == "challenge" && scope == "web" && armSegmentOn.Load() && !groupArm &&
		automaticVhostArmReason(vhReason) &&
		segmentSpares(uint(asnInline()), now) &&
		b.AutoArmOnly != nil && b.AutoArmOnly(host) {
		vhAction = "allow"
		// counted only when it lets the client through (a per-IP challenge
		// or block still meets it)
		if ipAction == "allow" {
			vhostArms.noteSegSpared(host, ip)
			noteFlowSpared(flowSegment, host, ip, now)
		}
	}
	// seg_fleet= (shadow, fleet_clean.go): still challenged here, by a vhost
	// arm the segment arm may narrow, and the fleet's clean list would spare it.
	if fleetClean.Load() != nil && !locked && vhAction == "challenge" && ipAction == "allow" && scope == "web" && !groupArm &&
		automaticVhostArmReason(vhReason) &&
		fleetWouldSpare(uint(asnInline()), now) &&
		b.AutoArmOnly != nil && b.AutoArmOnly(host) {
		vhostArms.noteSegFleet(host, ip)
	}

	switch {
	case ipAction == "block" || solvedOK:
	case groupArm && vhAction == "challenge":
		noteGroupChallenge(groupIDs, ip, host, uri, qs, country, groupASN, now)
	case groupSpared != "":
		logGroupArm("group_spared", groupIDs, ip, host, uri, qs, country, groupASN, " why="+groupSpared, now)
		noteFlowSpared(srcGroup, host, ip, now)
	}

	okStateProbe(ip, host, scope, ua, preOKVh, preOKIP, vhAction, ipAction, okOverrode, now)

	resp := map[string]any{
		"ip_action":    ipAction, // "allow" | "challenge" | "block"
		"vhost_action": vhAction, // "allow" | "challenge"
		"clrrv":        clrRevoked,
	}
	if policyDeny {
		// The edge logs this refusal as cfm_block_policy (not cfm_block), so
		// the 403 counters can skip exactly the policy's 403s
		// (isClientPolicyDeny403) and nothing else from that client.
		resp["policy_deny"] = true
	}
	if denySet != "" && denySet == clientDenySet() {
		// The edge compares its own answer with this one
		// (client_deny_feed.go); not when the denies changed meanwhile.
		resp["policy_set"] = denySet
	}
	if pxListed {
		resp["rule_action"] = ruleActionObserve // a matched traffic rule below replaces it
	}
	if b.RuleDecision != nil {
		// verified_bot rules: reuse the verdict the exemption block already
		// fetched; otherwise consult the cache only when an enabled rule scoped
		// to THIS host can use it and the IP is not already blocked (a rule
		// allow never softens an IP block). Independent of the exemption toggle.
		if !verifiedBotChecked && b.goodBot != nil && ip != "" && ipAction != "block" &&
			b.RuleNeedsVerifiedBot != nil && b.RuleNeedsVerifiedBot(host) {
			verifiedBot = b.goodBot.verified(ip, ptrFn, now)
		}
		rr := b.RuleDecision(TrafficRuleEvalInput{
			Host:        host,
			IP:          ip,
			UA:          ua,
			Path:        uri,
			Method:      method,
			Country:     country,
			QueryString: qs,
			VerifiedBot: verifiedBot,
		})
		if rr.Matched {
			ruleAction := rr.Action
			if ruleAction == TrafficActionChallengeV2 {
				// The edge's rule_action vocabulary is block/challenge/
				// throttle (cfm.lua Step 3 hard-codes them; anything else
				// falls through to allow): serve the SAME challenge and
				// record the v2 intent per (ip, host) for the verify gate —
				// the rung is a verify-time distinction (arm-surfaces slice
				// B). Old and new edges both work unchanged. WEB scope only:
				// the panel-port decision probe (cfm_panel.lua,
				// scope=panel:<port>) is observe-only for challenge tiers,
				// and a mark from a probe would leak v2 teeth into the
				// panel human-entry verify — the doctrine keeps v2 arms
				// web-path-only until the panel consult ships (review
				// finding).
				ruleAction = TrafficActionChallenge
				if scope == "web" {
					MarkChallengeV2(ip, host)
				}
			}
			if ruleAction == TrafficActionChallenge && scope == "web" {
				// Telemetry only (challenge_src.go): lets the verify name
				// this rule in src= — a rule challenge leaves no bridge state.
				noteFlowRule(&rr.Rule) // challenge_flow.go: a form arm's rule or an operator's
				noteRuleChallenge(ip, host, rr.Rule.ID)
			}
			if ruleAction == TrafficActionThrottleTotal {
				// The edge's vocabulary again: a "throttle" whose budget is the
				// TOTAL of every matching request (per vhost or node, keyed on
				// the rule id), not each client's (cfm_rules.lua). An older
				// edge ignores throttle_rate / throttle_per and applies its
				// per-client soft_bot: weaker, never a block.
				ruleAction = TrafficActionThrottle
				resp["throttle_rate"] = rr.Rule.Action.RateRPS
				resp["throttle_per"] = rr.Rule.Action.Per
			}
			resp["rule_action"] = ruleAction
			resp["rule_id"] = rr.Rule.ID
			if rr.Profile != "" {
				resp["throttle_profile"] = rr.Profile
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// noteChalExcludeLift counts a vhost-wide challenge lifted by an exclude rule
// and logs it to the challenges log at most once per host per minute, so an
// operator can see why a client got through a vhost challenge.
func (b *NginxBridge) noteChalExcludeLift(host, ip, ua, rule string, now time.Time) {
	b.chalExcludeLifts.Add(1)
	b.chalExcludeLogMu.Lock()
	if b.chalExcludeLogAt == nil {
		b.chalExcludeLogAt = make(map[string]time.Time)
	}
	last, seen := b.chalExcludeLogAt[host]
	due := !seen || now.Sub(last) >= time.Minute
	if due {
		if len(b.chalExcludeLogAt) >= 4096 {
			clear(b.chalExcludeLogAt)
		}
		b.chalExcludeLogAt[host] = now
	}
	b.chalExcludeLogMu.Unlock()
	if !due {
		return
	}
	if len(ua) > 160 {
		ua = ua[:160] + "..."
	}
	logging.LogfCHALLENGES("[challenge][vhost] action=exclude_lift host=%s ip=%s ua=%q rule=%q note=vhost_challenge_lifted_by_exclude_file (per-host, 1/min)",
		logToken(host), ip, ua, rule)
}

// decidingEdgeASN is the ASN the edge sent with a request, when it says that
// one decides (asnd=1: `cfm edge geo native on`, cfm-edge NATIVE-GEO.md G3). 0
// with true is "looked up, no record". False: an edge that has none for this
// client, one in shadow or an older one, and the daemon looks it up as before.
func decidingEdgeASN(q url.Values) (uint32, bool) {
	if q.Get("asnd") != "1" {
		return 0, false
	}
	n, err := strconv.ParseUint(q.Get("asn"), 10, 32)
	return uint32(n), err == nil
}

// seeNativeASN compares the ASN cfm-edge's native table gave the edge with the
// daemon's own (internal/edgenative: counted). An edge without the table sends
// nothing.
func (b *NginxBridge) seeNativeASN(ip, asn, build string) {
	if build == "" || ip == "" {
		return
	}
	f, ok := b.enr.(interface {
		LookupASNBuild(string) (uint, string, uint64)
	})
	if !ok {
		return
	}
	if d := edgenative.ASN.See(ip, asn, build, f.LookupASNBuild); d != "" {
		logging.Logf("[nginx-bridge] kind=native_asn differs ip=%s %s (one line per 30s; the edge's decides where cfm edge geo native is on)", logToken(ip), d)
	}
}

// segmentASN is the request's ASN for the segment arm: this request's geo
// lookup when one already ran and holds an ASN, else the inline mmdb read.
func segmentASN(geoLoaded bool, geo enrich.Result, b *NginxBridge, ip string) uint32 {
	if geoLoaded && geo.ASN != 0 {
		return uint32(geo.ASN)
	}
	return b.chalExcludeASN(ip)
}

// chalExcludeASN is the request ASN for the challenge-exclude hot matcher: an
// inline mmdb read (microseconds, no DNS, no async enrich dispatch).
func (b *NginxBridge) chalExcludeASN(ip string) uint32 {
	if b.chalExcludeASNFn != nil {
		return b.chalExcludeASNFn(ip)
	}
	if b.enr == nil || ip == "" {
		return 0
	}
	// The ASN database alone: LookupGeoFast read the City one too, for a
	// country this check never uses, on every request an ASN exclude asks.
	if f, ok := b.enr.(interface{ LookupASNFast(string) (uint, string) }); ok {
		n, _ := f.LookupASNFast(ip)
		return uint32(n)
	}
	if f, ok := b.enr.(interface{ LookupGeoFast(string) enrich.Result }); ok {
		return uint32(f.LookupGeoFast(ip).ASN)
	}
	return uint32(b.enr.LookupCachedOrAsync(ip).ASN)
}

// challengePageExempt reports whether the decision exempts this client from
// a challenge by WHO it is, not by what challenged it, and why. It serves the
// challenge page (/__cfm_challenge), which sends such a client to next
// instead of serving the PoW. next is the page's sanitized target.
//
// That page's URL is what a challenged visitor's address bar shows, and
// fetchers handed that URL by the browser (Google-Read-Aloud's "listen to
// this page", Meta's link-preview and agent fetchers, Twitterbot) or finding
// it in a shared link (Googlebot, Applebot) fetch it directly. Its location
// bypasses cfm.lua, so none of the exemptions below ever ran for them. Seen
// live 2026-10-04..06: rigel kept serving Read-Aloud the PoW after its #1539
// exclude rule loaded, and titan served the page to meta-externalagent
// ~1 940 times in 14 hours (2026-10-05/06).
//
// It mirrors the three client exemptions of handleDecision, in its order
// (keep them in step; each one there carries a pointer back here):
//   - a verified good bot (CHALLENGE_GOODBOT_EXEMPT) lifts a per-IP and a
//     vhost-wide challenge alike (goodBotDowngrade). Cache only, like the
//     decision: a miss kicks the async forward-confirm.
//   - a Challenge Access-Control entry (the operator allow-list) lifts both
//     too, matched against next as the request.
//   - the exclude file lifts a vhost-wide challenge only. It is not consulted
//     when a per-IP challenge covers the client (an ipState entry, or a
//     country/ASN policy, read live like the verify-side geo gate): the edge
//     would challenge next again.
//
// A per-IP block exempts nothing. Whatever the edge decides at next (the
// fingerprint floor, a WAF hit, a traffic rule) still applies. The page's
// redirect breaker serves the page if the edge sends the client straight
// back.
func (b *NginxBridge) challengePageExempt(ip, host, ua, next string, now time.Time) (string, bool) {
	if b == nil || ip == "" {
		return "", false
	}
	// A vhost in lockdown exempts nobody, here as in handleDecision.
	if b.vhostLockedDown(host, now) {
		return "", false
	}
	goodBotOn := b.goodBotExempt && b.goodBot != nil && b.enr != nil
	if !goodBotOn && b.ChallengeAccessExempt == nil && b.ChalExcludeHot == nil {
		return "", false
	}
	ipAction, _ := b.GetIPDecision(ip)
	if ipAction == "block" {
		return "", false
	}
	var geo enrich.Result
	geoLoaded := false
	lookupGeo := func() enrich.Result {
		if !geoLoaded {
			geoLoaded = true
			if b.enr != nil {
				geo = b.enr.LookupCachedOrAsync(ip)
			}
		}
		return geo
	}
	ptrFn := func() string { return lookupGeo().PTR }
	var asnN uint32
	asnDone := false
	asn := func() uint32 {
		if !asnDone {
			asnDone = true
			asnN = b.chalExcludeASN(ip)
		}
		return asnN
	}

	verifiedBot := ""
	if goodBotOn {
		if verifiedBot = b.goodBot.verified(ip, ptrFn, now); verifiedBot != "" {
			return "goodbot:" + verifiedBot, true
		}
	}
	if b.ChallengeAccessExempt != nil {
		path, qs := next, ""
		if u, err := url.ParseRequestURI(next); err == nil {
			path, qs = u.Path, u.RawQuery
		}
		if !goodBotOn && b.goodBot != nil && b.enr != nil &&
			b.ChallengeAccessNeedsVerifiedBot != nil && b.ChallengeAccessNeedsVerifiedBot(host) {
			verifiedBot = b.goodBot.verified(ip, ptrFn, now)
		}
		if b.ChallengeAccessExempt(ChallengeAccessInput{
			Host:        host,
			IP:          ip,
			UA:          ua,
			Path:        path,
			Method:      http.MethodGet,
			Country:     lookupGeo().CountryISO,
			QueryString: qs,
			VerifiedBot: verifiedBot,
		}, asn) {
			return "access", true
		}
	}
	if b.ChalExcludeHot == nil || ipAction == "challenge" || GeoPolicyActionForIP(ip) != "" {
		return "", false
	}
	asnFn := func() string {
		if n := asn(); n > 0 {
			return fmt.Sprintf("AS%d", n)
		}
		return ""
	}
	if _, rule, ok := b.ChalExcludeHot(ip, host, ua, asnFn, ptrFn, "CHALLENGE_VHOST"); ok {
		return "exclude:" + rule, true
	}
	return "", false
}

// noteChallengePageExemptRedirect counts a challenge-page redirect to next for
// a client challengePageExempt cleared (BridgeStats.ChallengePageExemptRedirects)
// and logs it to the challenges log at most once per host per minute. The
// throttle is its own bounded map, like noteChalExcludeLift's: the host is
// client-chosen, so it must not crowd the challenge server's shared stores.
func (b *NginxBridge) noteChallengePageExemptRedirect(host, ip, ua, why, next string, now time.Time) {
	if b == nil {
		return
	}
	b.challengePageExemptRedirects.Add(1)
	b.chalExcludeLogMu.Lock()
	if b.chalPageLogAt == nil {
		b.chalPageLogAt = make(map[string]time.Time)
	}
	last, seen := b.chalPageLogAt[host]
	due := !seen || now.Sub(last) >= time.Minute
	if due {
		if len(b.chalPageLogAt) >= 4096 {
			clear(b.chalPageLogAt)
		}
		b.chalPageLogAt[host] = now
	}
	b.chalExcludeLogMu.Unlock()
	if !due {
		return
	}
	logging.LogfCHALLENGES("[challenge] exempt_redirect ip=%s host=%s why=%q next=%q ua=%q note=sent_to_next (per-host, 1/min)",
		ip, logToken(truncateForLog(host, 120)), truncateForLog(why, 160), truncateForLog(next, 220), truncateForLog(ua, 200))
}

// handleIPPush: cfm (or external tool) pushes a new IP decision.
// Also called internally by ChallengeIP/BlockIP — but can be called
// directly by cfm's challenge_server.go sink as well.
func (b *NginxBridge) handleIPPush(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Defensive: cap the body. A single push carries per-request forensic
	// fields (uri/ua/referer/content-type) that can each approach nginx's
	// large_client_header_buffers size; size generously above any legit push
	// — including a padded-URI attack we *want* to autoblock — while still
	// bounding a compromised/buggy edge.
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)

	var msg nginxIPMsg
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if msg.IP == "" || (msg.Action != "challenge" && msg.Action != "challenge_v2" && msg.Action != "block" && msg.Action != "logonly") {
		http.Error(w, "bad fields", http.StatusBadRequest)
		return
	}

	ttl := time.Duration(msg.TTLSec) * time.Second
	if ttl <= 0 {
		ttl = b.cfg.DefaultTTL
	}

	reason := strings.TrimSpace(msg.Reason)

	// normalize metadata (best-effort)
	msg.Host = normalizeHost(msg.Host)
	msg.URI = strings.TrimSpace(msg.URI)
	msg.Method = strings.ToLower(strings.TrimSpace(msg.Method))

	// challenge_v2 is a WAF-rule push (cfm_waf.lua slice C): on the wire and in
	// ipState the decision stays plain "challenge" (the edge vocabulary cfm.lua
	// Step 3 enforces), while the v2 intent is recorded as a rung mark the
	// verify D5 gate ORs in. The mark is PER IP, like the ipState decision
	// below: cfm.lua serves that challenge on every web host the IP visits, so
	// a per-(ip,host) mark let the client solve it at v1 on a sibling vhost
	// (challenge_v2.go, "ChallengeV2 rung marks"). The gate reads it for web-
	// scope verifies only. Only the web edge pushes /nginx/ip (cfm_panel.lua
	// never does). The push's host is not needed for the mark.
	// The OnTrigger hook below still receives the verbatim "challenge_v2" so
	// cfm.waf.log / waf_trigger history / WAFHitEvent carry the real tier
	// (wafsec feeds on action=="block" only, so autoblock stays un-keyed).
	// A WAF test address (WAF_TEST_IPS) keeps no state: no rung mark, no
	// ipState. The hook below still runs (cfm.waf.log), and skips the rest.
	wafTest := b.IsWAFTestIP(msg.IP)
	storeAction := msg.Action
	if msg.Action == "challenge_v2" {
		storeAction = "challenge"
		if !wafTest {
			MarkChallengeV2IP(msg.IP)
		}
	}

	// logonly is a "dry-run audit" action:
	// - it should be logged (via OnTrigger hook)
	// - but it MUST NOT create an active IP decision in the bridge
	if msg.Action != "logonly" && !wafTest {
		b.mu.Lock()
		b.ipState[msg.IP] = b.pushedIPEntryLocked(msg.IP, storeAction, time.Now().Add(ttl), reason, msg.WAFRuleID)
		b.mu.Unlock()
	}

	// Fire the trigger hook when a reason is present (i.e. the push came from
	// cfm_waf.lua or another external caller that knows why it triggered).
	// Internal ChallengeIP/BlockIP calls from the Go engine don't set a reason
	// (they log via challenge_rules.go / RecordIPChallenge instead).
	// Dispatched async — hook writes to SQLite and disk, which must not be
	// allowed to exceed the Lua client's decision_timeout_ms.
	if onTrigger := b.triggerHook(); reason != "" && onTrigger != nil {
		ip, action, host, uri, method, wafRuleID := msg.IP, msg.Action, msg.Host, msg.URI, msg.Method, msg.WAFRuleID
		ua, referer, ct, fp := msg.UA, msg.Referer, msg.ContentType, msg.Fingerprint
		also := sanitizeAlsoRuleIDs([]int(msg.AlsoRuleIDs), wafRuleID)
		cfw := sanitizeCFWorker(msg.CFWorker)
		b.dispatchHook(func() {
			onTrigger(ip, action, reason, ttl, host, uri, method, wafRuleID, ua, referer, ct, fp, also, cfw)
		})
	}

	w.WriteHeader(http.StatusOK)
}

func (b *NginxBridge) handleIPClear(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Defensive: cap the body (tiny message: just an IP).
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)

	var msg nginxIPClearMsg
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	b.mu.Lock()
	delete(b.ipState, msg.IP)
	b.unrevokeClearanceLocked(msg.IP)
	b.mu.Unlock()
	endMalpathHold(strings.TrimSpace(msg.IP)) // as ClearIP does
	endUnsolvedHold(strings.TrimSpace(msg.IP))

	w.WriteHeader(http.StatusOK)
}

func (b *NginxBridge) handleVhostPush(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Defensive: cap the body (small message: host + optional reason).
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)

	var msg nginxVhostMsg
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	msg.Host = strings.ToLower(strings.TrimSpace(msg.Host))
	if hh, _, err := net.SplitHostPort(msg.Host); err == nil && hh != "" {
		msg.Host = hh
	}
	if msg.Host == "" {
		http.Error(w, "bad fields", http.StatusBadRequest)
		return
	}

	ttl := time.Duration(msg.TTLSec) * time.Second
	if ttl <= 0 {
		ttl = b.cfg.DefaultTTL
	}

	b.mu.Lock()
	b.vhState[msg.Host] = bridgeVhostEntry{Action: "challenge", Expires: time.Now().Add(ttl), Reason: strings.TrimSpace(msg.Reason)}
	b.mu.Unlock()

	w.WriteHeader(http.StatusOK)
}

func (b *NginxBridge) handleVhostClear(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Defensive: cap the body (tiny message: just a host).
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)

	var msg nginxVhostClearMsg
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	b.mu.Lock()
	delete(b.vhState, msg.Host)
	delete(b.vhAuto, msg.Host)
	b.mu.Unlock()

	w.WriteHeader(http.StatusOK)
}

// handleOKTouch: Lua tells us "this IP is active and has cfm_ok cookie, extend okState".
// POST /nginx/ok/touch { "ip":"1.2.3.4", "host":"example.com", "scope":"web", "ttl_sec":600 }
func (b *NginxBridge) handleOKTouch(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// If okState is disabled, no-op (still 200 so Lua doesn't spam logs)
	if b.cfg.OkIPTTL <= 0 {
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "disabled": true})
		return
	}

	var msg nginxOKTouchMsg
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	ip := strings.TrimSpace(msg.IP)
	host := normalizeHost(msg.Host)
	scope := strings.TrimSpace(msg.Scope)
	if ip == "" || host == "" || scope == "" {
		http.Error(w, "bad fields", http.StatusBadRequest)
		return
	}

	ttl := time.Duration(msg.TTLSec) * time.Second
	if ttl <= 0 {
		ttl = b.cfg.OkIPTTL
	}

	now := time.Now()
	exp := now.Add(ttl)

	b.mu.Lock()
	// A revoked clearance (clearance_revoke.go) earns no solved-ok: the touch
	// comes from a cookie the edge has not learned to refuse yet.
	if scope == "web" && b.clearanceRevokedLocked(ip, now) {
		b.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "revoked": true})
		return
	}
	b.okState[okStateKey{IP: ip, Host: host, Scope: scope}] = exp
	b.mu.Unlock()

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "ttl_sec": int(ttl.Seconds())})
}

// handleObserve: the edge reports an observed request outcome (e.g. WAF returned 403).
// POST /nginx/observe { "ip":"1.2.3.4", "host":"a.com", "uri":"/x", "method":"get", "status":403, "reason":"PAY_XSS" }
func (b *NginxBridge) handleObserve(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}

	// Defensive: cap body size (avoid abuse over the socket)
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)

	var msg nginxObserveMsg
	dec := json.NewDecoder(bufio.NewReader(r.Body))
	if err := dec.Decode(&msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	ip := strings.TrimSpace(msg.IP)
	if ip == "" {
		http.Error(w, "bad fields", http.StatusBadRequest)
		return
	}

	host := normalizeHost(msg.Host)
	uri := strings.TrimSpace(msg.URI)
	method := strings.ToLower(strings.TrimSpace(msg.Method))
	status := msg.Status
	reason := strings.TrimSpace(msg.Reason)
	wafRuleID := msg.WAFRuleID
	ua := boundStr(strings.TrimSpace(msg.UA), accessMaxUA)

	// Sanity: allow 100..599
	if status < 100 || status > 599 {
		status = 0
	}

	// Fire hook (do not block bridge). Dispatched async — InjectObserved
	// writes history rows and runs the ingest pipeline, either of which
	// can spike well past the Lua client's decision_timeout_ms.
	// A WAF test address's 403s are not counted (WAF_TEST_IPS): a test run
	// must not grow into a 403-flood decision.
	if onObserve := b.observeHook(); onObserve != nil && !b.IsWAFTestIP(ip) {
		b.dispatchHook(func() {
			onObserve(ip, host, uri, method, status, reason, wafRuleID, ua)
		})
	}

	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

// handleEventsBatch receives queued Lua events in a single HTTP call.
//
// Lua's event flusher accumulates non-critical bridge events (observe, ok/touch,
// ip push) in a shared dict queue and flushes them as a JSON batch every
// CFM_EVENT_FLUSH_INTERVAL_SEC (default 1s). This handler processes all events
// in-process without N individual socket round-trips.
//
// Wire format:
//
//	POST /nginx/events/batch
//	{
//	  "events": [
//	    { "p": "/nginx/observe",  "b": "{\"ip\":\"1.2.3.4\",...}", "t": 1712345678.123 },
//	    { "p": "/nginx/ok/touch", "b": "{\"ip\":\"5.6.7.8\",\"ttl_sec\":1800}", "t": ... },
//	    ...
//	  ]
//	}
func (b *NginxBridge) handleEventsBatch(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}

	// Generous cap: 64 events × ~512 bytes ≈ 32KB typical; allow up to 256KB.
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)

	var batch struct {
		Events []struct {
			P string  `json:"p"` // original path: "/nginx/observe", "/nginx/ok/touch", "/nginx/ip"
			B string  `json:"b"` // original JSON payload (pre-encoded by Lua)
			T float64 `json:"t"` // enqueue timestamp (informational only)
		} `json:"events"`
	}
	if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	processed := 0
	now := time.Now()

	for _, ev := range batch.Events {
		path := strings.TrimSpace(ev.P)
		body := ev.B
		if path == "" || body == "" {
			continue
		}

		switch path {

		case "/nginx/observe":
			var msg nginxObserveMsg
			if err := json.Unmarshal([]byte(body), &msg); err != nil {
				continue
			}
			ip := strings.TrimSpace(msg.IP)
			host := normalizeHost(msg.Host)
			if ip == "" {
				continue
			}
			uri := strings.TrimSpace(msg.URI)
			method := strings.ToLower(strings.TrimSpace(msg.Method))
			status := msg.Status
			if status < 100 || status > 599 {
				status = 0
			}
			reason := strings.TrimSpace(msg.Reason)
			wafRuleID := msg.WAFRuleID
			ua := boundStr(strings.TrimSpace(msg.UA), accessMaxUA)
			if onObserve := b.observeHook(); onObserve != nil {
				b.dispatchHook(func() {
					onObserve(ip, host, uri, method, status, reason, wafRuleID, ua)
				})
			}
			processed++

		case "/nginx/ok/touch":
			if b.cfg.OkIPTTL <= 0 {
				processed++ // disabled; no-op but count as processed
				continue
			}
			var msg nginxOKTouchMsg
			if err := json.Unmarshal([]byte(body), &msg); err != nil {
				continue
			}
			ip := strings.TrimSpace(msg.IP)
			host := normalizeHost(msg.Host)
			scope := strings.TrimSpace(msg.Scope)
			if ip == "" || host == "" || scope == "" {
				continue
			}
			ttl := time.Duration(msg.TTLSec) * time.Second
			if ttl <= 0 {
				ttl = b.cfg.OkIPTTL
			}
			exp := now.Add(ttl)
			b.mu.Lock()
			if scope != "web" || !b.clearanceRevokedLocked(ip, now) { // see handleOKTouch
				b.okState[okStateKey{IP: ip, Host: host, Scope: scope}] = exp
			}
			b.mu.Unlock()
			processed++

		case "/nginx/ip":
			var msg nginxIPMsg
			if err := json.Unmarshal([]byte(body), &msg); err != nil {
				continue
			}
			if msg.IP == "" || (msg.Action != "challenge" && msg.Action != "challenge_v2" && msg.Action != "block" && msg.Action != "logonly") {
				continue
			}
			ttl := time.Duration(msg.TTLSec) * time.Second
			if ttl <= 0 {
				ttl = b.cfg.DefaultTTL
			}
			reason := strings.TrimSpace(msg.Reason)
			msg.Host = normalizeHost(msg.Host)
			msg.URI = strings.TrimSpace(msg.URI)
			msg.Method = strings.ToLower(strings.TrimSpace(msg.Method))

			// Same challenge_v2 handling as handleIPPush: store plain
			// "challenge", record the per-IP rung mark, keep the verbatim
			// tier for OnTrigger.
			storeAction := msg.Action
			if msg.Action == "challenge_v2" {
				storeAction = "challenge"
				MarkChallengeV2IP(msg.IP)
			}

			if msg.Action != "logonly" {
				b.mu.Lock()
				b.ipState[msg.IP] = b.pushedIPEntryLocked(msg.IP, storeAction, now.Add(ttl), reason, msg.WAFRuleID)
				b.mu.Unlock()
			}
			if onTrigger := b.triggerHook(); reason != "" && onTrigger != nil {
				ip, action, host, uri, method, wafRuleID := msg.IP, msg.Action, msg.Host, msg.URI, msg.Method, msg.WAFRuleID
				ua, referer, ct, fp := msg.UA, msg.Referer, msg.ContentType, msg.Fingerprint
				also := sanitizeAlsoRuleIDs([]int(msg.AlsoRuleIDs), wafRuleID)
				cfw := sanitizeCFWorker(msg.CFWorker)
				b.dispatchHook(func() {
					onTrigger(ip, action, reason, ttl, host, uri, method, wafRuleID, ua, referer, ct, fp, also, cfw)
				})
			}
			processed++

		default:
			// Unknown event path — skip silently for forward compatibility.
			continue
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"ok":        true,
		"processed": processed,
		"total":     len(batch.Events),
	})
}

func (b *NginxBridge) handleWAFExcluded(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	host := normalizeHost(r.URL.Query().Get("host"))
	uri := strings.TrimSpace(r.URL.Query().Get("uri"))
	excluded := false
	if b.IsWAFExcluded != nil {
		excluded = b.IsWAFExcluded(host, uri)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"excluded": excluded})
}

func (b *NginxBridge) handleWAFExcludedMeta(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	hasAny := false
	if b.HasWAFExcludes != nil {
		hasAny = b.HasWAFExcludes()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"has_any": hasAny})
}

func (b *NginxBridge) handleWAFExcludes(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	items := make([]excludeEntry, 0)
	if b.ListWAFExcludes != nil {
		list := b.ListWAFExcludes()
		if r.URL.Query().Get("client") != "1" {
			// A Lua that does not know country_in / asn_in would apply such an
			// entry to every client.
			list = everyClient(list)
		}
		for _, e := range list {
			if strings.TrimSpace(e.Type) == "" || strings.TrimSpace(e.Value) == "" {
				continue
			}
			items = append(items, e)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"entries": items})
}

// handleClamExcludes returns the per-vhost ClamAV upload-scan override set.
// Polled by configs/lua/cfm_clamav.lua, which FLIPS a listed host relative to
// the global CLAM_SCAN_DEFAULT (opt-out when the default is ON, opt-in when it
// is OFF). Host entries only (upload scanning is a whole-vhost on/off).
//
// The edge reader (cfm_clamav.lua fetch_overrides) is a minimal HTTP parser
// that splits on CRLFCRLF and decodes the remainder, so it needs a
// Content-Length-delimited body. net/http auto-chunks once a response exceeds
// its ~2KB write buffer (~25 entries here), which that parser can't decode — so
// marshal first and set Content-Length explicitly to guarantee no chunking at
// any list size.
func (b *NginxBridge) handleClamExcludes(w http.ResponseWriter, r *http.Request) {
	b.serveClamHostEntries(w, r, b.ListClamScanOverrides)
}

// handleClamModeOverrides serves the per-vhost mode-flip set for
// cfm_clamav.lua — same wire contract as the scan overrides.
func (b *NginxBridge) handleClamModeOverrides(w http.ResponseWriter, r *http.Request) {
	b.serveClamHostEntries(w, r, b.ListClamModeOverrides)
}

func (b *NginxBridge) serveClamHostEntries(w http.ResponseWriter, r *http.Request, list func() []excludeEntry) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	items := make([]excludeEntry, 0)
	if list != nil {
		for _, e := range list() {
			if strings.TrimSpace(e.Type) == "" || strings.TrimSpace(e.Value) == "" {
				continue
			}
			items = append(items, e)
		}
	}
	buf, err := json.Marshal(map[string]any{"entries": items})
	if err != nil {
		http.Error(w, "encode", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
	_, _ = w.Write(buf)
}

// handleHTTP3Config returns the per-vhost HTTP/3 opt-in list. Polled by
// every nginx worker every ~60s via configs/lua/cfm_h3_config.lua. The
// payload is intentionally minimal — just the list of hosts (exact and
// wildcard) that should have Alt-Svc advertised. Default for every other
// vhost is "no Alt-Svc" → browsers stay on HTTP/2.
func (b *NginxBridge) handleHTTP3Config(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	hosts := make([]string, 0)
	if b.ListHTTP3Hosts != nil {
		for _, h := range b.ListHTTP3Hosts() {
			h = strings.TrimSpace(h)
			if h != "" {
				hosts = append(hosts, h)
			}
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"hosts": hosts})
}

// handleCacheConfig returns the per-vhost Site Cache policy feed (armed vhosts
// plus opt-out rows — see ListCachePolicy). Polled by configs/lua/cfm_cache.lua
// every ~60s; it drives the edge's per-vhost cache gates. The body is
// marshalled to a buffer and sent with an explicit Content-Length so the
// minimal Lua cosocket reader is never handed a chunked-encoded body (the same
// requirement the clam-override handlers document).
func (b *NginxBridge) handleCacheConfig(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	rows := make([]CachePolicyRow, 0)
	if b.ListCachePolicy != nil {
		if got := b.ListCachePolicy(); got != nil {
			rows = got
		}
	}
	buf, err := json.Marshal(map[string]any{"entries": rows})
	if err != nil {
		http.Error(w, "encode", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(buf)))
	_, _ = w.Write(buf)
}

// maxWAFStatsRows bounds how many (hour,host) rows a single /nginx/waf/stats
// push may fan out into per-row persistence hooks. The edge flusher snapshots
// at most get_keys(2000) buckets per push (cfm.lua maybe_flush_waf_insp), so
// this ceiling sits far above any legitimate batch; excess rows from a
// compromised/buggy edge are dropped rather than dispatched.
const maxWAFStatsRows = 8192

// handleWAFStats accepts the periodic snapshot pushed by Lua's
// maybe_flush_waf_insp. The body is {"rows":[{hour_unix, host, count}, ...]}
// with absolute counts per (hour, host); Go upserts each row idempotently.
//
// Set via b.OnWAFStats; if no consumer is wired the request is accepted
// silently to avoid Lua spamming retries during config reload.
func (b *NginxBridge) handleWAFStats(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	// Defensive: cap body size (and, below, row count). The edge flusher
	// snapshots at most get_keys(2000) buckets per push and clamps each row's
	// host to the DNS max (cfm.lua waf_insp_incr), so a legit batch is <=2000
	// rows of <=~0.3KB each (<~0.6MB total). This ceiling sits well above that
	// — no real flush is rejected — while a compromised/buggy edge that ignores
	// those bounds can't spike RSS by streaming a hundreds-of-MB rows array.
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)

	var msg nginxWAFStatsMsg
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if onWAFStats := b.wafStatsHook(); onWAFStats != nil && len(msg.Rows) > 0 {
		// Copy fields out of the request-scope slice; dispatch one hook per
		// row so each persistence call is independent. Cap the fan-out at
		// maxWAFStatsRows (far above the edge's own get_keys(2000) snapshot).
		for i := range msg.Rows {
			if i >= maxWAFStatsRows {
				break
			}
			hr, host, cnt := msg.Rows[i].HourUnix, msg.Rows[i].Host, msg.Rows[i].Count
			b.dispatchHook(func() {
				onWAFStats(hr, host, cnt)
			})
		}
	}
	w.WriteHeader(http.StatusOK)
}

// maxCacheStatsRows bounds how many per-vhost rows a single /nginx/cache/stats
// push may hand to the hook. The edge keys only ARMED policies, of which the
// store holds at most maxSiteCacheEntries — the bound is that, not less (it
// was 4096, so on a store past that some armed vhosts never got stats);
// excess rows from a buggy/compromised edge are dropped.
const maxCacheStatsRows = maxSiteCacheEntries

// maxCacheStatsBody bounds a /nginx/cache/stats push body (see handleCacheStats).
const maxCacheStatsBody = 4 << 20

// handleCacheStats accepts the periodic Site Cache snapshot pushed by Lua's
// cfm_cache.lua schedule_stats_flush_if_needed. Body: {"rows":[{host, counts:{status:count,…}}]}
// with absolute counts per armed vhost; Go upserts each row idempotently.
//
// Set via b.OnCacheStats; if no consumer is wired the request is accepted
// silently so the edge does not spin on retries during a config reload.
func (b *NginxBridge) handleCacheStats(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	// Cap body size. The edge pushes one row per armed policy key (at most
	// maxSiteCacheEntries), each a host of up to 253 bytes plus seven counters
	// (14 digits at most as cjson writes them): ~130 bytes for a typical host
	// (5000 rows measured at ~0.64 MB), ~445 at worst, so ~2.2 MB — above the
	// 2 MiB this used to be, which would have rejected the WHOLE push. The
	// ceiling only stops a compromised edge streaming a huge array.
	r.Body = http.MaxBytesReader(w, r.Body, maxCacheStatsBody)

	var msg nginxCacheStatsMsg
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	if fn := b.cacheStatsHook(); fn != nil && len(msg.Rows) > 0 {
		rows := msg.Rows
		if len(rows) > maxCacheStatsRows {
			rows = rows[:maxCacheStatsRows]
		}
		// ONE hook event per push, not one per row: a push of a few thousand
		// rows used to overflow the hook queue (hookQueueSize) and drop the
		// excess, leaving those vhosts without stats.
		b.dispatchHook(func() {
			for i := range rows {
				// Per row: one panicking row must not drop the rest of the
				// push (the drainer recovers per event, and this is one).
				func() {
					defer func() {
						if r := recover(); r != nil {
							logging.Logf("[nginx_bridge] cache stats hook panic on %q: %v", siteCacheAuditClip(rows[i].Host, 256), r)
						}
					}()
					fn(rows[i].Host, rows[i].ints())
				}()
			}
		})
	}
	w.WriteHeader(http.StatusOK)
}

func (b *NginxBridge) handleStatus(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(b.Status())
}

// handleSnapshot returns active ip/vhost actions and ordered traffic rules for
// local Lua-side enforcement. Intended for periodic refresh (not per-request).
func (b *NginxBridge) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	if !b.checkToken(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}

	now := time.Now()
	resp := nginxSnapshotResp{
		IPs:         make([]nginxSnapshotIP, 0),
		Vhosts:      make([]nginxSnapshotVhost, 0),
		Rules:       make([]TrafficRule, 0),
		WAFExcludes: make([]excludeEntry, 0),
		TSUnix:      now.Unix(),
	}

	b.mu.RLock()
	for ip, e := range b.ipState {
		if e.Expires.After(now) {
			resp.IPs = append(resp.IPs, nginxSnapshotIP{
				IP:     ip,
				Action: e.Action,
			})
		}
	}
	for h, e := range b.vhState {
		if e.Expires.After(now) {
			resp.Vhosts = append(resp.Vhosts, nginxSnapshotVhost{
				Host:   h,
				Action: e.Action,
			})
		}
	}
	b.mu.RUnlock()

	if b.ListTrafficRules != nil {
		resp.Rules = b.ListTrafficRules()
	}
	if b.ListWAFExcludes != nil {
		resp.WAFExcludes = everyClient(b.ListWAFExcludes())
	}
	sort.Slice(resp.IPs, func(i, j int) bool {
		if resp.IPs[i].IP != resp.IPs[j].IP {
			return resp.IPs[i].IP < resp.IPs[j].IP
		}
		return resp.IPs[i].Action < resp.IPs[j].Action
	})
	sort.Slice(resp.Vhosts, func(i, j int) bool {
		if resp.Vhosts[i].Host != resp.Vhosts[j].Host {
			return resp.Vhosts[i].Host < resp.Vhosts[j].Host
		}
		return resp.Vhosts[i].Action < resp.Vhosts[j].Action
	})
	sort.Slice(resp.WAFExcludes, func(i, j int) bool {
		if resp.WAFExcludes[i].Type != resp.WAFExcludes[j].Type {
			return resp.WAFExcludes[i].Type < resp.WAFExcludes[j].Type
		}
		return resp.WAFExcludes[i].Value < resp.WAFExcludes[j].Value
	})
	resp.Version = snapshotVersion(resp.IPs, resp.Vhosts, resp.Rules, resp.WAFExcludes)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (b *NginxBridge) checkToken(r *http.Request) bool {
	// Fail-closed: an empty token means misconfigured — reject all requests
	// rather than leaving the socket unauthenticated.
	if b.cfg.Token == "" {
		return false
	}
	return r.Header.Get("X-CFM-Token") == b.cfg.Token
}

// vhostEntryLocked returns the live vhost-wide entry covering host: an exact
// match first, else a wildcard — "*.example.com" (suffix) or "cpanel.*"
// (prefix-label). The ONE vhost matcher: the decision path and the solve
// provenance (challengeSources) both read through it, so "which vhost entry
// covers this host" cannot be answered two ways. Caller holds b.mu (R or W).
func (b *NginxBridge) vhostEntryLocked(host string, now time.Time) (bridgeVhostEntry, bool) {
	if h, ok := b.vhState[host]; ok && h.Expires.After(now) {
		return h, true
	}
	if host == "" {
		return bridgeVhostEntry{}, false
	}
	for pat, e := range b.vhState {
		if !e.Expires.After(now) {
			continue
		}
		if len(pat) > 2 && pat[:2] == "*." {
			suf := pat[1:] // ".example.com"
			if len(host) > len(suf) && host[len(host)-len(suf):] == suf {
				return e, true
			}
		} else if strings.HasSuffix(pat, ".*") {
			base := pat[:len(pat)-2] // "cpanel"
			if base != "" && strings.HasPrefix(host, base+".") {
				return e, true
			}
		}
	}
	return bridgeVhostEntry{}, false
}

// autoNoteMaxRide caps how far a note rides its host's challenge entry
// (NoteVhostAutoSource): far enough for an automatic challenge's own TTL
// (37m suspicious_vhost, 1h vhost_config), never a long manual arm's.
const autoNoteMaxRide = time.Hour

// NoteVhostAutoSource records that automatic vhost-challenge source (e.g.
// suspicious_vhost) is active on host. Keyed on the WRITER host only — the
// reader resolves a www. host to its apex's notes too, as the bridge expands
// an apex challenge to www — so a www. host's own tick iteration can never
// erase what its apex's iteration noted.
//
// The note lives until the later of ttl and the host's live challenge entry
// (capped at autoNoteMaxRide): the tier ends with the challenge it
// accompanies, or when the tick drops the source (DropVhostAutoSource, the
// moment it turns off), not when a re-note is merely late. Before
// 2026-11-18 it lived ttl alone (2–10 min), and every webdetector run that
// timed out (qualityweb: ~270 a day) let it lapse while the challenge was
// still served — a farm IP rejected at v2 passed three seconds later.
func (b *NginxBridge) NoteVhostAutoSource(host, source string, ttl time.Duration) {
	if b == nil || !b.cfg.Enabled || source == "" || ttl <= 0 {
		return
	}
	host = normalizeHost(host)
	if host == "" {
		return
	}
	now := time.Now()
	exp := now.Add(ttl)
	b.mu.Lock()
	// The covering entry through the bridge's own matcher (vhostEntryLocked,
	// the one the resolver and the src= snapshot read): a host challenged by
	// a wildcard entry — the default CHALLENGE_VHOST list is webmail.*,
	// whm.*, cpanel.* — has no exact-key entry of its own.
	if h, ok := b.vhostEntryLocked(host, now); ok && h.Action == "challenge" {
		ride := h.Expires
		if limit := now.Add(autoNoteMaxRide); ride.After(limit) {
			ride = limit
		}
		if ride.After(exp) {
			exp = ride
		}
	}
	if b.vhAuto == nil {
		b.vhAuto = make(map[string]map[string]time.Time)
	}
	srcs := b.vhAuto[host]
	if srcs == nil {
		srcs = make(map[string]time.Time, 2)
		b.vhAuto[host] = srcs
	}
	srcs[source] = exp
	b.mu.Unlock()
}

// DropVhostAutoSource forgets an automatic source host noted, the moment the
// tick sees it turn off. The common case — nothing to drop — takes only the
// RLock (the tick calls this for every candidate host every cycle).
func (b *NginxBridge) DropVhostAutoSource(host, source string) {
	if b == nil || source == "" {
		return
	}
	host = normalizeHost(host)
	b.mu.RLock()
	_, has := b.vhAuto[host][source]
	b.mu.RUnlock()
	if !has {
		return
	}
	b.mu.Lock()
	if srcs := b.vhAuto[host]; srcs != nil {
		delete(srcs, source)
		if len(srcs) == 0 {
			delete(b.vhAuto, host)
		}
	}
	b.mu.Unlock()
}

// GetIPDecision returns the current action and reason for an IP from the
// in-process state. Used by the challenge server (post-intercept logging) and
// by challengePageExempt. Returns ("", "") if the IP has no active entry.
func (b *NginxBridge) GetIPDecision(ip string) (action, reason string) {
	if b == nil {
		return "", ""
	}
	b.mu.RLock()
	e, ok := b.ipState[ip]
	b.mu.RUnlock()
	if !ok || time.Now().After(e.Expires) {
		return "", ""
	}
	return e.Action, e.Reason
}
