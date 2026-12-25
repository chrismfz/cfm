// internal/webdetector/webdetector_config.go
package webdetector

import (
	"path/filepath"
	"strings"
	"time"
)

// defaultStateDir and defaultLogDir are where FillDefaults puts every store and
// log path a Config leaves empty. They are vars so a test binary can point them
// at a temp dir before any Engine is built: tests build engines from sparse
// Configs, and with literal defaults every one of them read and wrote the LIVE
// stores — a test run as root on a CFM node replaced the operator's manual
// challenges and WAF excludes with test data. Production never changes them.
var (
	defaultStateDir = "/var/lib/cfm"
	defaultLogDir   = "/var/log/cfm"
)

// SetDefaultDirsForTest points every store and log path a Config leaves empty
// at dir and returns a func that restores the previous dirs. For tests in OTHER
// packages that build an Engine (this package's own tests are redirected once,
// in TestMain): call it from that package's TestMain, so no test there can
// reach the live defaults, and per test (t.Cleanup(restore)) for a fresh store
// each. Not safe while tests run in parallel.
func SetDefaultDirsForTest(dir string) (restore func()) {
	prevState, prevLog := defaultStateDir, defaultLogDir
	defaultStateDir, defaultLogDir = dir, dir
	return func() { defaultStateDir, defaultLogDir = prevState, prevLog }
}

func defaultStatePath(name string) string { return filepath.Join(defaultStateDir, name) }
func defaultLogPath(name string) string   { return filepath.Join(defaultLogDir, name) }

type IPScoreRule struct {
	Action   string
	MinScore float64
}

// Config is the full configuration for the webdetector engine.
// It is built from [webdetector] in detectors.conf by the detector register.
type Config struct {
	// Log ingestion
	Mode      string // "file" | "folder"
	LogPath   string // file mode: TSV log path
	LogDir    string // folder mode: directory root
	Recursive bool   // folder mode: recurse into subfolders (cpanel domlogs)
	Glob      string // folder mode: glob match for filenames, e.g. "*.log" (optional)
	// StartAtEnd controls first-open behavior when no resume state exists.
	// true tails from EOF; false replays existing lines from BOF.
	StartAtEnd bool

	Every       time.Duration // detector tick interval
	Window      time.Duration // short-window horizon (sliding)
	Cooldown    time.Duration // reserved for future alert gating
	SampleLimit int           // max sample lines per host for drilldown

	// Enrichment
	UseEnrich  bool
	UsePTR     bool
	EnrichDirs []string

	// Long-window scoring
	LongFactor int     // how many short windows ~= long horizon (e.g. 10)
	MinScore   float64 // minimum suspicious score (DefaultMinScore when unset)

	// API
	APIListen string // "127.0.0.1:9070" etc.

	// Challenge token used to sign/verify browser challenge tokens.
	// Source: [webdetector] CHALLENGE_TOKEN, resolved by the detectors manager
	// through internal/hostsecrets (/var/lib/cfm/secrets; created once, from
	// detectors.conf when it carries a token, else generated).
	ChallengeToken string

	// Challenge server listener (plain HTTP; the edge proxies to it as the
	// cfm_challenge upstream). The legacy HTTPS listener is retired.
	ChallengeHTTPListen string

	// Separate access log for per-request challenge HTTP lines ([challenge_http] ...).
	// If empty, [challenge_http] continues to go to the main challenges log.
	ChallengeAccessLogPath string // CHALLENGE_ACCESS_LOG = /var/log/cfm/challenge.access.log

	// Challenge server abuse blocking (based on challenge.access.log behavior)
	ChallengeAbuseEnabled  bool          // CHALLENGE_ABUSE_ENABLED = 1
	ChallengeAbuseWindow   time.Duration // CHALLENGE_ABUSE_WINDOW  = 10s
	ChallengeAbuseBadN     int           // CHALLENGE_ABUSE_BAD_N   = 15
	ChallengeAbuseBlockTTL time.Duration // CHALLENGE_ABUSE_BLOCK_TTL = 1h
	ChallengeAbuseCooldown time.Duration // CHALLENGE_ABUSE_COOLDOWN  = 30m

	// Challenge emit controls
	ChallengeLog    bool // controls [challenge] logging
	ChallengeNotify bool // controls Alert emissions for challenge actions

	// Optional: log extremely noisy per-request suppressed entries (cooldown/excluded).
	// Default: false.
	ChallengeLogSuppressed bool

	// In-path edge (cfm-edge) bridge
	// OPENRESTY_MODE is deprecated and ignored: the edge decision bridge is
	// always on (docs/edge-unification-plan.md Phase 1).
	OpenRestySock        string        // EDGE_SOCK (formerly OPENRESTY_SOCK); stock /var/run/cfm/cfm_nginx.sock, the edge Lua's path
	OpenRestyToken       string        // EDGE_TOKEN (formerly OPENRESTY_TOKEN); the token itself lives in /var/lib/cfm/secrets
	OpenRestyOkIPTTL     time.Duration // EDGE_OK_IP_TTL (formerly OPENRESTY_OK_IP_TTL), default 0 = cookie-only (no IP ok-state)
	OpenRestyBridgeTrace bool          // EDGE_BRIDGE_TRACE (formerly OPENRESTY_BRIDGE_TRACE) = 0|1

	// How long the solved cookie (cfm_ok) should live (challenge server).
	// If 0, detector register will default it to CHALLENGE_COOLDOWN.
	ChallengeCookieLife time.Duration // CHALLENGE_COOKIE_LIFE = 10m
	ChallengeCooldown   time.Duration // CHALLENGE_COOLDOWN = 10m

	// Sliding clearance: when true, every accepted request re-mints the
	// cfm_clearance cookie with a fresh exp = now + ChallengeCookieLife so
	// active users (cPanel, webmail, phpMyAdmin) don't get re-challenged
	// mid-session. When false, the original exp baked at issuance stands.
	// Default: true.
	ChallengeCookieRefresh bool // CHALLENGE_COOKIE_REFRESH = 1

	// Log one-line expiry when a challenged CID wasn't solved before TTL.
	// Default: true.
	ChallengeLogExpired bool

	// IP threshold detectors
	IP404Count int
	IP403Count int

	// WAF-origin 403s reported via POST /nginx/observe (the edge's cfm_waf.lua).
	// Counted separately so a distinct threshold and alert kind (WEB/403WAF) can be used.
	IP403WAFCount int // IP403WAF_COUNT; 0 = off (the default)

	// 40x combo detector (403+404) with optional unique-path gating.
	IP40xComboCount       int
	IP40xComboUniquePaths int
	// IP40xFloodMinSharePct gates the 40x flood hard-bans (404_flood, 403_flood
	// and 40x_combo) on the error SHARE of the IP's traffic: a ban fires only
	// when the detector's 40x count is at least this percent of the IP's total
	// requests in the window. A scanner enumerating paths is almost all 40x; a
	// legit heavy client (content migration, headless frontend, dashboard) does
	// bulk 2xx with incidental 40x and stays under the floor. Unset (0) defaults
	// to 25; a NEGATIVE value disables the gate (count/unique-path only, the
	// pre-2026-07 behaviour). Does NOT gate 403waf_flood (WAF-origin 403s are a
	// genuine attack signal, not incidental errors).
	IP40xFloodMinSharePct int
	Ignore40xPrefixes     []string // optional: "/.well-known/", "/robots.txt", ...

	AgentList  []string // substrings (lowercased)
	AgentCount int

	// Malicious path probes (webshell/env/uploader/etc)
	MalPathList  []string // substrings or paths (lowercased)
	MalPathFile  string   // optional file with one entry per line
	MalPathCount int

	// NEW CHALLENGE RULES//
	ChallengePathsList []string // loaded from CHALLENGE_PATHS_FILE

	ChallengePathsEnabled bool          // CHALLENGE_PATHS
	ChallengePathsFile    string        // CHALLENGE_PATHS_FILE
	ChallengePathsCount   int           // CHALLENGE_PATHS_COUNT (optional threshold)
	ChallengePathsTTL     time.Duration // CHALLENGE_PATHS_TTL (optional)

	// Additional challenge triggers (all optional; 0 disables)
	ChallengeIPRPSMin       float64 // CHALLENGE_RPS_TOTAL_MIN (per-IP rps)
	ChallengeIP4xxRPSMin    float64 // CHALLENGE_RPS_4XX_MIN
	ChallengeIP5xxRPSMin    float64 // CHALLENGE_RPS_5XX_MIN
	ChallengeIPErrRatioMin  float64 // CHALLENGE_ERR_RATIO_MIN (err/total where err=4xx+5xx)
	ChallengeIPPostRatioMin float64 // CHALLENGE_POST_RATIO_MIN (POST/total)
	ChallengeIPNoUAMin      int     // CHALLENGE_NO_UA_MIN (empty/"-" UA hits)

	// UA churn: a client (firewall.CountKey) with MIN+ distinct User-Agent
	// strings over the WINDOW, summed across hosts. Tooling rotates UAs; real
	// browsers do not (though a carrier NAT can look the same). Log-only
	// unless CHALLENGE_UNIQUA_MODE = enforce (operator, 2026-12-08). The
	// malformed-burst rule (CHALLENGE_MALFORMED_*) was retired that day.
	ChallengeIPUniqUAMin  int           // CHALLENGE_UNIQUA_MIN (0 = off)
	ChallengeIPUniqUATTL  time.Duration // CHALLENGE_UNIQUA_TTL: the challenge's / the would_challenge dedupe's life
	ChallengeIPUniqUACap  int           // CHALLENGE_UNIQUA_CAP: distinct UAs kept per address per bucket
	ChallengeIPUniqUAMode string        // CHALLENGE_UNIQUA_MODE: "log" (default) | "enforce"

	// --- VHOST-wide challenge modes ---

	// Manual panic mode: challenge every IP that hits these vhosts (or their subdomains).
	// Example: "victim.com, *.victim.com"
	ChallengeVHost []string // CHALLENGE_VHOST

	// Ignore list for vhost-wide actions (wins over manual+auto).
	// Example: "api.mybank.gr"
	ChallengeVHostIgnore []string // CHALLENGE_VHOST_IGNORE

	// Absolute host bypass (wins over *all* challenge actions, including per-IP).
	// Use sparingly (typically for API/healthcheck hosts that must never be challenged).
	// Example: "api.mybank.gr, health.example.com, *.internal.example.com"
	ChallengeHostBypass []string // CHALLENGE_HOST_BYPASS

	// Auto under-attack mode using long-window suspicious scoring.
	ChallengeSuspiciousVHost     bool          // CHALLENGE_SUSPICIOUS_VHOST (1/0)
	ChallengeSuspiciousScoreOn   float64       // CHALLENGE_SUSPICIOUS_VHOST_SCORE_ON
	ChallengeSuspiciousScoreOff  float64       // CHALLENGE_SUSPICIOUS_VHOST_SCORE_OFF
	ChallengeSuspiciousMinUniqIP int           // CHALLENGE_SUSPICIOUS_VHOST_MIN_UNIQIP
	ChallengeSuspiciousHolddown  time.Duration // CHALLENGE_SUSPICIOUS_VHOST_HOLDDOWN

	// Volume floor: a vhost below this request-rate cannot auto-arm a challenge
	// via the SCORE path, no matter how "botty" its ratios look — a site doing
	// <N rps is not under a ratio-driven volume attack. It adds the request-rate
	// dimension the score itself ignores at vhost scale (its refs are
	// server-scale, so per-vhost RPS never moves it). It deliberately does NOT
	// gate the uniqIP modes (uniqip_on/uniqip_max), which exist to catch
	// DISTRIBUTED attacks — many unique IPs at low per-vhost RPS — where a low
	// rate is expected and must still arm.
	// 0 disables the floor (default). MinRPSEnforce=false makes it LOG-ONLY:
	// arming is unchanged but every trip that WOULD fall below the floor is
	// logged (action=would_suppress_below_rps_floor), so the floor can be tuned
	// from real numbers before it enforces. Set MinRPSEnforce=true to actually
	// suppress sub-floor trips.
	ChallengeSuspiciousMinRPS        float64 // CHALLENGE_SUSPICIOUS_VHOST_MIN_RPS (0=off)
	ChallengeSuspiciousMinRPSEnforce bool    // CHALLENGE_SUSPICIOUS_VHOST_MIN_RPS_ENFORCE (false=logonly)

	// P2 (docs/challenge-arming.md §5.4; decided 2026-12-11): the score alone
	// no longer arms a vhost. Off (the default), a score_on trip arms nothing
	// and is logged as action=would_arm_score_only; the uniqIP triggers arm
	// as before. Why: in six daily reads (12-05 to 12-11) people passed under
	// a score-only arm in every read (karagilanis 117 on 12-09), and twice a
	// people's vhost read over the bar even without the exempt crawlers
	// (anastasiadi 12-08, tospitakimou 12-10), so P3's score_nc does not spare
	// them. On restores the score_on arm.
	ChallengeSuspiciousScoreArm bool // CHALLENGE_SUSPICIOUS_VHOST_SCORE_ARM (default false)

	// 2026-12-24 (docs/challenge-arming.md §1.4): what keeps an automatic arm
	// on. Both off by default. CountOwn counts the challenge page's and the
	// verify's requests as the vhost's own traffic, as before (armReadings);
	// ScoreHold lets a score over SCORE_OFF hold an arm whose crowd has gone
	// (scoreHolds). Why off: 13 days on 8 nodes, of the readings past the
	// holddown 24 % read cooled without the own requests, 5 % more were held
	// by the score alone.
	ChallengeSuspiciousCountOwn  bool // CHALLENGE_SUSPICIOUS_VHOST_COUNT_OWN (default false)
	ChallengeSuspiciousScoreHold bool // CHALLENGE_SUSPICIOUS_VHOST_SCORE_HOLD (default false)

	// Abuse-shadow: entity-level abuse signals (docs/challenge.md §11). They
	// write structured lines to /var/log/cfm/cfm.abuse_shadow.log for burn-in,
	// so thresholds can be tuned from real data before promoting to a real
	// challenge. Log-only but for two: form_abuse's would_arm can write the
	// automatic form arm (form_autoarm.go), and ref_join feeds the confirm ask
	// (challenge_confirm_ask.go).
	AbuseShadow              bool // ABUSE_SHADOW (master; default on since 2026-12-06)
	AbuseShadowRateOutlier   bool // ABUSE_SHADOW_RATE_OUTLIER (Signal C + the per-IP page/asset maps; default on)
	AbuseShadowDatacenter    bool // ABUSE_SHADOW_DATACENTER (log the DC-ASN feature alongside; default on)
	AbuseShadowGoodbotExempt bool // ABUSE_SHADOW_GOODBOT_EXEMPT (FCrDNS good-bot; default on)
	// Signal C knobs: an IP is a rate outlier when its rps ≥ max(FLOOR, K×vhost
	// median) on a vhost with ip_skew ≥ SKEW and ≥ MINREQ requests from that IP.
	AbuseShadowRateK       float64 // ABUSE_SHADOW_RATE_K (multiplier vs vhost median)
	AbuseShadowRateFloor   float64 // ABUSE_SHADOW_RATE_FLOOR (absolute rps floor)
	AbuseShadowRateSkewMin float64 // ABUSE_SHADOW_RATE_SKEW_MIN (min max/median concentration)
	AbuseShadowRateMinReq  int     // ABUSE_SHADOW_RATE_MINREQ (min per-IP requests)
	// Cost tier (tier=cost on the line): an outlier with no static asset in the
	// window whose origin seconds / window seconds is ≥ this (default 0.5).
	AbuseShadowRateCost float64 // ABUSE_SHADOW_RATE_COST

	// Abuse-shadow Signal F (facet / query-cardinality expansion): a vhost-level
	// LOG-ONLY signal that sees what PathDiversity is blind to. PathDiversity =
	// distinct BASE paths / total, so a faceted-URL flood (few base paths, huge
	// distinct query strings — e.g. 805k `?filter_category=` URLs on 2 base paths)
	// collapses to unique_paths≈2 and reads as "benign". This signal counts
	// distinct FULL URLs (path+query) and flags a vhost whose distinct-URL count is
	// large AND dwarfs its distinct base-path count (facet expansion). Nothing here
	// challenges/blocks — it stamps a per-vhost badge and writes a structured line.
	// Gated under AbuseShadow (master), default-on with it so no per-node edit is
	// needed to start collecting once ABUSE_SHADOW=1 is already set.
	AbuseShadowFacet             bool    // ABUSE_SHADOW_FACET (default on under ABUSE_SHADOW)
	AbuseShadowFacetMinURLs      int     // ABUSE_SHADOW_FACET_MIN_URLS (floor on distinct full URLs)
	AbuseShadowFacetMinExpansion float64 // ABUSE_SHADOW_FACET_MIN_EXPANSION (distinct URLs / distinct paths)
	AbuseShadowFacetCap          int     // ABUSE_SHADOW_FACET_CAP (per-bucket distinct-URL set cap)

	// Abuse-shadow Signal G (origin cost pressure): a vhost-level LOG-ONLY signal
	// that flags a vhost whose origin is returning a high fraction of 5xx under real
	// load — the SYMPTOM of the malicious flood (the 256k×500 origin collapse), as
	// opposed to facet which sees the request-shape cause. Reuses the per-bucket 5xx
	// counters already collected (no ingest cost), so it is effectively free to
	// compute. Vhost-level, badge-only (`cost_pressure` field / `cost` pill); NEVER
	// challenges or blocks. Gated under AbuseShadow, default-on with it.
	AbuseShadowCost        bool    // ABUSE_SHADOW_COST (default on under ABUSE_SHADOW)
	AbuseShadowCostMinFrac float64 // ABUSE_SHADOW_COST_MIN_FRAC (5xx / total must be ≥ this)
	AbuseShadowCostMinReq  int     // ABUSE_SHADOW_COST_MIN_REQ (min requests, guards tiny vhosts)
	AbuseShadowCostMinRPS  float64 // ABUSE_SHADOW_COST_MIN_RPS5XX (absolute 5xx rps floor)

	// Abuse-shadow Signal H (datacenter-ASN fraction, verified-gated): a vhost-level
	// LOG-ONLY signal for the fraction of a vhost's requests coming from datacenter/
	// cloud ASNs that are NOT verified good bots — a corroborating feature for
	// cloud-hosted scraper/proxy floods. VERIFIED-GATED: FCrDNS-verified crawlers
	// (Google/Meta/Bing…) are datacenter but legitimate, so they are excluded from
	// the suspicious count — without this a heavily-Googlebot-crawled shop would read
	// as ~100% datacenter. This is a FEATURE only: origin is never innocence and
	// datacenter-ASN alone NEVER drives an adverse decision (CLAUDE.md §6). Nothing
	// here challenges or blocks. Gated under AbuseShadow, default-on with it.
	AbuseShadowDCFrac        bool    // ABUSE_SHADOW_DCFRAC (default on under ABUSE_SHADOW)
	AbuseShadowDCFracMinFrac float64 // ABUSE_SHADOW_DCFRAC_MIN_FRAC (dc reqs / total must be ≥ this)
	AbuseShadowDCFracMinReq  int     // ABUSE_SHADOW_DCFRAC_MIN_REQ (min total requests, guards tiny vhosts)
	AbuseShadowDCFracMinIPs  int     // ABUSE_SHADOW_DCFRAC_MIN_IPS (min distinct datacenter IPs — a spread, not one)

	// Signal P (post_solve, abuse_shadow_post_solve.go): one LOG-ONLY line per
	// solve with what the client did on the vhost in the 5 minutes after it.
	// Default on under the AbuseShadow master.
	AbuseShadowPostSolve bool // ABUSE_SHADOW_POST_SOLVE

	// Signal L (cluster_suspect, abuse_shadow_cluster.go): LOG-ONLY lines for
	// a vhost's device-shape cluster of no-input solves from many clients.
	// Default on under the AbuseShadow master.
	AbuseShadowCluster bool // ABUSE_SHADOW_CLUSTER

	// The ref join (signal=ref_join, challenge_v2_refjoin.go): LOG-ONLY
	// lines for a solve whose page's resources came, with its signature,
	// from another network. Default on under the AbuseShadow master.
	AbuseShadowRefJoin bool // ABUSE_SHADOW_REF_JOIN

	// Optional: volume-based (uniqIP) auto under-attack mode with hysteresis.
	// Useful for sophisticated crawlers that avoid errors but spray many unique IPs.
	ChallengeSuspiciousUniqIP    bool // CHALLENGE_SUSPICIOUS_VHOST_UNIQIP (1/0)
	ChallengeSuspiciousUniqIPOn  int  // CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_ON
	ChallengeSuspiciousUniqIPOff int  // CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_OFF
	ChallengeSuspiciousUniqIPMax int  // CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_MAX (hard cap; optional)

	// CHALLENGE_SUSPICIOUS_VHOST_UNIQIP_EXEMPT (default 1): leave the clients a
	// vhost-wide challenge cannot reach (bypass list, verified good bot,
	// exclude file) and those an armed country / ASN / ip policy already holds
	// out of UniqueIPs — vhostChallengeExemptClient, policyHoldsClient. 0 counts
	// every client, as before 2026-10-27.
	ChallengeSuspiciousUniqIPExempt bool

	// Under-Attack Mode (I1): per-vhost challenge-efficacy detector, log-only.
	// Escalates a CHALLENGED vhost whose challenge is being defeated to
	// UNDER_ATTACK and emits a notification. See docs/under-attack-mode.md.
	UnderAttack             bool          // UNDER_ATTACK (master; detector runs when set)
	UnderAttackDryRun       bool          // UNDER_ATTACK_DRYRUN (state+notify, no enforcement — I1 has none yet)
	UnderAttackSolvesMin    int           // UNDER_ATTACK_SOLVES_MIN (distinct solving IPs/min = "farm solving")
	UnderAttackConfirmTicks int           // UNDER_ATTACK_CONFIRM_TICKS (consecutive ticks before entering)
	UnderAttackHolddown     time.Duration // UNDER_ATTACK_HOLDDOWN (pressure below floor this long to exit)
	UnderAttackRuleTTL      time.Duration // UNDER_ATTACK_RULE_TTL (TTL of auto/draft rules; reserved for I3+)
	// UnderAttackOverrideTTL is how long an operator's `attack on` holds (and
	// the challenge it arms with it) when the call names no ttl
	// (UNDER_ATTACK_OVERRIDE_TTL, default 6h; under_attack_overrides.go).
	UnderAttackOverrideTTL time.Duration
	// UnderAttackOverrideStorePath persists the `attack on` overrides across a
	// reload / restart (default <state dir>/webdetector_attack_overrides.json).
	UnderAttackOverrideStorePath string
	UnderAttackErrFloor     float64       // UNDER_ATTACK_ERR_FLOOR (leg 3 error-ratio floor)
	UnderAttackBotCeil      float64       // UNDER_ATTACK_BOT_CEIL (leg 4 self-declared-bot ceiling)

	// I2 campaign fingerprinter (shadow-only): proposes candidate deny predicates
	// for under-attack vhosts and scores coverage × (1 − collision) against a
	// rolling per-vhost baseline. Nothing enforced.
	UnderAttackFingerprint    bool    // UNDER_ATTACK_FINGERPRINT (run the fingerprinter)
	UnderAttackFPCoverageMin  float64 // UNDER_ATTACK_FP_COVERAGE_MIN (would-arm coverage floor)
	UnderAttackFPCollisionMax float64 // UNDER_ATTACK_FP_COLLISION_MAX (would-arm collision ceiling)

	// -------------------------------------------------------------------
	// NEW: unique-based challenge filters (phase 1: challenge-only)
	// -------------------------------------------------------------------
	// per-IP: many unique paths in short window -> challenge
	ChallengeIPUniqPathsEnabled bool          // CHALLENGE_IP_UNIQPATHS_ENABLED
	ChallengeIPUniqPathsMin     int           // CHALLENGE_IP_UNIQPATHS_MIN
	ChallengeIPUniqPathsTTL     time.Duration // CHALLENGE_IP_UNIQPATHS_TTL
	ChallengeIPUniqPathsCap     int           // CHALLENGE_IP_UNIQPATHS_CAP (memory safety)

	// per-IP: many unique hosts in short window -> challenge (scanner/vhost enumeration)
	ChallengeIPUniqHostsEnabled bool          // CHALLENGE_IP_UNIQHOSTS_ENABLED
	ChallengeIPUniqHostsMin     int           // CHALLENGE_IP_UNIQHOSTS_MIN
	ChallengeIPUniqHostsTTL     time.Duration // CHALLENGE_IP_UNIQHOSTS_TTL
	ChallengeIPUniqHostsCap     int           // CHALLENGE_IP_UNIQHOSTS_CAP

	// per-vhost: many unique paths in short window -> challenge vhost (bridge)
	ChallengeVhostUniqPathsEnabled bool          // CHALLENGE_VHOST_UNIQPATHS_ENABLED
	ChallengeVhostUniqPathsMin     int           // CHALLENGE_VHOST_UNIQPATHS_MIN
	ChallengeVhostUniqPathsOff     int           // CHALLENGE_VHOST_UNIQPATHS_OFF (hysteresis)
	ChallengeVhostUniqPathsTTL     time.Duration // CHALLENGE_VHOST_UNIQPATHS_TTL
	ChallengeVhostUniqPathsCap     int           // CHALLENGE_VHOST_UNIQPATHS_CAP (early stop)

	// Subnet-based challenge mode (behavioral, low-and-slow rotators)
	ChallengeSubnetEnabled       bool          // CHALLENGE_SUBNET_ENABLED
	ChallengeSubnetPrefixV4      int           // CHALLENGE_SUBNET_PREFIX_V4 (default 24)
	ChallengeSubnetMinIPs        int           // CHALLENGE_SUBNET_MIN_IPS
	ChallengeSubnetMinReq        int           // CHALLENGE_SUBNET_MIN_REQ
	ChallengeSubnetMinUniqPath   int           // CHALLENGE_SUBNET_MIN_UNIQPATH
	ChallengeSubnetMinUniqHost   int           // CHALLENGE_SUBNET_MIN_UNIQHOST
	ChallengeSubnetTTL           time.Duration // CHALLENGE_SUBNET_TTL
	ChallengeSubnetCap           int           // CHALLENGE_SUBNET_CAP
	ChallengeSubnetSameHost      bool          // CHALLENGE_SUBNET_SAME_HOST
	ChallengeSubnetGoodBotExempt bool          // CHALLENGE_SUBNET_GOODBOT_EXEMPT (default 1)
	ChallengeGoodBotExempt       bool          // CHALLENGE_GOODBOT_EXEMPT (default 1): never serve a challenge to an FCrDNS-verified good bot
	ChallengeCrawlerFiles        bool          // CHALLENGE_CRAWLER_FILES (default 1): robots.txt / sitemaps / llms.txt / ads.txt pass an automatic vhost arm (isCrawlerFileRequest)

	// Historical store (SQLite file; old JSONL file at same path is removed and recreated as SQLite)
	HistoryEnabled       bool          // HISTORY_ENABLED
	HistoryDBPath        string        // HISTORY_DB_PATH
	HistoryRetentionDays int           // HISTORY_RETENTION_DAYS
	HistoryPruneEvery    time.Duration // HISTORY_PRUNE_EVERY
	HistoryMaxRows       int           // HISTORY_MAX_ROWS (row cap, newest kept; 0 = uncapped)

	// Dynamic excludes persisted on disk (JSON) and editable via CLI/API.
	ChallengeExcludeStorePath string // CHALLENGE_EXCLUDE_STORE_PATH
	WAFExcludeStorePath       string // WAF_EXCLUDE_STORE_PATH
	// ChallengeManualStorePath persists operator-set MANUAL vhost challenges
	// (host → expiry/reason) so a long TTL survives a daemon restart. Auto
	// challenges are score-driven and self-restore, so they need no on-disk
	// state; only the manual, operator-intended ones do.
	ChallengeManualStorePath  string        // CHALLENGE_MANUAL_STORE_PATH
	// ChallengeV2AutoVhost is the parsed CHALLENGE_V2_AUTO_VHOST: the
	// automatic vhost-challenge sources whose challenge runs at the v2 tier
	// (suspicious_vhost, uniqpaths_short, vhost_config, under_attack). Empty
	// = none (the zero Config arms nothing; the register supplies the
	// shipped default).
	ChallengeV2AutoVhost []string
	ClamScanOverrideStorePath string        // CLAM_SCAN_OVERRIDE_STORE_PATH (per-vhost ClamAV upload-scan opt-out)
	ClamModeOverrideStorePath string        // CLAM_MODE_OVERRIDE_STORE_PATH (per-vhost async/inline mode flip)
	ClamSigIgnoreStorePath    string        // CLAM_SIGIGNORE_STORE_PATH (per-signature ClamAV excludes, global + per-vhost)
	HTTP3OverridesStorePath   string        // HTTP3_OVERRIDES_STORE_PATH (per-vhost H3 opt-in)
	TrafficRulesStorePath     string        // TRAFFIC_RULES_STORE_PATH
	// ChallengeAccessStorePath persists the Challenge Access-Control allow-list
	// (multi-dimension per-vhost challenge exemptions; see challenge_access.go).
	ChallengeAccessStorePath  string        // CHALLENGE_ACCESS_STORE_PATH
	// SiteCacheStorePath persists the per-vhost Site Cache policy (opt-in
	// static/micro edge caching; see site_cache.go, docs/site-cache-design.md).
	SiteCacheStorePath        string        // SITE_CACHE_STORE_PATH
	IPScoreRules              []IPScoreRule // IP_SCORE_RULES = block:0.90,challenge:0.75

	// UA emergency control surface (bot-top).
	// JSON snapshot consumed by the Lua enforcement layer, plus an
	// append-only lifecycle audit log.
	UAEmergencyStorePath string // UA_EMERGENCY_STORE_PATH
	UAEmergencyAuditLog  string // UA_EMERGENCY_AUDIT_LOG
}

// Effective arm defaults for the auto suspicious-vhost mode. Named so the
// log-only Track-1 fused score (abuse_shadow_fused.go) can fall back to the SAME
// values when it evaluates a shadow-only config where these are left at 0 (the
// FillDefaults normalization below only sets them when the live arm is enabled) —
// no divergent literal (CLAUDE.md §5).
// DefaultMinScore is the long-window suspicious-score floor when
// [webdetector] MIN_SCORE is unset: the config default, the detectors
// register's default and the /suspicious API's fallback, all one value.
const DefaultMinScore = 0.60

const (
	defaultChallengeSuspiciousScoreOn   = 0.70
	defaultChallengeSuspiciousMinUniqIP = 80
)

// FillDefaults ensures sane defaults if some fields are zero.
func (c *Config) FillDefaults() {
	if c.Every <= 0 {
		c.Every = 5 * time.Second
	}
	if c.Window <= 0 {
		c.Window = 120 * time.Second
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 10 * time.Minute
	}
	if c.SampleLimit <= 0 {
		c.SampleLimit = 20
	}
	if c.LongFactor <= 0 {
		c.LongFactor = 10
	}
	if c.MinScore <= 0 {
		c.MinScore = DefaultMinScore
	}
	if c.APIListen == "" {
		c.APIListen = "127.0.0.1:9070"
	}
	if c.ChallengeExcludeStorePath == "" {
		c.ChallengeExcludeStorePath = defaultStatePath("webdetector_challenge_excludes.json")
	}
	if c.WAFExcludeStorePath == "" {
		c.WAFExcludeStorePath = defaultStatePath("webdetector_waf_excludes.json")
	}
	if c.UnderAttackOverrideStorePath == "" {
		c.UnderAttackOverrideStorePath = defaultStatePath("webdetector_attack_overrides.json")
	}
	if c.ChallengeManualStorePath == "" {
		c.ChallengeManualStorePath = defaultStatePath("webdetector_manual_challenges.json")
	}
	if c.ClamScanOverrideStorePath == "" {
		c.ClamScanOverrideStorePath = defaultStatePath("webdetector_clam_overrides.json")
	}
	if c.ClamModeOverrideStorePath == "" {
		c.ClamModeOverrideStorePath = defaultStatePath("webdetector_clam_mode_overrides.json")
	}
	if c.ClamSigIgnoreStorePath == "" {
		c.ClamSigIgnoreStorePath = defaultStatePath("webdetector_clam_sigignore.json")
	}
	if c.HTTP3OverridesStorePath == "" {
		c.HTTP3OverridesStorePath = defaultStatePath("webdetector_http3_overrides.json")
	}
	if c.TrafficRulesStorePath == "" {
		c.TrafficRulesStorePath = defaultStatePath("webdetector_traffic_rules.json")
	}
	if c.ChallengeAccessStorePath == "" {
		c.ChallengeAccessStorePath = defaultStatePath("webdetector_challenge_access.json")
	}
	if c.SiteCacheStorePath == "" {
		c.SiteCacheStorePath = defaultStatePath("webdetector_site_cache.json")
	}
	if c.UAEmergencyStorePath == "" {
		c.UAEmergencyStorePath = defaultStatePath("ua_emergency.json")
	}
	if c.UAEmergencyAuditLog == "" {
		c.UAEmergencyAuditLog = defaultLogPath("ua_emergency.log")
	}
	if c.HistoryDBPath == "" {
		c.HistoryDBPath = defaultStatePath("webdetector-history.db")
	}
	if c.HistoryPruneEvery <= 0 {
		c.HistoryPruneEvery = time.Hour
	}
	if c.HistoryRetentionDays < 0 {
		c.HistoryRetentionDays = 0
	}
	if c.Glob == "" {
		c.Glob = "*.log"
	}
	// Default: write per-request challenge access lines to a separate file.
	// This keeps cfm.challenges.log focused on higher-level [challenge] events.
	if c.ChallengeAccessLogPath == "" {
		c.ChallengeAccessLogPath = defaultLogPath("challenge.access.log")
	}
	if c.ChallengeCooldown <= 0 {
		c.ChallengeCooldown = 10 * time.Minute
	}

	// Safe defaults (disabled unless enabled explicitly)
	if c.ChallengeAbuseWindow <= 0 {
		c.ChallengeAbuseWindow = 10 * time.Second
	}
	if c.ChallengeAbuseBadN <= 0 {
		c.ChallengeAbuseBadN = 15
	}
	if c.ChallengeAbuseBlockTTL < 0 {
		c.ChallengeAbuseBlockTTL = 8 * time.Hour
	}
	if c.ChallengeAbuseCooldown <= 0 {
		c.ChallengeAbuseCooldown = 30 * time.Minute
	}

	// Edge solved-ok IP/host/scope cache TTL.
	// 0 means cookie-only and must not be defaulted here.
	// Detector registration is responsible for missing-key defaults.
	if c.OpenRestyOkIPTTL < 0 {
		c.OpenRestyOkIPTTL = 0
	}

	c.ChallengePathsFile, _ = ResolveChallengePathsFile(c.ChallengePathsFile)
	if c.ChallengePathsCount <= 0 {
		c.ChallengePathsCount = 1 // challenge on first hit by default
	}
	if c.ChallengePathsTTL <= 0 {
		c.ChallengePathsTTL = 30 * time.Minute
	}

	// Challenge logging defaults
	// - Suppressed is noisy -> default off
	// - Expired is useful -> default on
	if !c.ChallengeLogSuppressed {
		// keep default false
	}
	if !c.ChallengeLogExpired {
		c.ChallengeLogExpired = true
	}

	// Defaults for auto suspicious vhost mode (only meaningful when enabled).
	if c.ChallengeSuspiciousVHost {
		if c.ChallengeSuspiciousScoreOn <= 0 {
			c.ChallengeSuspiciousScoreOn = defaultChallengeSuspiciousScoreOn
		}
		// If OFF not set, default to ON-0.10 (but never below 0).
		if c.ChallengeSuspiciousScoreOff <= 0 {
			off := c.ChallengeSuspiciousScoreOn - 0.10
			if off < 0 {
				off = 0
			}
			c.ChallengeSuspiciousScoreOff = off
		}
		if c.ChallengeSuspiciousMinUniqIP <= 0 {
			c.ChallengeSuspiciousMinUniqIP = defaultChallengeSuspiciousMinUniqIP
		}
		if c.ChallengeSuspiciousHolddown <= 0 {
			c.ChallengeSuspiciousHolddown = 10 * time.Minute
		}
	}

	// Defaults for uniqIP-based auto mode (only meaningful when enabled).
	if c.ChallengeSuspiciousUniqIP {
		if c.ChallengeSuspiciousUniqIPOn <= 0 {
			c.ChallengeSuspiciousUniqIPOn = 300
		}
		if c.ChallengeSuspiciousUniqIPOff <= 0 {
			// default: 60% of ON
			off := int(float64(c.ChallengeSuspiciousUniqIPOn) * 0.60)
			if off < 1 {
				off = 1
			}
			c.ChallengeSuspiciousUniqIPOff = off
		}
		// Max is optional (0 disables)
		if c.ChallengeSuspiciousUniqIPMax < 0 {
			c.ChallengeSuspiciousUniqIPMax = 0
		}
	}

	// Defaults for Under-Attack Mode (only meaningful when enabled). A zero
	// ConfirmTicks/Holddown/floor would make the detector fire on the first
	// tick or never exit, so backstop them even if a partial config sets the
	// master without the rest.
	if c.UnderAttack {
		if c.UnderAttackSolvesMin <= 0 {
			c.UnderAttackSolvesMin = 15
		}
		if c.UnderAttackConfirmTicks <= 0 {
			c.UnderAttackConfirmTicks = 3
		}
		if c.UnderAttackHolddown <= 0 {
			c.UnderAttackHolddown = 30 * time.Minute
		}
		if c.UnderAttackRuleTTL <= 0 {
			c.UnderAttackRuleTTL = 6 * time.Hour
		}
		if c.UnderAttackOverrideTTL <= 0 {
			c.UnderAttackOverrideTTL = defaultAttackOverrideTTL
		}
		if c.UnderAttackErrFloor <= 0 {
			c.UnderAttackErrFloor = 0.5
		}
		if c.UnderAttackBotCeil <= 0 {
			c.UnderAttackBotCeil = 0.05
		}
		if c.UnderAttackFPCoverageMin <= 0 {
			c.UnderAttackFPCoverageMin = 0.60
		}
		if c.UnderAttackFPCollisionMax <= 0 {
			c.UnderAttackFPCollisionMax = 0.005
		}
	}

	// ----------------------------
	// Defaults for unique-filters (only if enabled)
	// ----------------------------
	if c.ChallengeIPUniqPathsEnabled {
		if c.ChallengeIPUniqPathsMin <= 0 {
			c.ChallengeIPUniqPathsMin = 120
		}
		if c.ChallengeIPUniqPathsTTL <= 0 {
			c.ChallengeIPUniqPathsTTL = 20 * time.Minute
		}
		if c.ChallengeIPUniqPathsCap <= 0 {
			c.ChallengeIPUniqPathsCap = 512
		}
	}

	if c.ChallengeIPUniqHostsEnabled {
		if c.ChallengeIPUniqHostsMin <= 0 {
			c.ChallengeIPUniqHostsMin = 10
		}
		if c.ChallengeIPUniqHostsTTL <= 0 {
			c.ChallengeIPUniqHostsTTL = 30 * time.Minute
		}
		if c.ChallengeIPUniqHostsCap <= 0 {
			c.ChallengeIPUniqHostsCap = 128
		}
	}

	if c.ChallengeVhostUniqPathsEnabled {
		if c.ChallengeVhostUniqPathsMin <= 0 {
			c.ChallengeVhostUniqPathsMin = 1500
		}
		if c.ChallengeVhostUniqPathsOff <= 0 {
			off := int(float64(c.ChallengeVhostUniqPathsMin) * 0.60)
			if off < 1 {
				off = 1
			}
			c.ChallengeVhostUniqPathsOff = off
		}
		if c.ChallengeVhostUniqPathsTTL <= 0 {
			c.ChallengeVhostUniqPathsTTL = 20 * time.Minute
		}
		if c.ChallengeVhostUniqPathsCap <= 0 {
			c.ChallengeVhostUniqPathsCap = 5000
		}
	}

	if c.ChallengeSubnetEnabled {
		if c.ChallengeSubnetPrefixV4 <= 0 {
			c.ChallengeSubnetPrefixV4 = 24
		}
		if c.ChallengeSubnetMinIPs <= 0 {
			c.ChallengeSubnetMinIPs = 4
		}
		if c.ChallengeSubnetMinReq <= 0 {
			c.ChallengeSubnetMinReq = 25
		}
		if c.ChallengeSubnetMinUniqPath <= 0 {
			c.ChallengeSubnetMinUniqPath = 20
		}
		if c.ChallengeSubnetMinUniqHost <= 0 {
			c.ChallengeSubnetMinUniqHost = 1
		}
		if c.ChallengeSubnetTTL <= 0 {
			c.ChallengeSubnetTTL = 30 * time.Minute
		}
		if c.ChallengeSubnetCap <= 0 {
			c.ChallengeSubnetCap = 2048
		}
	}

	// UA churn defaults (only if enabled)
	if c.ChallengeIPUniqUAMin > 0 {
		if c.ChallengeIPUniqUATTL <= 0 {
			c.ChallengeIPUniqUATTL = 20 * time.Minute
		}
		if c.ChallengeIPUniqUACap <= 0 {
			c.ChallengeIPUniqUACap = 64
		}
	}

	// Sensible defaults for the 40x combo detector (window defaults to 120s).
	if c.IP40xComboCount > 0 {
		if c.IP40xComboUniquePaths <= 0 {
			c.IP40xComboUniquePaths = 20
		}
		if len(c.Ignore40xPrefixes) == 0 {
			c.Ignore40xPrefixes = []string{"/.well-known/", "/robots.txt", "/favicon.ico", "/sitemap", "/apple-touch-icon", "/manifest.json"}
		}
	}
	// Success-share floor applies to ALL 40x flood hard-bans (404_flood,
	// 403_flood, 40x_combo), each enabled independently — so default it whenever
	// any of them is on, not just the combo.
	if (c.IP404Count > 0 || c.IP403Count > 0 || c.IP40xComboCount > 0) && c.IP40xFloodMinSharePct == 0 {
		c.IP40xFloodMinSharePct = 25
	}
	if len(c.IPScoreRules) > 0 {
		out := make([]IPScoreRule, 0, len(c.IPScoreRules))
		for _, r := range c.IPScoreRules {
			act := strings.ToLower(strings.TrimSpace(r.Action))
			if act != "block" && act != "challenge" {
				continue
			}
			if r.MinScore < 0 || r.MinScore > 1 {
				continue
			}
			out = append(out, IPScoreRule{Action: act, MinScore: r.MinScore})
		}
		c.IPScoreRules = out
	}

}

// LongHorizon returns the long-window horizon duration.
func (c Config) LongHorizon() time.Duration {
	return time.Duration(c.LongFactor) * c.Window
}
