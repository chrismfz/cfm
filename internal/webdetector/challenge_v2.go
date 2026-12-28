package webdetector

// ChallengeV2 Rung 1 — the passive humanity check (E3; decision record
// docs/challenge.md §4; guardrails D5 in docs/challenge.md §1.2).
//
// The v1 PoW is pure CPU and the live solver farms SOLVE it. Rung 1 makes the
// same invisible challenge page also report passive environment/behaviour
// signals with the verify POST; the daemon scores them here. Nothing changes
// for a real user — no puzzle, no extra click, nothing visible.
//
// D5 is the contract this file exists to honour:
//   (a) SCOPE      — since 2026-11-25 every scored solve has TEETH: the
//                    named grains below, then the unsolicited and the all
//                    grains (challengeV2UnsolicitedArms, challengeV2AllArms;
//                    CHALLENGE_V2_ALL=0 restores this arm-only scope, D5
//                    amendment). Arm-only, the score has TEETH only for a
//                    solve covered by an
//                    operator-armed `challenge_v2` on SOME grain: the client's
//                    fingerprint (FingerprintPolicyForID), a fleet-armed
//                    country/ASN policy (GeoPolicyActionForIP), a v2-tier
//                    vhost challenge (challengeV2HostArmedVia: any manual
//                    arm, or an AUTOMATIC challenge whose source the node
//                    knob CHALLENGE_V2_AUTO_VHOST arms — challenge_v2_auto.go;
//                    TTL'd by the challenge itself; per vhost it goes with
//                    `challenge remove` / an exclude), or a
//                    rung mark a v2-tier source wrote when it challenged the
//                    client (challengeV2MarkCovers): per (ip,host) for a
//                    traffic rule with action challenge_v2 at decision time
//                    (its challenge is that request's host's), per IP for a
//                    WAF rule set to "challenge_v2" via its ip_push (its
//                    decision challenges the IP on every web host), per IP
//                    for the malpath challenge (CHALLENGE_PATHS,
//                    CHALLENGE_V2_PATHS); each is read for web-scope
//                    verifies only — same
//                    edge-authoritative ip/host inputs as the decision and
//                    verify paths; everyone else is scored shadow/log-only.
//   (b) ABSENCE    — a solve can fail ONLY on positive headless evidence
//                    (webdriver true, a software renderer, a self-contradicting
//                    report). A missing payload (old cached page, blocked JS,
//                    privacy browser) or missing individual signals can never
//                    fail a solve: absent openers score 0, and the one
//                    absence-shaped signal (no input events) is a capped
//                    AMPLIFIER that only adds onto an already-open score.
//   (c) RECOURSE   — a rejected solve gets 403 WITHOUT clearance; the page's
//                    own error path reloads into a fresh challenge, so failure
//                    is retry-able, never a silent wall. Deny-with-no-recourse
//                    stays a D2 decision, not this file's.
//   (d) VISIBILITY — every scored solve carries hs=/tells= on its solve log
//                    line, sig= with the signals exactly as the client
//                    reported them, and v2=<grain> naming the arm whenever
//                    one covers the solve (HumanitySuffix, both writers):
//                    an armed solve that PASSES must not read like a plain v1
//                    one, or a live tier looks like a forgotten one. A failing
//                    armed solve let through says why (v2_waived=<bot>,
//                    v2_rescued=input) with its failing hs=/tells= intact. A
//                    reject logs result=v2_reject (naming the grain), a
//                    would-fail unarmed solve emits signal=humanity
//                    verdict=would_v2 to the abuse shadow log (with
//                    v2_rescued=input when an arm would have let it through),
//                    and CHALLENGE_V2_DEBUG=1 adds an X-CFM-HS response
//                    header for DevTools-level inspection.
//
// Knobs ([webdetector], applied per reload by ConfigureChallengeV2):
//   CHALLENGE_V2_PASSIVE    (default 1) master for scoring + the armed gate
//   CHALLENGE_V2_FAIL_SCORE (default 100) the fail threshold
//   CHALLENGE_V2_DEBUG      (default 0) X-CFM-HS response header
//   CHALLENGE_V2_HW_TELLS   (default 1) kill switch for mobile_hw_lie / mac_hw_lie /
//                           linux_sw / mac_sw (ConfigureChallengeV2HWTells)
//   CHALLENGE_V2_OS_LIE     (default 1) the os_lie tell (challenge_v2_oslie.go)
//   CHALLENGE_V2_INPUT_RESCUE (default 1) kill switch for the real-input
//                           rescue (ConfigureChallengeV2InputRescue)
//   CHALLENGE_V2_AUTO_VHOST (default suspicious_vhost,uniqpaths_short,under_attack,vhost_config)
//                           the automatic vhost challenges that run at the v2
//                           tier (engine config; challenge_v2_auto.go)
//
// HONEST LIMITS (documented residuals, not oversights):
//   - The report is CLIENT-authored. A signal-aware farm can strip the body
//     or fabricate a clean one, and D5b makes "clean report" == pass by
//     design. Rung 1 therefore catches standard automation stacks (real
//     headless browsers ship webdriver=true and software GL unless
//     deliberately patched) and raises the farm's per-exit engineering cost —
//     it is a cost lever, not cryptographic proof of humanity. A stripped
//     body is at least VISIBLE (hs=- on the solve line, vs hs=0 for a scored
//     clean one), so evasion shows up in the burn-in data. A farm that
//     adapts, or runs real browsers on real hardware, scores clean by
//     construction: the lever there is its post-clearance behaviour
//     (cfm_pcw) and operator arms, not a harder check — the visible puzzle
//     was dropped 2026-09-29 (docs/challenge.md §13), and the
//     Rung-2 "confirm you're human" candidate is a fallback for a Rung-1
//     REJECT only.
//   - The armed gate's inputs (X-CFM-TLS for the fingerprint grain, the
//     verify host for the vhost grain) are trustworthy because verify is
//     reachable ONLY through the edge proxy: the challenge server binds
//     localhost (CHALLENGE_HTTP_LISTEN=127.0.0.1:9098) and the legacy per-IP
//     challenge-DNAT redirect — the one path where clients reached this
//     server directly and authored their own headers — is RETIRED
//     (docs/edge-unification-plan.md; the 9099 TLS listener is gone). The
//     reference edge confs' /__cfm_verify blocks clear+re-stamp X-CFM-TLS
//     AND re-stamp X-Forwarded-Host = $host, so solve.Host / the fp id are
//     edge-authoritative on current confs. Defense-in-depth residuals, not
//     live paths: (a) a deployed edge conf predating the XFH re-stamp leaves
//     solve.Host client-influenced — TELEMETRY only, the teeth still hold
//     because clearance is host-bound and validated against ngx.var.host in
//     cfm.lua; (b) an operator who re-binds CHALLENGE_HTTP_LISTEN off
//     localhost re-opens the direct-client path and with it every
//     client-authored-header caveat — don't.
//   - The verify's SCOPE (clearanceScope: X-CFM-Panel-Port / X-Forwarded-Port)
//     is edge-authoritative the same way: the panel listeners stamp their
//     port and, since 2026-09-29, the web /__cfm_verify locations clear both
//     headers, and the legacy "/verify" alias (reachable through cfm.lua's
//     generic challenge proxy, which clears none of them) is gone. It decides
//     whether a rung mark counts (web only) and whether a solve releases the
//     IP's bridge decision (web only). Residual, on a deployed web conf
//     predating that clear: a client claiming a panel port skips the mark
//     grain, but only earns a panel-scope cookie and releases nothing —
//     telemetry noise (the solve reads unarmed), not a way past a web
//     challenge.
//   - An FCrDNS-verified good bot is WAIVED at the gate (v2_waived=<name>),
//     under the same CHALLENGE_GOODBOT_EXEMPT that exempts it from the
//     challenge at decision time — and ONLY under the grains that exemption
//     already softens (challengeV2WaiverBar: geo, vhost). It typically reaches
//     the gate there because no verdict existed when the challenge was served
//     — the norm for a crawler on rotating first-seen IPs (a challenge
//     source that is never softened, e.g. a plain WAF challenge tier, is the
//     other way in; the waiver then just restores an unarmed host's
//     outcome) — so the waiver
//     may forward-confirm inline, bounded (verifiedBeforeReject): only for a
//     solve about to be rejected, and only when the solve's PTR is already
//     known and ends in a crawler's domain, so the lookup goes to the
//     crawler operator's own DNS, never a zone the client controls. FCrDNS
//     can't be forged. Google's user-triggered fetchers (google-proxy-*:
//     Read Aloud, Translate, link previews) no longer verify at all
//     (goodbot.onlyPrefixes, 2026-11-24): a client routed through one
//     passed a geo or vhost arm, and ~440 of them walked a forum on orion for
//     days. They are ordinary clients now; "google" still names Google's
//     special-case crawlers (rate-limited-proxy-*). A fingerprint
//     policy or a traffic-rule / WAF mark stays strict: the decision path
//     never softens those for good bots, and traffic rules deliberately
//     distrust the generic "google" name (verifiedBotForRules). A verify that
//     can't complete (slots busy, resolver down, PTR not resolved yet)
//     rejects as before (retry-able, D5c); a reject whose PTR claims a
//     crawler says why with v2_waiver_miss=<reason> (v2Waiver*).
//   - Real pointer input RESCUES a failing score with no certain tell and
//     a score of at most 100, not counting linux_sw's / mac_sw's share (so at
//     most 120 for a desktop Linux or Mac solve) nor os_lie's (v2_rescued=input, challengeV2InputRescue;
//     the cap is rescueMaxScore), under every grain — unlike
//     the good-bot waiver, whose question (is this a verified crawler?) the
//     decision path answers per grain, this one (is a person at the
//     controls?) is the question the rung itself asks. It exists because a
//     retry cannot change a Windows 7 PC's renderer (D5c). The readings are
//     client-authored: a farm that dispatches pointer events through CDP
//     gets trusted ones and is rescued — the same residual the Rung-2
//     confirm fallback carries, accepted over walling the humans out.
//   - A per-IP mark (WAF or malpath) bites only on a client that reaches the
//     verify. A client already holding a valid clearance cookie for the host
//     returns at cfm.lua Step 2b before the bridge decision is read. For the
//     MALPATH challenge the cookie is revoked (clearance_revoke.go), but the
//     edge learns of it on its next poll (~5 s, after the log-driven
//     detector's own lag), so a fast scanner gets that many requests in;
//     a WAF challenge_v2 hit on a cleared client is still downgraded at the
//     edge (post_clearance_action), never revoked. A rejected client that
//     waits out the malpath decision (CHALLENGE_PATHS_TTL, 10m shipped) is
//     not re-challenged while the sink's CHALLENGE_COOLDOWN holds (a malpath
//     hit inside ANOTHER rule's cooldown still sets the malpath decision
//     once: the sink's SetMalpathDecision, 2026-12-11) — except
//     that a failed visit holds the challenge for an hour and a second one
//     bans (CHALLENGE_V2_PATHS_REJECT_BAN, challenge_v2_paths_ban.go): a
//     client that never fails a verify (it stops at the challenge page)
//     still walks back in after the TTL.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/uaplausible"
)

// humanitySignals is the JSON body the challenge page posts with the verify.
// Pointer fields distinguish "reported" from "absent" — the D5(b) absence rule
// needs that distinction. Unknown fields are ignored (older/newer pages mix on
// a fleet).
type humanitySignals struct {
	V   int    `json:"v"`   // payload version
	WD  *bool  `json:"wd"`  // navigator.webdriver
	GLR string `json:"glr"` // WebGL UNMASKED_RENDERER (bounded client-side; re-bounded here)
	OW  *int   `json:"ow"`  // window.outerWidth
	OH  *int   `json:"oh"`  // window.outerHeight
	MTP *int   `json:"mtp"` // navigator.maxTouchPoints
	PTR *int   `json:"ptr"` // TRUSTED pointer-move events observed while solving (script-dispatched ones go to UT)
	TCH *int   `json:"tch"` // trusted touchstart events observed
	KEY *int   `json:"key"` // trusted keydown events observed
	// The four below are RETAINED readings: logged verbatim (sig= on the
	// solve line, payload.sig on the history row) to build the corpus from
	// real traffic, so a tell is written from measured distributions rather
	// than from memory. Since 2026-09-23 HC feeds two tells written from that
	// corpus (mobile_hw_lie, mac_hw_lie — see the weights below), and since
	// 2026-09-29 MV (with PTR) decides the real-input rescue
	// (challengeV2InputRescue) — never a tell: it can only clear a failing
	// score, never add to one. dm/dpr are still scored by nothing. They
	// were pointer-less and silently discarded until 2026-09-22 — a `dm`
	// absent on every Firefox then read as a reported 0.0, which is exactly
	// the absence/zero confusion the pointer convention above exists to
	// prevent, and which these tells depend on (an ABSENT hc is never a lie).
	MV  *float64 `json:"mv"`  // accumulated |movementX|+|movementY| of trusted events, px (page always sends it; 0 = no trusted movement)
	HC  *int     `json:"hc"`  // hardwareConcurrency
	DM  *float64 `json:"dm"`  // deviceMemory — Chrome-only, genuinely absent on Firefox/Safari
	DPR *float64 `json:"dpr"` // devicePixelRatio
	// raf (the average requestAnimationFrame delta) was retired 2026-12-04:
	// people and farms overlapped in a 6-node fleet read. An older page
	// that still sends it is fine: encoding/json ignores an unknown key.
	// Trajectory readings (2026-09-29, E4 step 2): the pointer PATH behind the
	// ptr/mv counts, retained like the four above and scored by NOTHING —
	// the corpus that would tighten the real-input rescue, measured before
	// any of it decides anything. Each is absent until the events that
	// define it happened (see the page's collector), never a fabricated zero.
	UT *int     `json:"ut"` // untrusted (script-dispatched) pointer-move events — excluded from ptr/mv and the rest
	CO *int     `json:"co"` // coalesced samples behind the delivered events; absent without getCoalescedEvents
	ST *float64 `json:"st"` // straightness: net displacement / path length (1 = one straight line); needs a path
	DJ *float64 `json:"dj"` // inter-event timing jitter: coefficient of variation of the gaps; needs 3 gaps
	MJ *float64 `json:"mj"` // the largest single-event |movementX|+|movementY|, px
	PD *float64 `json:"pd"` // ms from the first pointer-move event to the last; needs 2 events
	// hid (sent since 2026-10-22) was a corpus reading, 1 when the page
	// was hidden at POST time. Retired on 2026-12-07 after the 12-06 read
	// (progress journal): it ran at twice the farm's rate on people (4.9 %
	// vs 2.4 %, 11 days 1.75 % vs 0.7 %) and fed nothing. The page still
	// sends no ow/oh from a hidden page, so outer_zero cannot fire on a
	// minimized window; a "hid" key from a page loaded before the upgrade is
	// ignored (json.Unmarshal drops unknown keys).
	// The consistency readings' page side (2026-11-28,
	// challenge_v2_consistency.go), scored by NOTHING: the Intl time zone,
	// the first navigator.languages tag, the userAgentData Chromium major and
	// the screen / available screen size. Re-bounded and charset-checked by
	// sanitizeConsistency; an absent one is simply not reported.
	TZ  string `json:"tz"`
	LNG string `json:"lng"`
	UAB *int   `json:"uab"`
	SW  *int   `json:"sw"`
	SH  *int   `json:"sh"`
	SAW *int   `json:"saw"`
	SAH *int   `json:"sah"`
	// The canvas / font readings (2026-11-29, the same file), scored by
	// NOTHING: cvh, an 8-hex FNV-1a hash of a fixed 2D-canvas render (for
	// counting the networks that sent one render, cv_nets); fnt, a bitmask
	// of six OS fonts found by text measurement (fontNames). cvw (a fixed
	// string's text width) was retired 2026-12-04: a farm's value is its
	// environment, a population value like a fingerprint, not a tell; an
	// older page's cvw key is ignored by the decoder.
	CVH string `json:"cvh"`
	FNT *int   `json:"fnt"`
	// PXV is 1 when the page carries the pixel (challenge_v2_pixel.go); VC
	// is speechSynthesis.getVoices()'s count at POST time. Scored by NOTHING.
	PXV *int `json:"pxv"`
	PXS *int `json:"pxs"` // the image as the page saw it at the POST: 1 loaded, 2 error, 3 still pending
	RSP *int `json:"rsp"` // the resources the page saw completed (Resource Timing): bits css 1, bg 2, font 4 (challenge_v2_resources.go)
	RSW *int `json:"rsw"` // the resources that could still be on their way or not yet asked for, same bits
	VC  *int `json:"vc"`
	VL  *int `json:"vl"` // 1 once the voices list finished loading (voiceschanged, or a non-empty list)
	// The confirm button's click readings (challenge_v2_click.go), sent only
	// with the button's click, scored by NOTHING.
	CKT  *int   `json:"ckt"`
	CKMV *int   `json:"ckmv"`
	CKHV *int   `json:"ckhv"`
	CKDN *int   `json:"ckdn"`
	CKDX *int   `json:"ckdx"`
	CKDY *int   `json:"ckdy"`
	CKSX *int   `json:"cksx"`
	CKSY *int   `json:"cksy"`
	CKPT string `json:"ckpt"`
}

// Bounds for the retained readings. These exist for DIGIT SANITY only — a
// client-authored value reaches a log line and a durable history row, and a
// single 1e308 would be 300 characters of both. They are deliberately NOT a
// plausibility judgement: an anomalous but REPORTED reading (hc:0 and dpr:0
// from an embedded WebView, a throttled tab's huge rAF average) is exactly
// the environment evidence this corpus is being built to discover — the
// scorer's own outer_zero tell convicts on precisely that class of reported
// zero. Dropping such a reading would erase the tell AND make it
// indistinguishable from "the browser never reported it", which is the
// absence/zero confusion the pointer fields exist to prevent.
//
// So only what is not a reading at all is dropped: a negative, an absurd
// magnitude, and a positive below any real sensor resolution — the last of
// which is also what keeps sigRound's no-false-zero guarantee provable.
// JSON has no NaN/Inf literal (such a body fails to parse and scores as no
// payload), so these comparisons cannot be defeated by a non-number.
const (
	sigMaxInt      = 1_000_000 // ptr/tch/key/hc/ut/co
	sigMaxReading  = 1e9       // mv/dm/dpr/st/dj/mj/pd magnitude ceiling
	sigMinPositive = 1e-6      // below this a positive is not a reading
	sigMaxDecimals = 6         // fallback precision when display rounding would hit zero
	sigMVDecimals  = 1         // mv's display precision — also what the rescue compares
)

// The verify body bound is maxVerifyBodyBytes (challenge_server.go, 2 KB) —
// ONE bound, applied where the body is read (readVerifyBody). The page's
// payload is ~450 bytes; an over-cap read degrades to "no payload".

// Tell weights. Openers are POSITIVE evidence only (D5b); the threshold is
// deliberately sat so that any single medium-confidence opener PASSES:
// sw_renderer alone (60) is a real person on RDP/VDI, outer_zero alone (40)
// or touch_lie alone (50) can be an exotic-but-real setup. Only certain
// evidence (webdriver, a Headless UA token) or a corroborated combination
// crosses the default 100.
// The certain tells' names, shared by the scorer and the real-input rescue
// (which never clears either), so a rename cannot leave the rescue matching
// a name the scorer no longer writes.
const (
	tellNameWebdriver  = "webdriver"
	tellNameHeadlessUA = "headless_ua"
)

const (
	tellWebdriver  = 100 // navigator.webdriver === true: the standard says automation
	tellHeadlessUA = 100 // the UA itself declares HeadlessChrome/PhantomJS
	tellSWRenderer = 60  // SwiftShader/llvmpipe/software GL: headless/VM shaped, but real on RDP
	tellTouchLie   = 50  // claims a phone, reports zero touch points: the report contradicts the claim
	tellOuterZero  = 40  // reports outerWidth==outerHeight==0: no visible window
	ampNoInput     = 30  // zero pointer+touch+key events: AMPLIFIER only, never opens (D5b)

	// Device-claim contradictions written from the 2026-09-23 fleet corpus
	// (13 299 solves with sig, 7 nodes; docs/challenge.md §4, the hardware
	// tells). Labels independent of the tells: ~2 000 likely-human
	// solves (GR/CY consumer ISPs, non-bot UA, 195 vhosts) vs ~6 700 farm
	// solves (convicted fingerprint, non-GR, farm-shaped vhost). Each fired on
	// ZERO human solves. Weighted like touch_lie (the same class: the report
	// contradicts the claimed device), and scored as ONE group with it.
	tellMobileHWLie = 50 // UA claims a phone/tablet but hardwareConcurrency >= mobileHWLieMinCores — humans' mobiles report 4-10: 0/1 217 human, 42% of farm
	tellMacHWLie    = 50 // UA claims a Mac but hardwareConcurrency >= macHWLieMinCores — no Mac reports that many threads

	// The UA contradicts ITSELF: a legacy (EdgeHTML) Edge/12-18 token beside
	// Chrome/80+, a pairing no browser ever shipped
	// (uaplausible.LegacyEdgeOnModernChrome — the same matcher the verdict
	// uses). Measured 2026-09-29 (docs/challenge.md §4, "ua_lie"): every
	// such UA on the fleet, in WAF hits and in ~10 days of challenge solves, was
	// one Google Cloud scanner that solved at hs 0/70/90 and passed. A device
	// claim like the three above, so a UA switcher set to that string still
	// needs independent evidence to fail. UA-borne: scored with or without a
	// payload.
	tellUALie = 50

	// A desktop Linux UA (an X11 Linux platform — never Android, ChromeOS, a
	// mobile UA, a TV / cast device / car or a cloud browser:
	// uaClaimsDesktopLinux) reporting a SOFTWARE renderer (the sw_renderer
	// match): an OS prior on the renderer rather than a contradiction with
	// the claimed device, scored in the same group. Operator decision
	// 2026-11-10, E4 read 6 (docs/abuse-defense-progress.md): the convicted
	// farm fingerprint c28caa00 dropped its device-claim lies and passed at
	// exactly sw_renderer,no_input = 90 with an X11 Linux Chrome UA — 85 684
	// passes on four nodes vs 23 GR/CY consumer-ISP solves, all on the farm's
	// own fingerprints. A device-claim member like the four above (scored as
	// the group's max, once), so it never stacks with them: Linux +
	// sw_renderer = 80 still PASSES (D5b), and only no_input (110) or another
	// opener rejects. At the default fail score (any CHALLENGE_V2_FAIL_SCORE
	// above 80) it never decides a reject alone: the real-input rescue
	// discounts its share (osSWShare), so a solve with real input is
	// rescued exactly as it would be without it. At 61-80, Linux +
	// sw_renderer = 80 itself fails, even with some input below the bars. NOT a core-count tell — the
	// RDS/VDI rule below still holds; this reads the UA's OS claim against
	// the renderer, not hardwareConcurrency. Honest limit: the UA is
	// client-authored, so the farm can claim Windows, where sw_renderer,
	// no_input = 90 is the RDP human's profile and stays below the fail score
	// by D5b — the tell buys time, it closes nothing. Under the
	// CHALLENGE_V2_HW_TELLS kill switch.
	tellLinuxSW = 20
	// tellMacSW (2026-11-29): the same OS prior for a desktop Mac UA (the
	// "Macintosh" token, uaClaimsDesktopMac) on a software renderer: a Mac always
	// has a GPU, and SwiftShader is what a headless Chrome on a GPU-less
	// server reports. The move linux_sw's honest limit predicted: the farm
	// claimed another OS, here macOS (5.2.69.86: macOS Chrome UA,
	// angle-swiftshader, no_input, ua_ch=mismatch, tz Europe/Moscow on an NL
	// address, hs 90, passed). Measured on the fleet's challenges.log from
	// ~2026-11-07: Mac UA + software renderer ~2 600 passes and ~15 900
	// rejects from abroad (rigel's passes all exactly hs 90, from datacenter
	// ASNs: M247, Datacamp, HostRoyale, code200, trafficforce), 1 GR/CY
	// consumer solve (a Cosmote mobile client of unknown profile; under a
	// geo / vhost / all grain the confirm fallback gives such a solve the
	// Continue button). Scored like
	// linux_sw: a group member, so Mac + sw_renderer = 80 still PASSES and
	// only no_input or another opener rejects; the real-input rescue takes
	// its share off (osSWShare). Windows + software renderer is NOT a
	// candidate: it is the RDP human's profile (22 GR solves on mars alone).
	// Under the CHALLENGE_V2_HW_TELLS kill switch.
	tellMacSW = 20

	mobileHWLieMinCores = 16
	macHWLieMinCores    = 64
)

// THE DEVICE-CLAIM GROUP. touch_lie, mobile_hw_lie, mac_hw_lie and ua_lie
// say "this is not the device/browser the UA claims" — a contradiction with
// the claimed device — and linux_sw (since 2026-11-10) and mac_sw (since
// 2026-11-29) are OS priors on the renderer, scored the same way. One spoof trips several at once (DevTools phone emulation or a UA switcher on a
// 16-thread desktop reports zero touch points AND desktop core counts). Summed,
// a single exotic setup would reject on ONE fact, which D5b forbids. So every
// member that fires is still LISTED in tells (the log shows what was seen), but
// the group adds only its STRONGEST weight to hs, once. A rejection therefore
// needs evidence from outside the group. In the corpus every farm solve caught
// through the group also carried sw_renderer, so grouping cost no catch rate.
//
// A core count is only a contradiction where it is IMPOSSIBLE for the claimed
// device: a phone/tablet at 16+, a Mac at 64+. It is deliberately NOT one for
// a Windows/Linux UA, however high: a human on an RDS/VDI session host (the
// very user D5b's "sw_renderer alone passes" rule protects) reports the
// server's 64+ logical processors together with a software renderer —
// identical to a farm box, so no weight could separate them (review finding;
// it cost 2.6 points of farm catch, 48.6% → 46.0%).
//
// Measured and NOT adopted: an iOS UA reporting deviceMemory (Blink-only). It
// fired on 0 humans, but in the corpus it only ever co-fired with
// mobile_hw_lie, so it added nothing — and under the EU DMA a Blink-engine
// iOS browser may legitimately report it.

const defaultV2FailScore = 100

type challengeV2State struct {
	mu          sync.RWMutex
	enabled     bool
	failScore   int
	debug       bool
	shadowLines bool // emit would_v2 lines to the abuse-shadow log (rides ABUSE_SHADOW)
	// hwTells gates the device-claim hardware tells (mobile_hw_lie,
	// mac_hw_lie, since 2026-11-10 linux_sw and since 2026-11-29 mac_sw):
	// CHALLENGE_V2_HW_TELLS,
	// default on. A kill switch, not a burn-in flag — mobile_hw_lie and
	// mac_hw_lie were measured on a corpus before shipping, linux_sw on read
	// 6's farm and human counts — kept because they bite fleet-wide the
	// moment the binary lands (every WAF
	// challenge-tier rule is challenge_v2 by default, and those marks are
	// strict). Off, these four tells are not evaluated (touch_lie, ua_lie
	// and sw_renderer itself are unaffected). Read in the same snapshot as
	// the other knobs.
	hwTells bool
	// inputRescue gates the real-input rescue (challengeV2InputRescue):
	// CHALLENGE_V2_INPUT_RESCUE, default on. A kill switch — the rescue is
	// the one path that lets a FAILING score through every arm, so an
	// operator who sees farms learn it can take it away without a release.
	// Off, a failing armed solve is rejected (or waived) exactly as before
	// the rescue existed, and no surface carries v2_rescued.
	inputRescue bool
	// pathsMark arms the CHALLENGE_PATHS per-IP challenge at v2
	// (challengeV2PathsArms): CHALLENGE_V2_PATHS, default on. Off, a
	// malpath challenge writes no mark and is solved at v1 as before.
	pathsMark bool
	// unsolicited arms a WEB solve that no challenge covered at verify
	// (src=-, the unsolicited grain): CHALLENGE_V2_UNSOLICITED, default on.
	// Off, such a solve earns clearance unscored as before.
	unsolicited bool
	// all arms every scored solve no other grain covers (the all grain):
	// CHALLENGE_V2_ALL, default on. "v2 everywhere" (2026-11-25).
	all bool
	// hostTier answers "is this host's vhost tier v2" plus what put it there
	// (manual / auto:<source>, rendered as v2_via=), from ONE
	// resolution — NewEngine wires challengeV2GateTier (challenge_v2_auto.go:
	// a manual arm, else the automatic side). nil = no vhost arms (tests /
	// pre-wire), fail-open like the geo resolver.
	hostTier func(host string) (armed bool, via string)
	// goodBot names the FCrDNS-verified good bot behind a solving IP ("" =
	// none/unknown), for the waiver in the D5 gate: a failing solve under an
	// arm is NOT rejected when the client is a verified crawler, the same
	// exemption CHALLENGE_GOODBOT_EXEMPT already grants at decision time.
	// Called ONLY on the reject path, for a waivable grain
	// (challengeV2WaiverBar), where it may block (bounded) on an inline
	// forward-confirm. Wired from NewEngine to the bridge's verdict cache
	// (verifiedBeforeReject); nil = no waiver (exemption off, or pre-wire) —
	// the gate then rejects as it always did.
	goodBot func(ctx context.Context, ip, ptr string) (name, miss string)
	// lockdown reports whether host's vhost challenge is in LOCKDOWN
	// (vhost_lockdown.go): no good bot is waived there. nil = never.
	lockdown func(host string) bool
}

var challengeV2 = challengeV2State{enabled: true, failScore: defaultV2FailScore, hwTells: true, inputRescue: true, pathsMark: true, unsolicited: true, all: true}

// ConfigureChallengeV2HWTells applies [webdetector] CHALLENGE_V2_HW_TELLS
// (every reload; see challengeV2State.hwTells).
func ConfigureChallengeV2HWTells(on bool) {
	challengeV2.mu.Lock()
	challengeV2.hwTells = on
	challengeV2.mu.Unlock()
}

// ConfigureChallengeV2InputRescue applies [webdetector]
// CHALLENGE_V2_INPUT_RESCUE (every reload; see challengeV2State.inputRescue).
func ConfigureChallengeV2InputRescue(on bool) {
	challengeV2.mu.Lock()
	challengeV2.inputRescue = on
	challengeV2.mu.Unlock()
}

// ConfigureChallengeV2Paths applies [webdetector] CHALLENGE_V2_PATHS (every
// reload; see challengeV2State.pathsMark).
func ConfigureChallengeV2Paths(on bool) {
	challengeV2.mu.Lock()
	challengeV2.pathsMark = on
	challengeV2.mu.Unlock()
}

// ConfigureChallengeV2Unsolicited applies [webdetector]
// CHALLENGE_V2_UNSOLICITED (every reload; see challengeV2State.unsolicited).
func ConfigureChallengeV2Unsolicited(on bool) {
	challengeV2.mu.Lock()
	challengeV2.unsolicited = on
	challengeV2.mu.Unlock()
}

// ConfigureChallengeV2All applies [webdetector] CHALLENGE_V2_ALL (every
// reload; see challengeV2State.all).
func ConfigureChallengeV2All(on bool) {
	challengeV2.mu.Lock()
	challengeV2.all = on
	challengeV2.mu.Unlock()
}

// challengeV2AllArms reports whether the all grain arms a solve no other
// grain covers: every scope, every challenge the solve answers (a per-IP
// detector rule, a plain traffic-rule or WAF challenge, an automatic vhost
// challenge whose source CHALLENGE_V2_AUTO_VHOST leaves out, the panel ports'
// human-entry challenge). It is checked LAST, so a
// named grain keeps its name on the line.
//
// Why (2026-11-25 fleet read, 8 edge nodes, 19-25 Nov): ~315 000 rejects
// under the named grains against ~307 failing solves still unarmed (0.1%),
// and among the rejects without a certain tell no likely human (GR/CY,
// non-farm): 99.7%+ reported no input at all. What stayed unarmed was the
// same farms on the sources no grain names, plus Google fetchers on a
// webmail panel, which the good-bot waiver covers under this grain.
func challengeV2AllArms() bool {
	challengeV2.mu.RLock()
	defer challengeV2.mu.RUnlock()
	return challengeV2.enabled && challengeV2.all
}

// challengeV2UnsolicitedArms reports whether a solve is armed by the
// unsolicited grain: a WEB-scope solve, otherwise unarmed, whose provenance
// snapshot ran and found NO challenge covering the client (src=-).
//
// Why (2026-11-18 fleet read): the farms fetch /__cfm_challenge?next=… on each
// fresh IP while the vhost is NOT challenged — 395 such solves on one titan
// shop in a morning, 6 333 web-scope would_v2 solves over two to three days on
// four nodes, 97% the convicted farm fingerprints. Unarmed, each earned a
// clearance cookie scored at v1, and that cookie then carried the IP past the
// v2 gate when the vhost's automatic challenge re-armed.
//
// Why it costs a person nothing: every challenge the edge serves comes from a
// live daemon decision (the edge caches only clean allows), so src=- means
// either no challenge was served or the one served has ended. An unsolicited
// solve that fails is therefore not refused: the verify withholds the cookie
// and sends the client on to next, which serves the page if nothing
// challenges it now (challenge_server.go). The panel ports are out of scope:
// their human-entry challenge is not in the snapshot, so every panel solve
// reads src=-.
func challengeV2UnsolicitedArms(scope string, s ChallengeSolve) bool {
	if scope != "web" || !s.SrcResolved || len(s.Src) > 0 {
		return false
	}
	challengeV2.mu.RLock()
	defer challengeV2.mu.RUnlock()
	return challengeV2.enabled && challengeV2.unsolicited
}

// challengeV2PathsReason is the bridge reason the CHALLENGE_PATHS challenge
// carries (the section sink passes the alert's Extra["rule"]).
const challengeV2PathsReason = "CHALLENGE_PATHS"

// ChallengePathsRule is the malpath challenge's rule name (Extra["rule"] on
// its alert, the bridge reason), for the section sink.
const ChallengePathsRule = challengeV2PathsReason

// challengeV2PathsArms reports whether a per-IP bridge challenge with this
// reason writes a per-IP v2 mark: the malpath challenge (CHALLENGE_PATHS),
// while CHALLENGE_V2_PATHS is on and the rung is enabled.
//
// The client asked for /.env, /.git/config, a wp-config backup or a webshell
// name (webdetector_malpaths.txt). On 2026-10-22 a HeadlessChrome scanner
// (webdriver + headless UA, hs=290) solved that v1 challenge on
// chat.myip.gr, and the clearance let it list and download the app's
// storage. Under the mark it is rejected; a person who mistypes such a path
// pays nothing (D5b), and the real-input rescue still applies.
func challengeV2PathsArms(reason string) bool {
	if reason != challengeV2PathsReason {
		return false
	}
	challengeV2.mu.RLock()
	defer challengeV2.mu.RUnlock()
	return challengeV2.enabled && challengeV2.pathsMark
}

// ── ChallengeV2 rung marks (arm-surfaces slices B and C) ───────────────────
//
// Some v2-tier arm sources are TRANSIENT: a traffic rule with action
// challenge_v2 matches one request's attributes (path/UA/country/…) at
// DECISION time, and a WAF rule in "challenge_v2" mode matches one request's
// payload at the edge (slice C: the ip_push carries the verbatim tier and
// handleIPPush records the mark) — the verify handler cannot re-evaluate
// either later (the verify POST has none of the original request's
// attributes). So the challenging path records the v2 intent here, and the
// verify gate ORs the mark in next to the fingerprint/geo/vhost grains.
//
// A mark has the SCOPE of the challenge its writer imposed:
//   - traffic rule → per (ip, host) (challengeV2Marks). The rule is evaluated
//     per request, so its challenge is served on that request's host; the
//     verify POST rides the same origin.
//   - WAF rule → per IP (challengeV2IPMarks). handleIPPush stores an ipState
//     decision keyed by IP alone, and cfm.lua Step 3 serves it on EVERY web
//     host the IP visits. Until 2026-09-29 this mark was per (ip, host) too, so
//     a client that tripped the rule on host A solved the same WAF-imposed
//     challenge on host B at v1 and kept the clearance. Seen on the fleet: a
//     Google Cloud scanner tripped 602 on a bare server IP, then solved on a
//     tenant vhost with webdriver + a software renderer (hs=190), and was not
//     rejected. (A passing solve then also released the IP's decision on
//     every host — releaseSolvedIP.)
//   - the malpath challenge (CHALLENGE_PATHS, a per-IP bridge decision like
//     the WAF one) → per IP (challengeV2PathMarks, its own store so scanner
//     volume cannot crowd out WAF marks), written where the bridge stores the
//     decision (ChallengeIPWithReason, challengeV2PathsArms); off with
//     CHALLENGE_V2_PATHS = 0. The mark lives as long as the decision
//     (CHALLENGE_PATHS_TTL: 10m shipped, 30m code default), at least the
//     15m every mark gets. A verified good bot is not exempted here: it is let
//     through at decision time (goodBotDowngrade), so it rarely reaches the
//     verify, and marks are strict.
//
// All three writers mark WEB challenges, so the mark grain is read for
// web-scope verifies only (challengeV2MarkCovers): the panel ports never
// serve these decisions, and their human-entry challenge is armed by none of
// them. A
// panel-scope solve also releases nothing (challenge_server.go), so it cannot
// lift a WAF challenge the web edge set.
//
// A per-IP mark (WAF or malpath) arms EVERY web-scope solve from the IP for
// its lifetime — also
// one that answers a challenge the WAF did not impose (an unarmed vhost or rule
// challenge, the fingerprint floor), or comes after the IP's decision was
// released or expired. So `v2=mark` beside `src=vhost:…` is expected, not a
// bug. Humans pay nothing for it (D5b).
//
// Don't make a passing solve consume a mark. After a solve on host B, a re-hit
// on host A is challenged inline, but should_push's cooldown suppresses the
// re-push, so only the surviving mark keeps that host-A solve at v2.
//
// Bounded and fail-open: over the cap a new mark is dropped after an expiry
// sweep (the client then faces a plain v1 challenge — never an error),
// matching D5a's "teeth only where armed".
const (
	// challengeV2MarkTTL comfortably covers page load + the solve retry
	// backoff. Re-marking differs per writer: a v2-tier TRAFFIC RULE re-marks
	// on every decision (the rule re-evaluates per request), but a WAF-rule
	// mark refreshes only when the rule re-fires AND should_push's cooldown
	// window allows — meanwhile the edge keeps serving the challenge off the
	// plain-"challenge" ipState decision. As shipped that decision TTL
	// (default_ttl_sec=600) sits inside this 15m, so the mark outlives the
	// decision; an operator raising default_ttl_sec past ~900s opens a tail
	// where a late solve passes at v1 — fail-open by doctrine, noted here so
	// nobody "fixes" it into fail-closed.
	challengeV2MarkTTL     = 15 * time.Minute
	challengeV2MarkMaxKeys = 8192
)

// challengeV2Marks is a presence-only pairTTLStore (pair_ttl_store.go). Its
// knobs are the zero values on purpose: every re-mark refreshes the expiry
// and every cap-pressure put sweeps — the gate's original behaviour.
var challengeV2Marks = pairTTLStore[struct{}]{
	m:       map[string]time.Time{},
	ttl:     challengeV2MarkTTL,
	maxKeys: challengeV2MarkMaxKeys,
	fullMsg: "[challenge_v2] per-(ip,host) traffic-rule mark store full (%d) — new traffic-rule v2 marks degrade to plain challenge until pressure drops",
}

// challengeV2MarkKey canonicalizes the (ip, host) pair into the store key.
// The WRITERS' inputs pass through normalizeHost (lowercase + port strip)
// while the verify READER's host comes via normalizeClearanceHost, which
// additionally trims a trailing dot and unbrackets a bare IPv6 literal —
// so both sides run normalizeClearanceHost HERE (idempotent for
// already-normalized input) and a `Host: example.com.` write can never
// miss the `example.com` verify lookup. Returns "" when either half is
// empty (callers treat that as "no mark").
func challengeV2MarkKey(ip, host string) string {
	ip = strings.TrimSpace(ip)
	host = normalizeClearanceHost(host)
	if ip == "" || host == "" {
		return ""
	}
	return ip + "|" + host
}

// MarkChallengeV2 records that (ip, host) was challenged by a v2-tier source.
// Over the cap a new mark is dropped (fail-open to a plain v1 challenge),
// logged once per saturation episode.
func MarkChallengeV2(ip, host string) {
	challengeV2Marks.put(challengeV2MarkKey(ip, host), struct{}{}, time.Now())
}

// challengeV2Marked reports whether a live v2 mark covers (ip, host).
//
// RLock only, and no delete: since the arm grain is resolved on EVERY scored
// solve, this runs on the common unarmed path too, and an exclusive Lock here
// would serialise every solve in a challenge storm against the same mutex the
// bridge writes marks through. An expired key is simply answered false and
// left for the write-pressure sweep in put, which is what bounds the store.
func challengeV2Marked(ip, host string) bool {
	_, ok := challengeV2Marks.get(challengeV2MarkKey(ip, host), time.Now())
	return ok
}

// challengeV2IPMarks holds the WAF writer's per-IP marks (see the section
// comment above). Same store type and knobs as challengeV2Marks, its own cap.
var challengeV2IPMarks = pairTTLStore[struct{}]{
	m:       map[string]time.Time{},
	ttl:     challengeV2MarkTTL,
	maxKeys: challengeV2MarkMaxKeys,
	fullMsg: "[challenge_v2] per-IP WAF mark store full (%d) — new WAF v2 marks degrade to plain challenge until pressure drops",
}

// MarkChallengeV2IP records that a v2-tier WAF rule challenged ip (on every
// web host — the ipState decision's scope). Over the cap a new mark is dropped
// (fail-open to a plain v1 challenge), logged once per saturation episode.
func MarkChallengeV2IP(ip string) {
	challengeV2IPMarks.put(strings.TrimSpace(ip), struct{}{}, time.Now())
}

// wafActionClick is a WAF rule's mode "challenge_click": challenge_v2, and the
// covered solve must click the page's button, like cfm-web's "Challenge + click"
// (policyConfirmArm), but asked by the rule.
const wafActionClick = "challenge_click"

// challengeClickMarks holds the IPs such a rule challenged. A mark stands beside
// the IP's v2 mark, with the same life; over the cap the solve is a v2 one.
var challengeClickMarks = pairTTLStore[struct{}]{
	m:       map[string]time.Time{},
	ttl:     challengeV2MarkTTL,
	maxKeys: challengeV2MarkMaxKeys,
	fullMsg: "[challenge_v2] per-IP challenge_click mark store full (%d) — new challenge_click hits ask no click until pressure drops",
}

func markChallengeClickIP(ip string) {
	challengeClickMarks.put(strings.TrimSpace(ip), struct{}{}, time.Now())
}

// confirmArm names what asks this web solve for the click: an armed policy's
// kind (policyConfirmArm), or "waf" for a rule at challenge_click; "" nothing.
// Of both, the one that spares no good bot: tls, then waf.
func confirmArm(fpID, ip string) string {
	arm := policyConfirmArm(fpID, ip)
	if arm != "tls" {
		if _, ok := challengeClickMarks.get(strings.TrimSpace(ip), time.Now()); ok {
			return "waf"
		}
	}
	return arm
}

// challengeV2IPMarked reports whether a live per-IP mark (WAF or malpath)
// covers ip. RLock only, no delete — same reasoning as challengeV2Marked.
func challengeV2IPMarked(ip string) bool {
	ip = strings.TrimSpace(ip)
	now := time.Now()
	if _, ok := challengeV2IPMarks.get(ip, now); ok {
		return true
	}
	_, ok := challengeV2PathMarks.get(ip, now)
	return ok
}

// challengeV2PathMarks holds the malpath challenge's per-IP marks (see the
// section comment above). Same knobs as challengeV2IPMarks, its own cap.
var challengeV2PathMarks = pairTTLStore[struct{}]{
	m:       map[string]time.Time{},
	ttl:     challengeV2MarkTTL,
	maxKeys: challengeV2MarkMaxKeys,
	fullMsg: "[challenge_v2] per-IP malpath mark store full (%d) — new malpath v2 marks degrade to plain challenge until pressure drops",
}

// markChallengeV2Path records that the malpath challenge was imposed on ip
// for ttl (the decision's TTL; never shorter than challengeV2MarkTTL).
func markChallengeV2Path(ip string, ttl time.Duration) {
	challengeV2PathMarks.putFor(strings.TrimSpace(ip), struct{}{}, time.Now(), ttl)
}

// clearChallengeV2Marks drops every rung mark on ip: its per-IP WAF and
// malpath marks and its per-(ip,host) traffic-rule marks, with the malpath
// reject count (challenge_v2_paths_ban.go). An operator unblock
// (ForceUnblock) means "let this client through": a mark left behind made
// its next challenge, within the mark's TTL, a v2 one it could fail again.
// It answers how many marks it dropped.
func clearChallengeV2Marks(ip string) int {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return 0
	}
	n := challengeV2IPMarks.delete(ip) + challengeV2PathMarks.delete(ip) + challengeClickMarks.delete(ip)
	n += challengeV2Marks.deleteWhere(func(k string) bool { return strings.HasPrefix(k, ip+"|") })
	forgetChallengeV2PathsRejects(ip)
	return n
}

// challengeV2MarkCovers is the mark grain as the verify gate sees it: for a
// web-scope verify, a traffic-rule mark on exactly (ip, host) or a per-IP
// (WAF or malpath) mark on ip; never for a panel-scope one. scope is clearanceScope(r): "web" or
// "panel:<port>" (anything else is not web, so unarmed — fail-open, D5a).
func challengeV2MarkCovers(ip, host, scope string) bool {
	if scope != "web" {
		return false
	}
	return challengeV2Marked(ip, host) || challengeV2IPMarked(ip)
}

// challengeV2HostTierHook returns the currently wired vhost-tier hook.
func challengeV2HostTierHook() func(string) (bool, string) {
	challengeV2.mu.RLock()
	defer challengeV2.mu.RUnlock()
	return challengeV2.hostTier
}

// SetChallengeV2HostTier wires the per-vhost v2 lookup the verify gate ORs in
// (see the D5 gate in challenge_server.go), with the v2_via answer from the
// same resolution. Same lifecycle as SetFingerprintPolicyGeo: set from
// NewEngine on every engine build, so it always points at the current engine.
func SetChallengeV2HostTier(fn func(host string) (bool, string)) {
	challengeV2.mu.Lock()
	challengeV2.hostTier = fn
	challengeV2.mu.Unlock()
}

// SetChallengeV2GoodBot wires the good-bot waiver the D5 gate consults before
// rejecting (see goodBot on challengeV2State). Same lifecycle as
// SetChallengeV2HostTier: set from NewEngine on every engine build, nil when
// CHALLENGE_GOODBOT_EXEMPT is off.
func SetChallengeV2GoodBot(fn func(ctx context.Context, ip, ptr string) (name, miss string)) {
	challengeV2.mu.Lock()
	challengeV2.goodBot = fn
	challengeV2.mu.Unlock()
}

// SetChallengeV2Lockdown wires the vhost-lockdown check challengeV2WaiverBar
// consults. Same lifecycle as SetChallengeV2GoodBot: set from NewEngine on
// every engine build.
func SetChallengeV2Lockdown(fn func(host string) bool) {
	challengeV2.mu.Lock()
	challengeV2.lockdown = fn
	challengeV2.mu.Unlock()
}

// challengeV2GoodBot returns the verified good-bot name that waives a
// rejection for ip, or "" (unwired, unknown, or not a verified bot) with the
// reason a crawler-looking PTR still got no waiver (v2Waiver*; "" when there
// is nothing to explain). ptr is the solve's PTR as already resolved ("" = not
// known yet). May block (bounded): call it only for a solve about to be
// rejected.
func challengeV2GoodBot(ctx context.Context, ip, ptr string) (name, miss string) {
	challengeV2.mu.RLock()
	fn := challengeV2.goodBot
	challengeV2.mu.RUnlock()
	if fn == nil {
		return "", v2WaiverOff
	}
	if ip == "" {
		return "", ""
	}
	return fn(ctx, ip, ptr)
}

// Why a failing solve from a crawler-looking client (a PTR with a good-bot
// suffix) was rejected rather than waived — the reject line's v2_waiver_miss=
// and its history row's v2_waiver_miss. Without it such a reject reads the
// same as a spoof: a Read-Aloud IP the gate could not confirm in time looks
// exactly like an impostor claiming google.com. (A reject with no ptr= at all
// carries none either: the PTR wasn't known at verify, so nothing claimed a
// crawler — that is NOT evidence the client isn't one.)
const (
	v2WaiverGrain     = "grain"     // the arm itself (v2=fp / v2=mark) is never waived
	v2WaiverMark      = "mark"      // a geo/vhost arm, but a traffic-rule/WAF mark covers the client too
	v2WaiverLockdown  = "lockdown"  // the vhost is in lockdown: no client is exempt (vhost_lockdown.go)
	v2WaiverOff       = "off"       // CHALLENGE_GOODBOT_EXEMPT = 0 (no waiver wired)
	v2WaiverSpoofed   = "spoofed"   // the PTR's forward-confirm did not match: not the crawler it claims
	v2WaiverTimeout   = "timeout"   // no verify slot in time, or the client gave up
	v2WaiverTransient = "transient" // the resolver failed; nothing was cached
)

// challengeV2HostArmedVia answers "is this host's vhost challenge at the v2
// tier" for the verify gate — a manual arm, or an automatic challenge the
// CHALLENGE_V2_AUTO_VHOST node default puts at v2 — and what
// put it there (v2_via), from ONE resolution; NewEngine wires it to
// challengeV2VhostTier (challenge_v2_auto.go). false when unwired or host is
// empty (fail-open — D5a: teeth only under an arm, operator-set or the
// operator's node default per the 2026-09-29 amendment).
func challengeV2HostArmedVia(host string) (bool, string) {
	challengeV2.mu.RLock()
	tierFn := challengeV2.hostTier
	challengeV2.mu.RUnlock()
	if tierFn == nil || host == "" {
		return false, ""
	}
	return tierFn(host)
}

// Arm-grain names. They are a grep surface (`v2=` on the solve line), so keep
// them short and stable.
const (
	v2GrainFP    = "fp"    // an armed challenge_v2 fingerprint policy
	v2GrainGeo   = "geo"   // a fleet-armed country/ASN/ip policy covering the IP
	v2GrainVhost = "vhost" // a v2-tier vhost challenge on the host (a manual arm, or automatic via CHALLENGE_V2_AUTO_VHOST)
	v2GrainMark  = "mark"  // a rung mark: per (ip,host) from a traffic rule, per IP from a WAF rule (web scope)
	// v2GrainUnsolicited: a web solve no challenge covered at verify (src=-):
	// a failing one gets no cookie and is sent on to next, never refused
	// (challengeV2UnsolicitedArms).
	v2GrainUnsolicited = "unsolicited"
	// v2GrainAll: a solve no other grain covers, armed by CHALLENGE_V2_ALL
	// (challengeV2AllArms). Waivable like geo and vhost.
	v2GrainAll = "all"
)

// challengeV2ArmGrainVia answers D5a's "is this solve covered by an
// operator-armed challenge_v2?" and NAMES the grain that armed it. It is the
// single evaluation of the OR the verify gate applies (challenge_server.go),
// so the teeth and the log line can never disagree about whether a solve was
// armed — the two-writers-must-agree convention, applied to a predicate.
// "" means unarmed: the score is shadow/log-only. Precedence is the gate's
// documented order, and every lookup is fail-open when unwired or absent.
//
// Evaluated on EVERY scored solve, not only a failing one: "armed and passed"
// is exactly what a burn-in operator needs to see (D5d). Without it an armed
// solve that scores clean is byte-identical in cfm.challenges.log to a plain
// v1 one, which reads as "the tier never fired" — the gap this function was
// added to close.
//
// Cost, since this now runs on the COMMON path and not just a failing solve:
// the fingerprint and mark grains are map reads, and challengeV2Marked takes
// only an RLock and never deletes — reading a mark neither consumes nor
// rewrites it, so the eager read cannot starve the gate below. The vhost
// grain (challengeV2GateTier) takes the manual store's mutex (as it always
// did) and, when no manual arm covers the host, one bridge RLock (the same
// vhost-entry read the src= snapshot does, plus the tick's automatic-source
// notes — Under-Attack is one of them). The geo grain costs nothing at all until
// a country/ASN policy exists (GeoPolicyActionForIP returns immediately on an
// empty policy set); once one does, it is one live mmdb read per solve
// (microseconds, no DNS).
//
// For the vhost grain it also returns what put the host at v2 (v2_via) —
// from the SAME tier resolution, so the two can never disagree on one solve.
//
// scope is clearanceScope(r) of the verify ("web" or "panel:<port>"); it
// decides whether a per-IP WAF mark counts (challengeV2MarkCovers).
func challengeV2ArmGrainVia(fpID, ip, host, scope string) (grain, via string) {
	if FingerprintPolicyForID(fpID) == "challenge_v2" {
		return v2GrainFP, ""
	}
	if GeoPolicyActionForIP(ip) == "challenge_v2" {
		return v2GrainGeo, ""
	}
	if armed, v := challengeV2HostArmedVia(host); armed {
		return v2GrainVhost, v
	}
	if challengeV2MarkCovers(ip, host, scope) {
		return v2GrainMark, ""
	}
	return "", ""
}

// ── Real-input rescue (operator decision, 2026-09-29) ──────────────────────
//
// A failing score is RESCUED — never rejected, under any arm, the operator's
// fingerprint policy included — when the payload reports real pointer input,
// no CERTAIN tell fired, and it has a score of at most rescueMaxScore (100),
// not counting linux_sw's / mac_sw's share (so at most 120 for a desktop
// Linux or Mac solve) nor os_lie's (the cap, below). The first E4 read
// (E4, docs/challenge.md §16) found who the automatic v2 arm
// would reject: Windows Chrome/109 (the last Chrome for Windows 7/8.1) on old
// hardware, reporting a software renderer AND no window size — exactly the
// fail score — while the person moved the mouse (41 events / 714 px, 7 / 729,
// 74 / 3 149, from their solve lines). A retry re-scores the same machine, so
// without this they are walled off, which D5c forbids. In the 11 125-line sig
// corpus such input marked 1 of 2 861 failing solves (the first of those
// three) and no farm solve. A fingerprint policy is not exempt: a fingerprint
// is a population, and these machines share coarse TLS buckets.
//
// The certain tells (webdriver, a HeadlessChrome/PhantomJS UA token) are never
// rescued: each fails alone because the browser declares its own automation.
// Kill switch: CHALLENGE_V2_INPUT_RESCUE = 0 (challengeV2State.inputRescue).
//
// THE CAP (operator decision 2026-10-20, E4 read 3): a score above
// rescueMaxScore (100) is never rescued. The class the rescue exists for —
// sw_renderer + outer_zero — scores exactly 100, so the cap costs it nothing,
// and in three weekly reads the rescue fired 0 times at any score. Above it
// sits the device-claim farm family (sw_renderer + touch_lie / mobile_hw_lie /
// mac_hw_lie, 110-150; ~93 000 of read 3's 153 354 rejects, 0 humans in the
// hardware-tells corpus). Nearly every farm reject also carries no_input, so a
// farm that learned to post ptr/mv past the bars would lose those 30 points
// AND be rescued; with the cap it stays rejected. The residual is the 100
// bucket itself, which humans share: faked input still passes there.
// linux_sw's (and since 2026-11-29 mac_sw's) share does NOT count against the cap (osSWShare, operator
// decision 2026-11-10): Linux + sw_renderer + outer_zero with real input
// scores 120 and is rescued exactly as its Windows twin at 100, so at the
// default fail score (any CHALLENGE_V2_FAIL_SCORE above 80) linux_sw (and
// mac_sw) never
// decides a reject alone. It costs no catch: a farm that fakes input
// to reach the rescue loses no_input and scores 80, a pass, anyway.
// os_lie's weight does not count either (osLieShare, 2026-12-23): it is scored
// only on a solve that would pass, and real input must keep it passing (at the
// default fail score it always does).
// The cap is that class's score, NOT CHALLENGE_V2_FAIL_SCORE: the gate asks
// only when hs >= the fail score, so a cap that followed it would rescue one
// score and no other — a fail score of 90 would lose the 100 class, one of
// 110 would rescue the very family the cap keeps out.
//
// HONEST LIMIT: ptr/mv are client-authored like every reading. A bot can post
// any counts, and a pointer event a farm dispatches through CDP is a trusted
// one (the page counts trusted events only; script-dispatched ones go to ut).
// A farm that learns this can fake movement — the same residual the Rung-2
// confirm fallback has. The thresholds are the simplest rule the corpus
// supports; the trajectory readings (ut/co/st/dj/mj/pd) are the corpus that
// would tighten it, measured first, never written from memory. The comparison is on the values
// as sig= shows them (sigRound), so the log line alone explains the decision.
const (
	rescueMinPointerEvents = 5   // sig.ptr: trusted pointer-move events seen while solving
	rescueMinMovePx        = 100 // sig.mv: accumulated |movementX|+|movementY|
	// rescueMaxScore: the highest failing score the rescue clears (THE CAP
	// above) — the Chrome/109 class's sw_renderer + outer_zero — measured
	// without linux_sw's / mac_sw's share.
	rescueMaxScore = tellSWRenderer + tellOuterZero
	v2RescuedInput = "input"
)

// challengeV2InputRescue reports whether a failing solve is rescued by real
// pointer input: at least rescueMinPointerEvents events covering
// rescueMinMovePx, none of the certain tells in tells (the solve's
// comma-joined list), and a score hs no higher than rescueMaxScore (the cap,
// see above) once linux_sw's / mac_sw's share and os_lie's are taken off. An absent reading never
// rescues.
func challengeV2InputRescue(sig *humanitySignals, tells string, hs int) bool {
	if sig == nil || sig.PTR == nil || sig.MV == nil || hs-osSWShare(tells)-osLieShare(tells) > rescueMaxScore {
		return false
	}
	for _, t := range strings.Split(tells, ",") {
		if t == tellNameWebdriver || t == tellNameHeadlessUA {
			return false
		}
	}
	return hasRealPointerInput(sig)
}

// hasRealPointerInput is the real-input rescue's input bar: at least
// rescueMinPointerEvents trusted pointer events and rescueMinMovePx of
// movement. The corpus median (challenge_v2_corpus.go) samples the same bar.
func hasRealPointerInput(sig *humanitySignals) bool {
	return sig != nil && sig.PTR != nil && sig.MV != nil &&
		*sig.PTR >= rescueMinPointerEvents && sigRound(*sig.MV, sigMVDecimals) >= rescueMinMovePx
}

// deviceClaimWeights are the device-claim group's members and weights, as the
// scorer claims them — read back from a solve's tells by osSWShare.
var deviceClaimWeights = map[string]int{
	"touch_lie":     tellTouchLie,
	"mobile_hw_lie": tellMobileHWLie,
	"mac_hw_lie":    tellMacHWLie,
	"ua_lie":        tellUALie,
	"linux_sw":      tellLinuxSW,
	"mac_sw":        tellMacSW,
}

// osSWTells are the OS-prior members (linux_sw, mac_sw): the device-claim
// members whose share the real-input rescue takes off (osSWShare). Both can
// fire only on a UA carrying both OS tokens, and the group adds once, so at
// most one of them adds to the score.
var osSWTells = map[string]bool{"linux_sw": true, "mac_sw": true}

// osSWShare is how much the OS-prior members (linux_sw, mac_sw) added to a
// score with these tells (the solve's comma-joined list): the group's max
// with them minus the group's max without them. Their weight when one is the
// only group member, 0 when a stronger member (ua_lie) also fired or neither
// did. Read from tells, so the log line alone explains a rescue.
func osSWShare(tells string) int {
	with, without := 0, 0
	for _, t := range strings.Split(tells, ",") {
		w, ok := deviceClaimWeights[t]
		if !ok {
			continue
		}
		with = max(with, w)
		if !osSWTells[t] {
			without = max(without, w)
		}
	}
	return with - without
}

// challengeV2WaiverBar says whether a failing solve under grain may be waived
// for a verified good bot: "" when it may, else why not. Waivable are only the
// grains whose challenge the decision path's good-bot exemption already skips
// (goodBotDowngrade softens the geo floor and the vhost challenge) and the
// unsolicited grain (no challenge to skip: a verified crawler that fetched
// the page keeps its cookie, as it did before the grain existed), and only
// when no traffic-rule / WAF mark covers the same client too (v2WaiverMark);
// any other grain is v2WaiverGrain. challengeV2ArmGrainVia returns the FIRST
// grain that covers the solve (fp, geo, vhost, mark), so a geo or vhost answer
// already rules out a fingerprint policy; the mark is checked here because it
// comes last.
//
// A vhost in lockdown waives nobody (v2WaiverLockdown): the decision path
// skips the good-bot exemption there too.
func challengeV2WaiverBar(grain, ip, host, scope string) string {
	switch grain {
	case v2GrainGeo, v2GrainVhost, v2GrainUnsolicited, v2GrainAll:
		if challengeV2MarkCovers(ip, host, scope) {
			return v2WaiverMark
		}
		challengeV2.mu.RLock()
		lockFn := challengeV2.lockdown
		challengeV2.mu.RUnlock()
		if lockFn != nil && lockFn(host) {
			return v2WaiverLockdown
		}
		return ""
	}
	return v2WaiverGrain
}

// ConfigureChallengeV2 applies the [webdetector] knobs; called on every
// detectors reload (webdetector_register.go).
func ConfigureChallengeV2(enabled bool, failScore int, debug, shadowLines bool) {
	if failScore <= 0 {
		failScore = defaultV2FailScore
	}
	challengeV2.mu.Lock()
	challengeV2.enabled = enabled
	challengeV2.failScore = failScore
	challengeV2.debug = debug
	challengeV2.shadowLines = shadowLines
	challengeV2.mu.Unlock()
}

func challengeV2Settings() (enabled bool, failScore int, debug, shadowLines bool) {
	enabled, failScore, debug, shadowLines, _, _ = challengeV2SettingsAll()
	return
}

// challengeV2SettingsAll is challengeV2Settings plus the hwTells and
// inputRescue kill switches, all from ONE snapshot — the verify path reads it
// once so a reload racing a solve can never score it with a mix of old and
// new knobs.
func challengeV2SettingsAll() (enabled bool, failScore int, debug, shadowLines, hwTells, inputRescue bool) {
	challengeV2.mu.RLock()
	defer challengeV2.mu.RUnlock()
	return challengeV2.enabled, challengeV2.failScore, challengeV2.debug, challengeV2.shadowLines,
		challengeV2.hwTells, challengeV2.inputRescue
}

// readVerifyBody consumes and closes the verify request body under the
// standard cap, KEEPING the bytes for humanity scoring. It doubles as the
// handler's historical junk-drain (the connection is never pinned by an
// unread body). nil on error/over-cap — "no payload", never evidence. The
// handler must call this exactly once, before anything else touches r.Body:
// the slice-3 review caught a drain-then-parse ordering that silently killed
// every body-borne signal. TestReadVerifyBodyKeepsPayload pins this
// function's keep+drain+degrade contract; the CALL-SITE ordering has no
// end-to-end test yet (the verify handler needs full PoW plumbing to drive),
// so treat the call-site comment in the handler as load-bearing — and watch
// hs=- rates after any refactor there: a fleet-wide hs=- is the symptom.
func readVerifyBody(w http.ResponseWriter, r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxVerifyBodyBytes)
	b, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err != nil || len(b) == 0 {
		return nil
	}
	return b
}

// parseHumanityBody decodes the optional verify-POST body. Absent or
// malformed bodies return nil — which the scorer treats as "nothing
// reported", never as evidence (D5b). String fields are re-bounded here so a
// client cannot smuggle an arbitrarily long value toward a log line, whatever
// the page-side slice said.
func parseHumanityBody(b []byte) *humanitySignals {
	if len(b) == 0 {
		return nil
	}
	var sig humanitySignals
	if json.Unmarshal(b, &sig) != nil {
		return nil
	}
	if len(sig.GLR) > 128 {
		sig.GLR = sig.GLR[:128]
	}
	sig.sanitize()
	sig.sanitizeConsistency()
	return &sig
}

// sanitize drops retained values a real browser would never report, so the
// log line and the history row can only ever carry plausible numbers. It runs
// at the ONE parse choke point, before anything reads the payload.
//
// A bound must never become a back-door TELL. The scorer's own inputs
// (wd/glr/mtp/ow/oh) are not touched at all. PTR/TCH/KEY feed the no_input
// amplifier, which needs all three REPORTED and exactly 0: dropping only ever
// produces absent (never a fabricated zero — D5b), and a count failing these
// bounds is non-zero anyway, so it already failed `== 0` before the drop.
// PTR and MV also decide the real-input rescue, which needs both REPORTED:
// a drop only ever withholds a rescue, never grants one.
// HC feeds mobile_hw_lie / mac_hw_lie (>= 16 / >= 64): a negative count could
// not reach either bar, and an over-bound one (> sigMaxInt) is dropped to
// absent, so it escapes both — a knowing residual, NOT closed by clamping:
// a clamp would write a value the browser never reported into sig= (the
// corpus must stay AS REPORTED), and it would close nothing, since a client
// can equally send a non-integer hc (the whole payload then fails to parse,
// hs=-), strip the body, or simply report a plausible count. All the same D5b
// client-authored residual.
func (s *humanitySignals) sanitize() {
	dropInt := func(p **int) {
		if *p != nil && (**p < 0 || **p > sigMaxInt) {
			*p = nil
		}
	}
	dropFloat := func(p **float64) {
		if *p == nil {
			return
		}
		// A reported ZERO is kept — it is a tell, not an error. Negative zero
		// survives this check (-0.0 < 0 is false) and is normalised by
		// sigRound, so no surface can ever carry "-0".
		if v := **p; v < 0 || v > sigMaxReading || (v > 0 && v < sigMinPositive) {
			*p = nil
		}
	}
	dropInt(&s.PTR)
	dropInt(&s.TCH)
	dropInt(&s.KEY)
	dropInt(&s.HC)
	dropFloat(&s.MV)
	dropFloat(&s.DM)
	dropFloat(&s.DPR)
	dropInt(&s.UT)
	dropInt(&s.CO)
	dropFloat(&s.ST)
	dropFloat(&s.DJ)
	dropFloat(&s.MJ)
	dropFloat(&s.PD)
}

// uaClaimsMac reports a desktop Mac UA ("Macintosh"; iPadOS in desktop mode
// sends it too, and an iPad never reports 64 threads either).
func uaClaimsMac(ua string) bool {
	return strings.Contains(ua, "Macintosh")
}

// uaClaimsDesktopMac reports a DESKTOP Mac UA — the claim mac_sw holds a
// software renderer against: the "Macintosh" token and none of the
// exclusions that can ride it (a phone or tablet
// token, any "mobile" token such as an iPad in-app WebView's
// "Mobile/15E148", a TV / cast device / car / cloud browser, Puffin among
// them, which renders a real user's page on its own servers).
func uaClaimsDesktopMac(ua string) bool {
	if !uaClaimsMac(ua) || uaClaimsMobile(ua) {
		return false
	}
	l := strings.ToLower(ua)
	if strings.Contains(l, "mobile") {
		return false
	}
	for _, tok := range desktopLinuxNotDesktop {
		if strings.Contains(l, tok) {
			return false
		}
	}
	return true
}

// uaClaimsWindows reports a Windows UA (the "Windows NT" platform token).
func uaClaimsWindows(ua string) bool {
	return strings.Contains(ua, "Windows NT")
}

// uaClaimsMobile reports whether the UA presents itself as a touch device —
// the claim the touch_lie and mobile_hw_lie tells hold the report against (a
// REPORTED maxTouchPoints of zero, or desktop-class cores, under a mobile
// claim is a positive contradiction, not an absence).
func uaClaimsMobile(ua string) bool {
	return strings.Contains(ua, "Android") ||
		strings.Contains(ua, "iPhone") ||
		strings.Contains(ua, "iPad")
}

// uaClaimsDesktopLinux reports a DESKTOP Linux UA — the claim linux_sw holds
// a software renderer against: an "X11;" platform token AND a "linux" token,
// both case-insensitive, so every desktop Chrome/Firefox on Linux matches,
// distro and arch forms included ("X11; Linux x86_64", "X11; Ubuntu; Linux
// i686", "X11; Fedora; Linux armv7l"). Excluded:
//   - a phone or tablet (uaClaimsMobile: "Linux; Android …", the Kindle's
//     "Linux armv7l like Android") and any UA with a "Mobile" token;
//   - ChromeOS ("X11; CrOS x86_64", where a software renderer is an ordinary
//     low-end Chromebook; matched case-sensitively, because "cros" is inside
//     "Microsoft");
//   - TVs, cast devices, cars and cloud browsers that send an X11 Linux UA
//     (desktopLinuxNotDesktop): their software GL is ordinary, and Puffin
//     renders a real iOS/Android user's page on its own servers.
//
// Android Chrome's "desktop site" mode sends exactly "X11; Linux x86_64", so
// such a tablet IS classified desktop Linux; only its hardware GPU keeps it
// clear of the tell. A plain substring check in the style of its two siblings
// above: uaplausible classifies families and contradictions, not the OS.
func uaClaimsDesktopLinux(ua string) bool {
	if uaClaimsMobile(ua) || strings.Contains(ua, "CrOS") {
		return false
	}
	l := strings.ToLower(ua)
	if strings.Contains(l, "mobile") {
		return false
	}
	for _, tok := range desktopLinuxNotDesktop {
		if strings.Contains(l, tok) {
			return false
		}
	}
	return strings.Contains(l, "x11;") && strings.Contains(l, "linux")
}

// desktopLinuxNotDesktop are the (lower-cased) tokens of non-desktop clients
// that send a desktop (X11 Linux or Macintosh) UA: Samsung / LG / HbbTV
// televisions, Chromecast (CrKey), Tesla's in-car browser and the Puffin cloud browser.
var desktopLinuxNotDesktop = []string{
	"smart-tv", "smarttv", "netcast", "crkey", "tizen", "web0s", "webos", "hbbtv", "tesla", "puffin",
}

// Software-renderer families: the log-only rf: reading (sigFields). A short
// enum, never the raw renderer string, so the corpus can be read per
// automation stack (old headless Chrome's "Google SwiftShader" vs new
// headless's ANGLE-wrapped one, a Mesa llvmpipe VM, …) without the reading
// becoming a free-text field. Scored by NOTHING.
const (
	rfSwiftShader      = "swiftshader"
	rfANGLESwiftShader = "angle-swiftshader"
	rfLLVMPipe         = "llvmpipe"
	rfSoftpipe         = "softpipe"
	rfSWRast           = "swrast"
	rfMesaOffscreen    = "mesa-offscreen"
)

// softwareRenderers is THE software-renderer table, in match order: a
// lower-cased WebGL renderer containing mark (and also, when set) is a
// software renderer of that family. The ANGLE-wrapped SwiftShader row comes
// before the plain one. The set of strings it calls software is exactly what
// the earlier marks list matched (TestSoftwareRenderers_SameSetAsBefore).
var softwareRenderers = []struct{ mark, also, family string }{
	{"swiftshader", "angle (", rfANGLESwiftShader},
	{"swiftshader", "", rfSwiftShader},
	{"llvmpipe", "", rfLLVMPipe},
	{"softpipe", "", rfSoftpipe},
	{"software rasterizer", "", rfSWRast},
	{"mesa offscreen", "", rfMesaOffscreen},
}

// softwareRendererFamily is THE software-renderer detection: "" when the
// reported WebGL renderer matches no row of softwareRenderers (hardware, or
// not reported), else that row's family. The scorer's sw_renderer tell and
// the rf: reading both call it, so they cannot disagree about whether a
// renderer is software.
func softwareRendererFamily(glr string) string {
	glr = strings.ToLower(glr)
	if glr == "" {
		return ""
	}
	for _, r := range softwareRenderers {
		if strings.Contains(glr, r.mark) && (r.also == "" || strings.Contains(glr, r.also)) {
			return r.family
		}
	}
	return ""
}

// scoreHumanity is the pure Rung-1 scorer. sig may be nil (no payload): only
// the UA-borne tells (headless_ua, ua_lie) can then fire, and an all-absent
// report scores 0 — the D5b invariant the tests pin.
func scoreHumanity(sig *humanitySignals, ua string) (hs int, tells []string) {
	return scoreHumanityOpts(sig, ua, true)
}

// scoreHumanityOpts is scoreHumanity with the CHALLENGE_V2_HW_TELLS kill switch
// passed in (from the verify path's single settings snapshot), so the scorer
// itself stays pure — no global read.
func scoreHumanityOpts(sig *humanitySignals, ua string, hwTells bool) (hs int, tells []string) {
	add := func(name string, w int) {
		hs += w
		tells = append(tells, name)
	}
	claimMax := 0
	// claim lists a device-claim member and keeps the group max; the weight
	// is deviceClaimWeights[name], the one table osSWShare reads back.
	claim := func(name string) {
		w := deviceClaimWeights[name]
		tells = append(tells, name)
		if w > claimMax {
			claimMax = w
		}
	}

	// UA-borne opener: needs no payload. uaplausible deliberately declines to
	// family-classify HeadlessChrome; here the token is positive evidence.
	if strings.Contains(ua, "HeadlessChrome") || strings.Contains(ua, "PhantomJS") {
		add(tellNameHeadlessUA, tellHeadlessUA)
	}
	// UA-borne device-claim member (see THE DEVICE-CLAIM GROUP).
	if uaplausible.LegacyEdgeOnModernChrome(ua) {
		claim("ua_lie")
	}

	if sig != nil {
		if sig.WD != nil && *sig.WD {
			add(tellNameWebdriver, tellWebdriver)
		}
		if softwareRendererFamily(sig.GLR) != "" {
			add("sw_renderer", tellSWRenderer)
			// Device-claim member (see THE DEVICE-CLAIM GROUP and
			// tellLinuxSW): a desktop Linux UA on a software renderer.
			// Kill switch: CHALLENGE_V2_HW_TELLS.
			if hwTells && uaClaimsDesktopLinux(ua) {
				claim("linux_sw")
			}
			// The same prior for a desktop Mac UA (tellMacSW).
			if hwTells && uaClaimsDesktopMac(ua) {
				claim("mac_sw")
			}
		}
		// Device-claim group members (see THE DEVICE-CLAIM GROUP): listed
		// as they fire, scored once at the group's strongest weight below.
		if sig.MTP != nil && *sig.MTP == 0 && uaClaimsMobile(ua) {
			claim("touch_lie")
		}
		if sig.OW != nil && sig.OH != nil && *sig.OW == 0 && *sig.OH == 0 {
			add("outer_zero", tellOuterZero)
		}
		// Hardware members need the reading REPORTED: an absent hc is never
		// a lie (D5b). Kill switch: CHALLENGE_V2_HW_TELLS.
		if sig.HC != nil && hwTells {
			if *sig.HC >= mobileHWLieMinCores && uaClaimsMobile(ua) {
				claim("mobile_hw_lie")
			}
			if *sig.HC >= macHWLieMinCores && uaClaimsMac(ua) {
				claim("mac_hw_lie")
			}
		}
	}
	// The group adds its strongest member once — after the payload members,
	// and outside the payload block because ua_lie needs no payload.
	hs += claimMax
	// Amplifier ONLY (D5b): zero interaction can be a keyboard-less kiosk or
	// a fast tab-switch — it never opens a score, it only corroborates one.
	if hs > 0 && reportedNoInput(sig) {
		add("no_input", ampNoInput)
	}
	return hs, tells
}

// ── Retained-signal rendering (one source, two surfaces) ───────────────────
//
// The log line and the history row must show the SAME numbers, so the
// readings are rounded ONCE at verify (sigFields; see sigRound for why) and
// both surfaces render that one slice.

// sigRound applies the display rounding, as a float64, so both surfaces carry
// the exact same number — the log line formats it, the history row stores it —
// and no value is formatted and re-parsed on the way. Rounding is deliberate:
// a raw rAF average is
// 16.666666666666668, which bloats every row and reads as false precision on
// a value averaged over 8 frames.
func sigRound(v float64, prec int) float64 {
	if v == 0 {
		return 0 // also normalises negative zero, which sanitize lets through
	}
	p := math.Pow(10, float64(prec))
	if r := math.Round(v*p) / p; r != 0 {
		return r
	}
	// A REPORTED non-zero must never become zero. A rounded-down mv would
	// turn a real `ptr:1` with a sub-pixel move into `ptr:1,mv:0` (the shape
	// confirmPtr1 reads; a genuine one exists: one pointermove event with no
	// movement), and writing that into the corpus is the same
	// fabricated-zero failure the absent-key rule prevents everywhere else —
	// a later analyst would read it as "events fired, pointer never moved".
	// sanitize guarantees a surviving positive is >= sigMinPositive, so
	// rounding at sigMaxDecimals always leaves something non-zero, and the
	// rendered result stays short.
	q := math.Pow(10, sigMaxDecimals)
	return math.Round(v*q) / q
}

// sigString renders a rounded reading for the log line. 'f' with precision -1
// emits the shortest exact decimal form — no trailing zeros to trim, and
// never an exponent, which would break a grep/cut corpus pass (a %g-style
// verb has misrendered a value in this repo before).
func sigString(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// sigField is one retained reading. val is a rounded number; str, when set,
// is an enum reading (rf) and is rendered instead of val — never a raw
// client string.
type sigField struct {
	key string
	val float64
	str string
}

// render is the log-line spelling of the reading.
func (f sigField) render() string {
	if f.str != "" {
		return f.str
	}
	return sigString(f.val)
}

// value is the history-row spelling: a JSON string for an enum reading, a
// JSON number otherwise.
func (f sigField) value() any {
	if f.str != "" {
		return f.str
	}
	return f.val
}

// sigFields returns the retained readings in ONE fixed order — the input
// counts first (the operational question is "did this client do anything?"),
// then environment, then the trajectory readings (appended in 2026-09) —
// already rounded. Absent readings are omitted entirely: a key
// that is not there was not reported, and no consumer has to guess whether a
// 0 meant "none" or "unknown". Nil receiver / nil payload yields nothing.
func (s *humanitySignals) sigFields() []sigField {
	if s == nil {
		return nil
	}
	var out []sigField
	addInt := func(k string, v *int) {
		if v != nil {
			out = append(out, sigField{key: k, val: float64(*v)})
		}
	}
	addFloat := func(k string, v *float64, prec int) {
		if v != nil {
			out = append(out, sigField{key: k, val: sigRound(*v, prec)})
		}
	}
	addInt("ptr", s.PTR)
	addInt("tch", s.TCH)
	addInt("key", s.KEY)
	// mv keeps one decimal: movementX/Y is fractional on HiDPI / fractional
	// display scaling, so a genuine small drag really can total 0.5px.
	addFloat("mv", s.MV, sigMVDecimals)
	addInt("hc", s.HC)
	addFloat("dm", s.DM, 2) // 0.25 / 0.5 / 1 / 2 / 4 / 8 GiB buckets
	addFloat("dpr", s.DPR, 2)
	// Trajectory readings, after the original keys so a reader matching
	// the old keys by name or prefix still does. st/dj are ratios (2
	// decimals); mj is movement like mv (1 decimal); pd is milliseconds
	// (whole, with sigRound's no-false-zero fallback for a sub-ms span).
	addInt("ut", s.UT)
	addInt("co", s.CO)
	addFloat("st", s.ST, 2)
	addFloat("dj", s.DJ, 2)
	addFloat("mj", s.MJ, 1)
	addFloat("pd", s.PD, 0)
	// rf (2026-11-10, E4 read 6): the software-renderer FAMILY, present only
	// when the sw_renderer detection matched (softwareRendererFamily, the
	// same call the scorer makes) — absent for a hardware or unreported
	// renderer. A short enum, never the raw string; scored by NOTHING, so the
	// next reads can calibrate per automation stack from data.
	if fam := softwareRendererFamily(s.GLR); fam != "" {
		out = append(out, sigField{key: "rf", str: fam})
	}
	return out
}

// SignalSuffix renders " sig=ptr:12,tch:0,key:0,mv:843,hc:8,dpr:1.5"
// — the Rung-1 report as REPORTED, before any scoring. Empty when nothing was
// retained, so a no-payload solve adds no field.
//
// Precisely: dm/dpr, the trajectory readings (ut/co/st/dj/mj/pd) and
// rf (the software-renderer family, an enum) are scored by NOTHING — they are corpus only,
// logged so a future tell can be written from measured distributions instead
// of from memory. hc feeds mobile_hw_lie / mac_hw_lie (written exactly that
// way, from this corpus), ptr/tch/key feed the no_input amplifier (only
// as an all-three-zero combination), and ptr+mv decide the real-input rescue
// (challengeV2InputRescue, which only ever clears); logging them is what makes
// those decisions auditable rather than opaque. Either way the line shows the raw
// reading, never a scored derivative — and "the client never moved the mouse"
// is answerable from the log at all, which it was not: mv was parsed and
// thrown away despite a comment claiming it was recorded.
func (s ChallengeSolve) SignalSuffix() string {
	if len(s.sig) == 0 {
		return ""
	}
	parts := make([]string, 0, len(s.sig))
	for _, f := range s.sig {
		parts = append(parts, f.key+":"+f.render())
	}
	return " sig=" + strings.Join(parts, ",")
}

// signalMap is the history-row spelling of the same report: payload.sig, as
// JSON numbers so a corpus pass can aggregate without re-parsing a log field
// (rf, the one enum reading, is a JSON string).
// Same sigFields() source and therefore the same rounded values as the log.
// nil when nothing was retained, so the key is simply absent on such a row —
// matching the log's missing sig= field.
func (s ChallengeSolve) signalMap() map[string]any {
	if len(s.sig) == 0 {
		return nil
	}
	out := make(map[string]any, len(s.sig))
	for _, f := range s.sig {
		out[f.key] = f.value()
	}
	return out
}

// HumanitySuffix renders the Rung-1 fields for a solve log line, in order:
// " hs=N", " tells=a,b" when any fired, " sig=..." with the raw reported
// signals (SignalSuffix), " v2=<grain>" (+ " v2_via=") when the solve was
// covered by an operator-armed challenge_v2, and — for a failing armed solve
// let through — " v2_waived=<bot>" or " v2_rescued=input", then
// " v2_confirm=" / " v2_confirm_ms=" for a confirmed solve, then
// " v2_confirm_shadow=" (a shadow confirm decision), " v2_clk=" (the confirm
// button's click readings, confirmed solve only) and last the corpus
// reading " dev_nets=", the consistency readings
// " ua_ch= tz= tz_cc= lang= lang_hdr= scr= …", the pixel readings
// " px= px_end= voices= voices_os=" and the shadow readings
// " hs_add= hs_add_by= would_confirm= would_ask= ask_ctx=", " res= res_pg=", " re_solve=" and " ask_skip=" (CorpusSuffix). Empty unless the scorer actually ran
// (HumanityScored), so a disabled rung leaves pre-Rung-1 log tooling an
// unchanged line and an UNSCORED solve can never claim a score; " hs=-" when NO
// payload arrived and nothing fired, so "scored clean" (hs=0) and "reported
// nothing" stay distinguishable in the burn-in data (a fleet-wide hs=- means a
// regression or a body-stripping farm — D5d). Both solve-line writers
// (challenge_server fallback + the detectors hook) go through this, per the
// two-writers-must-agree convention.
//
// v2= rides here rather than on its own because an ARMED solve that passes is
// otherwise invisible: result=solved with a clean score reads exactly like a
// plain v1 solve, and an operator watching a freshly-promoted rule concludes
// the tier never fired. Absent v2= = unarmed (score was shadow/log-only); a
// rejected solve logs result=v2_reject and names the grain on its own line.
func (s ChallengeSolve) HumanitySuffix() string {
	if !s.HumanityScored {
		return ""
	}
	var out string
	if core.HumanityNoReport(s.HumanityNoPayload, s.HumanityScore) {
		out = " hs=-"
	} else {
		out = fmt.Sprintf(" hs=%d", s.HumanityScore)
		if s.HumanityTells != "" {
			out += " tells=" + s.HumanityTells
		}
	}
	out += s.SignalSuffix()
	if s.V2Grain != "" {
		out += " v2=" + s.V2Grain
		if s.V2Via != "" {
			out += " v2_via=" + s.V2Via
		}
	}
	if s.V2Waived != "" {
		out += " v2_waived=" + s.V2Waived
	}
	// Only under an arm: there it names what let a failing score through.
	// An unarmed solve had nothing to be let through; its would-be rescue
	// rides the would_v2 shadow line instead (ShadowContextSuffix).
	if s.V2Rescued != "" && s.V2Grain != "" {
		out += " v2_rescued=" + s.V2Rescued
	}
	// The under-attack confirm step (challenge_confirm.go): last within the
	// humanity suffix (the fields that follow the suffix on a line still
	// move, as they did for every member added here).
	if s.V2Confirm != "" {
		out += fmt.Sprintf(" v2_confirm=%s v2_confirm_ms=%d", s.V2Confirm, s.V2ConfirmMS)
		if s.ConfirmArm != "" {
			out += " v2_confirm_arm=" + s.ConfirmArm
		}
	}
	if s.V2ConfirmShadow != "" {
		out += " v2_confirm_shadow=" + s.V2ConfirmShadow
	}
	if s.V2Confirm != "" && s.V2Clk != "" {
		out += " v2_clk=" + s.V2Clk
	}
	// The corpus reading dev_nets= (challenge_v2_corpus.go)
	// and the consistency readings after them (CorpusSuffix renders both),
	// after every older member.
	out += s.CorpusSuffix()
	return out
}

// WaiverMissSuffix renders " v2_waiver_miss=<reason>" for a rejected solve
// whose crawler-looking client was not waived (V2WaiverMiss), else "". It
// rides after the geo fields of the reject line (src=, v2_via= and scope=
// follow it), so no field a parser already reads moves.
func (s ChallengeSolve) WaiverMissSuffix() string {
	if s.V2WaiverMiss == "" {
		return ""
	}
	return " v2_waiver_miss=" + s.V2WaiverMiss
}

// RejectLine is the result=v2_reject line for cfm.challenges.log. sig= rides
// it: the rejected solve is exactly the population the corpus exists to
// characterise, and it is deliberately not published/hooked as solved (it
// cleared nothing), so this line and the challenge_v2_reject history row are
// its only records — without sig= every armed-and-rejected client would be
// missing from the very data used to tune the tells. The geo fields, then
// v2_waiver_miss, then src=, then v2_via, then scope=, then the corpus
// reading (dev_nets=), the consistency readings (ua_ch= …),
// the pixel readings (px= … voices_os=), the shadow readings (hs_add= …
// would_confirm=) and res=, all from CorpusSuffix, ride at the END, then
// ref= (challenge_ref.go), then ja4=/ja4n=/ua_stack=/h2fp= (JA4Suffix: the rejected farm's
// JA4 is the one worth having), so no field a parser already reads moves.
func (s ChallengeSolve) RejectLine() string {
	via := ""
	if s.V2Via != "" {
		via = " v2_via=" + s.V2Via
	}
	return fmt.Sprintf("[challenge] ip=%s host=%s uri=%s result=v2_reject hs=%d tells=%s%s v2=%s tls_fp=%s ua=%q%s%s%s%s%s%s%s%s%s",
		s.IP, logToken(s.Host), LogURI(s.URI), s.HumanityScore, s.HumanityTells, s.SignalSuffix(), s.V2Grain, s.TLSFingerprintOrDash(), s.UA, s.GeoSuffix(), s.WaiverMissSuffix(), s.SrcSuffix(), via, s.ScopeSuffix(), s.CorpusSuffix(), s.RefSuffix(), s.JA4Suffix(), s.VhAnom)
}
