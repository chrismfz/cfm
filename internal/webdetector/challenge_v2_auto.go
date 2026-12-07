package webdetector

// ChallengeV2 on vhost challenges: the vhost grain's tier.
//
// Every vhost challenge is ChallengeV2 (operator decision 2026-12-07: "v1, v2
// or no version: the same challenge, the one we develop, called v2"). A
// MANUAL arm is always at v2: an arm is an arm (on a concrete host: a
// wildcard arm puts no tier of its own, challengeV2VhostTierWith). An
// AUTOMATIC challenge is at
// v2 when its source is in the node knob CHALLENGE_V2_AUTO_VHOST, which
// defaults to every source. There is no per-vhost tier any more (the v1 tier,
// the manual arm's v1 rung and the per-host tier pins were removed on
// 2026-12-07; no node had a pin or a v1 arm). The way out for one vhost is
// not to challenge it: `challenge remove` for a manual arm (`attack off` for
// an attack on), a Challenge exclude for an automatic one (a manual arm wins
// over an exclude). Node-wide leniency is CHALLENGE_V2_FALLBACK = all or
// CHALLENGE_V2_PASSIVE = 0; CHALLENGE_V2_ALL = 0 drops only the all grain,
// and CHALLENGE_V2_AUTO_VHOST without a source (with ALL = 0) leaves the
// automatic challenges unarmed.
//
// Why automatic sources default to v2: the Rung-1 week review (2026-09-29,
// 28 524 solves under the auto suspicious_vhost challenge) measured the arm
// before it existed — 36% of the convicted-farm solves would fail, ~0.06% of
// likely humans (2 of 3 395, both on software-rendered machines). A v2 tier
// on an auto challenge costs a passing human nothing (the page is the same).
// The CHALLENGE_VHOST list (permanent by nature) shipped opt-in and joined
// the default on 2026-10-22 (DefaultChallengeV2AutoVhost). With
// CHALLENGE_V2_ALL on (the default since 2026-11-25) a solve the vhost grain
// does not cover is armed by the all grain anyway, so the knob only changes
// the grain's NAME on the line; it decides the teeth only with ALL off.
//
// The ONE resolver is challengeV2VhostTier: the verify gate
// (challengeV2HostArmedVia, wired in NewEngine) and every read surface (the vhost
// list, the per-host status, the CLI) answer "what tier is this vhost at"
// through it, so the teeth and the UI can never disagree. Precedence:
//
//  1. a MANUAL arm covering the host (its own, else its apex's for a www.
//     host) — v2;
//  2. the automatic source covering the host — v2 when the node knob
//     CHALLENGE_V2_AUTO_VHOST arms it;
//  3. else no vhost tier.
//
// A host suppressed from automatic challenges (host bypass, a Challenge
// exclude, the ignore list — hostAutoSuppressed, asked at read time) has no
// automatic source at all.
//
// The automatic sources are the ones the tick NOTES on the live bridge vhost
// entry (NoteVhostAutoSource — the SAME entry and matcher the solve's src=
// snapshot reads, vhostEntryLocked): suspicious_vhost, uniqpaths_short,
// vhost_config and under_attack (the Under-Attack state as the tick evaluates
// it, operator override included). Each is re-noted on every cycle it is
// active — the note riding the host's challenge entry, capped at an hour
// (NoteVhostAutoSource), so a late or timed-out tick never drops a served
// challenge off the vhost grain — and dropped the cycle it turns off, so the
// tier ends with the source or the vhost challenge, whichever goes first, and
// the under_attack note alone arms nothing on a host no vhost challenge
// covers (an operator's `attack on` arms a manual challenge there itself
// since 2026-11-17: under_attack_overrides.go). The entry's single sticky
// Reason (which a manual arm or the config list relabels) is never read for
// arming.
//
// The grain stays "vhost" (v2=vhost on the solve line): the good-bot waiver
// applies exactly as for a manual arm. What put the tier at v2 rides next to
// it as v2_via=manual|auto:<source> (line and history row) — src= cannot
// say, it reads the entry's sticky reason.

import (
	"slices"
	"strings"
	"time"
)

// Auto-v2 sources: the bridge vhost-entry reasons an automatic challenge
// writes, plus Under-Attack. "manual" is deliberately absent — a manual arm
// is always v2.
const (
	autoV2SuspiciousVhost = "suspicious_vhost"
	autoV2UniqPathsShort  = "uniqpaths_short"
	autoV2VhostConfig     = "vhost_config"
	autoV2UnderAttack     = "under_attack"
)

// autoSourceOrder is the ONE list of automatic sources: every valid
// CHALLENGE_V2_AUTO_VHOST token, in the order vhostAutoSources reports noted
// ones — strongest first (Under-Attack: the challenge is being defeated) and
// fixed, so equal situations always resolve the same way.
var autoSourceOrder = [...]string{autoV2UnderAttack, autoV2SuspiciousVhost, autoV2UniqPathsShort, autoV2VhostConfig}

// ChallengeV2AutoVhostSources lists every valid CHALLENGE_V2_AUTO_VHOST
// source (autoSourceOrder — the parser and operator-facing hints use it).
func ChallengeV2AutoVhostSources() []string {
	return append([]string(nil), autoSourceOrder[:]...)
}

// DefaultChallengeV2AutoVhost is the shipped CHALLENGE_V2_AUTO_VHOST: every
// automatic source. vhost_config (the operator's own always-on
// CHALLENGE_VHOST list) shipped opt-in, because it can be long-lived and a
// deterministic false reject would stop being bounded there; it joined the
// default on 2026-10-22 (operator decision, E4 closed): its would_v2 lines
// were farm traffic in all three E4 reads (read 3: 16 931) with no
// human-labelled line, after 0 of 780 likely-human solves would have failed
// before shipping. The node-wide drop-back is a list without it; a vhost on
// the list that must not be challenged comes off the list.
const DefaultChallengeV2AutoVhost = autoV2SuspiciousVhost + "," + autoV2UniqPathsShort + "," + autoV2UnderAttack + "," + autoV2VhostConfig

// ParseChallengeV2AutoVhost parses the CHALLENGE_V2_AUTO_VHOST list.
// `off` (or none / 0 / -) anywhere in the list arms NOTHING and sets off —
// an explicit "no", so `off,under_attack` is off, never a quiet under_attack.
// `on` / `1` / `default` stand for DefaultChallengeV2AutoVhost. Unknown tokens
// are returned separately; they never arm anything. The caller decides what a
// list that armed nothing WITHOUT an explicit off means (the register falls
// back to the default: a blank, commented-out or typo'd value must not
// silently disarm the node).
func ParseChallengeV2AutoVhost(s string) (armed []string, unknown []string, off bool) {
	seen := map[string]bool{}
	add := func(tok string) {
		if !seen[tok] {
			seen[tok] = true
			armed = append(armed, tok)
		}
	}
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		tok = strings.ToLower(strings.Trim(strings.TrimSpace(tok), `"'`))
		switch tok {
		case "":
			continue
		case "off", "none", "0", "-", "no", "false":
			off = true
		case "on", "1", "default", "yes", "true":
			for _, d := range strings.Split(DefaultChallengeV2AutoVhost, ",") {
				add(d)
			}
		default:
			if validAutoV2Source(tok) {
				add(tok)
			} else {
				unknown = append(unknown, tok)
			}
		}
	}
	if off {
		return nil, unknown, true
	}
	return armed, unknown, false
}

func validAutoV2Source(tok string) bool {
	for _, s := range autoSourceOrder {
		if tok == s {
			return true
		}
	}
	return false
}

// Tier sources, as reported by the read surfaces (rung_source).
const (
	tierSourceManual = "manual"
	tierSourceAuto   = "auto"
)

// vhostV2Tier is the resolved vhost-level tier of one host.
type vhostV2Tier struct {
	Rung   string // "v2", or "" (no vhost tier)
	Source string // tierSourceManual | tierSourceAuto | "" (nothing covers the host)
	// Trigger is the automatic source covering the host — one the tick noted:
	// suspicious_vhost, uniqpaths_short, vhost_config or under_attack. Empty
	// when no automatic source covers it. Reported under a manual arm too.
	Trigger string
}

// challengeV2VhostTier is the ONE vhost-tier resolver (see the file header).
//
// Cost: it runs on EVERY scored solve (challengeV2ArmGrainVia's vhost grain,
// through challengeV2GateTier). The only exclusive lock is the manual store's
// mutex (manualRungTarget: the host, then the apex). Beyond that: one bridge
// RLock (the same vhost-entry read the src= snapshot does, plus the noted
// sources). Under-Attack costs nothing here — it is a note like every other
// source.
func (e *Engine) challengeV2VhostTier(host string) vhostV2Tier {
	if e == nil || host == "" {
		return vhostV2Tier{}
	}
	return e.challengeV2VhostTierWith(host, e.manualRungTarget(host) != "")
}

// challengeV2VhostTierWith is challengeV2VhostTier with the manual side
// already resolved (the gate's fast path passes it in, so the manual store is
// consulted once per solve).
//
// A manual arm on a WILDCARD host (*.example.com, cpanel.*) puts no tier on
// its own: the verify gate resolves the request's concrete host exactly
// (+ www → apex), so no solve is ever held to a wildcard arm's vhost grain.
// Its hosts are held by an ARMED automatic source when one covers the
// wildcard entry (the gate answers v2/auto for them), so that answer wins
// here too and the read surfaces never disagree with the gate (CLAUDE.md §6,
// ONE resolver); with none, the row reads a manual arm with no tier and its
// solves fall to the all grain.
func (e *Engine) challengeV2VhostTierWith(host string, manual bool) vhostV2Tier {
	t := vhostV2Tier{Trigger: e.autoV2Trigger(host)}
	armed := t.Trigger != "" && e.autoV2Armed[t.Trigger]
	switch {
	case manual && !strings.Contains(host, "*"):
		t.Source, t.Rung = tierSourceManual, "v2"
	case armed:
		t.Source, t.Rung = tierSourceAuto, "v2"
	case manual:
		t.Source = tierSourceManual // a wildcard arm: no tier of its own
	case t.Trigger != "":
		t.Source = tierSourceAuto // a source CHALLENGE_V2_AUTO_VHOST leaves out
	}
	return t
}

// challengeV2GateTier is the verify gate's question — "is host's vhost tier
// v2, and what put it there" — with a fast path: a manual arm decides
// without the automatic side (whose Trigger only the read surfaces need).
// Otherwise it is challengeV2VhostTier's answer.
func (e *Engine) challengeV2GateTier(host string) (bool, string) {
	if host == "" {
		return false, ""
	}
	// A request host never carries "*"; the check keeps the gate's answer
	// identical to the read surfaces' for a wildcard entry name.
	if !strings.Contains(host, "*") && e.manualRungTarget(host) != "" {
		return true, tierSourceManual
	}
	t := e.challengeV2VhostTierWith(host, false)
	return t.Rung == "v2", t.via()
}

// rungOrDash renders a vhost tier for logs and the CLI: "v2", or "-" when no
// vhost tier applies (there is no "v1" any more).
func rungOrDash(rung string) string {
	if rung == "" {
		return "-"
	}
	return rung
}

// via names what put the tier at v2 — "manual" or "auto:<source>" — or ""
// when it is not v2: the v2_via= field on a v2=vhost solve line and history
// row.
func (t vhostV2Tier) via() string {
	if t.Rung != "v2" {
		return ""
	}
	if t.Source == tierSourceAuto {
		return tierSourceAuto + ":" + t.Trigger
	}
	return t.Source
}

// autoV2Trigger names the automatic source covering host, or "" when none
// does: the first ARMED source among those the tick has noted on the live
// vhost challenge covering host, else the first noted one (reported,
// unarmed). vhost_config also counts while host is on the CHALLENGE_VHOST
// list itself (noted or not). With no live vhost challenge, or no live note
// or list match, there is no automatic source — the entry's own sticky
// Reason is never used to arm (it can outlive the source that wrote it). Every source, Under-Attack included,
// is re-noted by the tick on each cycle it is active and dropped the cycle it
// turns off; a note nobody drops lives no longer than the challenge entry it
// rode (an hour at most), so the tier cannot outlive the vhost challenge.
func (e *Engine) autoV2Trigger(host string) string {
	if e.nginxBridge == nil {
		return ""
	}
	own, apexSrcs, apex, ok := e.nginxBridge.vhostAutoSources(host)
	if !ok {
		return "" // the common case: no live vhost challenge covers host
	}
	// vhost_config is read from the config list, not only from the tick's
	// note: the list is wildcards by default (webmail.*, whm.*, cpanel.*), and
	// the tick notes a wildcard-matched host only while it is a candidate. A
	// quiet panel subdomain's first visitors solved under the pattern's
	// challenge with no note, at v1 (orion/titan, 2026-11-18: 16 farm solves
	// in 7 hours). The list match is the same predicate the tick notes and
	// drops on, so the two cannot disagree; the live entry is required above.
	if e.cfgListsVhost(host) && !slices.Contains(own, autoV2VhostConfig) {
		own = mergeAutoSources(own, []string{autoV2VhostConfig})
	}
	if len(own) == 0 && len(apexSrcs) == 0 {
		return "" // no note — no suppression lookup at all
	}
	if e.hostAutoSuppressed(host) {
		return ""
	}
	if len(apexSrcs) > 0 && e.hostAutoSuppressed(apex) {
		apexSrcs = nil // a suppressed apex's lingering notes arm nothing
	}
	sources := mergeAutoSources(own, apexSrcs)
	for _, src := range sources {
		if e.autoV2Armed[src] {
			return src
		}
	}
	if len(sources) > 0 {
		return sources[0]
	}
	return ""
}

// cfgListsVhost reports whether host is on the CHALLENGE_VHOST config list —
// the tick's own vhost_config note condition (challenge_rules.go).
func (e *Engine) cfgListsVhost(host string) bool {
	return len(e.cfg.ChallengeVHost) > 0 && hostMatchAny(host, e.cfg.ChallengeVHost)
}

// mergeAutoSources unions two noted-source lists into autoSourceOrder.
func mergeAutoSources(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	in := map[string]bool{}
	for _, s := range a {
		in[s] = true
	}
	for _, s := range b {
		in[s] = true
	}
	var out []string
	for _, s := range autoSourceOrder {
		if in[s] {
			out = append(out, s)
		}
	}
	return out
}

// hostAutoSuppressed reports whether host is suppressed from AUTOMATIC
// vhost challenges — CHALLENGE_HOST_BYPASS, a Challenge exclude, or
// CHALLENGE_VHOST_IGNORE: the same predicates the tick applies. Asked at read
// time, so it holds however quiet the host is and however the tick's control
// flow reaches it: an excluded host has no automatic tier — neither its own
// notes nor, for a www. host, its apex's — and a manual arm on it stays v2.
// Cheap: config globs and the exclude store's RLock'd match (which
// short-circuits when no exclude exists).
func (e *Engine) hostAutoSuppressed(host string) bool {
	if e.hostBypassed(host) || e.hostChallengeExcluded(host) {
		return true
	}
	return len(e.cfg.ChallengeVHostIgnore) > 0 && hostMatchAny(host, e.cfg.ChallengeVHostIgnore)
}

// autoSourceNoteTTL is the FLOOR of one tick's note of an active automatic
// source: 10 ticks, at least 2 minutes and normally at most 10, but always at
// least 3 ticks. A note on a host with a live challenge entry lives as long as
// that entry instead (NoteVhostAutoSource); the floor covers a note written
// before its entry exists, and a host whose challenge is not its own entry.
func (e *Engine) autoSourceNoteTTL() time.Duration {
	ttl := 10 * e.cfg.Every
	if ttl < 2*time.Minute {
		ttl = 2 * time.Minute
	}
	if ttl > 10*time.Minute {
		ttl = 10 * time.Minute
	}
	if floor := 3 * e.cfg.Every; ttl < floor {
		ttl = floor
	}
	return ttl
}

// vhostAutoSources returns the live automatic sources noted by host itself
// and — for a www. host whose apex has a live challenge of its own (the
// bridge's apex→www expansion) — by the apex, separately, so the engine can
// apply the apex's suppression; ok=false when no live vhost-wide CHALLENGE
// entry covers host (the one vhost matcher, vhostEntryLocked). An apex note
// with no apex challenge (e.g. a forced Under-Attack on an unchallenged apex)
// never reaches a separately challenged www. One RLock.
func (b *NginxBridge) vhostAutoSources(host string) (own, apexSrcs []string, apex string, ok bool) {
	if b == nil || host == "" {
		return nil, nil, "", false
	}
	now := time.Now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	h, found := b.vhostEntryLocked(host, now)
	if !found || h.Action != "challenge" {
		return nil, nil, "", false
	}
	own = liveNotesLocked(b.vhAuto[host], now)
	if a, cut := strings.CutPrefix(host, "www."); cut && a != "" {
		if ah, live := b.vhState[a]; live && ah.Action == "challenge" && ah.Expires.After(now) {
			apex = a
			apexSrcs = liveNotesLocked(b.vhAuto[a], now)
		}
	}
	return own, apexSrcs, apex, true
}

// liveNotesLocked lists the live notes of one writer, in autoSourceOrder.
func liveNotesLocked(notes map[string]time.Time, now time.Time) []string {
	if len(notes) == 0 {
		return nil
	}
	var out []string
	for _, src := range autoSourceOrder {
		if exp, live := notes[src]; live && exp.After(now) {
			out = append(out, src)
		}
	}
	return out
}
