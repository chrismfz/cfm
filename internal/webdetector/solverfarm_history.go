package webdetector

import (
	"fmt"
	"time"

	"cfm/internal/detectors/solverfarm"
	"cfm/internal/logging"
)

// solverFarmGoodBot is the FCrDNS good-bot verdict cache for the finding emit —
// its OWN instance (not the edge bridge's, not dcfrac's), per the documented
// principle that a shared good-bot cache must never claim a decision the caller
// didn't make (nginx_bridge_goodbot.go): here the verdict only
// TAGS an address in the durable finding as a verified crawler, it grants no
// challenge exemption and no datacenter-count exclusion, so its visibility line
// says exactly that. Same battle-tested machinery (cache-only lookups, bounded
// async forward-confirm) as the other two instances.
var solverFarmGoodBot = newSolverFarmGoodBot()

func newSolverFarmGoodBot() *bridgeGoodBotState {
	s := newBridgeGoodBotState()
	s.logVerified = func(name, ip string) {
		logging.LogfABUSESHADOW("[abuse-shadow] signal=solver_farm verified_crawler=%q tagged_in_finding_sample (per-IP FCrDNS; e.g. ip=%s)", name, ip)
	}
	return s
}

// RecordSolverFarmFinding persists one emitted challenge_solver_farm finding into
// the durable webdetector history store as event_type=solver_farm, so a
// distributed-farm conviction — which today reaches only cfm.detector.log + mail
// — becomes queryable via detection_history and can be PULLed into the fleet
// fingerprint-reputation store (cfm-web). Wired as the finding sink in
// internal/detectors/webdetector_register.go; mirrors RecordClamScanEvent /
// RecordHardwareECCEvent (the detector package publishes, this subscribes).
//
// The Payload keys are the ingest CONTRACT (cfm-web:docs/fingerprint-reputation.md): keep them stable. `fingerprint`
// is the GROUP-BY key that flagged the vhost (empty for a subnet-spread-only
// finding), never a matched signature; `solves_per_ip` is evidence, not a gate.
// `ips` is the bounded address sample; `good_bots` is the sparse {ip: name} subset
// of those addresses that are FCrDNS-verified crawlers (a per-IP block exemption).
// `humanity` is the flagged cluster's Rung-1 humanity distribution (evidence).
func (e *Engine) RecordSolverFarmFinding(f solverfarm.Finding) {
	if e == nil {
		return
	}
	// The under-attack automatic-entry shadow (S3) reads the same finding;
	// it logs only, and does not depend on the history store.
	e.logFarmEntryShadow(f)
	if e.history == nil {
		return
	}
	ts := f.When
	if ts.IsZero() {
		ts = time.Now()
	}
	payload := map[string]interface{}{
		"fingerprint":        f.Fingerprint,
		"tracks":             f.Tracks,
		"solves":             f.Solves,
		"distinct_ips":       f.DistinctIPs,
		"distinct_subnets":   f.Subnets,
		"distinct_countries": f.Countries,
		"host_share":         f.HostShare,
		"solves_per_ip":      f.SolvesPerIP,
		"hosts":              f.Hosts,
	}
	// A bounded, fingerprint-accurate sample of the client addresses (the fleet
	// store enriches these — PTR/ASN/country/datacenter — so an operator can tell a
	// residential-proxy pool from a datacenter crawler and, on the non-edge nodes,
	// block them via the firewall). Omitted when empty so older/spread-only rows
	// stay compact.
	if len(f.IPs) > 0 {
		payload["ips"] = f.IPs
		// A sparse {ip: name} map of the sampled addresses that are FCrDNS-verified
		// good bots (Googlebot/Bingbot/…) — the per-IP block EXEMPTION the fleet store
		// keys off (a real crawler can share a farm's coarse TLS bucket, so it must
		// never be swept into a fingerprint-keyed block). NODE-authoritative and
		// forward-confirmed here; the fleet store trusts it because a UA/PTR string is
		// spoofable but this verdict is not. Omitted when none (the common case).
		if gb := e.goodBotsForFinding(f.IPs); len(gb) > 0 {
			payload["good_bots"] = gb
		}
	}
	// The ChallengeV2 Rung-1 humanity distribution and country split of the
	// PASSED solves of the cluster the finding is about (humanityPayload).
	// Evidence only — it decided nothing — and admin-only:
	// redactScopedHistoryRows strips it for scoped callers. Omitted when no
	// evidence record covered the cluster.
	if hp := humanityPayload(f.Humanity); hp != nil {
		payload["humanity"] = hp
	}
	e.appendHistory(HistoryEvent{
		TsUnix:  ts.Unix(),
		Type:    "solver_farm",
		Host:    f.Host,
		Reason:  solverFarmReason(f),
		UniqIP:  f.DistinctIPs,
		Payload: payload,
	})
}

// humanityPayload renders a finding's humanity summary as the solver_farm
// row's `humanity` object, part of the same row contract as the keys above:
// cluster (cross_host / fp_concentration / subnet_spread), fingerprint
// (omitted when empty), window, n, truncated, hs {bucket: count, all six of
// none / unscored / 0 / 1-59 / 60-99 / 100+}, tells [{tells, n}] and
// countries [{cc, n}]. It describes the PASSED solves of the cluster on the
// row's vhost only — a Rung-1 reject is never published to the detector
// (detection_history type=challenge_v2_reject holds those) — while the row's
// solves / distinct_* are node-wide on a cross_host finding. nil when s is.
func humanityPayload(s *solverfarm.HumanitySummary) map[string]interface{} {
	if s == nil {
		return nil
	}
	hs := make(map[string]interface{}, len(s.Buckets))
	for k, v := range s.Buckets {
		hs[k] = v
	}
	tells := make([]map[string]interface{}, 0, len(s.Tells))
	for _, t := range s.Tells {
		tells = append(tells, map[string]interface{}{"tells": t.Key, "n": t.N})
	}
	ccs := make([]map[string]interface{}, 0, len(s.Countries))
	for _, c := range s.Countries {
		ccs = append(ccs, map[string]interface{}{"cc": c.Key, "n": c.N})
	}
	p := map[string]interface{}{
		"cluster":   s.Cluster,
		"window":    s.Window.String(),
		"n":         s.N,
		"truncated": s.Truncated,
		"hs":        hs,
		"tells":     tells,
		"countries": ccs,
	}
	if s.Fingerprint != "" {
		p["fingerprint"] = s.Fingerprint
	}
	return p
}

// maxFindingFileConfirm bounds the operator-file forward-confirm DNS spent on a
// single finding. The file layer's confirm is SYNCHRONOUS (like autoblock_sink's
// reverse-DNS on its detector path), so this is the worst-case blocking budget:
// only a NON-canonical PTR that glob-matches an operator verify_fcrdns rule reaches
// a confirm — sparse for a farm, and canonical/guessable suffixes are excluded (the
// async canonical path owns them), so an attacker can't cheaply burn it. A safety
// ceiling, not a routine limit.
const maxFindingFileConfirm = 8

// goodBotsForFinding resolves the sparse {ip: name} good-bot map for a finding's
// sampled IPs, from TWO sources:
//
//   - the canonical PTR-suffix map, via solverFarmGoodBot's verdict cache: a cached
//     PTR (LookupCachedOrAsync — never blocks; a COLD IP best-effort DISPATCHES an
//     async enrich lookup, bounded by the enricher's semaphore) fed to the cache
//     (hit ⇒ instant; a good-bot-suffix miss kicks a bounded async forward-confirm
//     and returns "" for now). solverFarmGoodBot is this path's OWN cache (the
//     separate-instance principle), so a crawler the edge bridge already verified is
//     unknown here until THIS path confirms it — a first-seen crawler is absent from
//     its FIRST finding and tagged on a later one; the fleet store stamps good_bot
//     sticky-positive, so one eventual confirmation is enough.
//   - the operator exclude file's verify_fcrdns PTR rules, via chalGoodBotFunc (nil
//     when no file is loaded): a cheap glob pre-filter (no DNS) on the cached PTR,
//     then a forward-confirm ONLY for a glob candidate, sharing maxFindingFileConfirm
//     confirms across the whole finding. The name is the confirmed PTR's registrable
//     domain. This honours the operator's curated good-bot list beyond the canonical
//     crawlers (the file lives in internal/detectors, reached via the callback since
//     webdetector can't import it).
//
// So a 128-address farm fans out no burst of SYNCHRONOUS DNS: the canonical cache is
// async, and the file layer blocks only on the sparse glob candidates (≤ the cap).
func (e *Engine) goodBotsForFinding(ips []string) map[string]string {
	if e == nil || e.enr == nil {
		return nil
	}
	ptrOf := func(ip string) string { return e.enr.LookupCachedOrAsync(ip).PTR }
	return goodBotsFor(ips, ptrOf, solverFarmGoodBot, e.chalGoodBotFunc, maxFindingFileConfirm, time.Now())
}

// goodBotsFor is the pure core of goodBotsForFinding (PTR source, verdict cache and
// operator-file matcher injected), so the sparse-map assembly is unit-testable
// without an Enricher or live DNS. The canonical verdict cache is tried first
// (async, non-blocking); an IP it doesn't claim is offered to fileFn ONLY when its
// PTR is not a canonical good-bot suffix — those are the async path's job, and
// excluding them keeps the file layer's synchronous confirm off guessable suffixes.
// fileFn shares one fileBudget of forward-confirms across the whole finding, and is
// nil when no exclude file is loaded. ptrOf is resolved lazily and at most once per
// IP (a cached-verdict hit never resolves a PTR).
func goodBotsFor(ips []string, ptrOf func(string) string, gb *bridgeGoodBotState, fileFn func(ip, ptr string, budget *int) (string, bool), fileBudget int, now time.Time) map[string]string {
	if gb == nil || ptrOf == nil {
		return nil
	}
	var out map[string]string
	for _, ip := range ips {
		// Resolve the PTR lazily and memoize it: gb.verified calls this only on a
		// cache miss, and the file layer only when the canonical cache didn't claim
		// the IP — so a cached-verdict hit costs no PTR lookup at all.
		var ptr string
		var resolved bool
		resolve := func() string {
			if !resolved {
				ptr, resolved = ptrOf(ip), true
			}
			return ptr
		}
		name := gb.verified(ip, resolve, now)
		if name == "" && fileFn != nil {
			if p := resolve(); p != "" && !looksLikeGoodBotPTR(p) {
				if n, ok := fileFn(ip, p, &fileBudget); ok {
					name = n
				}
			}
		}
		if name == "" {
			continue
		}
		if out == nil {
			out = make(map[string]string, 4)
		}
		out[ip] = name
	}
	return out
}

// solverFarmReason renders a short, human-readable summary for the history row.
func solverFarmReason(f solverfarm.Finding) string {
	fp := f.Fingerprint
	if fp == "" {
		fp = "(none)"
	}
	return fmt.Sprintf("solver farm on %s — fp %s [%s]: %d solves, %d /24, %d countries",
		f.Host, fp, f.Tracks, f.Solves, f.Subnets, f.Countries)
}
