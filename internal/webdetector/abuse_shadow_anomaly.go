package webdetector

import (
	"net/http"
	"sync"
	"time"
)

// The anomaly badge (P6 V0, docs/challenge-arming.md §2.5): the tells that
// fired on a vhost's crowd at its last vhost_features reading, against
// fixed bars, held anomalyMarkTTL. Like the farm / facet / cost / dc marks
// it is an external verdict stamped onto the API rows for the operator to
// see and act on by hand; it is never an input to a score and never arms
// anything. Admin surfaces only: the tells are the detection's own readings
// (operator policy), so a scoped (cPanel) read never carries them.
//
// V1 (after the offline replay) reads the same tells against the vhost's own
// normal instead of these bars; the names stay.

// The tells. Behaviour: what the crowd does; concentration: one UA / one
// network / one datacenter ASN; audience: where it comes from.
const (
	tellOneshot  = "oneshot"   // behaviour
	tellNoasset  = "noasset"   // behaviour
	tellRefNone  = "ref_none"  // behaviour
	tellUATop    = "ua_top"    // concentration
	tellNetTop   = "net_top"   // concentration
	tellDCASN    = "dc_asn"    // concentration
	tellCCSpread = "cc_spread" // audience
	tellBots     = "bots"      // the crowd is self-declared bots (shown instead of the badge)
)

// V0 bars (provisional; the replay re-reads them). The behaviour and
// concentration bars are vhostContra's, so the badge and the P1 rule read
// one crowd the same way.
const (
	anomalyRefNoneMinN    = 50
	anomalyRefNoneMaxPct  = 10
	anomalyCCSpreadMinN   = 30 // clients with a known country
	anomalyCCSpreadMinCC  = 8
	anomalyCCSpreadMaxTop = 50
	anomalyBotsMinIPs     = 20
	anomalyBotsMinPct     = 50
	anomalyMarkTTL        = 10 * time.Minute
	anomalyMarkMaxHosts   = 5000
)

// anomalyTells reads a vhost_features rendering and returns the badge's
// tells: one behaviour tell and one concentration or audience tell at least
// (a single reading, or behaviour alone, never makes the badge; noasset
// counts only next to oneshot or a concentration tell), or just "bots" when
// the crowd is mostly self-declared bots, or nil. The tells read the browser readings (r.b: the addresses with
// no bot UA, abuse_shadow_anomaly_browser.go) and need anomalyMinClients
// browser clients; "bots" reads every address.
func anomalyTells(r vpReadings) []string {
	if !r.ok {
		return nil
	}
	if r.ips >= anomalyBotsMinIPs && r.botIPs*100 >= anomalyBotsMinPct*r.ips {
		return []string{tellBots}
	}
	// A capped bot-UA set leaves bot addresses among the "browsers": no
	// browser reading, no badge (as contra refuses to size on it).
	if r.botCapped || r.clients < anomalyMinClients {
		return nil
	}
	b := r.b
	var beh, other []string
	// The asset tells need the vhost to serve its own assets (behind a CDN
	// everyone reads "no asset"): the whole crowd's static share as in
	// vhostContra, or the browsing clients' assets, which a one-shot farm
	// cannot pull down.
	if b.gateOpen {
		if b.oneshotN >= contraOneshotMinN && b.oneshotPct >= contraOneshotMinPct {
			beh = append(beh, tellOneshot)
		}
		if b.noassetN >= contraNoassetMinN && b.noassetPct >= contraNoassetMinPct {
			beh = append(beh, tellNoasset)
		}
	}
	// ref_none reads every address: the referred dynamic requests are a
	// bucket counter, not kept per address (on 2026-12-05 the ref_none
	// badges' crowds were the least bot-UA: 12 % median).
	if r.refIntN >= anomalyRefNoneMinN && r.refIntPct >= 0 && r.refIntPct <= anomalyRefNoneMaxPct {
		beh = append(beh, tellRefNone)
	}
	if b.uaTopPct >= contraUATopMinPct {
		other = append(other, tellUATop)
	}
	if b.netTopPct >= contraNetTopMinPct {
		other = append(other, tellNetTop)
	}
	if b.asnTopPct >= contraDCASNTopMinPct && b.dcAllPct >= contraDCAllMinPct {
		other = append(other, tellDCASN)
	}
	if b.geoCCKnown >= anomalyCCSpreadMinN && b.ccN >= anomalyCCSpreadMinCC &&
		b.ccTopN*100 <= anomalyCCSpreadMaxTop*b.geoCCKnown {
		other = append(other, tellCCSpread)
	}
	// noasset stands only next to oneshot or a concentration tell: a
	// returning visitor has the assets cached and fetches none, so a crowd
	// of regulars reads noasset (anefani.gr, 83 % GR, 2026-12-06) until a
	// returning reading can tell them from a farm.
	if !hasConcentration(other) && !anomalyHas(beh, tellOneshot) {
		beh = withoutTell(beh, tellNoasset)
	}
	// One behaviour tell and one concentration or audience tell at least,
	// as the contra rule asks: two behaviour tells alone read a crowd of
	// people as a farm (polis-hammam.gr, 2026-12-06 18:20, oneshot+noasset,
	// people solved 35 %).
	if len(beh) == 0 || len(other) == 0 {
		return nil
	}
	return append(beh, other...)
}

func anomalyHas(tells []string, t string) bool {
	for _, x := range tells {
		if x == t {
			return true
		}
	}
	return false
}

func withoutTell(tells []string, t string) []string {
	out := tells[:0:0]
	for _, x := range tells {
		if x != t {
			out = append(out, x)
		}
	}
	return out
}

// hasConcentration reports whether tells hold a concentration tell (one UA,
// one network, one datacenter ASN), not an audience one.
func hasConcentration(tells []string) bool {
	for _, t := range tells {
		if t == tellUATop || t == tellNetTop || t == tellDCASN {
			return true
		}
	}
	return false
}

type anomalyMark struct {
	tells []string
	until time.Time
}

type anomalyMarkStore struct {
	mu sync.Mutex
	m  map[string]anomalyMark
}

var anomalyMarks = &anomalyMarkStore{m: map[string]anomalyMark{}}

// set records host's tells (nil clears the host's mark).
func (s *anomalyMarkStore) set(host string, tells []string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A reading with no tells is kept too (tells nil): "read, no badge",
	// which vh_anom= tells apart from a vhost the run did not read.
	if _, ok := s.m[host]; !ok && len(s.m) >= anomalyMarkMaxHosts {
		for h, x := range s.m { // drop expired marks to make room
			if !now.Before(x.until) {
				delete(s.m, h)
			}
		}
		if len(s.m) >= anomalyMarkMaxHosts {
			return
		}
	}
	s.m[host] = anomalyMark{tells: append([]string(nil), tells...), until: now.Add(anomalyMarkTTL)}
}

func (s *anomalyMarkStore) get(host string, now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.m[host]
	if !ok || !now.Before(x.until) {
		return nil
	}
	return append([]string(nil), x.tells...)
}

// keepOnly drops the marks of hosts the last run did not render: their
// reading is gone, and a badge must not outlive the crowd that made it.
func (s *anomalyMarkStore) keepOnly(hosts map[string]struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for h := range s.m {
		if _, ok := hosts[h]; !ok {
			delete(s.m, h)
		}
	}
}

func (s *anomalyMarkStore) reset() {
	s.mu.Lock()
	s.m = map[string]anomalyMark{}
	s.mu.Unlock()
}

// anomalyShown reports whether tells make a badge in the tables (cfm-admin
// and cfm webtop): any tells but a bots-only crowd. Self-declared bots are
// handled elsewhere (ignore, throttle, bypass, rules); the badge is for
// clients that pretend to be people. The API and the log keep "bots".
func anomalyShown(tells []string) bool {
	return len(tells) > 0 && !(len(tells) == 1 && tells[0] == tellBots)
}

// read is the vhost's last reading for a log line: the tells joined by "+",
// "-" when the run read the vhost and no badge fired; ok false when the run
// did not read it (the key is then left out: not reported, never a "-").
func (s *anomalyMarkStore) read(host string, now time.Time) (field string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, found := s.m[host]
	if !found || !now.Before(x.until) {
		return "", false
	}
	return anomalyField(x.tells), true
}

// VhAnomSuffix is " vh_anom=<tells|->" for a challenge line: the anomaly
// badge's reading of the vhost when the challenge was served, solved or
// refused (abuse_shadow_anomaly.go), "" when the vhost_features run did not
// read the vhost. Log only: it lets the challenge outcomes be split by
// whether the vhost's crowd looked wrong at that moment, without a join.
func VhAnomSuffix(host string) string {
	f, ok := anomalyMarks.read(normalizeHost(host), time.Now())
	if !ok {
		return ""
	}
	return " vh_anom=" + f
}

// AnomalyTells is the vhost's live anomaly badge (nil when none / expired).
func AnomalyTells(host string) []string { return anomalyMarks.get(host, time.Now()) }

// ResetAnomalyMarks drops every mark. The detectors manager calls it on
// teardown, like the other shadow marks, so a reload that turns
// ABUSE_SHADOW off leaves no stale badge.
func ResetAnomalyMarks() { anomalyMarks.reset() }

// decorateAnomalyShort / decorateAnomalySuspicious stamp the badge onto the
// rows for an ADMIN caller only (a scoped caller's rows never carry it).
func decorateAnomalyShort(r *http.Request, rows []ShortRow) []ShortRow {
	if !IsAdminRequest(r) {
		return rows
	}
	for i := range rows {
		rows[i].AnomalyTells = AnomalyTells(rows[i].Host)
	}
	return rows
}

func decorateAnomalySuspicious(r *http.Request, rows []SuspiciousRow) []SuspiciousRow {
	if !IsAdminRequest(r) {
		return rows
	}
	for i := range rows {
		rows[i].AnomalyTells = AnomalyTells(rows[i].Host)
	}
	return rows
}
