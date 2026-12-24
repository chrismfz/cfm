package webdetector

import (
	"strconv"
	"sync"
	"time"

	"cfm/internal/logging"
)

// The oneshot_crowd shadow (P11, 2026-12-24, LOG ONLY; docs/challenge-arming.md
// P11): `[challenge][vhost] action=would_arm reason=oneshot_crowd` when an
// unarmed vhost below the uniqIP arm bar has a crowd that is mostly one page
// and no asset per client (tellOneshot: 60 %+ of 50+ browser clients) AND
// comes from many countries (tellCCSpread: 8+, the top one 50 % at most).
// motopegasus.com (2026-12-24) is why: a farm of residential addresses read
// uniqIP 143 at 19:07 and 80-132 on its later waves, under the bar of 150,
// and armed only at 22:32. The fleet read behind it (10 days, 8 nodes) is in
// docs/abuse-defense-progress.md. Country is a reading of the crowd's
// spread, never of which country it is.
//
// Two differences from the badge that shows the same two tells:
//
//   - The asset gate is remembered (assetGateMem). A one-shot farm that is
//     most of a small site's traffic pulls the static share under the gate
//     and nobody browses, so the badge's gate closed exactly on the farm's
//     peaks (19:12 and 21:35 that day). A vhost whose gate was open in
//     assetGateMinHours of the last assetGateHours hours serves its own
//     assets now too. gate=live|memory says which one opened it. A restart
//     forgets it: until enough hours are seen again only the live gate counts.
//     Only the run's vhosts are booked (20+ addresses, the 60 busiest): a
//     shop below that in its quiet hours has no memory, and a farm that
//     shuts its live gate writes no line. No line is not "no crowd".
//   - A crowd that arrives from search, social or an ad click (ref_ext, by
//     its entering clients in the last closed 5-minute bin) writes
//     action=would_arm_held held_by=ref_ext instead: e-nautilia.gr's
//     campaign days were up to half people. The entering clients must be
//     a real part of the bin (oneshotCrowdRefMinEntries, _MinPct): a farm
//     sending the site's own Referer is not among them, and one visitor
//     from a search must not hold for it. The Referer
//     is the client's word, so this is not an exemption: the vhost keeps the
//     uniqIP arm it has today. An unread ref_ext does not hold; the line's
//     ref_ext=- says so.
//
// Read on the vhost_features run (every 5 min, ABUSE_SHADOW on, and
// ABUSE_SHADOW_RATE_OUTLIER for the per-address page / asset maps): chal=none,
// host neither excluded nor bypassed, at most one line per host, action and
// holddown. Nothing reads it.
const (
	oneshotCrowdRefExtPct     = 20 // percent of the entering clients
	oneshotCrowdRefMinEntries = 20 // entering clients needed to hold
	oneshotCrowdRefMinPct     = 30 // ...and their percent of the bin's clients
	assetGateHours            = 24
	assetGateMinHours         = 3
	crowdPeopleMinStatic      = anomalyGateMinStatic
)

// assetGateMem remembers, per vhost, the clock hours its asset gate read open.
type assetGateMem struct {
	mu sync.Mutex
	m  map[string]*[assetGateHours]int64 // slot hour%24 -> the hour it was open
}

func newAssetGateMem() *assetGateMem {
	return &assetGateMem{m: map[string]*[assetGateHours]int64{}}
}

func gateHour(now time.Time) int64 { return now.Unix() / 3600 }

// note books an open gate for host.
func (g *assetGateMem) note(host string, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h := g.m[host]
	if h == nil {
		h = &[assetGateHours]int64{}
		g.m[host] = h
	}
	n := gateHour(now)
	h[n%assetGateHours] = n
}

// open reports whether host's gate was open in assetGateMinHours of the last
// assetGateHours hours.
func (g *assetGateMem) open(host string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	h := g.m[host]
	return h != nil && recentHours(h, gateHour(now)) >= assetGateMinHours
}

// prune drops the hosts with no open hour left in the window.
func (g *assetGateMem) prune(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for host, h := range g.m {
		if recentHours(h, gateHour(now)) == 0 {
			delete(g.m, host)
		}
	}
}

func recentHours(h *[assetGateHours]int64, now int64) int {
	n := 0
	for _, x := range h {
		if x > now-assetGateHours && x <= now {
			n++
		}
	}
	return n
}

var (
	assetGates        = newAssetGateMem()
	oneshotCrowdSeen  = &shadowEpisodes{last: map[string]time.Time{}}
	shadowEpisodesMin = 10 * time.Minute // with no holddown configured
)

// shadowEpisodes throttles a vhost shadow line to one per key and holddown.
type shadowEpisodes struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (s *shadowEpisodes) first(key string, every time.Duration, now time.Time) bool {
	if every <= 0 {
		every = shadowEpisodesMin
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, t := range s.last {
		if now.Sub(t) >= every {
			delete(s.last, k)
		}
	}
	if _, seen := s.last[key]; seen {
		return false
	}
	s.last[key] = now
	return true
}

func (s *shadowEpisodes) reset() {
	s.mu.Lock()
	s.last = map[string]time.Time{}
	s.mu.Unlock()
}

// oneshotCrowd reports whether r reads one-shot and spread over countries, by
// the badge's own bars, with the asset gate open now or by memory; gate says
// which.
func oneshotCrowd(r vpReadings, remembered bool) (gate string, ok bool) {
	switch {
	case r.b.gateOpen:
		gate = "live"
	case remembered:
		gate = "memory"
		r.b.gateOpen = true // r is this function's copy
	default:
		return "", false
	}
	tells := anomalyTells(r)
	return gate, anomalyHas(tells, tellOneshot) && anomalyHas(tells, tellCCSpread)
}

// crowdPeople counts the window's browser clients, and those of them that
// fetched crowdPeopleMinStatic+ assets from the vhost: the visitors an arm
// would have cost. Returning visitors with a warm cache are missed, so it is
// a floor.
func (v *vhostShort) crowdPeople() (people, clients int) {
	dyn, st := v.perClient(true)
	for k, d := range dyn {
		if d <= 0 {
			continue
		}
		clients++
		if st[k] >= crowdPeopleMinStatic {
			people++
		}
	}
	return people, clients
}

// refExtHolds reports whether the bin's crowd arrived from search, social or
// an ad: enough entering clients, a real part of the bin's clients, and
// oneshotCrowdRefExtPct of them from outside. An unread bin never holds.
func refExtHolds(vol volReading) bool {
	return vol.haveRef && vol.entries >= oneshotCrowdRefMinEntries &&
		vol.entries*100 >= oneshotCrowdRefMinPct*vol.n &&
		vol.ext*100 >= oneshotCrowdRefExtPct*vol.entries
}

// oneshotCrowdShadow feeds the gate memory from one vhost_features row and
// writes the would_arm line when the shadow holds (see the file header).
// fields is the row's rendered short window.
func (e *Engine) oneshotCrowdShadow(row SuspiciousRow, chal string, v *vhostShort, r vpReadings, fields string, now time.Time) {
	remembered := assetGates.open(row.Host, now)
	if r.ok && r.b.gateOpen {
		assetGates.note(row.Host, now)
	}
	if uniq, _ := e.armReadings(row); !e.cfg.ChallengeLog || chal != "none" || uniq >= e.cfg.ChallengeSuspiciousUniqIPOn {
		return
	}
	gate, ok := oneshotCrowd(r, remembered)
	if !ok || e.hostChallengeExcluded(row.Host) || e.hostBypassed(row.Host) {
		return
	}
	action, held := "would_arm", "-"
	if vol, ok := vhostVol.read(row.Host, now); ok && refExtHolds(vol) {
		action, held = "would_arm_held", "ref_ext"
	}
	if !oneshotCrowdSeen.first(action+" "+row.Host, e.cfg.ChallengeSuspiciousHolddown, now) {
		return
	}
	people, clients := v.crowdPeople()
	logging.LogfCHALLENGES("[challenge][vhost] action=%s reason=oneshot_crowd host=%s held_by=%s gate=%s people=%d/%d uniqIP=%d uniq_on=%d score=%s%s%s%s%s",
		action, row.Host, held, gate, people, clients, row.UniqueIPs, e.cfg.ChallengeSuspiciousUniqIPOn,
		strconv.FormatFloat(row.Score, 'f', 2, 64), ownShareField(row), fields, browserFields(r), vhostVol.fields(row.Host, now))
}
