package webdetector

import (
	"strconv"
	"sync"
	"time"

	"cfm/internal/logging"
)

// The contra_farm shadow (P1, 2026-12-18, LOG ONLY; docs/challenge-arming.md
// P1): `[challenge][vhost] action=would_arm reason=contra_farm` when an
// unarmed vhost's crowd reads contra (vhostContra) below the uniqIP arm bar
// on a host whose last farm arm (arm_farm) lifted less than armFarmMemory
// (24 h) ago. contra alone was rejected as a trigger on the 12-18 read (153
// unarmed hosts below 150 read it, 113 of them never armed, people's vhosts
// among them); on a host that just had a farm, the 12-10 → 12-18 replay found
// 646 such episodes: 239 armed as a farm within 2 h (a median 3-20 min after
// the would-arm, per node), 51 mid, 0 people, 355 not armed. The line is
// what a week's read decides on: what followed each one (the auto_on and its
// arm_outcome) and the crowd of the 355 (the short-window fields it carries).
//
// Read on the vhost_features run (every 5 min, ABUSE_SHADOW on): chal=none,
// host neither excluded nor bypassed, at most one line per host per holddown
// (an episode). A farm arm on the www. or apex twin counts (an apex arm
// covers its www. host). Nothing reads it.

var (
	contraFarmMu   sync.Mutex
	contraFarmLast = map[string]time.Time{}
)

// contraFarmShadow writes the would_arm line for one vhost_features row when
// the shadow holds (see the file header). fields is the row's rendered
// short window (vhostProfileShortRender), r its readings.
func (e *Engine) contraFarmShadow(row SuspiciousRow, chal string, r vpReadings, fields string, now time.Time) {
	if uniq, _ := e.armReadings(row); !e.cfg.ChallengeLog || chal != "none" || uniq >= e.cfg.ChallengeSuspiciousUniqIPOn {
		return
	}
	c := vhostContra(r)
	if c == "-" {
		return
	}
	ago, ok := vhostArms.lastFarmLift(row.Host, now)
	if !ok || e.hostChallengeExcluded(row.Host) || e.hostBypassed(row.Host) {
		return
	}
	every := e.cfg.ChallengeSuspiciousHolddown
	if every <= 0 {
		every = 10 * time.Minute
	}
	contraFarmMu.Lock()
	for h, t := range contraFarmLast {
		if now.Sub(t) >= every {
			delete(contraFarmLast, h)
		}
	}
	if t, seen := contraFarmLast[row.Host]; seen && now.Sub(t) < every {
		contraFarmMu.Unlock()
		return
	}
	contraFarmLast[row.Host] = now
	contraFarmMu.Unlock()
	// fields (the short window) carries contra= itself
	logging.LogfCHALLENGES("[challenge][vhost] action=would_arm reason=contra_farm host=%s uniqIP=%d uniq_on=%d score=%s farm_ago=%s%s%s",
		row.Host, row.UniqueIPs, e.cfg.ChallengeSuspiciousUniqIPOn, strconv.FormatFloat(row.Score, 'f', 2, 64), armMinutes(ago), ownShareField(row), fields)
}
