package webdetector

import (
	"sync"
	"time"

	"cfm/internal/logging"
)

// pairTTLStore is the ONE bounded, TTL'd store behind the ChallengeV2 rung
// marks (gate teeth: challengeV2Marks per (ip,host), challengeV2IPMarks and
// challengeV2PathMarks per IP, the latter written with putFor), the
// traffic-rule challenge notes (challengeRuleNotes, never teeth), the
// challenge server's verify_reject log throttle (verifyRejects), its
// challenge-page redirect loop breaker (nextRedirects), its trap-line
// throttle (trapLogOnce, challenge_v2_traps.go) and its res_orphan line
// throttle (resOrphanLogOnce, challenge_v2_pagetok.go) — one implementation, so a
// fix to the sweep, the cap or the once-per-episode warning reaches all of
// them. Pair keys come from challengeV2MarkKey; the per-IP store keys on the
// trimmed IP.
//
// Bounded: at maxKeys a NEW key is dropped after an expiry sweep (never an
// error); existing keys keep refreshing. What a dropped key means is the
// caller's: put is fail-open (the mark / note is simply not recorded), while
// putIfAbsent reports false, which the throttle and the breaker read as
// "seen" (no log line; serve the challenge page instead of redirecting). Reads take only the
// RLock and never delete — an expired key answers "absent" and is left for
// the write-pressure sweep, which is what bounds the store.
//
// Per-store knobs (zero keeps the strictest, original behaviour):
//   - minRefresh: a put of the SAME value on a key with more than
//     ttl-minRefresh left is skipped under the RLock, so a per-request writer
//     does not take the write lock on every request.
//   - sweepEvery: under cap pressure, at most one O(n) sweep per interval; in
//     between, a new key is dropped without sweeping. Bounds the hot-path
//     cost when the store is full of LIVE entries (a sweep then frees
//     nothing).
type pairTTLStore[V comparable] struct {
	mu        sync.RWMutex
	m         map[string]time.Time // key → expiry
	vals      map[string]V         // key → value; nil for a presence-only store
	fullWarn  bool
	lastSweep time.Time

	ttl        time.Duration
	maxKeys    int
	minRefresh time.Duration
	sweepEvery time.Duration
	fullMsg    string // logged once per saturation episode (%d = maxKeys)
}

// resetForTest empties the store and its warning / sweep state.
func (s *pairTTLStore[V]) resetForTest() {
	s.mu.Lock()
	s.m, s.fullWarn, s.lastSweep = map[string]time.Time{}, false, time.Time{}
	if s.vals != nil {
		s.vals = map[string]V{}
	}
	s.mu.Unlock()
}

// put records v for key until now+ttl.
func (s *pairTTLStore[V]) put(key string, v V, now time.Time) {
	if key == "" {
		return
	}
	if s.minRefresh > 0 {
		s.mu.RLock()
		exp, ok := s.m[key]
		same := ok && (s.vals == nil || s.vals[key] == v)
		s.mu.RUnlock()
		if same && exp.Sub(now) > s.ttl-s.minRefresh {
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.roomForLocked(key, now) {
		return // fail-open: the newcomer is simply not recorded
	}
	s.storeLocked(key, v, now)
}

// putIfAbsent records v for key only when key has no live entry, atomically
// (one write lock: two callers racing on the same key cannot both win). It
// reports whether it recorded. false = already live, or a newcomer the full
// store could not take.
func (s *pairTTLStore[V]) putIfAbsent(key string, v V, now time.Time) bool {
	if key == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, ok := s.m[key]; ok && now.Before(exp) {
		return false
	}
	if !s.roomForLocked(key, now) {
		return false
	}
	s.storeLocked(key, v, now)
	return true
}

// roomForLocked reports whether key can be stored: it exists already, or the
// store is under cap (after at most one expiry sweep per sweepEvery). Warns
// once per saturation episode. Caller holds the write lock.
func (s *pairTTLStore[V]) roomForLocked(key string, now time.Time) bool {
	if _, exists := s.m[key]; exists || len(s.m) < s.maxKeys {
		return true
	}
	if s.sweepEvery == 0 || now.Sub(s.lastSweep) >= s.sweepEvery {
		s.lastSweep = now
		for k, exp := range s.m { // expiry sweep, only on pressure
			if now.After(exp) {
				delete(s.m, k)
				if s.vals != nil {
					delete(s.vals, k)
				}
			}
		}
	}
	if len(s.m) >= s.maxKeys {
		if !s.fullWarn {
			s.fullWarn = true
			logging.Logf(s.fullMsg, s.maxKeys)
		}
		return false
	}
	return true
}

// storeLocked writes key and re-arms the full warning. Caller holds the write
// lock and has checked roomForLocked.
func (s *pairTTLStore[V]) storeLocked(key string, v V, now time.Time) {
	s.storeLockedFor(key, v, now, s.ttl)
}

// putFor is put with an expiry of now+ttl, never earlier than now+s.ttl
// (the store's TTL is the floor; a longer caller TTL extends one entry), and
// never earlier than the key's live expiry: a shorter write over a longer
// entry (a 10m malpath re-challenge over the hour-long v2-reject hold) keeps
// the longer one, as the bridge decision does (withMalpathHoldLocked).
func (s *pairTTLStore[V]) putFor(key string, v V, now time.Time, ttl time.Duration) {
	if key == "" {
		return
	}
	if ttl < s.ttl {
		ttl = s.ttl
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.roomForLocked(key, now) {
		return // fail-open, as put
	}
	if exp, ok := s.m[key]; ok && exp.After(now.Add(ttl)) {
		ttl = exp.Sub(now)
	}
	s.storeLockedFor(key, v, now, ttl)
}

func (s *pairTTLStore[V]) storeLockedFor(key string, v V, now time.Time, ttl time.Duration) {
	s.m[key] = now.Add(ttl)
	if s.vals != nil {
		s.vals[key] = v
	}
	// Re-arm the once-per-episode warning only when the store is genuinely
	// BELOW the cap again. Keying it on "any successful insert/refresh" was
	// wrong once reads stopped deleting expired keys: at saturation a per-
	// request writer refreshes an existing pair on every request, which would
	// clear the flag, and the next NEW pair would log the warning again —
	// alternating per client and flooding the log with a line documented to
	// appear once per episode. A refresh while still at capacity is not the
	// end of the episode.
	if len(s.m) < s.maxKeys {
		s.fullWarn = false
	}
}

// get returns key's value and whether a live (unexpired) entry exists.
func (s *pairTTLStore[V]) get(key string, now time.Time) (V, bool) {
	var zero V
	if key == "" {
		return zero, false
	}
	s.mu.RLock()
	exp, ok := s.m[key]
	v := zero
	if ok && s.vals != nil {
		v = s.vals[key]
	}
	s.mu.RUnlock()
	if !ok || !now.Before(exp) {
		return zero, false
	}
	return v, true
}

// delete drops key; it returns 1 if it was there (live or not), else 0.
// O(1): a web solve ends an IP's malpath hold and mark through it.
func (s *pairTTLStore[V]) delete(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[key]; !ok {
		return 0
	}
	delete(s.m, key)
	if s.vals != nil {
		delete(s.vals, key)
	}
	return 1
}

// deleteWhere drops every key match accepts (an operator unblock clearing an
// IP's per-(ip,host) marks); it returns how many it dropped. O(n) under the
// write lock: rare admin path only (exact keys go through delete).
func (s *pairTTLStore[V]) deleteWhere(match func(key string) bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k := range s.m {
		if match(k) {
			delete(s.m, k)
			if s.vals != nil {
				delete(s.vals, k)
			}
			n++
		}
	}
	return n
}

// live returns a copy of the live keys and their expiries.
func (s *pairTTLStore[V]) live(now time.Time) map[string]time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]time.Time, len(s.m))
	for k, exp := range s.m {
		if now.Before(exp) {
			out[k] = exp
		}
	}
	return out
}
