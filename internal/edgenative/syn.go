package edgenative

import (
	"sync/atomic"
	"time"
)

// SYNShadow compares the two layouts cfm-edge gives of one SYN (its
// patches/nginx/0004): the older one, which CFM reads and writes in its own
// (internal/tlsfp, syn.go), and $cfm_syn, which is in CFM's layout as it comes.
// A connection's first request carries both ("tcp" and "syn" in the ingest
// line). Nothing decides from $cfm_syn yet.
type SYNShadow struct {
	since, same, differ, olderOnly, newOnly, badAt atomic.Int64
	sample                                         atomic.Pointer[[2]string]
}

// SYN is the daemon's, one for its life.
var SYN SYNShadow

// SYNCompared is its counts since Since (Unix time, 0: none yet). OlderOnly: the
// edge sent no $cfm_syn (an older cfm-edge or Lua). NewOnly: $cfm_syn without a
// readable older value. BadAt, Older and New: the last pair that was not alike.
type SYNCompared struct {
	Since     int64  `json:"since"`
	Same      int64  `json:"same"`
	Differ    int64  `json:"differ"`
	OlderOnly int64  `json:"older_only"`
	NewOnly   int64  `json:"new_only"`
	BadAt     int64  `json:"bad_at,omitempty"`
	Older     string `json:"older,omitempty"`
	New       string `json:"new,omitempty"`
}

// See counts one connection: older is its SYN from the older value, in CFM's
// layout ("" none, or unreadable), raw what the edge sent as $cfm_syn.
func (s *SYNShadow) See(older, raw string) {
	if older == "" && raw == "" {
		return
	}
	now := time.Now().Unix()
	s.since.CompareAndSwap(0, now)
	switch {
	case raw == "":
		s.olderOnly.Add(1)
		return
	case raw == older:
		s.same.Add(1)
		return
	case older == "":
		s.newOnly.Add(1)
	default:
		s.differ.Add(1)
	}
	if len(raw) > 256 {
		raw = raw[:256]
	}
	// a copy: raw is a part of the log line
	s.sample.Store(&[2]string{older, string([]byte(raw))})
	s.badAt.Store(now)
}

// Read is the counts so far.
func (s *SYNShadow) Read() SYNCompared {
	r := SYNCompared{Since: s.since.Load(), Same: s.same.Load(), Differ: s.differ.Load(),
		OlderOnly: s.olderOnly.Load(), NewOnly: s.newOnly.Load(), BadAt: s.badAt.Load()}
	if p := s.sample.Load(); p != nil {
		r.Older, r.New = p[0], p[1]
	}
	return r
}
