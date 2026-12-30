package edgenative

import (
	"sync/atomic"
	"time"
)

// SYNCount counts the TLS connections with the client's SYN (cfm-edge's
// $cfm_syn) and without, by their first request (the ingest line's "tcp").
// Never behind a trusted proxy, over HTTP/3 or on plain HTTP without one: the
// handshake's round trip ("rtt") says that the edge read the connection itself.
type SYNCount struct{ since, seen, none, run atomic.Int64 }

// SYN is the daemon's, one for its life.
var SYN SYNCount

// SYNCounts is SYN since Since (Unix time, 0: none yet). NoneRun: how many in a
// row had none.
type SYNCounts struct {
	Since   int64 `json:"since"`
	Seen    int64 `json:"seen"`
	None    int64 `json:"none"`
	NoneRun int64 `json:"none_run"`
}

// See counts one connection: has it a SYN, and did the edge read its handshake?
func (s *SYNCount) See(syn, handshake bool) {
	switch {
	case syn:
		s.seen.Add(1)
		s.run.Store(0)
	case handshake:
		s.none.Add(1)
		s.run.Add(1)
	default:
		return
	}
	s.since.CompareAndSwap(0, time.Now().Unix())
}

// Read is the counts so far.
func (s *SYNCount) Read() SYNCounts {
	return SYNCounts{Since: s.since.Load(), Seen: s.seen.Load(), None: s.none.Load(), NoneRun: s.run.Load()}
}
