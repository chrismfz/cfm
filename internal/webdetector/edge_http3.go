package webdetector

// The sites that offer HTTP/3, as cfm-edge reads them (its modules/cfm_cache/src/hosts.rs, which says the format). They are
// http3OverrideStore.Hosts': cfm-edge adds the Alt-Svc header for them (cfm_alt_svc), and for no other.

import (
	"bytes"
	"context"
	"fmt"
	"sync/atomic"
	"time"
)

const (
	edgeHTTP3File  = "http3.policy"
	edgeHTTP3Magic = "CFMHTTP31"
	// edgeHTTP3Max: far more than a node has sites; cfm-edge refuses a file over its max=, 1 MB.
	edgeHTTP3Max = 10000
)

// edgeHTTP3Spare is where it goes while the disk is full.
var edgeHTTP3Spare = "/run/cfm/" + edgeHTTP3File

var edgeHTTP3 edgePolicyState

// edgeHTTP3Trouble is why the list is not known, for edge_health; nil: it is.
var edgeHTTP3Trouble atomic.Pointer[string]

func edgeHTTP3Kind() edgePolicyKind {
	return edgePolicyKind{magic: edgeHTTP3Magic, spare: edgeHTTP3Spare, tag: "[http3]", what: "the sites with HTTP/3"}
}

// EdgeHTTP3 is what the daemon wrote for cfm-edge.
type EdgeHTTP3 struct {
	Seq     uint64 `json:"seq"`     // the content number of the file cfm-edge should have
	Written int64  `json:"written"` // Unix seconds
	// Trouble: the daemon's own list cannot be read, so the file is not written; "": it can.
	Trouble string `json:"trouble,omitempty"`
}

// EdgeHTTP3Policy reads the file.
func EdgeHTTP3Policy() (f EdgeHTTP3, err error) {
	f.Seq, f.Written, err = edgeHTTP3Kind().newest(defaultStatePath(edgeHTTP3File))
	if t := edgeHTTP3Trouble.Load(); t != nil {
		f.Trouble = *t
	}
	return f, err
}

// edgeHTTP3Rows is the file but for its first line.
func edgeHTTP3Rows(hosts []string) []byte {
	var b bytes.Buffer
	n := 0
	for _, h := range hosts {
		// (the store takes only names; this is for the format)
		if n >= edgeHTTP3Max || bytes.ContainsFunc([]byte(h), func(r rune) bool { return r <= ' ' || r > '~' }) || h == "" {
			continue
		}
		fmt.Fprintf(&b, "h %s\n", h)
		n++
	}
	fmt.Fprintf(&b, "end %d\n", n)
	return b.Bytes()
}

// runEdgeHTTP3 keeps the file current while this bridge serves.
func (b *NginxBridge) runEdgeHTTP3(ctx context.Context) {
	if b.ListHTTP3Hosts == nil {
		return
	}
	path := defaultStatePath(edgeHTTP3File)
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var rest time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := time.Now()
		if now.Before(rest) || !edgeTablesWanted() {
			continue
		}
		if !b.writeEdgeHTTP3(ctx, path, now) {
			rest = now.Add(10 * time.Second)
		}
	}
}

// writeEdgeHTTP3 writes the file if the list changed or it is gone; false: it could not. A list that is not known is not
// an empty one: what is there stays.
func (b *NginxBridge) writeEdgeHTTP3(ctx context.Context, path string, now time.Time) bool {
	return edgeHTTP3.write(ctx, edgeHTTP3Kind(), path, now, func() []byte {
		edgeHTTP3Trouble.Store(nil)
		if b.HTTP3Known != nil {
			if err := b.HTTP3Known(); err != nil {
				why := err.Error()
				edgeHTTP3Trouble.Store(&why)
				return nil
			}
		}
		return edgeHTTP3Rows(b.ListHTTP3Hosts())
	})
}
