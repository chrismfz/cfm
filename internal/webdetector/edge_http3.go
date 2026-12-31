package webdetector

// The sites that offer HTTP/3, as cfm-edge reads them (its modules/cfm_cache/src/hosts.rs, which says the format). They are
// http3OverrideStore.Hosts': cfm-edge adds the Alt-Svc header for them (cfm_alt_svc), and for no other.

import (
	"bytes"
	"context"
	"fmt"
	"time"
)

const (
	edgeHTTP3File  = "http3.policy"
	edgeHTTP3Magic = "CFMHTTP31"
	// edgeHTTP3Max: far more than a node has sites; cfm-edge refuses a file over its max=, 1 MB.
	edgeHTTP3Max = 10000
)

// edgeHTTP3Spare: "" in the tests, nowhere.
var edgeHTTP3Spare = "/run/cfm/" + edgeHTTP3File

var edgeHTTP3 edgePolicyState

func edgeHTTP3Kind() edgePolicyKind {
	return edgePolicyKind{magic: edgeHTTP3Magic, spare: edgeHTTP3Spare, tag: "[http3]", what: "the sites with HTTP/3"}
}

// EdgeHTTP3 is what the daemon wrote for cfm-edge.
type EdgeHTTP3 struct {
	Seq     uint64 `json:"seq"`     // the content number of the file cfm-edge should have
	Written int64  `json:"written"` // Unix seconds
}

// EdgeHTTP3Policy reads the file.
func EdgeHTTP3Policy() (f EdgeHTTP3, err error) {
	f.Seq, f.Written, err = edgeHTTP3Kind().newest(defaultStatePath(edgeHTTP3File))
	return f, err
}

// edgeHTTP3Rows is the file but for its first line.
func edgeHTTP3Rows(hosts []string) []byte {
	var b bytes.Buffer
	n := 0
	for _, h := range hosts {
		// (the store takes only names; a line of its own is what one with a break in it must not get)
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
		if !edgeHTTP3.write(ctx, edgeHTTP3Kind(), path, now, func() []byte { return edgeHTTP3Rows(b.ListHTTP3Hosts()) }) {
			rest = now.Add(10 * time.Second)
		}
	}
}
