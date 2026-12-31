package webdetector

// The node's switches that a request's way needs, as cfm-edge reads them itself (its NATIVE-FLOW.md, step 5.4;
// modules/cfm_cache/src/node.rs says the format). The edge's Lua has the same from cfm_bridge_config.lua; both are written
// from one configuration, in the detectors manager.

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const (
	edgeNodeFile  = "edge-node.policy"
	edgeNodeMagic = "CFMNODE1"
	// edgeNodeLifeMax is the longest clearance that cfm-edge takes, 30 days.
	edgeNodeLifeMax = 30 * 86400
)

// edgeNodeSpare is where it goes while the disk is full.
var edgeNodeSpare = "/run/cfm/" + edgeNodeFile

var edgeNode edgePolicyState

// EdgeNodeSwitches is what cfm-edge has to know of this node.
type EdgeNodeSwitches struct {
	CookieRefresh   bool
	CookieLifeSec   int
	OriginKeepalive bool
	Cadence         bool // POST_CLEARANCE_CADENCE
	Policies        bool // FP_POLICY
	SiteCache       bool
	MicroCache      bool
	WAFTestIPs      []string
}

var publishedEdgeNode atomic.Pointer[EdgeNodeSwitches]

// PublishEdgeNodeSwitches is called with every configuration that takes effect.
func PublishEdgeNodeSwitches(s EdgeNodeSwitches) {
	s.WAFTestIPs = append([]string(nil), s.WAFTestIPs...)
	publishedEdgeNode.Store(&s)
}

func edgeNodeKind() edgePolicyKind {
	return edgePolicyKind{magic: edgeNodeMagic, spare: edgeNodeSpare, tag: "[edge-node]", what: "the node's switches"}
}

// EdgeNodePolicyFile: the content number of the file cfm-edge should have, and when it was written.
func EdgeNodePolicyFile() (seq uint64, written int64, err error) {
	return edgeNodeKind().newest(defaultStatePath(edgeNodeFile))
}

// edgeNodeRows is the file but for its first line.
func edgeNodeRows(s EdgeNodeSwitches) []byte {
	var b bytes.Buffer
	n := 0
	put := func(name string, v int) {
		fmt.Fprintf(&b, "s %s %d\n", name, v)
		n++
	}
	yes := func(name string, on bool) {
		v := 0
		if on {
			v = 1
		}
		put(name, v)
	}
	yes("cookie_refresh", s.CookieRefresh)
	put("cookie_life", min(max(s.CookieLifeSec, 1), edgeNodeLifeMax))
	yes("origin_keepalive", s.OriginKeepalive)
	yes("cadence", s.Cadence)
	yes("policies", s.Policies)
	yes("site_cache", s.SiteCache)
	yes("micro_cache", s.MicroCache)
	seen := map[string]bool{}
	for _, a := range s.WAFTestIPs {
		if ip, err := netip.ParseAddr(strings.TrimSpace(a)); err == nil && ip.Zone() == "" {
			seen[ip.Unmap().String()] = true
		}
	}
	ips := make([]string, 0, len(seen))
	for ip := range seen {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	for _, ip := range ips {
		fmt.Fprintf(&b, "t %s\n", ip)
		n++
	}
	fmt.Fprintf(&b, "end %d\n", n)
	return b.Bytes()
}

// runEdgeNode keeps the file current while this bridge serves.
func (b *NginxBridge) runEdgeNode(ctx context.Context) {
	path := defaultStatePath(edgeNodeFile)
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
		if !writeEdgeNode(ctx, path, now) {
			rest = now.Add(10 * time.Second)
		}
	}
}

// writeEdgeNode writes the file if a switch changed or it is gone; false: it could not. Before the configuration is known
// nothing is written: what is there stays.
func writeEdgeNode(ctx context.Context, path string, now time.Time) bool {
	return edgeNode.write(ctx, edgeNodeKind(), path, now, func() []byte {
		s := publishedEdgeNode.Load()
		if s == nil {
			return nil
		}
		return edgeNodeRows(*s)
	})
}
