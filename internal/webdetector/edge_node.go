package webdetector

// The node's switches that a request's way needs, as cfm-edge reads them itself (its NATIVE-FLOW.md, step 5.4;
// modules/cfm_cache/src/node.rs says the format). The edge's Lua has the same from cfm_bridge_config.lua; both are written
// from one configuration, in the detectors manager.

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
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
	CookieRefresh bool
	CookieLifeSec int
	Cadence       bool // POST_CLEARANCE_CADENCE
	Policies      bool // FP_POLICY
	SiteCache     bool
	MicroCache    bool
	WAFTestIPs    []string
	// The panel ports' modes, off | logonly | enforce (PANEL_WAF_MODE, PANEL_FP_POLICY_MODE, PANEL_DECISION_MODE), for where cfm-edge decides there itself.
	PanelWAF, PanelPolicy, PanelDecision string
	// What the node sets for its WAF (ReadWAFSettings); cfm-edge has the rest as it ships.
	WAF []WAFSetting
}

var (
	publishedEdgeNode   atomic.Pointer[EdgeNodeSwitches]
	publishedEdgeNodeAt atomic.Int64 // Unix seconds
)

// PublishEdgeNodeSwitches is called with every configuration that takes effect.
func PublishEdgeNodeSwitches(s EdgeNodeSwitches) {
	s.WAFTestIPs = append([]string(nil), s.WAFTestIPs...)
	s.WAF = append([]WAFSetting(nil), s.WAF...)
	publishedEdgeNode.Store(&s)
	publishedEdgeNodeAt.Store(time.Now().Unix())
}

func edgeNodeKind() edgePolicyKind {
	return edgePolicyKind{magic: edgeNodeMagic, spare: edgeNodeSpare, tag: "[edge-node]", what: "the node's switches"}
}

// edgeNodeSlow is how long the file may be behind the configuration: it is looked at once a second, and a write that failed is tried again after 10.
const edgeNodeSlow = 15

// EdgeNodePolicyFile: the content number of the file cfm-edge should have, when it was written, and whether it is behind the configuration that runs.
func EdgeNodePolicyFile(now time.Time) (seq uint64, written int64, behind bool, err error) {
	k := edgeNodeKind()
	var rows []byte
	for _, p := range []string{defaultStatePath(edgeNodeFile), k.spare} {
		file, ferr := os.ReadFile(p)
		if ferr == nil {
			var s uint64
			var w int64
			var r []byte
			if s, w, r, ferr = edgePolicyDecode(k.magic, file); ferr == nil && w > written {
				seq, written, rows = s, w, r
			}
		}
		if err == nil {
			err = ferr
		}
	}
	if written > 0 {
		err = nil
	}
	// (a clock that went back leaves a time ahead of now: that is long ago too)
	if s, age := publishedEdgeNode.Load(), now.Unix()-publishedEdgeNodeAt.Load(); s != nil && (age > edgeNodeSlow || age < -60) {
		behind = !bytes.Equal(rows, edgeNodeRows(*s))
	}
	return seq, written, behind, err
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
	yes("cadence", s.Cadence)
	yes("policies", s.Policies)
	yes("site_cache", s.SiteCache)
	yes("micro_cache", s.MicroCache)
	// Only what is not the usual: a cfm-edge that does not know these lines leaves every site's requests to cfm.lua while they are there.
	for _, m := range []struct{ name, mode string }{{"waf", s.PanelWAF}, {"policy", s.PanelPolicy}, {"decision", s.PanelDecision}} {
		if mode := edgePanelMode(m.mode); mode != "enforce" {
			fmt.Fprintf(&b, "p %s %s\n", m.name, mode)
			n++
		}
	}
	// The first says that the others are all there are: without it cfm-edge waits for the Lua of an older CFM to tell it.
	b.WriteString("w on\n")
	n++
	for _, x := range s.WAF {
		fmt.Fprintf(&b, "w %s %s\n", x.Name, x.Value)
		n++
	}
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

// edgePanelMode reads a mode as cfm_panel.lua does: a number is one too, and what is none of them is enforce.
func edgePanelMode(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "0", "off":
		return "off"
	case "1", "logonly":
		return "logonly"
	}
	return "enforce"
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
