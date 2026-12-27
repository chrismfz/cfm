package apiserver

// Check Q: does cfm-edge read and make the clearance cookie as CFM's Lua does
// (`native-clearance`; cfm-edge NATIVE-CLEARANCE.md)? Where the Lua decides (the
// default) a difference changes nothing for a visitor: it says the native side may
// not decide yet. With [webdetector] EDGE_CLEARANCE_NATIVE = 1 cfm-edge decides,
// and a cookie passes only when both take it.

import (
	"context"
	"fmt"
	"time"
)

func nativeClearanceFinding(ctx context.Context, engine string, sev *severityTracker) map[string]any {
	const check = "native-clearance"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about its clearance check: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	c := st.Clearance
	if c == nil {
		return sev.add(check, "ok", "this cfm-edge (or its Lua) does not compare the clearance cookie yet: the Lua alone checks it", map[string]any{"measured": false}, "")
	}
	ev := map[string]any{"clearance": c, "measured": c.Same+c.Reason+c.Odd+c.Differ > 0}
	line := fmt.Sprintf("clearance cookies read alike by the Lua and cfm-edge %d (panel ports %d), refused by both for different reasons %d, rewritten by their holder %d, taken by one alone %d; new ones taken by both %d (panel ports %d), not %d",
		c.Same, c.PanelSame, c.Reason, c.Odd, c.Differ, c.Mint, c.PanelMint, c.MintBad)
	who := "the Lua decides"
	if c.Decides == "native" {
		who = "cfm-edge decides, the Lua behind it"
	}
	line = who + "; " + line
	switch {
	case time.Now().Unix()-c.ErrorAt < 86400:
		return sev.add(check, "warn", fmt.Sprintf("the edge's comparison of the clearance cookies failed %d times, the last in the last 24 h: ", c.Error)+line, ev, "\"native twin\" in the edge's error log")
	case time.Now().Unix()-max(c.DifferAt, c.MintBadAt) < 86400:
		return sev.add(check, "warn", "in the last 24 h cfm-edge and the Lua did not agree on a clearance cookie: "+line, ev, "\"native twin\" in the edge's error log")
	case c.Since == 0:
		return sev.add(check, "ok", "no clearance cookie read yet ("+who+")", ev, "")
	}
	return sev.add(check, "ok", line, ev, "")
}
