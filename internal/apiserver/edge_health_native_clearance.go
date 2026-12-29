package apiserver

// Check Q: does cfm-edge check and make the clearance cookie (`native-clearance`;
// cfm-edge NATIVE-CLEARANCE.md)? Nothing else at the edge can: without it a visitor
// who solves the challenge meets it again on the next request.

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
	if c == nil || c.Available == nil {
		return sev.add(check, "unknown", "the edge still runs a Lua from before this CFM, so its clearance check is not known", map[string]any{"measured": false}, "reload cfm-edge")
	}
	refused := c.Expired + c.BadSig + c.IPMismatch + c.HostMismatch + c.ScopeMismatch
	ev := map[string]any{"clearance": c, "measured": c.OK+refused > 0}
	line := fmt.Sprintf("clearance cookies taken %d (panel ports %d), refused %d (expired %d, not signed by us %d, another address %d, another host or port %d); new ones made %d (panel ports %d), not made %d",
		c.OK, c.PanelOK, refused, c.Expired, c.BadSig, c.IPMismatch, c.HostMismatch+c.ScopeMismatch, c.Made, c.PanelMade, c.NotMade)
	guard := st.Native != nil && st.Native.Clear != nil && st.Native.Clear.Guard
	ev["guard"] = guard
	switch {
	case !*c.Available:
		return sev.add(check, "warn", "the running cfm-edge cannot check the clearance cookie: on the sites, whoever solves the challenge meets it again; the panel ports let everybody pass it", ev, "upgrade cfm-edge (1.31.11-20261227.231205 or newer), or restart it when a newer one is installed: a reload keeps the old binary")
	case st.Native == nil:
		return sev.add(check, "unknown", "cfm-edge does not say whether it keeps a site from deleting the challenge's cookies ("+st.NotReported+"); "+line, ev, "")
	case st.Native.Clear == nil:
		return sev.add(check, "warn", "the running cfm-edge cannot keep a site from deleting the challenge's cookies (it has no cfm_clear_guard), and nothing else does: "+line, ev, "upgrade cfm-edge, or restart it when a newer one is installed: a reload keeps the old binary")
	case !guard:
		return sev.add(check, "warn", "nothing keeps a site from deleting the challenge's cookies (cfm_clear_guard is not on in the running cfm-edge): a cookie-consent plugin that clears unknown cookies makes each of its visitors meet the challenge on every page; "+line, ev, "deploy CFM's edge config (scripts/package-proxy-config-deploy.sh) and reload cfm-edge")
	case time.Now().Unix()-c.NotMadeAt < 86400:
		return sev.add(check, "warn", "in the last 24 h cfm-edge did not make a new clearance cookie it was asked for (the visitor kept the old one, until its end): "+line, ev, "\"clearance re-mint failed\" in the edge's error log")
	case c.Since == 0:
		return sev.add(check, "ok", "no clearance cookie read yet", ev, "")
	}
	return sev.add(check, "ok", line, ev, "")
}
