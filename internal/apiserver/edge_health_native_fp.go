package apiserver

// Check P: are cfm-edge's own fingerprints of the ClientHello the Lua's
// (`native-fp`; cfm-edge NATIVE-FP.md, phase F3)? The edge's are the ones used,
// the Lua's where it has none, and nothing decides from either. Nothing compared is not measured,
// never "agrees".

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cfm/internal/edgenative"
)

// fpMissing: one side gives nothing for many connections (more than 1 in 20,
// and at least 50 of them), so what was compared does not speak for the rest.
func fpMissing(missing, of int64) bool { return missing >= 50 && missing*20 > of }

func nativeFPFinding(ctx context.Context, engine string, sev *severityTracker) map[string]any {
	const check = "native-fp"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about its fingerprints: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	switch {
	case st.Native == nil && strings.Contains(st.NotReported, "no "+edgenative.GeoSymbol), st.Native != nil && st.Native.FP == nil:
		return sev.add(check, "ok", "this cfm-edge computes no fingerprints: the Lua's are the only ones", map[string]any{"measured": false}, "")
	case st.Native == nil:
		return sev.add(check, "unknown", "the edge does not report on its native module: "+st.NotReported, map[string]any{"measured": false}, "")
	case st.Native.FP.State == "off":
		return sev.add(check, "ok", "the edge's own fingerprints are turned off (cfm_fp off)", map[string]any{"measured": false}, "")
	case st.Native.FP.State != "on":
		return sev.add(check, "warn", "the edge's own fingerprints did not start: "+st.Native.FP.State, map[string]any{"measured": false}, "cfm_fp in the edge's error log")
	case st.FP == nil:
		return sev.add(check, "unknown", "the edge computes fingerprints and its Lua does not compare them", map[string]any{"measured": false}, "the edge's workers may predate CFM's Lua (edge-reload-stale)")
	}
	c := st.FP
	compared := c.Agree + c.Differ + c.LuaOnly
	ev := map[string]any{"fp": c, "measured": compared > 0}
	line := fmt.Sprintf("%d the same / %d differ / %d only the Lua / %d only the edge / %d neither; HTTP/3's qtp %d / %d / %d / %d / %d; panel ports, the edge alone: %d, none %d",
		c.Agree, c.Differ, c.LuaOnly, c.NativeOnly, c.Neither, c.QAgree, c.QDiffer, c.QLuaOnly, c.QNativeOnly, c.QNeither, c.Panel, c.PanelNone)
	switch {
	case c.Differ+c.LuaOnly+c.QDiffer+c.QLuaOnly > 0:
		return sev.add(check, "warn", fmt.Sprintf("the edge's own fingerprints are not always the Lua's (the last time %s ago); the edge's are used: %s",
			time.Since(time.Unix(c.BadAt, 0)).Round(time.Second), line), ev, "kind=native_fp in the edge's error log; `cfm_fp off;` in /etc/cfm-edge/cfm-fp.conf and a reload go back to the Lua's")
	case fpMissing(c.NativeOnly, compared+c.NativeOnly) || fpMissing(c.QNativeOnly, c.QAgree+c.QNativeOnly):
		return sev.add(check, "warn", "the Lua has no fingerprint for many connections the edge has one for: "+line, ev, "the Lua's hook is ssl_client_hello_by_lua_block in cfm-edge.conf (cfm_ja4.lua)")
	case fpMissing(c.PanelNone, c.Panel+c.PanelNone):
		return sev.add(check, "warn", "the edge has no fingerprint for many connections of the panel ports: "+line, ev, "")
	case compared == 0:
		return sev.add(check, "ok", "nothing compared yet: "+line, ev, "")
	}
	return sev.add(check, "ok", "the edge's own fingerprints, which are used, are the Lua's: "+line, ev, "")
}
