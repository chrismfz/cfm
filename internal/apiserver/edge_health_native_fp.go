package apiserver

// Check P: does cfm-edge give its fingerprints of the ClientHello (`native-fp`;
// cfm-edge NATIVE-FP.md)? They are the only source of the JA4, ja4n and qtp CFM
// logs. No connection yet is not measured, never "it does".

import (
	"context"
	"fmt"
	"strings"

	"cfm/internal/edgenative"
)

// fpMissing: no fingerprint for many connections (more than 1 in 20, and at least
// 50 of them), or a run of 50 (edgenative.FP), however many came before. A few are
// hellos past 8 KB.
func fpMissing(missing, of, run int64) bool {
	return missing >= 50 && (missing*20 > of || run >= 50)
}

// The check also says whether the edge's `tls_fp` tuple is the Lua's (F5, shadow): one
// that is not is a warning, since its hash names a client everywhere. Its own
// `tuple_measured` is false until one was compared.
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
		return sev.add(check, "ok", "this cfm-edge computes no fingerprints: the JA4, ja4n and qtp are not reported", map[string]any{"measured": false}, "")
	case st.Native == nil:
		return sev.add(check, "unknown", "the edge does not report on its native module: "+st.NotReported, map[string]any{"measured": false}, "")
	case st.Native.FP.State == "off":
		return sev.add(check, "ok", "the edge's fingerprints are turned off (cfm_fp off): the JA4, ja4n and qtp are not reported", map[string]any{"measured": false}, "")
	case st.Native.FP.State != "on":
		return sev.add(check, "warn", "the edge's fingerprints did not start: "+st.Native.FP.State, map[string]any{"measured": false}, "cfm_fp in the edge's error log")
	case st.FP == nil:
		return sev.add(check, "unknown", "the edge computes fingerprints and its Lua does not count them", map[string]any{"measured": false}, "the edge's workers may predate CFM's Lua (edge-reload-stale)")
	}
	c := st.FP
	total := c.Seen + c.None + c.Panel + c.PanelNone
	ev := map[string]any{"fp": c, "measured": total > 0}
	line := fmt.Sprintf("TLS connections with a fingerprint %d, without %d; panel ports %d, without %d; HTTP/3's qtp %d, without %d",
		c.Seen, c.None, c.Panel, c.PanelNone, c.QSeen, c.QNone)
	if st.Native.FP.Tuple {
		ev["tuple_measured"] = c.Tuple.Compared() > 0
	}
	if t := c.Tuple; t.Compared() > 0 {
		line += fmt.Sprintf("; tls_fp compared with the Lua's: %d the same, %d differ, %d only the Lua, %d only the edge; panel ports %d, %d, %d, %d",
			t.Same, t.Differ, t.Lua, t.Edge, t.PanelSame, t.PanelDiffer, t.PanelLua, t.PanelEdge)
	} else if st.Native.FP.Tuple {
		line += "; the edge's tls_fp is not compared yet (with FP_POLICY = 0 the Lua seldom builds one)"
	}
	switch {
	case c.Tuple.Bad() > 0:
		return sev.add(check, "warn", "the edge's tls_fp is not always the Lua's (the Lua's is used): "+line, ev, "the edge's error log has the first difference of each worker (cfm_native)")
	case fpMissing(c.None, c.Seen+c.None, c.NoneRun) || fpMissing(c.PanelNone, c.Panel+c.PanelNone, c.PanelNoneRun) || fpMissing(c.QNone, c.QSeen+c.QNone, c.QNoneRun):
		return sev.add(check, "warn", "the edge has no fingerprint for many connections: "+line, ev, "")
	case st.Native.FP.Tuple && c.Tuple == nil:
		return sev.add(check, "unknown", "the edge builds a tls_fp and its Lua does not compare it: "+line, ev, "the edge's workers may predate CFM's Lua (edge-reload-stale)")
	case total == 0 && c.Tuple.Compared() == 0:
		return sev.add(check, "ok", "no connection counted yet", ev, "")
	}
	return sev.add(check, "ok", "the edge's fingerprints: "+line, ev, "")
}
