package apiserver

// Check P: does cfm-edge give its fingerprints of the TLS handshake (`native-fp`;
// cfm-edge NATIVE-FP.md)? They are the only source of the JA4, ja4n and qtp CFM
// logs, and of the tls_fp tuple, which the fingerprint policies, the group
// challenge and the Continue asks act on: an edge without it is a warning. No
// connection yet is not measured, never "it does".

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cfm/internal/edgenative"
)

// fpMissing: no fingerprint for many connections (more than 1 in 20, and at least
// 50 of them), or a run of 50 (edgenative.FP), however many came before. A few are
// hellos past 8 KB.
func fpMissing(missing, of, run int64) bool {
	return missing >= 50 && (missing*20 > of || run >= 50)
}

// fpNoTuple is what an edge that builds no tls_fp costs.
const fpNoTuple = "no tls_fp: no policy on a fingerprint acts, nor what else is keyed on it (the group challenge, two of the Continue asks)"

const fpNoTupleNext = "a cfm-edge from 1.31.11-20261227 on, without cfm_fp off in /etc/cfm-edge/cfm-fp.conf"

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
		return sev.add(check, "warn", "this cfm-edge computes no fingerprints: no JA4, ja4n and qtp, and "+fpNoTuple, map[string]any{"measured": false}, fpNoTupleNext)
	case st.Native == nil:
		return sev.add(check, "unknown", "the edge does not report on its native module: "+st.NotReported, map[string]any{"measured": false}, "")
	case st.Native.FP.State == "off":
		return sev.add(check, "warn", "the edge's fingerprints are turned off (cfm_fp off): no JA4, ja4n and qtp, and "+fpNoTuple, map[string]any{"measured": false}, fpNoTupleNext)
	case st.Native.FP.State != "on":
		return sev.add(check, "warn", "the edge's fingerprints did not start ("+st.Native.FP.State+"): "+fpNoTuple, map[string]any{"measured": false}, "cfm_fp in the edge's error log")
	case !st.Native.FP.Tuple:
		return sev.add(check, "warn", "this cfm-edge gives the JA4 and "+fpNoTuple, map[string]any{"measured": false}, fpNoTupleNext)
	case st.FP == nil || st.FP.Tuple == nil:
		return sev.add(check, "unknown", "the edge computes fingerprints and its Lua does not count them", map[string]any{"measured": false}, "the edge's workers may predate CFM's Lua (edge-reload-stale)")
	}
	c := st.FP
	total := c.Seen + c.None + c.Panel + c.PanelNone
	ev := map[string]any{"fp": c, "measured": total > 0}
	line := fmt.Sprintf("TLS connections with a fingerprint %d, without %d; panel ports %d, without %d; HTTP/3's qtp %d, without %d",
		c.Seen, c.None, c.Panel, c.PanelNone, c.QSeen, c.QNone)
	t := c.Tuple
	ev["tuple_measured"] = t.Seen+t.None+t.PanelSeen+t.PanelNone > 0
	line += fmt.Sprintf("; requests with a tls_fp %d, without %d; panel ports %d, without %d", t.Seen, t.None, t.PanelSeen, t.PanelNone)
	switch {
	case t.None+t.PanelNone > 0 && time.Now().Unix()-t.NoneAt < 86400:
		return sev.add(check, "warn", "TLS requests had no tls_fp in the last 24 h, so no fingerprint policy covered them: "+line, ev, "cfm_fp in the edge's error log")
	case fpMissing(c.None, c.Seen+c.None, c.NoneRun) || fpMissing(c.PanelNone, c.Panel+c.PanelNone, c.PanelNoneRun) || fpMissing(c.QNone, c.QSeen+c.QNone, c.QNoneRun):
		return sev.add(check, "warn", "the edge has no fingerprint for many connections: "+line, ev, "")
	case total == 0 && ev["tuple_measured"] == false:
		return sev.add(check, "ok", "no connection counted yet", ev, "")
	}
	return sev.add(check, "ok", "the edge's fingerprints: "+line, ev, "")
}
