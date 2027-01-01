package apiserver

// Check P: does cfm-edge give its fingerprints of the TLS handshake (`native-fp`;
// cfm-edge NATIVE-FP.md)? They are the only source of the JA4, ja4n and qtp CFM
// logs, and of the tls_fp tuple, which the fingerprint policies and other defences
// act on (fpNoTuple): an edge without it is a warning. No connection yet is not
// measured, never "it does".

import (
	"context"
	"fmt"
	"os"
	"regexp"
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

// fpNoTuple is what an edge that builds no tls_fp costs. The group ask stays, with
// an empty fingerprint in its key (challenge_groups.go groupKeyOf).
const fpNoTuple = "no tls_fp: no policy on a fingerprint acts (a deny included), the group challenge and the solver-farm detector stop, and the group ask groups without it"

// fpUnread: from this many connections, not one tuple read is not chance (a
// worker holds back up to 15 of each count). It is the Lua's count: where cfm-edge
// takes a request's first steps itself (cfm_flow front), the policies go by its own
// reading, and on a quiet node no Lua needs a tuple for hours.
const fpUnread = 1000

// fpLuaShould: had cfm.lua enough requests that one of them must have read its tuple? One that cfm-edge does to its end has
// its fingerprint read there, and no Lua sees it; one that nginx ends before (a client that left, a body too long) nobody reads.
// What cfm.lua had cfm_flow counts: left_* of those past the first steps, or the comparison's; same, differ and left of those
// whose first steps were cfm.lua's too. Where cfm-edge ends no request itself it left none either, and all that went on were
// cfm.lua's. Plain HTTP is among them and has no tuple, so this is enough only together with fpUnread connections. An edge
// without the first steps, or with every host's off, counts nothing: all were cfm.lua's.
func fpLuaShould(f *edgenative.Flow) bool {
	if f == nil || !f.Front {
		return true
	}
	left := f.LeftBody + f.LeftForm + f.LeftPages + f.LeftPanel + f.LeftTest + f.LeftRevoked + f.LeftDeny + f.LeftHit + f.LeftSwitches + f.LeftLists +
		f.LeftToken + f.LeftSettings + f.LeftExcludes + f.LeftVerdict + f.LeftMemory + f.LeftHeaders + f.LeftPolicies + f.LeftNoPlace + f.LeftBusy
	later := max(left, f.MiddleSame+f.MiddleDiffer+f.MiddleFact+f.MiddleShort)
	if f.GetSite+f.GetChallenge+f.GetRefused+f.GetFailed+left == 0 {
		later = f.WentOn
	}
	lua := later + f.Same + f.Differ + f.Left
	return lua >= fpUnread || f.WentOn+f.Passed+f.Bans+f.UA+f.FP+lua == 0
}

var reBridgeFPPolicyOff = regexp.MustCompile(`(?m)^\s*fp_policy\s*=\s*false\b`)

// fpPolicyOff: does the edge's config say FP_POLICY = 0, so that no request reads
// its tuple for the policies?
func fpPolicyOff() bool {
	for _, p := range edgeHealthBridgeConfigPaths {
		if b, err := os.ReadFile(p); err == nil {
			return reBridgeFPPolicyOff.Match(b)
		}
	}
	return false
}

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
	case st.FP == nil && (st.Native.Log == nil || st.Native.Log.State != "on"):
		return sev.add(check, "unknown", "the edge computes fingerprints and nothing counts them: its config has no cfm_log", map[string]any{"measured": false}, "native-log says what to do")
	case st.FP == nil || st.FP.Tuple == nil || st.FP.Tuple.Seen == nil:
		return sev.add(check, "unknown", "the edge computes fingerprints and its Lua does not count them", map[string]any{"measured": false}, "the edge's workers may predate CFM's Lua (edge-reload-stale)")
	}
	c := st.FP
	total := c.Seen + c.None + c.Panel + c.PanelNone
	ev := map[string]any{"fp": c, "measured": total > 0}
	line := fmt.Sprintf("TLS connections with a fingerprint %d, without %d; panel ports %d, without %d; HTTP/3's qtp %d, without %d",
		c.Seen, c.None, c.Panel, c.PanelNone, c.QSeen, c.QNone)
	t := c.Tuple
	tuples := *t.Seen + t.None + t.PanelSeen + t.PanelNone
	ev["tuple_measured"] = tuples > 0
	line += fmt.Sprintf("; requests with a tls_fp %d, without %d; panel ports %d, without %d", *t.Seen, t.None, t.PanelSeen, t.PanelNone)
	syn := edgenative.SYN.Read()
	ev["syn"] = syn
	if syn.Since > 0 {
		line += fmt.Sprintf("; connections with the client's SYN %d, without %d", syn.Seen, syn.None)
	}
	switch {
	case t.None+t.PanelNone > 0 && time.Now().Unix()-t.NoneAt < 86400:
		return sev.add(check, "warn", "TLS requests had no tls_fp in the last 24 h, so no fingerprint policy covered them: "+line, ev, "cfm_fp in the edge's error log")
	case fpMissing(c.None, c.Seen+c.None, c.NoneRun) || fpMissing(c.PanelNone, c.Panel+c.PanelNone, c.PanelNoneRun) || fpMissing(c.QNone, c.QSeen+c.QNone, c.QNoneRun):
		return sev.add(check, "warn", "the edge has no fingerprint for many connections: "+line, ev, "")
	case tuples == 0 && total >= fpUnread && fpLuaShould(st.Native.Flow) && !fpPolicyOff():
		return sev.add(check, "unknown", "no request of cfm.lua's read its tls_fp, so what it asks and tells the daemon has none (where it takes the first steps too, no fingerprint policy either): "+line, ev, "cfm_tlsfp in the edge's error log")
	case fpMissing(syn.None, syn.Seen+syn.None, syn.NoneRun):
		return sev.add(check, "warn", "many connections come without the client's SYN ($cfm_syn), so os_lie and the group challenge's SYN reading do not see them: "+line, ev, "a cfm-edge from 1.31.11-20261227.231205 on; under a SYN flood the kernel keeps none")
	case total == 0 && tuples == 0:
		return sev.add(check, "ok", "no connection counted yet", ev, "")
	}
	return sev.add(check, "ok", "the edge's fingerprints: "+line, ev, "")
}
