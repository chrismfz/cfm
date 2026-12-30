package apiserver

// Check U: what the WAF's hits do (`native-waf-judge`; cfm-edge NATIVE-WAF-DECIDE.md): does cfm-edge's judge say what
// the edge's Lua decided? Nobody is refused or let through by a difference: the Lua's verdict is the one that counts, unless
// [webdetector] WAF_JUDGE = native. Then cfm-edge's is, and the check says whether it had one each time.

import (
	"context"
	"fmt"
	"strconv"
	"time"
)

func nativeWAFJudgeFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check, see = "native-waf-judge", "\"kind=waf_judge_\" in the edge's error log"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about its WAF verdicts: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	l := st.JudgeSeen
	if l == nil {
		return sev.add(check, "ok", "nothing compared: this cfm-edge or its Lua does not, or there were too few hits since its start", map[string]any{"measured": false}, "")
	}
	if l.Off != "" {
		why := "WAF_JUDGE = lua"
		if l.Off != "WAF_JUDGE" {
			why = "this node has WAF settings of its own, and the judge knows those that ship"
		}
		return sev.add(check, "ok", "nothing is compared: "+why, map[string]any{"measured": false, "before": l}, "")
	}
	ev := map[string]any{"measured": true, "verdicts": l}
	line := fmt.Sprintf("cfm-edge's verdict on a WAF hit, against the Lua's, which counts: %d the same, %d not", l.Agree, l.Differ)
	if l.At > 0 && now.Unix()-l.At >= 86400 {
		line += "; the last count is " + strconv.FormatInt((now.Unix()-l.At)/86400, 10) + " days old"
	}
	if l.Older {
		return sev.add(check, "warn", "WAF_JUDGE = native, but this cfm-edge cannot decide: the Lua does, and nothing is compared", ev, "upgrade cfm-edge, or WAF_JUDGE = compare")
	}
	if l.By == "native" {
		// what was compared before is done with
		line = fmt.Sprintf("cfm-edge decides what the WAF does with a hit: %d requests since the edge's start (counted by 256 a worker)", l.Decided)
		if l.Undecided > 0 && now.Unix()-l.UndecidedAt < 86400 {
			return sev.add(check, "warn", fmt.Sprintf("%s; for %d it had no verdict of its own: the Lua decided, or the strongest of the hits", line, l.Undecided), ev, see)
		}
		return sev.add(check, "ok", line, ev, "")
	}
	if l.Differ > 0 && now.Unix()-l.DifferAt < 86400 {
		return sev.add(check, "warn", line+"; the last one in "+l.What, ev, see)
	}
	if l.Failed > 0 && now.Unix()-l.FailedAt < 86400 {
		return sev.add(check, "unknown", fmt.Sprintf("%s; %d could not be compared", line, l.Failed), ev, see)
	}
	return sev.add(check, "ok", line, ev, "")
}
