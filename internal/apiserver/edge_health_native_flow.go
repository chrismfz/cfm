package apiserver

// Check W: the first steps of a request (`native-flow`; cfm-edge's NATIVE-FLOW.md, step 2): cfm-edge takes them, or cfm.lua does
// with cfm-edge's answer compared, by host ($cfm_front in cfm-edge.conf).

import (
	"context"
	"fmt"
	"strings"
	"time"

	"cfm/internal/edgenative"
)

func nativeFlowFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "native-flow"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about its first steps: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	var f *edgenative.Flow
	if st.Native != nil {
		f = st.Native.Flow
	}
	if f == nil || !f.Front {
		return sev.add(check, "ok", "cfm.lua takes a request's first steps: this cfm-edge or its config does not have cfm_flow front", map[string]any{"measured": false}, "")
	}
	ev := map[string]any{"measured": true, "flow": f}
	line := fmt.Sprintf("since the edge's start cfm-edge took the first steps of %d requests (to the site %d, refused by a ban %d, by a user agent's rule %d, by a fingerprint's %d, on to the later steps %d), "+
		"cfm.lua did with the same result as cfm-edge's for %d", f.Passed+f.Bans+f.UA+f.FP+f.WentOn, f.Passed, f.Bans, f.UA, f.FP, f.WentOn, f.Same)
	other := f.MiddleDiffer + f.MiddleFact + f.MiddleShort
	if f.Middle {
		line += fmt.Sprintf("; of the rest of the way, compared, %d had the same end and %d not", f.MiddleSame, other)
	}
	whole := f.GetSite + f.GetChallenge + f.GetRefused
	missing := f.Lacked
	if whole+f.GetFailed+missing+f.LeftPolicies > 0 {
		line += fmt.Sprintf("; from the first step to the last it had %d itself (to the site %d, of them by the page cache %d, to the challenge %d, refused %d), and left cfm.lua those with a body (%d), a hit of the WAF (%d) or a site with kept pages (%d)",
			whole, f.GetSite, f.GetPage, f.GetChallenge, f.GetRefused, f.LeftBody, f.LeftHit, f.LeftPages)
		if f.LeftPolicies > 0 {
			line += fmt.Sprintf("; and %d while FP_POLICY is 0", f.LeftPolicies)
		}
	}
	if f.HitDone > 0 {
		line += fmt.Sprintf("; it did %d hits of the WAF itself (told this daemon of %d, and not of %d whose client it had heard of lately)", f.HitDone, f.HitTold, f.HitQuiet)
	}
	if f.HitSame+f.HitDiffer > 0 {
		line += fmt.Sprintf("; of cfm.lua's hits it would have told and done the same with %d, and something else with %d", f.HitSame, f.HitDiffer)
	}
	if f.BodyRead+f.BodyBack > 0 {
		line += fmt.Sprintf("; it read %d bodies itself, kept %d forms for after the challenge and had %d of them back", f.BodyRead, f.BodyKept, f.BodyBack)
	}
	if f.ScanAsked > 0 {
		line += fmt.Sprintf("; the visitors of %d uploads waited for ClamAV (%d refused, %d passed without an answer)", f.ScanAsked, f.ScanFound, f.ScanNone)
	}
	if f.BodySame+f.BodyDiffer > 0 {
		line += fmt.Sprintf("; of cfm.lua's requests with a body it would have read and asked the same for %d, and something else for %d", f.BodySame, f.BodyDiffer)
	}
	switch {
	case f.GetFailed > 0 && now.Unix()-f.GetFailedAt < 3600:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge failed on %d requests of its own, which passed, but for %d that were already to be refused; ", f.GetFailed, f.GetFailedRefused)+line, ev, "\"a request's way failed\" in the edge's error log")
	case f.Differ > 0:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge would have done something else than cfm.lua with %d requests; ", f.Differ)+line, ev, "\"flow_differ\" in the edge's error log; turn no host on in /etc/cfm-edge/cfm-flow.conf")
	case f.FrontFailed > 0:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge failed on %d requests, and cfm.lua had them; ", f.FrontFailed)+line, ev, "\"cfm_flow failed\" in the edge's error log")
	case f.None > 0 && now.Unix()-f.NoneAt < 3600:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge was asked %d times about bans, user agents' rules or a throttle it did not have, and let the request go on; ", f.None)+line, ev, "cfm edge tables; is `cfm_throttle on;` in /etc/cfm-edge/nginx.conf?")
	case missing > 100 && now.Unix()-f.LackedAt < 600:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge left %d requests to cfm.lua because it does not have what it needs (switches %d, lists %d, token %d, the WAF's settings %d, its excludes %d, its verdict %d), or had no connection left for a question or for a WAF hit's news, or too many challenges waiting for this daemon to hear of them (%d); ",
			missing, f.LeftSwitches, f.LeftLists, f.LeftToken, f.LeftSettings, f.LeftExcludes, f.LeftVerdict, f.LeftBusy)+line, ev, "cfm edge tables; the files that cfm_node and cfm_waf_excludes name in cfm-edge.conf")
	}
	// another end is one too many, however rare it is among all; a list or a cookie that ends between the two looks at it is no matter
	if ends := f.MiddleDiffer + f.MiddleShort; ends > 0 && now.Unix()-f.MiddleAt < 3600 || f.MiddleFact >= 5 && f.MiddleFact*1000 > other+f.MiddleSame {
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge would have sent %d requests elsewhere than cfm.lua did (another end %d, another fact %d, another question %d); ", other, f.MiddleDiffer, f.MiddleFact, f.MiddleShort)+line, ev,
			"\"middle_differ\" in the edge's error log has what was known and both ends; nobody is sent anywhere by it")
	}
	if f.HitDiffer > 0 && now.Unix()-f.HitDifferAt < 3600 {
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge would have told or done something else than cfm.lua with %d hits of the WAF; ", f.HitDiffer)+line, ev,
			"\"hit_differ\" in the edge's error log names the fields that differ; turn no host to `all` in /etc/cfm-edge/cfm-middle.conf")
	}
	if f.BodyDiffer > 0 && now.Unix()-f.BodyDifferAt < 3600 {
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge would have read or asked something else than cfm.lua for %d requests with a body; ", f.BodyDiffer)+line, ev,
			"\"body_differ\" in the edge's error log names what differs; turn no host to `whole` in /etc/cfm-edge/cfm-middle.conf")
	}
	if f.BodyLost+f.BackUnread+f.Unasked > 0 && now.Unix()-f.GoneWrongAt < 3600 {
		// each for itself: what it is, and where its reason is
		var wrong, look []string
		if f.BodyLost > 0 {
			wrong = append(wrong, fmt.Sprintf("%d challenged forms could not be kept: their visitors had to fill them in again", f.BodyLost))
			look = append(look, "forms: how full is their memory (native-post; cfm_post in cfm-post.conf)")
		}
		if f.BackUnread > 0 {
			wrong = append(wrong, fmt.Sprintf("%d forms came back from their challenge and passed without all that the WAF has to say of them", f.BackUnread))
			look = append(look, "the WAF: a rule that failed (native-waf) or more header lines than it reads")
		}
		if f.Unasked > 0 {
			wrong = append(wrong, fmt.Sprintf("%d requests passed without this daemon's word, for nginx had no connection or no memory to ask for it", f.Unasked))
			look = append(look, "nginx: worker_connections, its open files (worker_rlimit_nofile) and the node's memory")
		}
		return sev.add(check, "warn", strings.Join(wrong, "; ")+"; "+line, ev, strings.Join(look, "; ")+"; \"said once a minute\" in the edge's error log has the time")
	}
	if f.ScanNone > 10 && f.ScanNone*10 > f.ScanAsked && now.Unix()-f.ScanNoneAt < 3600 {
		return sev.add(check, "warn", fmt.Sprintf("%d of %d uploads whose visitor waited for ClamAV passed without an answer; ", f.ScanNone, f.ScanAsked)+line, ev,
			"\"inline: no verdict\" in the edge's error log; fleet_clam_status, and CLAM_INLINE_TIMEOUT")
	}
	if f.HitUntold > 10 && now.Unix()-f.HitUntoldAt < 3600 {
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge could not tell this daemon of %d hits of the WAF that it did itself: no record, no ban; ", f.HitUntold)+line, ev,
			"\"the daemon was not told\" in the edge's error log")
	}
	return sev.add(check, "ok", line, ev, "")
}
