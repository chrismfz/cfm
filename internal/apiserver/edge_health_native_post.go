package apiserver

// Check Z: the POSTs that met a challenge and wait for their visitor to solve it (`native-post`; cfm-edge's NATIVE-FLOW.md, step 4):
// kept by cfm-edge, or by cfm.lua with cfm-edge compared, by host ($cfm_post_mode in cfm-edge.conf).

import (
	"context"
	"fmt"
)

func nativePostFinding(ctx context.Context, engine string, sev *severityTracker) map[string]any {
	const check = "native-post"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		return sev.add(check, "unknown", "cannot ask the edge about the POSTs it keeps: "+err.Error(), map[string]any{"error": err.Error()}, "")
	}
	if st.Native == nil || st.Native.Post == nil || st.Native.Post.State != "on" {
		return sev.add(check, "ok", "the edge's Lua keeps a challenged POST: this cfm-edge or its config does not have cfm_post", map[string]any{"measured": false}, "")
	}
	p := st.Native.Post
	ev := map[string]any{"measured": true, "post": p}
	line := fmt.Sprintf("since the edge's start cfm-edge kept %d challenged POSTs (%d wait now) and put %d back itself; cfm.lua put %d back as cfm-edge would have",
		p.Kept, p.Waiting, p.Back, p.Same)
	switch {
	case p.Differ > 0:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge would have put something else back than cfm.lua did %d times; ", p.Differ)+line, ev, "\"post_differ\" in the edge's error log names the part; turn no host on in /etc/cfm-edge/cfm-post.conf")
	case p.Failed > 0:
		return sev.add(check, "warn", fmt.Sprintf("cfm-edge failed %d times at keeping a POST or putting it back; ", p.Failed)+line, ev, "\"panicked at\" in the edge's error log")
	}
	return sev.add(check, "ok", line, ev, "")
}
