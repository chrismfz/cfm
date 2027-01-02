package apiserver

// Check AD: what this node sets for its WAF (`waf-settings`; `[waf]` in detectors.conf): a line that changes nothing, a WAF that is off, and whether
// cfm-edge goes by it. cfm-edge has the defaults itself (its modules/ngx_cfm/src/waf_settings.rs).

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"cfm/internal/webdetector"
)

var (
	edgeHealthWAFSettings = webdetector.WAFSettingsNow
	edgeHealthNodeFile    = webdetector.EdgeNodePolicyFile
	// edgeHealthOldWAFConfig is what `[waf]` was until 2027-01-02, a Lua program. Nothing reads it any more.
	edgeHealthOldWAFConfig = "/etc/cfm/cfm_waf_config.lua"
)

func wafSettingsFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "waf-settings"
	if engine != "cfm-edge" {
		return sev.add(check, "ok", "no cfm-edge is active here", map[string]any{"measured": false}, "")
	}
	own, refused, ok := edgeHealthWAFSettings()
	if !ok {
		return sev.add(check, "ok", "the daemon has no [webdetector] configuration and hands the edge no settings, those of [waf] neither: the WAF goes by the last ones, or as it ships", map[string]any{"measured": false}, "")
	}
	line := "the WAF runs as it ships: this node sets nothing in [waf]"
	var l []string
	for _, s := range own {
		name := strings.ToUpper(s.Name)
		if strings.Trim(s.Name, "0123456789") == "" {
			name = "RULE_" + name
		}
		value := strings.Trim(s.Value, ",")
		if s.Name == "enabled" {
			name, value = "WAF", map[string]string{"0": "off", "1": "on"}[s.Value]
		}
		l = append(l, name+" = "+value)
	}
	if len(l) > 0 {
		line = "this node sets for its WAF: " + strings.Join(l, ", ")
	}
	ev := map[string]any{"measured": true, "own": l}
	if len(refused) > 0 {
		var bad []string
		for _, r := range refused {
			bad = append(bad, r.Key+" ("+r.Why+")")
		}
		ev["refused"] = bad
		line = fmt.Sprintf("%d lines of [waf] in detectors.conf change nothing: %s; ", len(bad), strings.Join(bad, ", ")) + line
	}
	httpPort, _ := edgeHealthCertPorts()
	st, err := edgeHealthGeoAsk(ctx, httpPort)
	if err != nil {
		ev["error"] = err.Error()
		return sev.add(check, "unknown", "cannot ask the edge what it goes by for its WAF: "+err.Error()+"; "+line, ev, "")
	}
	// (what the edge does, whatever this daemon has told it)
	if st.Native != nil && st.Native.WAFSettings != nil && !st.Native.WAFSettings.Enabled {
		return sev.add(check, "warn", "the WAF is OFF on every site of this node ([waf] WAF = off); "+line, ev, "WAF = on in [waf], or take the line out")
	}
	if len(refused) > 0 {
		return sev.add(check, "warn", line, ev, "docs/waf.md \"A node's own settings\" has the names and the values")
	}
	if _, err := os.Stat(edgeHealthOldWAFConfig); err == nil {
		return sev.add(check, "warn", edgeHealthOldWAFConfig+" is there, and nothing reads it any more; "+line, ev, "write what it sets into [waf] of detectors.conf (docs/waf.md \"A node's own settings\"), and delete it")
	}
	if st.Native == nil || st.Native.WAFSettings == nil {
		// (an edge that was not restarted since the upgrade, or one that has no file of the daemon's)
		if len(own) == 0 {
			return sev.add(check, "ok", line, ev, "")
		}
		return sev.add(check, "warn", "cfm-edge does not go by what this node sets for its WAF, which runs as it ships; "+line, ev, "is the running cfm-edge as old as its package? /var/lib/cfm/edge-node.policy")
	}
	n := st.Native.WAFSettings
	ev["native"] = n
	if len(n.Refused) > 0 {
		return sev.add(check, "warn", "cfm-edge does not know some of what this node sets for its WAF ("+strings.Join(n.Refused, ", ")+"), and the WAF does there as it ships; "+line, ev,
			"is cfm-edge older than this daemon?")
	}
	seq, written, behind, err := edgeHealthNodeFile(now)
	switch node := st.Native.Node; {
	// (the file is written once the daemon's bridge serves)
	case (err != nil || behind) && now.Sub(edgeHealthDaemonStart) > time.Minute:
		ev["behind"] = true
		return sev.add(check, "warn", "the daemon could not hand this node's settings to cfm-edge, whose WAF goes by older ones; "+line, ev, "\"[edge-node]\" in the daemon's log; is the disk full?")
	case node == nil || node.Loaded == nil || node.Loaded.Seq != seq && (now.Unix()-written > 15 || written > now.Unix()+60):
		return sev.add(check, "warn", "cfm-edge does not have the daemon's last file of this node's settings, and its WAF goes by older ones; "+line, ev,
			"/var/lib/cfm/edge-node.policy; \"cfm_node\" in the edge's error log")
	}
	return sev.add(check, "ok", line, ev, "")
}
