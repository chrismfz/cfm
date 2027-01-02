package detectors

import (
	core "cfm/internal/detectors/core"
	"cfm/internal/detectors/meta"
)

// wafType is `[waf]`: what this node sets for the edge's WAF. No detector: webdetector.ReadWAFSettings reads it, and the manager hands it to cfm-edge with
// the node's other switches. What the hits of the WAF lead to is [waf_security].
const wafType = "waf"

func init() {
	meta.Register(meta.DetectorMeta{
		TypeKey:          wafType,
		Title:            "WAF settings",
		Description:      "What this node sets for the edge's WAF: a rule's mode, times and limits. What is not here, and all of it while the section is off, is as it ships; the WAF itself is turned off with WAF = off.",
		DefaultsTemplate: map[string]string{"ENABLED": "1"},
	})
	Register(wafType, func(string, KV, KV) (core.PeriodicDetector, error) { return nil, nil })
}

// inventoryTypes is what cfm-admin may call missing where it has no section: every type but [waf], without which a node's WAF runs as it ships.
func inventoryTypes[KV any](available []string, sections map[string]KV) []string {
	out := make([]string, 0, len(available))
	for _, typ := range available {
		if _, there := sections[typ]; there || typ != wafType {
			out = append(out, typ)
		}
	}
	return out
}
