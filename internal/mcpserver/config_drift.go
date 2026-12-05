package mcpserver

// config_drift.go — read-only MCP tool over GET /api/v1/system/config-drift:
// stock (/usr/share/cfm/configs/) vs live (/etc/cfm/) config comparison that
// surfaces features a release shipped but the operator's conffile never
// received (upgrades seed /etc/cfm once and never touch it again).

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func registerConfigDrift(srv *mcp.Server, d Deps) {
	mcp.AddTool(srv, &mcp.Tool{
		Annotations: readOnly,
		Name:        "config_drift",
		Description: "Stock-vs-live CONFIG DRIFT for this node: 'which features did a CFM release ship that my /etc/cfm configs never received?'. Live conffiles are seeded at install and upgrades never touch them, so new sections/keys accumulate in the packaged reference (/usr/share/cfm/configs/) while older hosts stay blind to them. For detectors.conf (parsed with the SAME reader the daemon uses, so commented-out stock sections don't count): missing_sections (e.g. a whole [waf_security] or [challenge_solver_farm] your live file predates), missing_keys (section exists but a newer knob like challenge_cookie_discard's MIN_SOLVES isn't there — the detector runs its built-in default for it, which is ON for some keys such as [webdetector] SITE_CACHE / MICRO_CACHE_ENFORCE / EDGE_BAN, so a missing key is not a missing feature), absent_service_sections (missing sections whose service this host does not run — postfix on an exim host, ngm_auth without NGM: nothing to add; for ssh/dovecot/exim/postfix it is the detector's own self-disable check, so exim4 and docker MTAs count as present), extra live-only sections/keys, and value_diffs (informational — per-host values legitimately differ). For cfm.conf: stock-documented keys absent from the live text entirely (commented-out counts as seen); a key set under an alias the parser accepts (TOKEN for AUTH_TOKEN) counts as present; in_overlay = keys the daemon reads from /etc/cfm/cfm.api.conf (API_URL, AUTH_TOKEN, …), not missing; live_parse_error = the live cfm.conf does not parse (then nothing is classified); with classified=true the missing keys are split into default_same (the built-in default IS the stock value: adding the line changes nothing), differs (the shipped value differs from what runs: adding it changes behaviour — the only ones worth a look) and optional (shipped commented out). Overlays (/etc/cfm/detectors.d/*.conf) count toward missing_sections/missing_keys (a feature adopted via an overlay is active, so it is NOT reported missing) but their values are deliberately not diffed — they are intentional per-host state, summarized separately (detectors_overlays: per-file section/key counts). Workflow: read summary counts → list missing keys/sections → decide per feature whether to enable (put the tuned block in an /etc/cfm/detectors.d/*.conf overlay — keeps the base conffile pristine and package-updateable — which the daemon hot-reloads automatically) — nothing here changes any file.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
		return dispatchJSON(ctx, d, "/api/v1/system/config-drift", nil)
	})
}
