package apiserver

// config_drift_endpoint.go — GET /api/v1/system/config-drift (read-only,
// admin-only). Backs the MCP config_drift tool: compares the STOCK reference
// configs the package ships (/usr/share/cfm/configs/) against the LIVE
// /etc/cfm/ files, so an operator sees which features a release added that
// never reached their conffile (upgrades seed /etc/cfm once and never touch it
// again). detectors.conf is diffed section-by-section and key-by-key with the
// same parser the daemon's manager uses (internal/detconf), excluding the
// optional default-on cfm_endpoints/api_abuse family whose absence from a live
// conffile is not runtime drift. missing_sections/missing_keys are computed
// against the MERGED view (base + /etc/cfm/detectors.d overlays) — a feature
// adopted via an overlay is active, not missing — while value_diffs/extras
// stay base-vs-stock (overlay values are intentional per-host state);
// cfm.conf is checked for stock-documented keys absent from the live text
// entirely. Values are informational only — live values legitimately differ
// per host.
//
// Host-wide config state → admin-only by construction, same family as the
// other /api/v1/system/* reads.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"

	"cfm/internal/config"
	"cfm/internal/configdrift"
	"cfm/internal/detconf"
	"cfm/internal/detectors/meta"
	"cfm/internal/logging"
	"cfm/internal/svcstat"
	webdet "cfm/internal/webdetector"
)

// stockConfigCandidates returns the paths to try for a reference config, in
// resolution order: the packaged tree first, then flat legacy layouts, then
// the in-repo tree (dev checkouts).
func stockConfigCandidates(name string) []string {
	return []string{
		filepath.Join("/usr/share/cfm/configs", name),
		filepath.Join("/usr/share/cfm", name),
		filepath.Join("configs", name),
	}
}

func firstExisting(paths []string) string {
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// liveConfigDir mirrors cli.ResolveConfigDir minimally (env override → /etc/cfm)
// without importing internal/cli (heavy dep graph).
func liveConfigDir() string {
	if d := os.Getenv("CFM_CONFIG_DIR"); d != "" {
		return d
	}
	return "/etc/cfm"
}

func handleSystemConfigDrift(w http.ResponseWriter, r *http.Request) {
	if !webdet.RequireAdmin(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "method not allowed"})
		return
	}

	cfgDir := liveConfigDir()
	resp := map[string]any{
		"ok":       true,
		"schema":   "system.config_drift.v1",
		"live_dir": cfgDir,
	}

	// ── detectors.conf ────────────────────────────────────────────────────────
	det := map[string]any{"name": "detectors.conf"}
	stockPath := firstExisting(stockConfigCandidates("detectors.conf"))
	livePath := filepath.Join(cfgDir, "detectors.conf")
	det["stock_path"] = stockPath
	det["live_path"] = livePath
	switch {
	case stockPath == "":
		det["stock_found"] = false
		det["note"] = "stock reference not found on this host (dev checkout? package without configs tree?)"
	case !fileReadable(livePath):
		det["stock_found"] = true
		det["live_found"] = false
	default:
		det["stock_found"] = true
		det["live_found"] = true
		stockSec, errStock := detconf.ReadSectionsFile(stockPath)
		liveSec, errLive := detconf.ReadSectionsFile(livePath)
		switch {
		case errStock != nil:
			det["error"] = "parse stock: " + errStock.Error()
		case errLive != nil:
			det["error"] = "parse live: " + errLive.Error()
		default:
			rep, overlayErr := detectorsDriftReport(stockSec, liveSec, livePath)
			if overlayErr != "" {
				det["overlay_error"] = overlayErr // missing_* fell back to base-only
			}
			det["report"] = rep
			if absent := sectionsForAbsentServices(r.Context(), rep.MissingSections); len(absent) > 0 {
				det["absent_service_sections"] = absent
			}
			det["summary"] = map[string]any{
				"missing_sections": len(rep.MissingSections),
				"missing_keys":     len(rep.MissingKeys),
				"value_diffs":      rep.ValueDiffs,
			}
		}
	}
	resp["detectors_conf"] = det

	// ── detectors.d overlays ──────────────────────────────────────────────────
	// Overlays are deliberate per-host state, not drift: their VALUES never
	// enter the diff (value_diffs/extras stay base-vs-stock; only missing_*
	// above consults the merged view). They are summarized here so an audit
	// sees they exist and how much they carry.
	resp["detectors_overlays"] = summarizeDetectorOverlays(detconf.DefaultDropinDir(livePath))

	// ── cfm.conf ──────────────────────────────────────────────────────────────
	cf := map[string]any{"name": "cfm.conf"}
	cfmStock := firstExisting(stockConfigCandidates("cfm.conf"))
	cfmLive := filepath.Join(cfgDir, "cfm.conf")
	cf["stock_path"] = cfmStock
	cf["live_path"] = cfmLive
	switch {
	case cfmStock == "":
		cf["stock_found"] = false
	default:
		sb, errS := os.ReadFile(cfmStock)
		lb, errL := os.ReadFile(cfmLive)
		cf["stock_found"] = errS == nil
		cf["live_found"] = errL == nil
		if errS == nil && errL == nil {
			rep := configdrift.DiffFlat(string(sb), string(lb), config.IsKnownKey, config.CanonicalKey)
			// The secrets overlay: a key the daemon takes from cfm.api.conf
			// is not missing because cfm.conf lacks it (API_URL, AUTH_TOKEN
			// on every node that follows the stock advice).
			apiPath := filepath.Join(cfgDir, "cfm.api.conf")
			if ab, err := os.ReadFile(apiPath); err == nil { // #nosec G304 -- operator config dir
				cf["overlay_path"] = apiPath
				rep.MoveToOverlay(string(ab), config.APIOverlayKeys, config.CanonicalKey)
			}
			// A live file that does not parse cannot answer "what runs" for
			// any key: say so, and leave the keys unclassified, rather than
			// list every one as "the shipped value differs".
			if _, err := config.ParseCFMConf(bytes.NewReader(lb)); err != nil {
				cf["live_parse_error"] = err.Error()
			} else {
				rep.ClassifyFlatMissing(string(sb), cfmConfKeySame(string(lb)))
			}
			cf["report"] = rep
		}
	}
	resp["cfm_conf"] = cf

	_ = json.NewEncoder(w).Encode(resp)
}

// summarizeDetectorOverlays counts what /etc/cfm/detectors.d carries: per
// file, its section and key totals. Values are never included.
func summarizeDetectorOverlays(dropinDir string) map[string]any {
	out := map[string]any{"dir": dropinDir, "files": []any{}, "total_keys": 0}
	names, err := detconf.ListDropins(dropinDir)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	files := make([]any, 0, len(names))
	totalKeys := 0
	for _, name := range names {
		f := map[string]any{"name": name}
		secs, err := detconf.ReadSectionsFile(filepath.Join(dropinDir, name))
		if err != nil {
			f["error"] = err.Error()
			files = append(files, f)
			continue
		}
		sections, keys := 0, 0
		for sec, kv := range secs.ByName {
			if sec == "global" && len(kv) == 0 {
				continue // parser always seeds an empty global
			}
			sections++
			keys += len(kv)
		}
		f["sections"], f["keys"] = sections, keys
		totalKeys += keys
		files = append(files, f)
	}
	out["files"] = files
	out["total_keys"] = totalKeys
	return out
}

// detectorsDriftReport builds the stock-vs-live detectors.conf report.
// Values/extras compare stock against the BASE conffile (overlay values are
// deliberate per-host state, not drift). missing_sections/missing_keys answer
// "is this feature reaching the runtime?", so they are computed against the
// MERGED view (base + detectors.d overlays): the recommended way to adopt a
// missing feature IS an overlay, and it must stop being reported missing once
// added. If the merged read fails, missing_* stay base-only and the error is
// returned for the response.
func detectorsDriftReport(stockSec, liveSec detconf.Sections, livePath string) (configdrift.DetectorsReport, string) {
	rep := diffDetectorsConfig(stockSec, liveSec)
	merged, err := detconf.ReadLayeredFile(livePath)
	if err != nil {
		return rep, err.Error()
	}
	mrep := diffDetectorsConfig(stockSec, merged)
	rep.MissingSections, rep.MissingKeys = mrep.MissingSections, mrep.MissingKeys
	return rep, ""
}

func diffDetectorsConfig(stock, live detconf.Sections) configdrift.DetectorsReport {
	rep := configdrift.DiffDetectorsSectionsIgnoring(stock, live, func(section string) bool {
		base := strings.TrimSuffix(strings.TrimSpace(section), ".leniency")
		typ, _ := detconf.SplitTypeInstance(base)
		// Built in when absent (the daemon runs the stock values), so a
		// config without them is not missing anything.
		return typ == "cfm_endpoints" || typ == "api_abuse" || typ == "login_bruteforce" || typ == "waf"
	})
	// The EDGE_* keys were OPENRESTY_* until 2026-12 and the daemon reads
	// either spelling: a key the other side has under its other name is
	// neither missing nor extra. Filtered here rather than by copying values
	// across, so no value (a token line among them) is reported twice.
	has := func(s detconf.Sections, k configdrift.KeyRef) bool {
		p, ok := detconf.EdgeKeyPartner(k.Key)
		if !ok {
			return false
		}
		_, set := s.ByName[k.Section][p]
		return set
	}
	rep.MissingKeys = dropKeyRefs(rep.MissingKeys, func(k configdrift.KeyRef) bool { return has(live, k) })
	rep.ExtraKeys = dropKeyRefs(rep.ExtraKeys, func(k configdrift.KeyRef) bool {
		if !has(stock, k) {
			return false
		}
		// A live old-name line whose new name is the stock key (stock
		// OPENRESTY_OK_IP_TTL is now EDGE_OK_IP_TTL) is still compared, or
		// a non-default value would show nowhere. Only the edge knobs get
		// here; both token and socket lines ship under both names, so they
		// are never an extra and never reach this comparison.
		p, _ := detconf.EdgeKeyPartner(k.Key)
		sv := strings.Trim(strings.TrimSpace(stock.ByName[k.Section][p]), `"`)
		lv := strings.Trim(strings.TrimSpace(live.ByName[k.Section][k.Key]), `"`)
		if _, liveHasPartner := live.ByName[k.Section][p]; !liveHasPartner && sv != lv {
			rep.ValueDiffs++
			if len(rep.ValueSamples) < 10 {
				rep.ValueSamples = append(rep.ValueSamples, configdrift.ValueRef{
					Section: k.Section, Key: k.Key + " (" + p + ")", Stock: sv, Live: lv,
				})
			}
		}
		return true
	})
	return rep
}

func dropKeyRefs(in []configdrift.KeyRef, drop func(configdrift.KeyRef) bool) []configdrift.KeyRef {
	out := in[:0:0]
	for _, k := range in {
		if !drop(k) {
			out = append(out, k)
		}
	}
	return out
}

func fileReadable(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// effectiveConfig maps the parsed config onto what the daemon then runs, for
// the fields where "absent" and the stock value mean the same thing through
// code outside the parser: MCP unset is on (mcp_wire.go), and a side log
// without its own key lands next to LOG_FILE (logging.ResolvedPaths).
func effectiveConfig(c *config.Config) *config.Config {
	if c.API.MCPEnabled == nil {
		on := true
		c.API.MCPEnabled = &on
	}
	c.Logging = logging.ResolvedPaths(c.Logging)
	return c
}

// cfmConfKeySame answers, for a key missing from the live cfm.conf, whether
// adding it with the stock's value would leave the parsed config as it is:
// the live text is parsed once as it stands and once with "KEY = value"
// appended (the parser keeps the last line), defaults applied both times.
// Equal means the built-in default already IS the stock value.
func cfmConfKeySame(liveText string) func(key, raw string) (bool, error) {
	base, baseErr := config.ParseCFMConf(strings.NewReader(liveText))
	if baseErr == nil {
		base = effectiveConfig(base)
	}
	return func(key, raw string) (bool, error) {
		if baseErr != nil {
			return false, baseErr
		}
		with, err := config.ParseCFMConf(strings.NewReader(liveText + "\n" + key + " = " + raw + "\n"))
		if err != nil {
			return false, err
		}
		return reflect.DeepEqual(base, effectiveConfig(with)), nil
	}
}

// driftSvcStatus is svcstat.Status, swappable in tests (no systemd on CI).
var driftSvcStatus = svcstat.Status

// absentServiceSection is a missing detectors.conf section for a service this
// host does not run: nothing to add.
type absentServiceSection struct {
	Section string `json:"section"`
	Why     string `json:"why"`
}

// sectionsForAbsentServices picks, of the stock sections missing from the
// live file, those whose service is not on this host:
//   - a type with a source planner (ssh, dovecot, exim, postfix): the
//     planner would self-disable the stock section here. It is the
//     detector's own decision, so exim4, a docker MTA or mailcow's dovecot
//     count as present; a type whose planner never disables is never absent;
//   - another type in detectorUnits: no unit of its list exists (the coverage
//     page's "absent"), all units asked in ONE systemctl call;
//   - a type with neither: the log its stock template tails does not exist
//     (ngm_auth on a host without NGM).
//
// A probe that cannot answer (no systemd, an unread LoadState) marks none.
func sectionsForAbsentServices(ctx context.Context, missing []string) []absentServiceSection {
	if len(missing) == 0 {
		return nil
	}
	templates := map[string]map[string]string{}
	for _, m := range meta.Catalog() {
		templates[m.TypeKey] = m.DefaultsTemplate
	}
	var out []absentServiceSection
	var verdicts []DetectorPlanVerdict
	if detectorWouldDisable != nil {
		kvs := make([]map[string]string, len(missing))
		for i, sec := range missing {
			typ, _ := detconf.SplitTypeInstance(sec)
			kvs[i] = map[string]string{}
			for k, v := range templates[typ] {
				kvs[i][k] = v
			}
		}
		verdicts = detectorWouldDisable(missing, kvs)
	}
	var byUnits []string // sections the unit probe answers
	for i, sec := range missing {
		typ, _ := detconf.SplitTypeInstance(sec)
		if i < len(verdicts) && verdicts[i].Planned {
			if verdicts[i].Disable {
				out = append(out, absentServiceSection{Section: sec, Why: orDefaultStr(verdicts[i].Why, "its service is not on this host")})
			}
			continue
		}
		if _, ok := detectorUnits[typ]; ok {
			byUnits = append(byUnits, sec)
			continue
		}
		if path := strings.TrimSpace(templates[typ]["LOG_PATH"]); strings.HasPrefix(path, "/") {
			if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
				out = append(out, absentServiceSection{Section: sec, Why: path + " does not exist on this host"})
			}
		}
	}
	if len(byUnits) == 0 {
		return out
	}

	unitSet := map[string]bool{}
	var units []string
	for _, sec := range byUnits {
		typ, _ := detconf.SplitTypeInstance(sec)
		for _, u := range detectorUnits[typ] {
			if !unitSet[u] {
				unitSet[u] = true
				units = append(units, u)
			}
		}
	}
	sort.Strings(units)
	svcs, err := driftSvcStatus(ctx, units)
	if err != nil || len(svcs) == 0 {
		return out
	}
	byUnit := make(map[string]svcstat.Service, len(svcs))
	for _, s := range svcs {
		byUnit[normalizeUnitKey(s.Unit)] = s
	}
	for _, sec := range byUnits {
		typ, _ := detconf.SplitTypeInstance(sec)
		absent := true
		for _, u := range detectorUnits[typ] {
			// Only a definite not-found counts: a unit with no block (an alias
			// systemctl reported under its real name) or an unread LoadState
			// is not "absent".
			if s, ok := byUnit[normalizeUnitKey(u)]; !ok || s.Load != "not-found" {
				absent = false
				break
			}
		}
		if absent {
			out = append(out, absentServiceSection{Section: sec, Why: "no " + strings.Join(detectorUnits[typ], " / ") + " service on this host"})
		}
	}
	return out
}

func orDefaultStr(s, def string) string {
	if s = strings.TrimSpace(s); s == "" {
		return def
	}
	return s
}
