package apiserver

import (
	"cfm/internal/detconf"
	"cfm/internal/detectors/meta"
	"cfm/internal/detectorstatus"
	"cfm/internal/webdetector"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"cfm/internal/detectorscfg"
)

// DetectorSourceRow is one section's dry-run source resolution: which log
// source (journald unit / file / docker container) the section would use on
// this host right now, and why. Rows are computed by the detectors package
// via the SAME planners its registers use (injected below — the detectors
// package imports apiserver, so apiserver cannot import it back).
type DetectorSourceRow struct {
	Section    string            `json:"section"`
	Type       string            `json:"type"`
	Enabled    bool              `json:"enabled"`
	Engine     string            `json:"engine"` // srcresolve | legacy-auto | n/a
	Configured map[string]string `json:"configured,omitempty"`
	// Kind: journal|file|docker (resolved), as-configured (explicit keys /
	// package-internal resolution used verbatim), provisional targets keep
	// their resolved kind with provisional=true, disabled (section would
	// self-disable), unreported (legacy-auto; modsec reports file/none),
	// none.
	Kind         string `json:"kind"`
	Target       string `json:"target,omitempty"` // unit / path / container
	Reason       string `json:"reason,omitempty"`
	Provisional  bool   `json:"provisional,omitempty"`
	WouldDisable bool   `json:"would_disable,omitempty"`
	Note         string `json:"note,omitempty"`
}

// detectorSourceReport is injected by the detectors package at init.
var detectorSourceReport func(cfgDir string) ([]DetectorSourceRow, time.Time, error)

// SetDetectorSourceReport wires the detectors package's dry-run source
// resolution into GET /api/v1/detectors/source-resolution.
func SetDetectorSourceReport(fn func(cfgDir string) ([]DetectorSourceRow, time.Time, error)) {
	detectorSourceReport = fn
}

// DetectorPlanVerdict is a source planner's answer for one section on this
// host: Planned is false for a type with no planner; Disable is the planner's
// "its service is not here" self-disable, Why its own words.
type DetectorPlanVerdict struct {
	Planned bool
	Disable bool
	Why     string
}

// detectorWouldDisable is injected by the detectors package at init: the
// planners' verdicts for sections[i] configured as kvs[i], with one probe set
// for the whole call.
var detectorWouldDisable func(sections []string, kvs []map[string]string) []DetectorPlanVerdict

// SetDetectorWouldDisable wires the detectors package's source planners into
// the config-drift check's "not on this host" verdict.
func SetDetectorWouldDisable(fn func(sections []string, kvs []map[string]string) []DetectorPlanVerdict) {
	detectorWouldDisable = fn
}

func RegisterDetectorsEndpoints(m *http.ServeMux, cfgDir string) {
	// GET /api/v1/detectors/source-resolution — admin-only, read-only dry run:
	// per section, which log source would resolve right now and why (probes
	// run; nothing starts or changes). Backs `cfm detectors-srcresolve`, the
	// cfm-admin card and the detectors_srcresolve MCP tool.
	m.Handle("/api/v1/detectors/source-resolution", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if detectorSourceReport == nil {
			http.Error(w, `{"error":"source resolution not available"}`, http.StatusServiceUnavailable)
			return
		}
		rows, at, err := detectorSourceReport(cfgDir)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true, "generated_at": at, "rows": rows,
		})
	})))
	m.Handle("/api/v1/detectors/config", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsConfig(w, r, cfgDir)
	})))
	m.Handle("/api/v1/detectors/validate", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsValidate(w, r)
	})))
	m.Handle("/api/v1/detectors/preview", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsPreview(w, r, cfgDir)
	})))
	m.Handle("/api/v1/detectors/reload", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsReload(w, r)
	})))
	m.Handle("/api/v1/detectors/backups", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsBackups(w, r, cfgDir)
	})))
	m.Handle("/api/v1/detectors/backups/diff", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsBackupDiff(w, r, cfgDir)
	})))
	m.Handle("/api/v1/detectors/backups/restore", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsBackupRestore(w, r, cfgDir)
	})))
	m.Handle("/api/v1/detectors/test", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsTest(w, r, cfgDir)
	})))
	m.Handle("/api/v1/detectors/live", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsLive(w, r, cfgDir)
	})))
	m.Handle("/api/v1/detectors/status", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsStatus(w, r, cfgDir)
	})))
	m.Handle("/api/v1/detectors/catalog", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsCatalog(w, r)
	})))
	m.Handle("/api/v1/detectors/coverage", adminOnlyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleDetectorsCoverage(w, r)
	})))
}

func handleDetectorsConfig(w http.ResponseWriter, r *http.Request, cfgDir string) {
	switch r.Method {
	case http.MethodGet:
		// ?view=merged returns the EFFECTIVE config: the base file with every
		// /etc/cfm/detectors.d/*.conf overlay merged over it (the same layered
		// reader the manager runs), plus the per-key `overrides` the overlays
		// introduced (which file set each, base-vs-effective). No raw_lines/
		// examples — a merge has no single line fidelity. Default (no view) keeps
		// returning the BASE file the editor edits. Both are admin-only, read-only.
		if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("view")), "merged") {
			m, err := detectorscfg.LoadMergedAdminConfig(cfgDir)
			if err != nil {
				writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
				return
			}
			writeNotifierJSON(w, http.StatusOK, map[string]any{
				"merged": true, "config": m.Config, "path": m.Path,
				"exists": m.Exists, "overlay_files": m.OverlayFiles, "overrides": m.Overrides,
			})
			return
		}
		cfg, path, err := detectorscfg.LoadAdminConfig(cfgDir)
		if err != nil {
			writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		_, statErr := os.Stat(path)
		// overlay_files: /etc/cfm/detectors.d entries. The editor edits the
		// BASE file; the daemon runs the merged view — the UI shows a notice
		// when overlays exist so an edit that an overlay overrides is not a
		// mystery. Listing failure is non-fatal (empty list).
		overlays, _ := detconf.ListDropins(detconf.DefaultDropinDir(path))
		if overlays == nil {
			overlays = []string{}
		}
		writeNotifierJSON(w, http.StatusOK, map[string]any{"config": cfg, "path": path, "exists": statErr == nil, "overlay_files": overlays})
	case http.MethodPut:
		var req struct {
			Config detectorscfg.AdminConfig `json:"config"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
			return
		}
		errs := validateDetectorDraft(req.Config)
		if len(errs) > 0 {
			writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "validation failed", "errors": errs})
			return
		}
		path, backupID, err := detectorscfg.SaveAdminConfigWithBackup(cfgDir, req.Config)
		if err != nil {
			writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		writeNotifierJSON(w, http.StatusOK, map[string]any{"ok": true, "path": path, "backup_id": backupID})
	default:
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
	}
}

func handleDetectorsCatalog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	// key_types: how the daemon reads each typed key (detconf.KeyTypes), so
	// the page's controls and checks follow the readers, not a key's name.
	writeNotifierJSON(w, http.StatusOK, map[string]any{"catalog": meta.Catalog(), "key_types": detconf.KeyTypes})
}

type detectorValidationError struct {
	Path, Message, Code, Expected string
}

const maxCustomFailRegexRules = 128

func validateDetectorDraft(c detectorscfg.AdminConfig) []detectorValidationError {
	errList := []detectorValidationError{}
	push := func(path, msg, code, expected string) {
		errList = append(errList, detectorValidationError{Path: path, Message: msg, Code: code, Expected: expected})
	}
	allowedBool := map[string]struct{}{"0": {}, "1": {}, "no": {}, "yes": {}, "false": {}, "true": {}, "off": {}, "on": {}}
	allowedBlockMode := map[string]struct{}{"0": {}, "no": {}, "off": {}, "dryrun": {}, "alert": {}, "permanent": {}, "perm": {}}
	// MODE is not here: its values differ per detector (ssh auto|journal|file,
	// mysql_governor monitor|enforce, …), and one journal/file/docker list for
	// every section refused the shipped defaults of several.
	enumByKey := map[string]map[string]struct{}{
		"ENABLED":           allowedBool,
		"SEND_TO_API":       allowedBool,
		"ENRICH":            allowedBool,
		"PTR":               allowedBool,
		"LOG_IGNORED":       allowedBool,
		"DRY_RUN":           allowedBool,
		"SEND_TO_BLOCKLIST": {"lenient": {}, "blacklist": {}},
	}
	// checkTyped refuses a value the daemon's typed reader of this key would
	// drop for its built-in default (detconf.CheckTyped, from the table
	// generated from those readers). A key's type is never guessed from its
	// name: that refused KILL_PER_DB_PER_WINDOW = 8 and SLOW_FAIL_BLOCK = 6
	// (ints) as durations, and EDGE_OK_IP_TTL = 0 as "not positive".
	// A key with no typed reader is not checked.
	checkTyped := func(path, key, v string) {
		if _, isEnum := enumByKey[strings.ToUpper(strings.TrimSpace(key))]; isEnum {
			return // validateKnownEnum owns it
		}
		t, ok := detconf.TypeOf(key)
		if !ok {
			return
		}
		if err := detconf.CheckTyped(key, v); err != nil {
			name := string(t)
			if t == detconf.KeyDurationOrOff {
				name = string(detconf.KeyDuration) // the table's own name for it means nothing to an operator
			}
			push(path, "invalid "+name+" value", "invalid_"+name, err.Error())
		}
	}
	validateKnownEnum := func(path, key, raw string) {
		upperKey := strings.ToUpper(strings.TrimSpace(key))
		allowed, isEnum := enumByKey[upperKey]
		if !isEnum && upperKey != "BLOCK" {
			// Not an enum key. This return used to come after the empty-value
			// check below, so EVERY key with an empty value (LOG_PATH =,
			// ALLOW_NETS =) was refused as an "empty required enum" and the
			// reference detectors.conf could not be saved unchanged.
			return
		}
		// Read the value as the daemon's readers do (an inline comment and
		// either kind of quote dropped): `ENABLED = 1 ; mail node` is on.
		normalized := strings.ToLower(detconf.CleanScalar(raw))
		if normalized == "" {
			// Only BLOCK must say something (an empty ENABLED is refused by the
			// caller). Every other key here reads an empty value as unset: the
			// bools take their built-in default, SEND_TO_BLOCKLIST defers to
			// SEND_TO_API / the global blocklist.
			if upperKey != "BLOCK" {
				return
			}
			push(path, "empty value for required enum key", "required", "one of the allowed enum values")
			return
		}
		if strings.EqualFold(key, "BLOCK") {
			if _, ok := allowedBlockMode[normalized]; ok {
				return
			}
			// Same grammar the runtime's parseBlockPolicy accepts — including
			// the days extension ("7d"). Plain time.ParseDuration here would
			// reject values the detector runs fine on (false invalid-block-mode).
			if _, err := detconf.ParseCfgDuration(normalized); err == nil {
				return
			}
			push(path, "invalid enum/duration for BLOCK", "invalid_enum", "BLOCK expects one of no/off/0/dryrun/alert/permanent/perm or a duration like 30m / 7d")
			return
		}
		if _, exists := allowed[normalized]; !exists {
			push(path, "invalid enum value", "invalid_enum", "allowed values are: "+strings.Join(mapKeys(allowed), ", "))
		}
	}
	for k, v := range c.Global {
		checkTyped("global."+k, k, v)
		validateKnownEnum("global."+k, k, v)
	}
	seenSections := map[string]string{}
	sectionGroups := []struct {
		Name     string
		Sections []detectorscfg.AdminSection
	}{
		{Name: "core", Sections: c.Core},
		{Name: "leniency", Sections: c.Leniency},
		{Name: "advanced", Sections: c.Advanced},
	}
	for _, group := range sectionGroups {
		for idx, sec := range group.Sections {
			trimmed := strings.TrimSpace(sec.Name)
			if trimmed == "" {
				continue
			}
			key := strings.ToLower(trimmed)
			currentPath := group.Name + "[" + strconv.Itoa(idx) + "].name"
			if firstPath, ok := seenSections[key]; ok {
				push(currentPath, "duplicate section name (already defined at "+firstPath+")", "duplicate_section_name", "unique section name")
				continue
			}
			seenSections[key] = currentPath
		}
	}
	all := append(append([]detectorscfg.AdminSection{}, c.Core...), c.Leniency...)
	all = append(all, c.Advanced...)
	for i, sec := range all {
		if strings.TrimSpace(sec.Name) == "" {
			push("sections["+strconv.Itoa(i)+"].name", "section name required", "required", "non-empty section name")
		}
		if isCustomSection(sec.Name) {
			validateCustomSectionRules(push, sec)
		}
		if webdetector.WAFSectionMisnamed(sec.Name) {
			push(sec.Name, "nothing reads this section", "invalid_waf_section", "[waf], in small letters and alone")
		}
		isWAF := strings.TrimSpace(sec.Name) == "waf"
		if isWAF {
			_, refused := webdetector.ReadWAFSettings(sec.Keys)
			for _, r := range refused {
				push(sec.Name+"."+r.Key, "this line of [waf] would change nothing", "invalid_waf_setting", r.Why)
			}
		}
		for k, v := range sec.Keys {
			if isWAF {
				break // its own reader has said what is wrong; an empty value is no setting there
			}
			// Empty as the daemon reads it: only quotes or only a comment is empty too.
			if detconf.CleanScalar(v) == "" && (strings.EqualFold(k, "ENABLED") || strings.EqualFold(k, "BLOCK")) {
				push(sec.Name+"."+k, "empty required key", "required", "non-empty value")
				continue
			}
			checkTyped(sec.Name+"."+k, k, v)
			validateKnownEnum(sec.Name+"."+k, k, v)
			if strings.Contains(v, "\n") {
				for _, ln := range strings.Split(v, "\n") {
					if strings.Count(ln, ":") > 0 && strings.TrimSpace(ln) == ":" {
						push(sec.Name+"."+k, "malformed multiline rule", "invalid_multiline", "each multiline entry should be non-empty and not just ':'")
					}
				}
			}
		}
	}
	return errList
}

func isCustomSection(sectionName string) bool {
	parts := strings.FieldsFunc(strings.TrimSpace(sectionName), func(r rune) bool {
		return r == ':' || r == ' ' || r == '\t'
	})
	if len(parts) == 0 {
		return false
	}
	return strings.EqualFold(parts[0], "custom")
}

func customRegexLines(raw string) []string {
	lines := strings.Split(raw, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		out = append(out, trimmed)
	}
	return out
}

func validateCustomSectionRules(push func(path, msg, code, expected string), sec detectorscfg.AdminSection) {
	raw, ok := sec.Keys["FAIL_REGEX"]
	if !ok {
		push(sec.Name+".FAIL_REGEX", "FAIL_REGEX is required for custom sections", "required", "at least one regex rule")
		return
	}
	lines := customRegexLines(raw)
	if len(lines) == 0 {
		push(sec.Name+".FAIL_REGEX", "FAIL_REGEX must include at least one non-empty regex", "empty_regex_list", "1-"+strconv.Itoa(maxCustomFailRegexRules)+" regex entries")
		return
	}
	if len(lines) > maxCustomFailRegexRules {
		push(sec.Name+".FAIL_REGEX", "FAIL_REGEX has too many entries", "regex_list_too_long", "at most "+strconv.Itoa(maxCustomFailRegexRules)+" regex entries")
		return
	}

	matchTarget := strings.ToLower(strings.TrimSpace(sec.Keys["MATCH_TARGET"]))
	hasIPCapture := false
	hasUserCapture := false
	for idx, reStr := range lines {
		re, err := regexp.Compile(reStr)
		path := sec.Name + ".FAIL_REGEX[" + strconv.Itoa(idx) + "]"
		if err != nil {
			push(path, "regex does not compile: "+err.Error(), "invalid_regex", "valid regular expression")
			continue
		}
		hasIP := re.SubexpIndex("ip") > 0
		hasUser := re.SubexpIndex("user") > 0
		hasIPCapture = hasIPCapture || hasIP
		hasUserCapture = hasUserCapture || hasUser
		switch matchTarget {
		case "ip":
			if !hasIP {
				push(path, "MATCH_TARGET=ip requires named (?P<ip>...) capture", "missing_capture", "include named capture: ip")
			}
		case "user":
			if !hasUser {
				push(path, "MATCH_TARGET=user requires named (?P<user>...) capture", "missing_capture", "include named capture: user")
			}
		case "both":
			if !hasIP || !hasUser {
				push(path, "MATCH_TARGET=both requires both (?P<ip>...) and (?P<user>...) captures", "missing_capture", "include both named captures: ip and user")
			}
		}
	}

	strategyOK := hasIPCapture || (matchTarget == "user" && hasUserCapture)
	if !strategyOK {
		push(sec.Name+".FAIL_REGEX", "no target capture strategy found", "missing_target_capture_strategy", "add named (?P<ip>...) capture, or set MATCH_TARGET=user and capture (?P<user>...)")
	}
}

func mapKeys[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func handleDetectorsValidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Config detectorscfg.AdminConfig `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	errs := validateDetectorDraft(req.Config)
	writeNotifierJSON(w, http.StatusOK, map[string]any{"ok": len(errs) == 0, "errors": errs})
}

func handleDetectorsPreview(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodPost {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Config detectorscfg.AdminConfig `json:"config"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	// The diff is against the file as it is on disk, never against a
	// re-render of it: whatever a save would change must show, also a line
	// the writer itself would move or drop.
	before, err := detectorscfg.ReadAdminConfigText(cfgDir)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	after, err := detectorscfg.RenderAdminConfig(cfgDir, req.Config)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{"diff": unifiedTextDiff("detectors.conf", before, after), "summary": map[string]any{"core_sections": len(req.Config.Core), "leniency_sections": len(req.Config.Leniency)}})
}

func handleDetectorsReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	if err := detectorscfg.ReloadNow(); err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func handleDetectorsBackups(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodGet {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	b, err := detectorscfg.ListAdminConfigBackups(cfgDir)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{"backups": b})
}

func handleDetectorsBackupDiff(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodGet {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	btxt, err := detectorscfg.ReadAdminConfigBackup(cfgDir, id)
	if err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	cur, _, err := detectorscfg.LoadAdminConfig(cfgDir)
	if err != nil {
		writeNotifierJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	ctxt, _ := detectorscfg.RenderAdminConfig(cfgDir, cur)
	writeNotifierJSON(w, http.StatusOK, map[string]any{"id": id, "diff": unifiedTextDiff("detectorscfg.conf", btxt, ctxt)})
}

func handleDetectorsBackupRestore(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodPost {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		ID     string `json:"id"`
		Reload bool   `json:"reload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	path, rid, err := detectorscfg.RestoreAdminConfigBackup(cfgDir, req.ID)
	if err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if req.Reload {
		_ = detectorscfg.ReloadNow()
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{"ok": true, "path": path, "restored_id": req.ID, "backup_id": rid, "reloaded_detectors": req.Reload})
}

func handleDetectorsTest(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodPost {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	var req struct {
		Source   string `json:"source"`
		File     string `json:"file"`
		Autofind bool   `json:"autofind"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	if req.Autofind && req.File == "" {
		req.File = "/var/log/auth.log"
	}
	ok := true
	if req.Source == "file" {
		safePath, err := resolveSafeDetectorPath(strings.TrimSpace(req.File), cfgDir)
		if err != nil {
			writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		// #nosec G304 -- safePath is canonicalized and constrained by resolveSafeDetectorPath.
		_, err = os.Stat(safePath)
		ok = err == nil
		req.File = safePath
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{"ok": ok, "source": req.Source, "file": req.File, "autofind": req.Autofind})
}

func handleDetectorsLive(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodGet {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	requestedFile := strings.TrimSpace(r.URL.Query().Get("file"))
	candidates := configuredDetectorFiles(cfgDir)
	if requestedFile != "" {
		filtered := make([]string, 0, 1)
		for _, c := range candidates {
			if samePath(c, requestedFile) {
				filtered = append(filtered, c)
				break
			}
		}
		if len(filtered) == 0 {
			writeNotifierJSON(w, http.StatusBadRequest, map[string]any{"error": "file is not configured in detectors.conf"})
			return
		}
		candidates = filtered
	}
	live := false
	liveFile := ""
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && st.Size() > 0 {
			live = true
			liveFile = c
			break
		}
	}
	writeNotifierJSON(w, http.StatusOK, map[string]any{"live": live, "file": liveFile, "candidates": candidates})
}

func handleDetectorsStatus(w http.ResponseWriter, r *http.Request, cfgDir string) {
	if r.Method != http.MethodGet {
		writeNotifierJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	writeNotifierJSON(w, http.StatusOK, detectorstatus.GetSnapshot())
}

func resolveSafeDetectorPath(rawPath, cfgDir string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" {
		return "", os.ErrInvalid
	}
	allowedRoots := []string{"/var/log", "/var/lib", "/etc/cfm"}
	if cfgDir != "" {
		allowedRoots = append(allowedRoots, cfgDir)
	}
	absTarget, err := filepath.Abs(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	canonicalTarget := absTarget
	if evalTarget, err := filepath.EvalSymlinks(absTarget); err == nil {
		canonicalTarget = evalTarget
	}
	for _, root := range allowedRoots {
		absRoot, err := filepath.Abs(filepath.Clean(root))
		if err != nil {
			continue
		}
		canonicalRoot := absRoot
		if evalRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
			canonicalRoot = evalRoot
		}
		rel, err := filepath.Rel(canonicalRoot, canonicalTarget)
		if err != nil {
			continue
		}
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)) {
			return canonicalTarget, nil
		}
	}
	return "", os.ErrPermission
}

func configuredDetectorFiles(cfgDir string) []string {
	cfg, _, err := detectorscfg.LoadAdminConfig(cfgDir)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(cfg.Core))
	for _, sec := range cfg.Core {
		p := strings.TrimSpace(sec.Keys["LOG_PATH"])
		if p == "" {
			continue
		}
		safe, err := resolveSafeDetectorPath(p, cfgDir)
		if err != nil {
			continue
		}
		out = append(out, safe)
	}
	return out
}

func samePath(a, b string) bool {
	ac := filepath.Clean(strings.TrimSpace(a))
	bc := filepath.Clean(strings.TrimSpace(b))
	return ac == bc
}
