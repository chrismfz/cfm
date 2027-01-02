package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/detectorscfg"
	webdet "cfm/internal/webdetector"
)

func TestDetectorsConfigValidateSaveRestore(t *testing.T) {
	dir := t.TempDir()
	cfg := `[global]
DEFAULT_EVERY = 60s

[ssh_auth]
ENABLED = 1
EVERY = 20s
`
	if err := os.WriteFile(filepath.Join(dir, "detectors.conf"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	RegisterDetectorsEndpoints(mux, dir)

	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/detectors/config", nil)
	getRR := httptest.NewRecorder()
	mux.ServeHTTP(getRR, adminCtxDet(getReq))
	if getRR.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", getRR.Code, getRR.Body.String())
	}

	var payload map[string]any
	_ = json.Unmarshal(getRR.Body.Bytes(), &payload)
	cfgObj := payload["config"].(map[string]any)
	core := cfgObj["core"].([]any)
	first := core[0].(map[string]any)
	keys := first["keys"].(map[string]any)
	keys["EVERY"] = "45s"

	buf, _ := json.Marshal(map[string]any{"config": cfgObj})
	valReq := httptest.NewRequest(http.MethodPost, "/api/v1/detectors/validate", bytes.NewReader(buf))
	valRR := httptest.NewRecorder()
	mux.ServeHTTP(valRR, adminCtxDet(valReq))
	if valRR.Code != http.StatusOK || !strings.Contains(valRR.Body.String(), `"ok":true`) {
		t.Fatalf("validate=%d %s", valRR.Code, valRR.Body.String())
	}

	saveReq := httptest.NewRequest(http.MethodPut, "/api/v1/detectors/config", bytes.NewReader(buf))
	saveRR := httptest.NewRecorder()
	mux.ServeHTTP(saveRR, adminCtxDet(saveReq))
	if saveRR.Code != http.StatusOK {
		t.Fatalf("save=%d %s", saveRR.Code, saveRR.Body.String())
	}
	if !strings.Contains(saveRR.Body.String(), "backup_id") {
		t.Fatalf("expected backup_id: %s", saveRR.Body.String())
	}

	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/detectors/backups", nil)
	listRR := httptest.NewRecorder()
	mux.ServeHTTP(listRR, adminCtxDet(listReq))
	if listRR.Code != http.StatusOK || !strings.Contains(listRR.Body.String(), "backups") {
		t.Fatalf("list=%d %s", listRR.Code, listRR.Body.String())
	}
}

func TestDetectorsCatalogEndpoint(t *testing.T) {
	mux := http.NewServeMux()
	RegisterDetectorsEndpoints(mux, t.TempDir())
	req := httptest.NewRequest(http.MethodGet, "/api/v1/detectors/catalog", nil)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtxDet(req))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "catalog") {
		t.Fatalf("expected catalog payload: %s", rr.Body.String())
	}
}

func adminCtxDet(r *http.Request) *http.Request {
	ctx := context.WithValue(r.Context(), webdet.CtxAuthnKey{}, true)
	ctx = context.WithValue(ctx, webdet.CtxRoleKey{}, webdet.CtxRoleAdmin)
	return r.WithContext(ctx)
}

func TestValidateDetectorDraftCustomFailRegexRules(t *testing.T) {
	cfg := detectorscfg.AdminConfig{
		Core: []detectorscfg.AdminSection{
			{
				Name: "custom:auth",
				Keys: map[string]string{
					"MATCH_TARGET": "ip",
				},
			},
		},
	}
	errs := validateDetectorDraft(cfg)
	if len(errs) == 0 {
		t.Fatalf("expected missing FAIL_REGEX error")
	}
	found := false
	for _, err := range errs {
		if strings.Contains(err.Path, "FAIL_REGEX") && err.Code == "required" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected FAIL_REGEX required error, got %+v", errs)
	}
}

func TestValidateDetectorDraftCustomPerRuleErrors(t *testing.T) {
	cfg := detectorscfg.AdminConfig{
		Core: []detectorscfg.AdminSection{
			{
				Name: "custom:auth",
				Keys: map[string]string{
					"MATCH_TARGET": "both",
					"FAIL_REGEX":   "(?P<ip>\\S+)\n[",
				},
			},
		},
	}
	errs := validateDetectorDraft(cfg)
	if len(errs) == 0 {
		t.Fatalf("expected validation errors")
	}
	var sawPerRule bool
	for _, err := range errs {
		if strings.Contains(err.Path, "FAIL_REGEX[") {
			sawPerRule = true
			break
		}
	}
	if !sawPerRule {
		t.Fatalf("expected per-rule FAIL_REGEX errors, got %+v", errs)
	}
}

// The save-time BLOCK validator must accept the SAME duration grammar the
// runtime's parseBlockPolicy does — including the days extension ("7d",
// "1d12h"). A stricter validator here turned a working config into a false
// "invalid enum/duration for BLOCK" on every UI save.
func TestValidateDetectorDraftBlockAcceptsDays(t *testing.T) {
	mk := func(block string) detectorscfg.AdminConfig {
		return detectorscfg.AdminConfig{
			Global: map[string]string{},
			Core: []detectorscfg.AdminSection{
				{
					Name: "postfix_security",
					Keys: map[string]string{"ENABLED": "1", "BLOCK": block},
				},
			},
		}
	}
	for _, good := range []string{"7d", "1d12h", "1.5d", "30m", "permanent"} {
		errs := validateDetectorDraft(mk(good))
		for _, e := range errs {
			if strings.Contains(e.Path, ".BLOCK") || strings.Contains(e.Message, "BLOCK") {
				t.Fatalf("BLOCK=%q rejected: %+v", good, errs)
			}
		}
	}
	for _, bad := range []string{"7x", "d7", ""} {
		errs := validateDetectorDraft(mk(bad))
		found := false
		for _, e := range errs {
			if strings.Contains(e.Path, ".BLOCK") {
				found = true
			}
		}
		if !found && bad != "" { // empty BLOCK may surface a required-key error instead
			t.Fatalf("BLOCK=%q should be rejected, got %+v", bad, errs)
		}
	}
}

// The save-time checks take a key's type from the daemon's readers
// (detconf.KeyTypes), never from its name. Each "good" row was refused before
// 2026-12-04 by a name heuristic, the first two on a real node.
func TestValidateDetectorDraftTypesFollowTheReaders(t *testing.T) {
	mk := func(section, key, val string) detectorscfg.AdminConfig {
		return detectorscfg.AdminConfig{
			Global: map[string]string{},
			Core:   []detectorscfg.AdminSection{{Name: section, Keys: map[string]string{"ENABLED": "1", key: val}}},
		}
	}
	good := [][3]string{
		{"mysql_governor", "KILL_PER_DB_PER_WINDOW", "8"}, // an int with WINDOW in its name
		{"mysql_governor", "KILL_TOTAL_PER_WINDOW", "30"},
		{"mysql_governor", "KILL_WINDOW", "10m"},
		{"mysql_governor", "MODE", "monitor"}, // MODE is per detector
		{"ssh", "MODE", "auto"},
		{"webdetector", "OPENRESTY_OK_IP_TTL", "0"},  // 0 = off
		{"postfix_security", "SLOW_FAIL_BLOCK", "6"}, // an int with BLOCK in its name
		{"ssh", "EVERY", "2s ; every two seconds"},   // the readers drop an inline comment
		{"ssh", "EVERY", `"7d"`},
		{"mysql_governor", "SLEEP_REAPER", "yes"},
		{"ssh", "SOME_FUTURE_WINDOW", "anything"}, // no typed reader: not checked
		{"ssh", "ENABLED", "1 ; mail node"},       // read as the daemon reads it
		{"ssh", "PTR", ""},                        // empty = the reader's default
		{"webdetector", "CHALLENGE_IP_UNIQPATHS_TTL", "0"},
	}
	for _, g := range good {
		if errs := validateDetectorDraft(mk(g[0], g[1], g[2])); len(errs) != 0 {
			t.Errorf("[%s] %s = %s refused: %+v", g[0], g[1], g[2], errs)
		}
	}
	bad := [][4]string{
		{"mysql_governor", "KILL_PER_DB_PER_WINDOW", "10m", "invalid_int"},
		{"mysql_governor", "KILL_WINDOW", "8 apples", "invalid_duration"},
		{"mysql_governor", "SLEEP_REAPER", "maybe", "invalid_bool"},
		{"mysql_governor", "CONN_WARN_PCT", "seventy", "invalid_int"},
		{"exim_queues", "SAMPLE_LIMIT", "-1", "invalid_int"}, // a slice capacity: a negative one panics the detector
		{"ssh", "WINDOW", "0", "invalid_duration"},           // only a reader that defaults to 0 takes 0
		{"ssh", "EVERY", "-2s", "invalid_duration"},
		{"webdetector", "OPENRESTY_OK_IP_TTL", "soon", "invalid_duration"}, // never "duration0", the table's own name
		{"ssh", "ENABLED", `""`, "required"},                               // empty as the daemon reads it
		{"ssh", "ENABLED", "; on the mail node", "required"},
	}
	for _, b := range bad {
		errs := validateDetectorDraft(mk(b[0], b[1], b[2]))
		if len(errs) != 1 || errs[0].Code != b[3] || errs[0].Path != b[0]+"."+b[1] {
			t.Errorf("[%s] %s = %s: want one %s, got %+v", b[0], b[1], b[2], b[3], errs)
		}
	}
}

// The reference detectors.conf is what a new node runs: loading it into the
// editor and saving it unchanged must not be refused.
func TestValidateDetectorDraftAcceptsTheReferenceConfig(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "configs", "detectors.conf"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "detectors.conf"), src, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := detectorscfg.LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Core) < 10 {
		t.Fatalf("loaded only %d core sections; the fixture is not the reference config", len(cfg.Core))
	}
	for _, e := range validateDetectorDraft(cfg) {
		t.Errorf("reference config refused: %s: %s (%s)", e.Path, e.Message, e.Expected)
	}
}

func TestDetectorsCatalogCarriesKeyTypes(t *testing.T) {
	mux := http.NewServeMux()
	RegisterDetectorsEndpoints(mux, t.TempDir())
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, adminCtxDet(httptest.NewRequest(http.MethodGet, "/api/v1/detectors/catalog", nil)))
	var out struct {
		KeyTypes map[string]string `json:"key_types"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.KeyTypes["KILL_PER_DB_PER_WINDOW"] != "int" || out.KeyTypes["KILL_WINDOW"] != "duration" || out.KeyTypes["OPENRESTY_OK_IP_TTL"] != "duration0" {
		t.Fatalf("key_types = %v", out.KeyTypes)
	}
}

// The save preview is a diff against the file on disk. An untouched draft of
// the reference config changes nothing; one changed key shows as one line
// out, one line in.
func TestDetectorsPreviewDiffsAgainstTheFileOnDisk(t *testing.T) {
	ref, err := os.ReadFile(filepath.Join("..", "..", "configs", "detectors.conf"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "detectors.conf"), ref, 0o600); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	RegisterDetectorsEndpoints(mux, dir)
	cfg, _, err := detectorscfg.LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	changed := func(cfg detectorscfg.AdminConfig) (minus, plus []string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"config": cfg})
		rr := httptest.NewRecorder()
		mux.ServeHTTP(rr, adminCtxDet(httptest.NewRequest(http.MethodPost, "/api/v1/detectors/preview", bytes.NewReader(body))))
		if rr.Code != http.StatusOK {
			t.Fatalf("preview status=%d body=%s", rr.Code, rr.Body.String())
		}
		var out struct {
			Diff string `json:"diff"`
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		for _, ln := range strings.Split(out.Diff, "\n")[3:] {
			switch {
			case strings.HasPrefix(ln, "-"):
				minus = append(minus, ln)
			case strings.HasPrefix(ln, "+"):
				plus = append(plus, ln)
			}
		}
		return minus, plus
	}
	if minus, plus := changed(cfg); len(minus)+len(plus) != 0 {
		t.Fatalf("an untouched draft changes the file:\n-%d lines %q\n+%d lines %q", len(minus), minus, len(plus), plus)
	}
	for i := range cfg.Core {
		if cfg.Core[i].Name == "mysql_governor" {
			cfg.Core[i].Keys["KILL_PER_DB_PER_WINDOW"] = "12"
		}
	}
	minus, plus := changed(cfg)
	if len(minus) != 1 || len(plus) != 1 || plus[0] != "+KILL_PER_DB_PER_WINDOW = 12" {
		t.Fatalf("one changed key should be one line out, one in:\n- %q\n+ %q", minus, plus)
	}
}

// What cfm-admin starts a [waf] section with is saved, what would change nothing is not.
func TestValidateDetectorDraft_WAF(t *testing.T) {
	for _, x := range []struct {
		name string
		keys map[string]string
		errs int
	}{
		{"waf", map[string]string{"ENABLED": "1"}, 0},
		{"waf", map[string]string{"ENABLED": "0", "RULE_402": "challenge_click", "BLOCK_TTL_SEC": ""}, 0},
		{"waf", map[string]string{"ENABLED": "1", "BLOCK": "dryrun", "RULE_402": "1"}, 2},
		// (nothing reads it, which waf-settings says: a file that has one already must still be saved)
		{"waf_2", map[string]string{"RULE_402": "block"}, 0},
	} {
		cfg := detectorscfg.AdminConfig{Core: []detectorscfg.AdminSection{{Name: x.name, Kind: "core", Keys: x.keys}}}
		if got := validateDetectorDraft(cfg); len(got) != x.errs {
			t.Errorf("[%s] %v: %v", x.name, x.keys, got)
		}
	}
}
