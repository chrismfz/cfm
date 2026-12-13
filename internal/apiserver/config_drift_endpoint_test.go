package apiserver

import (
	"cfm/internal/configdrift"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"cfm/internal/detconf"
	"cfm/internal/svcstat"
)

// missing_sections/missing_keys must consult the MERGED view: a feature the
// operator adopted via a detectors.d overlay is active, not missing — while
// value_diffs stay base-vs-stock (the overlay's override must not count).
func TestDetectorsDriftReportMergedMissing(t *testing.T) {
	dir := t.TempDir()
	livePath := filepath.Join(dir, "detectors.conf")
	if err := os.WriteFile(livePath, []byte("[ssh_auth]\nENABLED = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "detectors.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	overlay := "[waf_security]\nENABLED = 1\n\n[ssh_auth]\nAUTHFAIL_IP = 4\n"
	if err := os.WriteFile(filepath.Join(dir, "detectors.d", "10-local.conf"), []byte(overlay), 0o600); err != nil {
		t.Fatal(err)
	}

	stock := detconf.Sections{ByName: map[string]detconf.KV{
		"global":       {},
		"ssh_auth":     {"ENABLED": "1", "AUTHFAIL_IP": "8"},
		"waf_security": {"ENABLED": "1"},
	}}
	liveSec, err := detconf.ReadSectionsFile(livePath)
	if err != nil {
		t.Fatal(err)
	}

	rep, overlayErr := detectorsDriftReport(stock, liveSec, livePath)
	if overlayErr != "" {
		t.Fatalf("overlay read failed: %s", overlayErr)
	}
	if len(rep.MissingSections) != 0 {
		t.Fatalf("overlay-adopted section still missing: %v", rep.MissingSections)
	}
	if len(rep.MissingKeys) != 0 {
		t.Fatalf("overlay-provided key still missing: %v", rep.MissingKeys)
	}
	// The overlay overrides AUTHFAIL_IP (8 → 4), but value drift is a
	// base-vs-stock comparison — base matches stock, so no diffs.
	if rep.ValueDiffs != 0 {
		t.Fatalf("overlay override must not count as value drift: %d", rep.ValueDiffs)
	}
}

func TestDiffDetectorsConfigIgnoresOptionalCFMEndpointsFamily(t *testing.T) {
	stock := detconf.Sections{ByName: map[string]detconf.KV{
		"global":                 {},
		"cfm_endpoints":          {"ENABLED": "1"},
		"cfm_endpoints:site":     {"WINDOW": "2m"},
		"cfm_endpoints.leniency": {"BLOCK": "15m"},
		"required_detector":      {"ENABLED": "1"},
	}}
	live := detconf.Sections{ByName: map[string]detconf.KV{
		"global":                 {},
		"api_abuse":              {"ENABLED": "1"},
		"api_abuse:old":          {"WINDOW": "9m"},
		"api_abuse:old.leniency": {"BLOCK": "5m"},
		"operator_extra":         {"ENABLED": "1"},
	}}
	rep := diffDetectorsConfig(stock, live)
	if !reflect.DeepEqual(rep.MissingSections, []string{"required_detector"}) {
		t.Fatalf("MissingSections=%v, want required_detector only", rep.MissingSections)
	}
	if !reflect.DeepEqual(rep.ExtraSections, []string{"operator_extra"}) {
		t.Fatalf("ExtraSections=%v, want operator_extra only", rep.ExtraSections)
	}
}

// cfmConfKeySame says "nothing changes" only when adding the stock line leaves
// the config the daemon runs as it is: titan's 2026-12-04 report listed 44
// cfm.conf keys as missing features, and all but the OUTBOUND exemptions were
// either in cfm.api.conf or already running at the stock value.
func TestCfmConfKeySame(t *testing.T) {
	live := "LOG_FILE = /var/log/cfm/cfm.log\nOUTBOUND_ENABLED = 0\n"
	same := cfmConfKeySame(live)
	cases := []struct {
		key, raw string
		want     bool
	}{
		{"MCP", "on", true}, // unset = on
		{"WAF_LOG_FILE", "/var/log/cfm/cfm.waf.log", true}, // derived from LOG_FILE
		{"CHALLENGES_LOG_FILE", "/var/log/cfm/cfm.challenges.log", true},
		{"DEBUG_CAPTURE_ENABLED", "1", true},
		{"THROTTLE_GOODBOT_EXEMPT", `"1"`, true},
		{"MCP", "off", false},
		{"WAF_LOG_FILE", "/srv/waf.log", false},
		{"OUTBOUND_ALLOW_USERS", "mailman,exim,cfm", false},
	}
	for _, c := range cases {
		got, err := same(c.key, c.raw)
		if err != nil || got != c.want {
			t.Errorf("%s = %s: got (%v, %v), want %v", c.key, c.raw, got, err, c.want)
		}
	}

	// A different LOG_FILE moves the derived path: the stock line then differs.
	moved := cfmConfKeySame("LOG_FILE = /srv/cfm.log\n")
	if got, _ := moved("WAF_LOG_FILE", "/var/log/cfm/cfm.waf.log"); got {
		t.Error("WAF_LOG_FILE at the stock path reads unchanged although LOG_FILE moves it")
	}
}

func TestSectionsForAbsentServices(t *testing.T) {
	origSvc, origPlan := driftSvcStatus, detectorWouldDisable
	t.Cleanup(func() { driftSvcStatus, detectorWouldDisable = origSvc, origPlan })
	calls := 0
	driftSvcStatus = func(_ context.Context, units []string) ([]svcstat.Service, error) {
		calls++
		out := make([]svcstat.Service, 0, len(units))
		for _, u := range units {
			load := "not-found"
			if u == "mysqld" {
				load = "loaded"
			}
			out = append(out, svcstat.Service{Unit: u + ".service", Load: load})
		}
		return out, nil
	}
	// The planners answer for their types: exim4 / a docker postfix count as
	// present exactly as they do for the detector.
	var asked []string
	detectorWouldDisable = func(sections []string, kvs []map[string]string) []DetectorPlanVerdict {
		asked = sections
		out := make([]DetectorPlanVerdict, len(sections))
		for i, sec := range sections {
			switch sec {
			case "exim_relays":
				out[i] = DetectorPlanVerdict{Planned: true, Disable: true, Why: "exim not present"}
			case "postfix_relays", "dovecot_auth":
				out[i] = DetectorPlanVerdict{Planned: true}
			}
		}
		return out
	}
	got := sectionsForAbsentServices(context.Background(),
		[]string{"exim_relays", "postfix_relays", "dovecot_auth", "mysql", "ftpd", "proxmox_auth", "waf_security"})
	want := map[string]string{"exim_relays": "exim not present", "ftpd": "vsftpd", "proxmox_auth": "pvedaemon"}
	if len(got) != len(want) {
		t.Fatalf("got %+v, want exactly %v", got, want)
	}
	for _, a := range got {
		if w, ok := want[a.Section]; !ok || !strings.Contains(a.Why, w) {
			t.Errorf("%s: why %q, want it to mention %q", a.Section, a.Why, w)
		}
	}
	if calls != 1 {
		t.Errorf("systemctl asked %d times, want one call for every section", calls)
	}
	if len(asked) != 7 {
		t.Errorf("planner asked %v, want every missing section", asked)
	}

	// An unread LoadState, or a unit systemctl reported under another name,
	// is not "absent".
	detectorWouldDisable = nil
	driftSvcStatus = func(_ context.Context, units []string) ([]svcstat.Service, error) {
		return []svcstat.Service{{Unit: "postfix.service"}, {Unit: "mariadb.service", Load: "loaded"}}, nil
	}
	if got := sectionsForAbsentServices(context.Background(), []string{"postfix_queues", "mysql"}); len(got) != 0 {
		t.Fatalf("unknown load state marked absent: %+v", got)
	}
}

// A node still on the OPENRESTY_* names (or already on EDGE_*) has the edge
// knobs: either spelling is neither missing nor extra, and other keys still
// are.
func TestDiffDetectorsConfig_EdgeKeySpellings(t *testing.T) {
	stock := detconf.Sections{ByName: map[string]detconf.KV{
		"webdetector": {"EDGE_SOCK": "/s", "OPENRESTY_SOCK": "/s", "EDGE_OK_IP_TTL": "0", "WANTED": "1"},
	}}
	live := detconf.Sections{ByName: map[string]detconf.KV{
		"webdetector": {"OPENRESTY_SOCK": "/s", "OPENRESTY_OK_IP_TTL": "0", "MINE": "1"},
	}}
	rep := diffDetectorsConfig(stock, live)
	want := []configdrift.KeyRef{{Section: "webdetector", Key: "WANTED"}}
	if !reflect.DeepEqual(rep.MissingKeys, want) {
		t.Fatalf("MissingKeys=%v, want %v", rep.MissingKeys, want)
	}
	wantExtra := []configdrift.KeyRef{{Section: "webdetector", Key: "MINE"}}
	if !reflect.DeepEqual(rep.ExtraKeys, wantExtra) {
		t.Fatalf("ExtraKeys=%v, want %v", rep.ExtraKeys, wantExtra)
	}
}

// An old-name line whose new name is the stock key is still compared: a
// non-default OPENRESTY_OK_IP_TTL must show as a value diff.
func TestDiffDetectorsConfig_OldNameValueStillCompared(t *testing.T) {
	stock := detconf.Sections{ByName: map[string]detconf.KV{"webdetector": {"EDGE_OK_IP_TTL": "0"}}}
	live := detconf.Sections{ByName: map[string]detconf.KV{"webdetector": {"OPENRESTY_OK_IP_TTL": "45m"}}}
	rep := diffDetectorsConfig(stock, live)
	if rep.ValueDiffs != 1 || len(rep.ValueSamples) != 1 || rep.ValueSamples[0].Live != "45m" {
		t.Fatalf("ValueDiffs=%d samples=%v, want the 45m against stock 0", rep.ValueDiffs, rep.ValueSamples)
	}
	if len(rep.ExtraKeys) != 0 || len(rep.MissingKeys) != 0 {
		t.Fatalf("extra=%v missing=%v, want none", rep.ExtraKeys, rep.MissingKeys)
	}
}
