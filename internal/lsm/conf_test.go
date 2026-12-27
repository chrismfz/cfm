package lsm

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestParseConf_Empty(t *testing.T) {
	c, err := ParseConf(strings.NewReader(""))
	if err != nil {
		t.Fatalf("ParseConf(empty): %v", err)
	}
	if c.Enabled {
		t.Fatal("empty conf should have enabled=false")
	}
	// Every known policy should be present with its DefaultMode.
	for _, p := range AllPolicies() {
		if got := c.Modes[p.ID]; got != p.DefaultMode {
			t.Errorf("policy %s: got mode %v, want default %v", p.ID, got, p.DefaultMode)
		}
	}
}

func TestParseConf_Full(t *testing.T) {
	body := `
# top-level
enabled = true

[policy "CFML-EXEC-001"]
mode = enforce

[policy "CFML-EXEC-003"]
mode = monitor

[policy "CFML-FS-005"]
mode = monitor
origin_tracking = monitor
persistence_path = /opt/panel/hooks
`
	c, err := ParseConf(strings.NewReader(body))
	if err != nil {
		t.Fatalf("ParseConf: %v", err)
	}
	if !c.Enabled {
		t.Fatal("enabled=true was not parsed")
	}
	if got := c.Modes[PolicyMemfdExec]; got != ModeEnforce {
		t.Errorf("memfd mode: got %v, want enforce", got)
	}
	if got := c.Modes[PolicyReverseShell]; got != ModeMonitor {
		t.Errorf("revshell mode: got %v, want monitor", got)
	}
	if !c.FS005WebOriginMonitor {
		t.Fatal("origin_tracking=monitor was not parsed")
	}
	// Regression: an lsm.conf with no origin_tracking line should
	// inherit the shipped default (true) — same as DefaultConf and
	// the shipped template, NOT false as the ParseConf seed used to
	// have it. Caught by the audit on commit 47dc8dd.
	noOriginLine := "enabled = true\n[policy \"CFML-FS-005\"]\nmode = monitor\n"
	c2, err := ParseConf(strings.NewReader(noOriginLine))
	if err != nil {
		t.Fatalf("ParseConf without origin_tracking: %v", err)
	}
	if !c2.FS005WebOriginMonitor {
		t.Error("FS005WebOriginMonitor should default to true when origin_tracking line is absent")
	}
	gotPersistence := c.PersistencePathsFor(PolicySensitiveWrite)
	if len(gotPersistence) != 1 || gotPersistence[0] != "/opt/panel/hooks" {
		t.Fatalf("persistence_path parse: got %v", gotPersistence)
	}
}

func TestParseConf_BoolAliases(t *testing.T) {
	cases := map[string]bool{
		"enabled = true":  true,
		"enabled = false": false,
		"enabled = 1":     true,
		"enabled = 0":     false,
		"enabled = on":    true,
		"enabled = off":   false,
		"enabled = YES":   true,
		"enabled = No":    false,
	}
	for body, want := range cases {
		c, err := ParseConf(strings.NewReader(body))
		if err != nil {
			t.Errorf("ParseConf(%q): %v", body, err)
			continue
		}
		if c.Enabled != want {
			t.Errorf("ParseConf(%q): got Enabled=%t, want %t", body, c.Enabled, want)
		}
	}
}

func TestParseConf_ModeAliases(t *testing.T) {
	cases := map[string]Mode{
		"disabled": ModeDisabled,
		"off":      ModeDisabled,
		"monitor":  ModeMonitor,
		"observe":  ModeMonitor,
		"enforce":  ModeEnforce,
		"block":    ModeEnforce,
	}
	for in, want := range cases {
		body := "[policy \"CFML-EXEC-001\"]\nmode = " + in + "\n"
		c, err := ParseConf(strings.NewReader(body))
		if err != nil {
			t.Errorf("ParseConf(mode=%q): %v", in, err)
			continue
		}
		if got := c.Modes[PolicyMemfdExec]; got != want {
			t.Errorf("ParseConf(mode=%q): got %v, want %v", in, got, want)
		}
	}
}

func TestParseConf_Errors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "unknown top-level key",
			body: "tier = 1\n",
			want: "unknown top-level key",
		},
		{
			name: "unknown policy id",
			body: `[policy "CFML-BOGUS-999"]` + "\nmode = monitor\n",
			want: "unknown policy ID",
		},
		{
			name: "duplicate top-level key",
			body: "enabled = true\nenabled = false\n",
			want: "duplicate top-level key",
		},
		{
			name: "duplicate policy section",
			body: "[policy \"CFML-EXEC-001\"]\nmode = monitor\n\n[policy \"CFML-EXEC-001\"]\nmode = enforce\n",
			want: "duplicate policy section",
		},
		{
			name: "invalid mode",
			body: "[policy \"CFML-EXEC-001\"]\nmode = warpspeed\n",
			want: "invalid mode",
		},
		{
			name: "unknown policy key",
			body: "[policy \"CFML-EXEC-001\"]\nhook = bprm_check_security\n",
			want: "unknown policy key",
		},
		{
			name: "origin tracking on wrong policy",
			body: "[policy \"CFML-EXEC-001\"]\norigin_tracking = monitor\n",
			want: "origin_tracking is only valid",
		},
		{
			name: "invalid origin tracking",
			body: "[policy \"CFML-FS-005\"]\norigin_tracking = enforce\n",
			want: "invalid origin_tracking",
		},
		{
			name: "malformed line",
			body: "enabled\n",
			want: "malformed",
		},
		{
			name: "invalid bool",
			body: "enabled = maybe\n",
			want: "enabled must be",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConf(strings.NewReader(tc.body))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestParseConf_CommentsAndBlankLines(t *testing.T) {
	body := `
# this is a comment
# another comment

enabled = true   # trailing comment

# policy section follows
[policy "CFML-EXEC-001"]
mode = monitor   # inline comment after value
`
	c, err := ParseConf(strings.NewReader(body))
	if err != nil {
		t.Fatalf("ParseConf: %v", err)
	}
	if !c.Enabled {
		t.Fatal("trailing comments should not break enabled parsing")
	}
	if got := c.Modes[PolicyMemfdExec]; got != ModeMonitor {
		t.Errorf("inline-comment line: got mode %v, want monitor", got)
	}
}

func TestFormatConf_RoundTrip(t *testing.T) {
	original := DefaultConf()
	original.Enabled = true
	original.Modes[PolicyMemfdExec] = ModeEnforce
	original.Modes[PolicyReverseShell] = ModeMonitor
	original.FS005WebOriginMonitor = true
	original.PersistencePaths[PolicySensitiveWrite] = []string{
		"/etc/systemd/system",
		"/usr/local/directadmin/scripts/custom",
	}
	original.AllowExe[PolicyCredEscal] = []string{
		"/usr/local/directadmin/directadmin",
		"/usr/local/cpanel/cpanel",
	}

	rendered := FormatConf(original)
	roundtrip, err := ParseConf(strings.NewReader(rendered))
	if err != nil {
		t.Fatalf("ParseConf(FormatConf): %v\n--- rendered ---\n%s", err, rendered)
	}
	if roundtrip.Enabled != original.Enabled {
		t.Errorf("enabled: got %t, want %t", roundtrip.Enabled, original.Enabled)
	}
	for _, p := range AllPolicies() {
		if a, b := original.Modes[p.ID], roundtrip.Modes[p.ID]; a != b {
			t.Errorf("policy %s: original %v, roundtrip %v", p.ID, a, b)
		}
	}
	if roundtrip.FS005WebOriginMonitor != original.FS005WebOriginMonitor {
		t.Errorf("origin tracking: got %t, want %t", roundtrip.FS005WebOriginMonitor, original.FS005WebOriginMonitor)
	}
	gotPersistence := roundtrip.PersistencePathsFor(PolicySensitiveWrite)
	wantPersistence := original.PersistencePaths[PolicySensitiveWrite]
	if len(gotPersistence) != len(wantPersistence) {
		t.Fatalf("persistence_path round-trip count: got %d, want %d (rendered: %s)", len(gotPersistence), len(wantPersistence), rendered)
	}
	for i := range wantPersistence {
		if gotPersistence[i] != wantPersistence[i] {
			t.Errorf("persistence_path[%d]: got %q, want %q", i, gotPersistence[i], wantPersistence[i])
		}
	}

	// The effective allowlist (global [allow] entries plus per-policy
	// allow_exe) must survive the round trip exactly. Compare via the
	// accessor so the test is agnostic to which section each entry
	// originated from.
	gotAllow := roundtrip.AllowExeFor(PolicyCredEscal)
	wantAllow := original.AllowExeFor(PolicyCredEscal)
	if len(gotAllow) != len(wantAllow) {
		t.Fatalf("allow_exe round-trip count: got %d, want %d (rendered: %s)", len(gotAllow), len(wantAllow), rendered)
	}
	for i := range wantAllow {
		if gotAllow[i] != wantAllow[i] {
			t.Errorf("allow_exe[%d]: got %q, want %q", i, gotAllow[i], wantAllow[i])
		}
	}
	// Also pin down the source-section roundtrip — the per-policy
	// AllowExe map should hold exactly what was written under
	// [policy "..."], not the global section's entries.
	gotPerPolicy := roundtrip.AllowExe[PolicyCredEscal]
	wantPerPolicy := original.AllowExe[PolicyCredEscal]
	if len(gotPerPolicy) != len(wantPerPolicy) {
		t.Fatalf("per-policy allow_exe round-trip count: got %d (%v), want %d (%v)", len(gotPerPolicy), gotPerPolicy, len(wantPerPolicy), wantPerPolicy)
	}
	for i := range wantPerPolicy {
		if gotPerPolicy[i] != wantPerPolicy[i] {
			t.Errorf("per-policy allow_exe[%d]: got %q, want %q", i, gotPerPolicy[i], wantPerPolicy[i])
		}
	}
	// Global [allow] entries should match DefaultGlobalAllowExe in
	// order — operators read the file top-to-bottom and we don't want
	// reordering churn between writes.
	gotGlobal := roundtrip.GlobalAllowExe
	wantGlobal := original.GlobalAllowExe
	if len(gotGlobal) != len(wantGlobal) {
		t.Fatalf("global allow_exe round-trip count: got %d, want %d", len(gotGlobal), len(wantGlobal))
	}
	for i := range wantGlobal {
		if gotGlobal[i] != wantGlobal[i] {
			t.Errorf("global allow_exe[%d]: got %q, want %q", i, gotGlobal[i], wantGlobal[i])
		}
	}
}

func TestParseConf_PersistencePath(t *testing.T) {
	body := `
[policy "CFML-FS-005"]
mode = monitor
persistence_path = /etc/systemd/system
persistence_path = /usr/local/cpanel/hooks
`
	c, err := ParseConf(strings.NewReader(body))
	if err != nil {
		t.Fatalf("ParseConf: %v", err)
	}
	got := c.PersistencePathsFor(PolicySensitiveWrite)
	want := []string{
		"/etc/systemd/system",
		"/usr/local/cpanel/hooks",
	}
	if len(got) != len(want) {
		t.Fatalf("persistence_path count: got %d (%v), want %d (%v)", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("persistence_path[%d]: got %q, want %q", i, got[i], want[i])
		}
	}
}

func TestParseConf_AllowExe(t *testing.T) {
	body := `
[policy "CFML-CRED-002"]
mode = monitor
allow_exe = /usr/local/directadmin/directadmin
allow_exe = /usr/local/cpanel/cpanel
`
	c, err := ParseConf(strings.NewReader(body))
	if err != nil {
		t.Fatalf("ParseConf: %v", err)
	}
	got := c.AllowExeFor(PolicyCredEscal)
	// After the merge-at-lookup change, AllowExeFor returns
	// compile-in DefaultGlobalAllowExe entries plus the operator's
	// per-policy additions. Assert presence of the operator entries
	// (the original test's contract), presence of at least one
	// default (the new merge contract), and the operator-relative
	// ordering.
	wantOperator := []string{
		"/usr/local/directadmin/directadmin",
		"/usr/local/cpanel/cpanel",
	}
	for _, w := range wantOperator {
		if indexOf(got, w) < 0 {
			t.Errorf("allow_exe missing operator entry %q (got %v)", w, got)
		}
	}
	if len(DefaultGlobalAllowExe) > 0 && indexOf(got, DefaultGlobalAllowExe[0]) < 0 {
		t.Errorf("allow_exe missing default entry %q (merge-at-lookup regression)", DefaultGlobalAllowExe[0])
	}
	if indexOf(got, wantOperator[0]) >= 0 && indexOf(got, wantOperator[1]) >= 0 {
		if indexOf(got, wantOperator[0]) > indexOf(got, wantOperator[1]) {
			t.Errorf("operator allow_exe order: %q appeared after %q", wantOperator[0], wantOperator[1])
		}
	}
}

func TestParseConf_Path_Errors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "allow_exe on wrong policy",
			body: "[policy \"CFML-FS-005\"]\nallow_exe = /bin/sh\n",
			want: "allow_exe is only valid",
		},
		{
			name: "persistence_path on wrong policy",
			body: "[policy \"CFML-CRED-002\"]\npersistence_path = /etc/systemd/system\n",
			want: "persistence_path is only valid",
		},
		{
			name: "relative allow_exe path",
			body: "[policy \"CFML-CRED-002\"]\nallow_exe = directadmin\n",
			want: "must be an absolute path",
		},
		{
			name: "relative persistence_path",
			body: "[policy \"CFML-FS-005\"]\npersistence_path = etc/cron.d\n",
			want: "must be an absolute path",
		},
		{
			name: "empty path",
			body: "[policy \"CFML-CRED-002\"]\nallow_exe =\n",
			want: "non-empty path",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConf(strings.NewReader(tc.body))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestWriteDefaultConf(t *testing.T) {
	tmp := t.TempDir()
	prev := ConfPath
	ConfPath = filepath.Join(tmp, "lsm.conf")
	t.Cleanup(func() { ConfPath = prev })

	created, err := WriteDefaultConf()
	if err != nil {
		t.Fatalf("WriteDefaultConf: %v", err)
	}
	if !created {
		t.Fatal("first call should have created the file")
	}

	// Idempotent: second call must not overwrite.
	created2, err := WriteDefaultConf()
	if err != nil {
		t.Fatalf("WriteDefaultConf (2nd): %v", err)
	}
	if created2 {
		t.Fatal("second call should have reported created=false")
	}

	// Loaded conf must be parseable and contain every known policy.
	c, err := LoadConf(false)
	if err != nil {
		t.Fatalf("LoadConf: %v", err)
	}
	if c.Enabled {
		t.Fatal("default conf must have enabled=false")
	}
	for _, p := range AllPolicies() {
		if _, ok := c.Modes[p.ID]; !ok {
			t.Errorf("default conf missing policy %s", p.ID)
		}
	}
}

func TestModeFor_DefaultsWhenSilent(t *testing.T) {
	c := &Conf{
		Enabled: true,
		Modes:   map[PolicyID]Mode{}, // empty — every policy should fall back to DefaultMode
	}
	for _, p := range AllPolicies() {
		if got := c.ModeFor(p.ID); got != p.DefaultMode {
			t.Errorf("policy %s: got %v, want default %v", p.ID, got, p.DefaultMode)
		}
	}
	// Unknown ID returns disabled.
	if got := c.ModeFor("CFML-BOGUS-999"); got != ModeDisabled {
		t.Errorf("unknown ID: got %v, want disabled", got)
	}
	// Nil receiver returns disabled.
	var nilC *Conf
	if got := nilC.ModeFor(PolicyMemfdExec); got != ModeDisabled {
		t.Errorf("nil receiver: got %v, want disabled", got)
	}
}

func TestParseConf_KmsgSection(t *testing.T) {
	body := `
enabled = true

[kmsg]
state_transitions   = true
detect_events       = false
detect_rate_per_min = 25
`
	c, err := ParseConf(strings.NewReader(body))
	if err != nil {
		t.Fatalf("ParseConf: %v", err)
	}
	if !c.Kmsg.StateTransitions {
		t.Error("state_transitions=true was not parsed")
	}
	if c.Kmsg.DetectEvents {
		t.Error("detect_events=false was not parsed")
	}
	if c.Kmsg.DetectRatePerMin != 25 {
		t.Errorf("detect_rate_per_min: got %d, want 25", c.Kmsg.DetectRatePerMin)
	}
}

func TestParseConf_KmsgSection_Defaults(t *testing.T) {
	// No [kmsg] section at all → DefaultKmsgConf() applies.
	body := `enabled = true`
	c, err := ParseConf(strings.NewReader(body))
	if err != nil {
		t.Fatalf("ParseConf: %v", err)
	}
	def := DefaultKmsgConf()
	if c.Kmsg != def {
		t.Errorf("kmsg defaults not applied: got %+v, want %+v", c.Kmsg, def)
	}
}

func TestParseConf_KmsgSection_Errors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "unknown kmsg key",
			body: "[kmsg]\nturbo = true\n",
			want: "unknown kmsg key",
		},
		{
			name: "non-bool state_transitions",
			body: "[kmsg]\nstate_transitions = sometimes\n",
			want: "state_transitions must be",
		},
		{
			name: "negative rate",
			body: "[kmsg]\ndetect_rate_per_min = -1\n",
			want: "detect_rate_per_min must be",
		},
		{
			name: "non-numeric rate",
			body: "[kmsg]\ndetect_rate_per_min = many\n",
			want: "detect_rate_per_min must be",
		},
		{
			name: "duplicate [kmsg] section",
			body: "[kmsg]\nstate_transitions = true\n\n[kmsg]\ndetect_events = false\n",
			want: "duplicate [kmsg] section",
		},
		{
			name: "duplicate key inside kmsg",
			body: "[kmsg]\nstate_transitions = true\nstate_transitions = false\n",
			want: "duplicate kmsg key",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseConf(strings.NewReader(tc.body))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.want)
			}
		})
	}
}

func TestFormatConf_KmsgRoundTrip(t *testing.T) {
	original := DefaultConf()
	original.Enabled = true
	original.Kmsg.StateTransitions = true
	original.Kmsg.DetectEvents = false
	original.Kmsg.DetectRatePerMin = 7

	rendered := FormatConf(original)
	roundtrip, err := ParseConf(strings.NewReader(rendered))
	if err != nil {
		t.Fatalf("ParseConf(FormatConf): %v\n--- rendered ---\n%s", err, rendered)
	}
	if roundtrip.Kmsg != original.Kmsg {
		t.Errorf("kmsg round-trip drift: got %+v, want %+v", roundtrip.Kmsg, original.Kmsg)
	}
}

// indexOf returns the first position of s in xs, or -1 if absent.
// Test helper for the merge-at-lookup contract assertions on
// AllowExeFor / AllowCommFor / AllowPathFor — those return
// defaults+operator entries deduped, so per-position assertions
// are no longer stable but presence + relative ordering still are.
func indexOf(xs []string, s string) int {
	for i, x := range xs {
		if x == s {
			return i
		}
	}
	return -1
}

// Every node's lsm.conf still has [policy "CFML-CRED-004"]. Refusing it
// would leave cfm-lsm off after the upgrade, so a retired section is
// skipped, whatever its keys, and the sections around it still count.
func TestParseConf_RetiredPolicySkipped(t *testing.T) {
	c, err := ParseConf(strings.NewReader(`
enabled = true
[policy "CFML-NET-002"]
mode = monitor
[policy "CFML-CRED-004"]
mode = monitor
allow_comm = systemd
[policy "CFML-OBS-004"]
mode = monitor
`))
	if err != nil {
		t.Fatalf("ParseConf: %v", err)
	}
	if !c.Enabled || c.ModeFor(PolicyRawSocket) != ModeMonitor || c.ModeFor(PolicyPtraceAccess) != ModeMonitor {
		t.Fatalf("sections around the retired one were lost: %+v", c.Modes)
	}
	if _, ok := c.Modes["CFML-CRED-004"]; ok {
		t.Error("the retired policy got a mode")
	}
	if strings.Contains(FormatConf(c), "CFML-CRED-004") {
		t.Error("FormatConf writes the retired policy back")
	}
	for id := range retiredPolicies {
		if _, ok := PolicyByID(id); ok {
			t.Errorf("%s is both retired and in AllPolicies()", id)
		}
	}
	if _, err := ParseConf(strings.NewReader("[policy \"CFML-CRED-999\"]\nmode = monitor\n")); err == nil {
		t.Error("an unknown policy ID must still be refused")
	}
}
