package detectorscfg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadAdminConfig_ParsesCommentExamples(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "detectors.conf")
	content := `
[global]
ENRICH=1

;@example id=mailcow_postfix title="Mailcow postfix baseline" section=postfix_security
;ENABLED = 0
;BLOCK = permanent
;WINDOW = "30m"

;@example id=mailcow_postfix_leniency title="Mailcow postfix leniency baseline" section=postfix_security.leniency
;MATCH_COUNTRY = "GR,CY"
;BLOCK = "10m"

[postfix_security]
ENABLED = 1
`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write detectors.conf: %v", err)
	}

	cfg, path, err := LoadAdminConfig(dir)
	if err != nil {
		t.Fatalf("LoadAdminConfig returned error: %v", err)
	}
	if path != cfgPath {
		t.Fatalf("expected path %q, got %q", cfgPath, path)
	}
	if len(cfg.Examples) != 2 {
		t.Fatalf("expected 2 examples, got %d", len(cfg.Examples))
	}

	first := cfg.Examples[0]
	if first.ID != "mailcow_postfix" {
		t.Fatalf("expected first example id mailcow_postfix, got %q", first.ID)
	}
	if first.Kind != "core" {
		t.Fatalf("expected core kind, got %q", first.Kind)
	}
	if first.Keys["ENABLED"] != "0" {
		t.Fatalf("expected ENABLED key to be parsed, got %q", first.Keys["ENABLED"])
	}

	second := cfg.Examples[1]
	if second.Kind != "leniency" {
		t.Fatalf("expected leniency kind, got %q", second.Kind)
	}
	if second.Keys["MATCH_COUNTRY"] != "GR,CY" {
		t.Fatalf("expected MATCH_COUNTRY key to be parsed, got %q", second.Keys["MATCH_COUNTRY"])
	}
}

func TestRenderAdminConfig_RoundTripPreservesCommentsAndOrder(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "detectors.conf")
	content := strings.TrimLeft(`
# preamble

[global]
ENRICH = 1 ; keep inline

[postfix_security]
; section comment
ENABLED = 1 ; important

BLOCK = permanent
# keep this too
WINDOW = 30m
`, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write detectors.conf: %v", err)
	}

	cfg, _, err := LoadAdminConfig(dir)
	if err != nil {
		t.Fatalf("LoadAdminConfig returned error: %v", err)
	}

	rendered, err := RenderAdminConfig(dir, cfg)
	if err != nil {
		t.Fatalf("RenderAdminConfig returned error: %v", err)
	}

	if rendered != content {
		t.Fatalf("expected unchanged render to preserve comments and ordering.\nexpected:\n%s\ngot:\n%s", content, rendered)
	}
}

func TestRenderAdminConfig_AppendsNewKeysAfterExistingOrder(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "detectors.conf")
	content := strings.TrimLeft(`
[postfix_security]
WINDOW = 30m
ENABLED = 1 ; keep inline
`, "\n")
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write detectors.conf: %v", err)
	}

	cfg, _, err := LoadAdminConfig(dir)
	if err != nil {
		t.Fatalf("LoadAdminConfig returned error: %v", err)
	}
	cfg.Core[0].Keys["BLOCK"] = "permanent"

	rendered, err := RenderAdminConfig(dir, cfg)
	if err != nil {
		t.Fatalf("RenderAdminConfig returned error: %v", err)
	}

	want := strings.TrimLeft(`
[postfix_security]
WINDOW = 30m
ENABLED = 1 ; keep inline
BLOCK = permanent

[global]
`, "\n")
	if rendered != want {
		t.Fatalf("expected key append behavior.\nexpected:\n%s\ngot:\n%s", want, rendered)
	}
}

// A multi-line key's continuation lines belong to its value. Saving once
// wrote them twice (the new value at the key, then the old lines again),
// through the comments the reference mysql_governor CONN_RULES has between
// them, and a line removed in the page stayed in the file.
func TestRenderAdminConfig_MultiLineKey(t *testing.T) {
	t.Parallel()

	content := strings.TrimLeft(`
[mysql_governor]
ENABLED = 1
CONN_RULES =
  # the first rule
  a_* : max=10 : notify

  ; the second
  b_* : max=20 : notify
MODE = monitor
`, "\n")
	load := func(t *testing.T) (string, AdminConfig) {
		t.Helper()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "detectors.conf"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, _, err := LoadAdminConfig(dir)
		if err != nil {
			t.Fatal(err)
		}
		return dir, cfg
	}
	sectionOf := func(rendered string) string {
		return rendered[:strings.Index(rendered, "\n[global]")]
	}

	t.Run("unchanged", func(t *testing.T) {
		dir, cfg := load(t)
		if got := cfg.Core[0].Keys["CONN_RULES"]; strings.Join(valueLines(got), "|") != "a_* : max=10 : notify|b_* : max=20 : notify" {
			t.Fatalf("CONN_RULES read as %q", got)
		}
		rendered, err := RenderAdminConfig(dir, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := sectionOf(rendered); got != content {
			t.Fatalf("an unchanged save must keep the lines as they are.\nwant:\n%s\ngot:\n%s", content, got)
		}
	})

	t.Run("line removed", func(t *testing.T) {
		dir, cfg := load(t)
		cfg.Core[0].Keys["CONN_RULES"] = "a_* : max=10 : notify"
		rendered, err := RenderAdminConfig(dir, cfg)
		if err != nil {
			t.Fatal(err)
		}
		want := strings.TrimLeft(`
[mysql_governor]
ENABLED = 1
CONN_RULES = a_* : max=10 : notify
  # the first rule

  ; the second
MODE = monitor
`, "\n")
		if got := sectionOf(rendered); got != want {
			t.Fatalf("want:\n%s\ngot:\n%s", want, got)
		}
	})

	t.Run("line changed", func(t *testing.T) {
		dir, cfg := load(t)
		cfg.Core[0].Keys["CONN_RULES"] = "a_* : max=10 : notify\nb_* : max=25 : notify"
		rendered, err := RenderAdminConfig(dir, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(rendered, "a_* : max=10 : notify"); n != 1 {
			t.Fatalf("a_* written %d times:\n%s", n, rendered)
		}
		if strings.Contains(rendered, "max=20") || !strings.Contains(rendered, "  b_* : max=25 : notify\n") {
			t.Fatalf("the old line stayed or the new one is missing:\n%s", rendered)
		}
		if !strings.Contains(rendered, "# the first rule") || !strings.Contains(rendered, "; the second") {
			t.Fatalf("a comment was lost:\n%s", rendered)
		}
	})

	t.Run("key removed", func(t *testing.T) {
		dir, cfg := load(t)
		delete(cfg.Core[0].Keys, "CONN_RULES")
		rendered, err := RenderAdminConfig(dir, cfg)
		if err != nil {
			t.Fatal(err)
		}
		// Left behind, the rules would read as more lines of ENABLED.
		if strings.Contains(rendered, "max=") {
			t.Fatalf("the removed key's lines stayed:\n%s", rendered)
		}
	})
}

// The reference config, saved untouched and then read again, holds the same
// values: nothing doubled, nothing lost. Saved twice, the file is the same.
func TestRenderAdminConfig_ReferenceConfigIsStable(t *testing.T) {
	t.Parallel()

	ref, err := os.ReadFile(filepath.Join("..", "..", "configs", "detectors.conf"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "detectors.conf")
	if err := os.WriteFile(path, ref, 0o600); err != nil {
		t.Fatal(err)
	}
	before, _, err := LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	first, err := RenderAdminConfig(dir, before)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(first), 0o600); err != nil {
		t.Fatal(err)
	}
	after, _, err := LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	multi := 0
	check := func(kind string, a, b []AdminSection) {
		if len(a) != len(b) {
			t.Fatalf("%s: %d sections before, %d after", kind, len(a), len(b))
		}
		for i := range a {
			for k, v := range a[i].Keys {
				if len(valueLines(v)) > 1 {
					multi++
				}
				if !sameValueLines(valueLines(v), valueLines(b[i].Keys[k])) {
					t.Errorf("[%s] %s changed on an untouched save:\nbefore: %q\nafter:  %q", a[i].Name, k, v, b[i].Keys[k])
				}
			}
			if len(a[i].Keys) != len(b[i].Keys) {
				t.Errorf("[%s]: %d keys before, %d after", a[i].Name, len(a[i].Keys), len(b[i].Keys))
			}
		}
	}
	check("core", before.Core, after.Core)
	check("leniency", before.Leniency, after.Leniency)
	check("advanced", before.Advanced, after.Advanced)
	if multi == 0 {
		t.Fatal("the reference config has no multi-line key: this test checks nothing")
	}
	second, err := RenderAdminConfig(dir, after)
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Fatal("a second untouched save changed the file again")
	}
}

// An untouched save writes the reference config back byte for byte: the
// example blocks, every comment, the spacing. (Values alone, as the test
// above compares, did not see 56 comment lines go.)
func TestRenderAdminConfig_ReferenceConfigIsByteIdentical(t *testing.T) {
	t.Parallel()

	ref, err := os.ReadFile(filepath.Join("..", "..", "configs", "detectors.conf"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "detectors.conf"), ref, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Examples) == 0 {
		t.Fatal("the reference config has no example block: this test would not see one lost")
	}
	got, err := RenderAdminConfig(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(string(ref)) + "\n"
	if got == want {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := 0; i < len(g) && i < len(w); i++ {
		if g[i] != w[i] {
			t.Fatalf("line %d differs after an untouched save (%d lines before, %d after)\nfile:  %q\nsaved: %q", i+1, len(w), len(g), w[i], g[i])
		}
	}
	t.Fatalf("%d lines before, %d after an untouched save", len(w), len(g))
}

// A line of a multi-line value that starts with "[" is not a section header.
func TestLoadAdminConfig_BracketLineInAValueIsNotASection(t *testing.T) {
	t.Parallel()

	content := "[custom]\nENABLED = 1\nFAIL_REGEX =\n  [Ff]ailed from (?P<ip>\\S+)\n  refused (?P<ip>\\S+)\nWINDOW = 10m\n\n[global]\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "detectors.conf"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Core) != 1 || cfg.Core[0].Name != "custom" {
		t.Fatalf("sections read: %+v", cfg.Core)
	}
	if got := strings.Join(valueLines(cfg.Core[0].Keys["FAIL_REGEX"]), "|"); got != `[Ff]ailed from (?P<ip>\S+)|refused (?P<ip>\S+)` {
		t.Fatalf("FAIL_REGEX read as %q", got)
	}
	rendered, err := RenderAdminConfig(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rendered != content {
		t.Fatalf("want:\n%s\ngot:\n%s", content, rendered)
	}
}

// A new key goes after the section's last key, above the comments that close
// the section (in the reference file, the next section's heading), and no
// blank line is added between sections the file already has.
func TestRenderAdminConfig_NewKeyGoesAfterTheLastKey(t *testing.T) {
	t.Parallel()

	content := "[ssh_auth]\nENABLED = 1\nRULES =\n  a : 1\n  b : 2\n; ===== exim =====\n[exim_security]\nENABLED = 0\n\n[global]\n"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "detectors.conf"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := LoadAdminConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range cfg.Core {
		if cfg.Core[i].Name == "ssh_auth" {
			cfg.Core[i].Keys["BLOCK"] = "15m"
			cfg.Core[i].Keys["AUTHFAIL_IP"] = "10"
		}
	}
	cfg.Core = append(cfg.Core, AdminSection{Name: "zeta", Keys: map[string]string{"ENABLED": "0"}}, AdminSection{Name: "alpha", Keys: map[string]string{"ENABLED": "0", "EMPTY": ""}})
	got, err := RenderAdminConfig(dir, cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := "[ssh_auth]\nENABLED = 1\nRULES =\n  a : 1\n  b : 2\nAUTHFAIL_IP = 10\nBLOCK = 15m\n; ===== exim =====\n[exim_security]\nENABLED = 0\n\n[global]\n\n[alpha]\nEMPTY =\nENABLED = 0\n\n[zeta]\nENABLED = 0\n"
	if got != want {
		t.Fatalf("want:\n%s\ngot:\n%s", want, got)
	}
}
