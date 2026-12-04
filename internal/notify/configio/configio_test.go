package configio

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSerializePreservesUnknown(t *testing.T) {
	in := `# pre
[notifier]
enabled = true
unknown_key = keep

[channel "ops"]
type = slack
enabled = true
webhook_url = https://x
x_extra = y

[custom "thing"]
a = b
`
	cfg, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	out := SerializeDeterministic(cfg)
	if !strings.Contains(out, "[custom \"thing\"]") || !strings.Contains(out, "a = b") {
		t.Fatalf("unknown section not preserved: %s", out)
	}
	if !strings.Contains(out, "unknown_key = keep") || !strings.Contains(out, "x_extra = y") {
		t.Fatalf("unknown keys not preserved: %s", out)
	}
}

func TestWriteFileCreatesBackup(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "notify.conf")
	if err := os.WriteFile(p, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteFile(p, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "notify.conf.bak-") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected backup file, entries=%v", entries)
	}
}

func TestParseRetentionFields(t *testing.T) {
	in := `[notifier]
enabled = true
max_entries = 1234
max_age = 30d
`
	cfg, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notifier.MaxEntries != 1234 {
		t.Fatalf("expected max_entries=1234 got %d", cfg.Notifier.MaxEntries)
	}
	if cfg.Notifier.MaxAge != "30d" {
		t.Fatalf("expected max_age=30d got %q", cfg.Notifier.MaxAge)
	}
	out := SerializeDeterministic(cfg)
	if !strings.Contains(out, "max_entries = 1234") || !strings.Contains(out, "max_age = 30d") {
		t.Fatalf("retention fields were not serialized: %s", out)
	}
}

// The edit reader keeps ${ENV:VAR} as written, so a save writes the reference
// back; resolved there, the save wrote the secret itself into the file.
func TestEditParseKeepsEnvReferences(t *testing.T) {
	t.Setenv("CFM_TEST_SMTP_PASS", "s3cret")
	p := filepath.Join(t.TempDir(), "notify.conf")
	in := "[channel \"smtp\"]\ntype = smtp\npass = ${ENV:CFM_TEST_SMTP_PASS}\n"
	if err := os.WriteFile(p, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	edit, err := ParseFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := edit.Channels[0].Pass; got != "${ENV:CFM_TEST_SMTP_PASS}" {
		t.Fatalf("edit reader resolved the reference: %q", got)
	}
	if out := SerializeDeterministic(edit); strings.Contains(out, "s3cret") || !strings.Contains(out, "pass = ${ENV:CFM_TEST_SMTP_PASS}") {
		t.Fatalf("a save would not write the reference back:\n%s", out)
	}
	run, err := ParseFileResolved(p)
	if err != nil {
		t.Fatal(err)
	}
	if got := run.Channels[0].Pass; got != "s3cret" {
		t.Fatalf("run reader did not resolve the reference: %q", got)
	}
}

// What is written reads back the same: a value with ` #` in it was written
// bare and came back cut at the comment.
func TestValuesReadBackAsWritten(t *testing.T) {
	for _, v := range []string{
		"plain", "[CFM] alert #1 on {{.Host}}", "a ; b", `"quoted"`, `say "hi" # there`, "it's", `'x'`, `C:\path\x`,
		"${ENV:X}", "#lead", `"a" and "b"`,
	} {
		cfg := Config{Notifier: Notifier{Enabled: true, SubjectTemplate: v}}
		back, err := Parse(strings.NewReader(SerializeDeterministic(cfg)))
		if err != nil {
			t.Fatal(err)
		}
		if back.Notifier.SubjectTemplate != v {
			t.Errorf("%q read back as %q", v, back.Notifier.SubjectTemplate)
		}
		if _, ok := EncodeValue(v); !ok {
			t.Errorf("%q reported as not writable", v)
		}
	}
	for _, v := range []string{"two\nlines", "cr\rhere"} {
		if _, ok := EncodeValue(v); ok {
			t.Errorf("%q reported as writable", v)
		}
	}
}

// A header is written as the file spells it (Go quoting doubled a backslash
// on every save), each section once, and a section's unknown keys stay with
// it whatever the case of its header.
func TestSectionsAreWrittenOnceAsSpelled(t *testing.T) {
	in := "[channel \"a\\b\"]\ntype = sendmail\nx_keep = 1\n\n[detector \"SSH_Auth\"]\nnotify = false\ny_keep = 2\n\n[detector \"ssh_auth\"]\ncooldown = 1m\nz_keep = 3\n\n[custom]\na = b\n\n"
	cfg, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	out := SerializeDeterministic(cfg)
	if !strings.Contains(out, "[channel \"a\\b\"]\n") || !strings.Contains(out, "x_keep = 1") {
		t.Errorf("channel header or its unknown key changed:\n%s", out)
	}
	if n := strings.Count(out, "[detector \"ssh_auth\"]"); n != 1 {
		t.Errorf("want the detector section once, got %d:\n%s", n, out)
	}
	// The second header continues the first: both sections' lines are kept,
	// and the later setting wins, as in any section.
	for _, want := range []string{"y_keep = 2", "z_keep = 3", "cooldown = 1m", "notify = false"} {
		if !strings.Contains(out, want) {
			t.Errorf("the merged detector section lacks %q:\n%s", want, out)
		}
	}
	again, err := Parse(strings.NewReader(out))
	if err != nil {
		t.Fatal(err)
	}
	if out2 := SerializeDeterministic(again); out2 != out {
		t.Errorf("a second save changed the file:\n%s\n---\n%s", out, out2)
	}
	if ValidSectionName(`a"b`) || ValidSectionName("a]b") || ValidSectionName("a\nb") || !ValidSectionName(`a\b c`) {
		t.Error("ValidSectionName")
	}
}

// A switch, a number or a channel type written as ${ENV:VAR} cannot be held
// by the editor (it reads as off / 0): the file says so, and a save is
// refused instead of writing `enabled = false` over the reference.
func TestEnvReferenceInATypedSettingIsReported(t *testing.T) {
	in := "[notifier]\nenabled = ${ENV:ON}\nrate_limit_per_min = 5\n\n[channel \"smtp\"]\ntype = smtp\nstarttls = ${ENV:TLS}\npass = ${ENV:P}\n\n[detector \"x\"]\nmin_severity = ${ENV:Sev}\n"
	cfg, err := Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`[channel "smtp"] starttls`, "[notifier] enabled"}
	if strings.Join(cfg.Doc.EnvTyped, "|") != strings.Join(want, "|") {
		t.Fatalf("EnvTyped = %q, want %q", cfg.Doc.EnvTyped, want)
	}
	if cfg.Doc.EnvTypedError() == nil {
		t.Fatal("no error for a file the editor cannot keep")
	}
	// A string setting keeps its reference, in its own case.
	if out := SerializeDeterministic(cfg); !strings.Contains(out, "min_severity = ${ENV:Sev}") || !strings.Contains(out, "pass = ${ENV:P}") {
		t.Errorf("a string reference changed:\n%s", out)
	}
	plain, _ := Parse(strings.NewReader("[notifier]\nenabled = true\n"))
	if plain.Doc.EnvTypedError() != nil {
		t.Error("a plain file reported as unsavable")
	}
	if _, ok := EncodeValue(strings.Repeat("a", MaxValueLen+1)); ok {
		t.Error("an over-long value reported as writable")
	}
}
