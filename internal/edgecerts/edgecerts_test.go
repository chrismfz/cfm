package edgecerts

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The canaries' hand-made drop-in (titan, 2026-12-17).
const canary = `# cfm-edge native cert store, shadow (cfm-edge ROADMAP 4, phase 2 canary, 2026-12-17).
# Off: rm this file && cfm-edge -t && systemctl reload cfm-edge
cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json;
`

func TestParse(t *testing.T) {
	p, err := Parse(canary)
	if err != nil || p.Line != 2 || p.Path() != "/var/lib/cfm/sslcollector/dump.json" || p.Serve != "" || p.ServeOn() {
		t.Fatalf("canary: %+v %v", p, err)
	}
	for text, serve := range map[string]string{
		"cfm_certs_shadow /d.json serve=on;":                    "on",
		"  cfm_certs_shadow /d.json interval=5s serve=off; # x": "off",
		"cfm_certs_shadow /d.json max=64m interval=5s;":         "",
	} {
		p, err := Parse(text)
		if err != nil || p.Serve != serve {
			t.Errorf("%q: %+v %v", text, p, err)
		}
	}
	for _, bad := range []string{
		"",
		"# only a comment\n",
		"cfm_certs_shadow /d.json", // no ;
		"cfm_certs_shadow;",        // no path
		"cfm_certs_shadow /d.json;\ncfm_certs_shadow /e.json;", // two
		"cfm_certs_shadow /d.json; cfm_body on;",               // two on a line
		"cfm_certs_shadow\n  /d.json;",                         // over lines
		"cfm_certs_shadow \"/d.json\";",                        // quotes
		"cfm_certs_shadow /d.json serve=yes;",
		"cfm_certs_shadow /d.json serve=on serve=off;",
		"include /etc/x.conf;",
		"cfm_certs_shadow $path;",
	} {
		if _, err := Parse(bad); !errors.Is(err, ErrShape) {
			t.Errorf("%q: want ErrShape, got %v", bad, err)
		}
	}
}

func TestSetServe(t *testing.T) {
	on, err := SetServe(canary, true)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(canary, "dump.json;", "dump.json serve=on;", 1)
	if on != want {
		t.Fatalf("on:\n%s\nwant:\n%s", on, want)
	}
	off, err := SetServe(on, false)
	if err != nil || off != canary {
		t.Fatalf("off did not give the canary back:\n%s %v", off, err)
	}
	// other parameters keep their order; serve= goes wherever it was; the
	// indentation and a trailing comment stay; serve=off is never written
	in := "# a\n\t cfm_certs_shadow /d.json serve=off max=64m interval=5s; # canary\n"
	got, err := SetServe(in, true)
	if err != nil || got != "# a\n\t cfm_certs_shadow /d.json max=64m interval=5s serve=on; # canary\n" {
		t.Fatalf("on: %q %v", got, err)
	}
	got, err = SetServe(in, false)
	if err != nil || got != "# a\n\t cfm_certs_shadow /d.json max=64m interval=5s; # canary\n" || strings.Contains(got, "serve=") {
		t.Fatalf("off: %q %v", got, err)
	}
	if _, err := SetServe("cfm_body on;", true); !errors.Is(err, ErrShape) {
		t.Fatalf("a shape it refuses: %v", err)
	}
}

// HasServe on real ELF files: one exporting the symbol, one importing it
// (undefined: not a binary that has it), one without it.
func TestHasServe(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler to build the test ELF files")
	}
	dir := t.TempDir()
	build := func(name, src string, args ...string) string {
		c := filepath.Join(dir, name+".c")
		if err := os.WriteFile(c, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, name)
		cmd := exec.Command(cc, append(append([]string{"-o", out}, args...), c)...)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("cc %s: %v\n%s", name, err, b)
		}
		return out
	}
	has := build("has.so", "int cfm_certs_serve_v1(void){return 1;}\nint cfm_certs_lookup_v1(void){return 0;}\n", "-shared", "-fPIC")
	old := build("old.so", "int cfm_certs_lookup_v1(void){return 0;}\n", "-shared", "-fPIC")
	uses := build("uses.so", "extern int cfm_certs_serve_v1(void);\nint f(void){return cfm_certs_serve_v1();}\n", "-shared", "-fPIC")
	for path, want := range map[string]bool{has: true, old: false, uses: false} {
		got, err := HasServe(path)
		if err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", filepath.Base(path), got, err, want)
		}
	}
	if _, err := HasServe(filepath.Join(dir, "has.so.c")); err == nil {
		t.Error("not an ELF file: want an error")
	}
	if _, err := HasServe(filepath.Join(dir, "absent")); err == nil {
		t.Error("absent: want an error")
	}
}

func TestStateMismatch(t *testing.T) {
	serve := Parsed{Serve: "on"}
	cases := []struct {
		name string
		s    State
		want string // a substring, "" for none
	}{
		{"no drop-in", State{}, ""},
		{"shadow", State{Exists: true, BinServe: false}, ""},
		{"both read it", State{Exists: true, ServeParam: true, Parsed: serve, BinServe: true, MasterPID: 7, MasterServe: true}, ""},
		{"installed lacks", State{Exists: true, ServeParam: true, Parsed: serve, MasterPID: 7, MasterServe: true}, "installed"},
		{"master lacks", State{Exists: true, ServeParam: true, Parsed: serve, BinServe: true, MasterPID: 7}, "running master (pid 7)"},
		{"serve=off counts too", State{Exists: true, ServeParam: true, Parsed: Parsed{Serve: "off"}, BinServe: false}, "installed"},
		{"a shape Parse refuses, with serve=", State{Exists: true, ServeParam: true, FileErr: ErrShape}, "installed"},
		{"installed unknown", State{Exists: true, ServeParam: true, Parsed: serve, BinErr: errors.New("x"), MasterPID: 7, MasterServe: true}, ""},
		{"master unknown", State{Exists: true, ServeParam: true, Parsed: serve, BinServe: true, MasterPID: 7, MasterExErr: errors.New("x")}, ""},
		{"no master", State{Exists: true, ServeParam: true, Parsed: serve, BinServe: true}, ""},
	}
	for _, c := range cases {
		got := c.s.Mismatch()
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// scripts/cfm-edge-certs-guard.sh removes serve= with awk when the binary
// lacks the symbol; its result must be StripServe's, byte for byte (awk ends
// the last line with a newline), and it must leave the file alone when the
// binary has the symbol, when there is no serve= outside a comment, and when
// it cannot read the binary. A symlinked drop-in keeps its link.
func TestGuardScriptMatchesStripServe(t *testing.T) {
	script, err := filepath.Abs("../../scripts/cfm-edge-certs-guard.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	oldBin := filepath.Join(dir, "old-cfm-edge")
	newBin := filepath.Join(dir, "new-cfm-edge")
	if err := os.WriteFile(oldBin, []byte("\x7fELF cfm_certs_lookup_v1 ngx_cfm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newBin, []byte("\x7fELF cfm_certs_lookup_v1 cfm_certs_serve_v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	dropIn := filepath.Join(dir, "cfm-certs.conf")
	run := func(text, bin, mode string) (string, string) {
		t.Helper()
		if err := os.WriteFile(dropIn, []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(dropIn, 0, 5); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("sh", script, mode)
		cmd.Env = append(os.Environ(), "CFM_CERTS_DROPIN="+dropIn, "CFM_EDGE_BIN="+bin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("guard exited %v: %s", err, out)
		}
		b, err := os.ReadFile(dropIn)
		if err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(dropIn); fi.Mode().Perm() != 0o640 {
			t.Errorf("mode changed: %v", fi.Mode().Perm())
		}
		if os.Geteuid() == 0 {
			if st, ok := statOwner(dropIn); ok && st != "0:5" {
				t.Errorf("owner changed: %s", st)
			}
		}
		return string(b), string(out)
	}
	on, _ := SetServe(canary, true)
	for _, text := range []string{
		on,
		strings.Replace(canary, "dump.json;", "dump.json serve=off;", 1),
		"# a\n\t cfm_certs_shadow /d.json serve=on max=64m interval=5s; # canary\n",
		"cfm_certs_shadow /d.json max=64m serve=on interval=5s;", // no final newline
		"cfm_certs_shadow  /d.json   serve=on;# c serve=on\n",    // spacing kept, the comment too
		"cfm_certs_shadow /d.json\n    serve=on;\n",              // over two lines
		"cfm_certs_shadow /d.json\nserve=on;\n",                  // the parameter at a line's start
		"cfm_certs_shadow /d.json\tserve=on\r\n",                 // tab, CRLF
		"cfm_certs_shadow /x#y serve=on; # serve=on\n",           // '#' inside a token is not a comment
		"cfm_certs_shadow /d.json\nserve=on",                     // the last line strips to nothing, no newline
		"cfm_certs_shadow /d.json\tserve=on #c\n\t#serve=on\n",
	} {
		want := StripServe(text)
		if !strings.HasSuffix(text, "\n") {
			want += "\n" // awk ends every line it prints
		}
		if HasServeParam(want) {
			t.Fatalf("StripServe left a serve= in %q", want)
		}
		for _, mode := range []string{"prestart", "deploy"} {
			got, out := run(text, oldBin, mode)
			if got != want {
				t.Errorf("%s %q:\n got %q\nwant %q", mode, text, got, want)
			}
			if !strings.Contains(out, "removed serve=") {
				t.Errorf("%s: no WARNING line: %q", mode, out)
			}
		}
		if got, _ := run(text, oldBin, "status"); got != text {
			t.Errorf("status changed the file: %q", got)
		}
		if got, _ := run(text, newBin, "prestart"); got != text {
			t.Errorf("a binary with the symbol: changed %q to %q", text, got)
		}
		if got, _ := run(text, filepath.Join(dir, "absent"), "prestart"); got != text {
			t.Errorf("no binary: changed %q", text)
		}
	}
	for _, text := range []string{canary, "cfm_certs_shadow /d.json; # serve=on later\n", "cfm_certs_shadow /d.jsonxserve=on;\n"} {
		if got, out := run(text, oldBin, "prestart"); got != text || out != "" {
			t.Errorf("no serve= outside a comment: changed %q to %q (%q)", text, got, out)
		}
	}
	// a symlinked drop-in: its target is edited, the link stays
	target := filepath.Join(dir, "real-certs.conf")
	if err := os.WriteFile(target, []byte(on), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link-certs.conf")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", script, "prestart")
	cmd.Env = append(os.Environ(), "CFM_CERTS_DROPIN="+link, "CFM_EDGE_BIN="+oldBin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the symlink was replaced")
	}
	if b, _ := os.ReadFile(target); string(b) != canary {
		t.Fatalf("the target: %q", b)
	}
}

func TestStripServe(t *testing.T) {
	for in, want := range map[string]string{
		"cfm_certs_shadow /d.json serve=on;":              "cfm_certs_shadow /d.json;",
		"cfm_certs_shadow /d.json serve=on max=1;":        "cfm_certs_shadow /d.json max=1;",
		"cfm_certs_shadow /d.json; # serve=on":            "cfm_certs_shadow /d.json; # serve=on",
		"cfm_certs_shadow /d.json\n  serve=off;\n":        "cfm_certs_shadow /d.json\n;\n",
		"cfm_certs_shadow /d.json\nserve=on;":             "cfm_certs_shadow /d.json\n;",
		"cfm_certs_shadow /d.jsonserve=on;":               "cfm_certs_shadow /d.jsonserve=on;",
		"cfm_certs_shadow /d.json serve=on serve=off;# x": "cfm_certs_shadow /d.json;# x",
		"cfm_certs_shadow /x#y serve=on; #serve=on":       "cfm_certs_shadow /x#y; #serve=on",
	} {
		if got := StripServe(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
		if HasServeParam(StripServe(in)) {
			t.Errorf("%q: a serve= is left", in)
		}
	}
	// what SetServe(off) gives is StripServe's, on any shape
	got, err := SetServe("cfm_certs_shadow /d.json\n serve=on;\n", false)
	if err != nil || got != "cfm_certs_shadow /d.json\n;\n" {
		t.Fatalf("off on a shape Parse refuses: %q %v", got, err)
	}
}

func TestParseRefusesWhatNginxReadsOtherwise(t *testing.T) {
	for _, bad := range []string{
		"cfm_certs_shadow /d.json\u00a0serve=on;", // a non-breaking space: one token for nginx
		"cfm_certs_shadow /d.json\vserve=on;",
		"cfm_certs_shadow /d.json\x00 serve=on;",
	} {
		if _, err := Parse(bad); !errors.Is(err, ErrShape) {
			t.Errorf("%q: want ErrShape, got %v", bad, err)
		}
	}
}

func TestHasPackageGuard(t *testing.T) {
	dir := t.TempDir()
	o := PackageGuardGlob
	t.Cleanup(func() { PackageGuardGlob = o })
	PackageGuardGlob = filepath.Join(dir, "certs-serve-guard-*.sh")
	ov := EdgeVersionOutput
	t.Cleanup(func() { EdgeVersionOutput = ov })
	EdgeVersionOutput = func() ([]byte, error) { return nil, errors.New("no binary") }
	if HasPackageGuard() {
		t.Fatal("none: true")
	}
	p := filepath.Join(dir, "certs-serve-guard-1.31.11-20261218.180000.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if HasPackageGuard() {
		t.Fatal("not executable: true")
	}
	if err := os.Chmod(p, 0o755); err != nil {
		t.Fatal(err)
	}
	if !HasPackageGuard() {
		t.Fatal("executable: false")
	}
	// with the version readable, only this build's guard counts
	EdgeVersionOutput = func() ([]byte, error) {
		return []byte("nginx version: nginx/1.31.11 (cfm-edge-1.31.11-20261218.190000)\n"), nil
	}
	if HasPackageGuard() {
		t.Fatal("another build's guard counted")
	}
	EdgeVersionOutput = func() ([]byte, error) {
		return []byte("nginx version: nginx/1.31.11 (cfm-edge-1.31.11-20261218.180000)\n"), nil
	}
	if !HasPackageGuard() || InstalledVersion() != "1.31.11-20261218.180000" {
		t.Fatalf("this build's guard: %v %q", HasPackageGuard(), InstalledVersion())
	}
}

func statOwner(p string) (string, bool) {
	out, err := exec.Command("stat", "-c", "%u:%g", p).Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

// blob= (phase 3c step 3) is judged on its own symbol, cfm_certs_blob_v1:
// the guard's result is StripParam's for blob, byte for byte, serve= kept
// by a binary that reads serve= only, both stripped by one that reads
// neither, nothing changed by one that reads both.
func TestGuardScriptMatchesStripParamBlob(t *testing.T) {
	script, err := filepath.Abs("../../scripts/cfm-edge-certs-guard.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bins := map[string]string{
		"old":  "\x7fELF cfm_certs_lookup_v1 ngx_cfm",
		"mid":  "\x7fELF cfm_certs_lookup_v1 cfm_certs_serve_v1",
		"both": "\x7fELF cfm_certs_lookup_v1 cfm_certs_serve_v1 cfm_certs_blob_v1",
	}
	for k, v := range bins {
		p := filepath.Join(dir, k)
		if err := os.WriteFile(p, []byte(v), 0o755); err != nil {
			t.Fatal(err)
		}
		bins[k] = p
	}
	dropIn := filepath.Join(dir, "cfm-certs.conf")
	run := func(text, bin string) (string, string) {
		t.Helper()
		if err := os.WriteFile(dropIn, []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", script, "prestart")
		cmd.Env = append(os.Environ(), "CFM_CERTS_DROPIN="+dropIn, "CFM_EDGE_BIN="+bin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("guard exited %v: %s", err, out)
		}
		b, _ := os.ReadFile(dropIn)
		return string(b), string(out)
	}
	for _, text := range []string{
		"cfm_certs_shadow /d.json serve=on blob=on max=64m; # blob=on\n",
		"cfm_certs_shadow /d.json blob=off;\n",
		"cfm_certs_shadow /d.json\nblob=on;\n",
		"cfm_certs_shadow /x#y blob=on serve=on; # serve=on blob=on\n",
	} {
		want := StripParam(text, ParamBlob)
		if HasParam(want, ParamBlob) {
			t.Fatalf("StripParam left a blob= in %q", want)
		}
		got, out := run(text, bins["mid"])
		if got != want || !strings.Contains(out, "removed blob=") || strings.Contains(out, "removed serve=") {
			t.Errorf("mid %q:\n got %q (%q)\nwant %q", text, got, out, want)
		}
		want2 := StripParam(StripParam(text, ParamServe), ParamBlob)
		if got, _ := run(text, bins["old"]); got != want2 {
			t.Errorf("old %q:\n got %q\nwant %q", text, got, want2)
		}
		if got, _ := run(text, bins["both"]); got != text {
			t.Errorf("both: changed %q to %q", text, got)
		}
	}
	if got, out := run("cfm_certs_shadow /d.jsonxblob=on;\n", bins["mid"]); got != "cfm_certs_shadow /d.jsonxblob=on;\n" || out != "" {
		t.Errorf("blob= inside a token: %q %q", got, out)
	}
}

func TestParseSetBlob(t *testing.T) {
	p, err := Parse("cfm_certs_shadow /d.json serve=on blob=on;\n")
	if err != nil || !p.ServeOn() || !p.BlobOn() || p.Value(ParamBlob) != "on" {
		t.Fatalf("%+v %v", p, err)
	}
	for _, bad := range []string{"cfm_certs_shadow /d.json blob=yes;", "cfm_certs_shadow /d.json blob=on blob=off;"} {
		if _, err := Parse(bad); !errors.Is(err, ErrShape) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	on, err := SetParam("# c\ncfm_certs_shadow /d.json serve=on max=64m; # x\n", ParamBlob, true)
	if err != nil || on != "# c\ncfm_certs_shadow /d.json serve=on max=64m blob=on; # x\n" {
		t.Fatalf("on: %q %v", on, err)
	}
	if again, _ := SetParam(on, ParamBlob, true); again != on {
		t.Errorf("on twice: %q", again)
	}
	off, err := SetParam(on, ParamBlob, false)
	if err != nil || off != "# c\ncfm_certs_shadow /d.json serve=on max=64m; # x\n" {
		t.Fatalf("off: %q %v", off, err)
	}
	if SymbolOf(ParamBlob) != BlobSymbol || SymbolOf(ParamServe) != ServeSymbol {
		t.Error("SymbolOf")
	}
}

func TestStateMismatchBlob(t *testing.T) {
	blob := Parsed{Blob: "on"}
	cases := []struct {
		name  string
		s     State
		want  string
		param string
	}{
		{"both read it", State{Exists: true, BlobParam: true, Parsed: blob, BinServe: true, BinBlob: true, MasterPID: 7, MasterServe: true, MasterBlob: true}, "", ""},
		{"installed lacks blob", State{Exists: true, BlobParam: true, Parsed: blob, BinServe: true, MasterPID: 7, MasterServe: true, MasterBlob: true}, "lacks cfm_certs_blob_v1", ParamBlob},
		{"master lacks blob", State{Exists: true, BlobParam: true, Parsed: blob, BinServe: true, BinBlob: true, MasterPID: 7, MasterServe: true}, "running master (pid 7) lacks cfm_certs_blob_v1", ParamBlob},
		{"serve first", State{Exists: true, ServeParam: true, BlobParam: true, MasterPID: 7}, "lacks cfm_certs_serve_v1", ParamServe},
	}
	for _, c := range cases {
		got := c.s.Mismatch()
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if p := c.s.MismatchParam(); p != c.param {
			t.Errorf("%s: param %q, want %q", c.name, p, c.param)
		}
	}
}

func TestWayOutNamesEveryParameter(t *testing.T) {
	s := State{Exists: true, ServeParam: true, BlobParam: true, MasterPID: 7}
	if w := s.WayOut(); w != "cfm edge certs serve off and cfm edge certs blob off" {
		t.Fatalf("both: %q", w)
	}
	s.BinServe, s.MasterServe = true, true
	if w := s.WayOut(); w != "cfm edge certs blob off" {
		t.Fatalf("blob only: %q", w)
	}
	s.BinBlob, s.MasterBlob = true, true
	if w := s.WayOut(); w != "" {
		t.Fatalf("none: %q", w)
	}
}

func TestGuardScriptMatchesStripParamParse(t *testing.T) {
	script, err := filepath.Abs("../../scripts/cfm-edge-certs-guard.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bins := map[string]string{
		"both": "\x7fELF cfm_certs_lookup_v1 cfm_certs_serve_v1 cfm_certs_blob_v1",
		"all":  "\x7fELF cfm_certs_lookup_v1 cfm_certs_serve_v1 cfm_certs_blob_v1 cfm_certs_parse_v1",
	}
	for k, v := range bins {
		p := filepath.Join(dir, k)
		if err := os.WriteFile(p, []byte(v), 0o755); err != nil {
			t.Fatal(err)
		}
		bins[k] = p
	}
	dropIn := filepath.Join(dir, "cfm-certs.conf")
	run := func(text, bin string) (string, string) {
		t.Helper()
		if err := os.WriteFile(dropIn, []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", script, "prestart")
		cmd.Env = append(os.Environ(), "CFM_CERTS_DROPIN="+dropIn, "CFM_EDGE_BIN="+bin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("guard exited %v: %s", err, out)
		}
		b, _ := os.ReadFile(dropIn)
		return string(b), string(out)
	}
	for _, text := range []string{
		"cfm_certs_shadow /d.json serve=on blob=on parse=on max=64m; # parse=on\n",
		"cfm_certs_shadow /d.json parse=off;\n",
		"cfm_certs_shadow /d.json\nparse=on;\n",
	} {
		want := StripParam(text, ParamParse)
		if HasParam(want, ParamParse) {
			t.Fatalf("StripParam left a parse= in %q", want)
		}
		got, out := run(text, bins["both"])
		if got != want || !strings.Contains(out, "removed parse=") || strings.Contains(out, "removed serve=") || strings.Contains(out, "removed blob=") {
			t.Errorf("both %q:\n got %q (%q)\nwant %q", text, got, out, want)
		}
		if got, _ := run(text, bins["all"]); got != text {
			t.Errorf("all: changed %q to %q", text, got)
		}
	}
}

func TestParseSetParse(t *testing.T) {
	p, err := Parse("cfm_certs_shadow /d.json serve=on blob=on parse=on;\n")
	if err != nil || !p.ParseOn() || p.Value(ParamParse) != "on" || !p.BlobOn() || !p.ServeOn() {
		t.Fatalf("%+v %v", p, err)
	}
	for _, bad := range []string{"cfm_certs_shadow /d.json parse=yes;", "cfm_certs_shadow /d.json parse=on parse=off;"} {
		if _, err := Parse(bad); !errors.Is(err, ErrShape) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	on, err := SetParam("cfm_certs_shadow /d.json blob=on; # x\n", ParamParse, true)
	if err != nil || on != "cfm_certs_shadow /d.json blob=on parse=on; # x\n" {
		t.Fatalf("on: %q %v", on, err)
	}
	// on over an explicit parse=off replaces it, never doubles it
	if over, err := SetParam("cfm_certs_shadow /d.json parse=off blob=on;\n", ParamParse, true); err != nil || over != "cfm_certs_shadow /d.json blob=on parse=on;\n" {
		t.Fatalf("over off: %q %v", over, err)
	}
	off, err := SetParam(on, ParamParse, false)
	if err != nil || off != "cfm_certs_shadow /d.json blob=on; # x\n" {
		t.Fatalf("off: %q %v", off, err)
	}
	if SymbolOf(ParamParse) != ParseSymbol {
		t.Error("SymbolOf parse")
	}
}

// a parameter this package does not know is never taken for serve=
func TestUnknownParameter(t *testing.T) {
	if SymbolOf("nope") != "" {
		t.Errorf("SymbolOf(nope) = %q", SymbolOf("nope"))
	}
	text := "cfm_certs_shadow /d.json nope=on serve=on;\n"
	if HasParam(text, "nope") || StripParam(text, "nope") != text {
		t.Error("an unknown parameter is read or stripped")
	}
	if _, err := SetParam(text, "nope", true); err == nil {
		t.Error("SetParam took an unknown parameter")
	}
}

func TestStateMismatchParse(t *testing.T) {
	s := State{Exists: true, ParseParam: true, Parsed: Parsed{ParseOpt: "on"}, BinServe: true, BinBlob: true, MasterPID: 7, MasterServe: true, MasterBlob: true}
	if m := s.Mismatch(); !strings.Contains(m, "lacks cfm_certs_parse_v1") || s.MismatchParam() != ParamParse || s.WayOut() != "cfm edge certs parse off" {
		t.Fatalf("%q %q %q", m, s.MismatchParam(), s.WayOut())
	}
	s.BinParse, s.MasterParse = true, true
	if m := s.Mismatch(); m != "" {
		t.Fatalf("both read it: %q", m)
	}
}

// callback= (phase 4a) goes through the same table: parsed, set, removed,
// judged on its own symbol, and its command's word is not its name.
func TestCallbackParam(t *testing.T) {
	const full = "cfm_certs_shadow /d.json serve=on blob=on parse=on callback=on;\n"
	p, err := Parse(full)
	if err != nil || !p.CallbackOn() || !p.ServeOn() || p.Value(ParamCallback) != "on" {
		t.Fatalf("%+v %v", p, err)
	}
	for _, bad := range []string{"cfm_certs_shadow /d.json callback=yes;", "cfm_certs_shadow /d.json callback=on callback=on;"} {
		if _, err := Parse(bad); !errors.Is(err, ErrShape) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	off, err := SetParam(full, ParamCallback, false)
	if err != nil || off != "cfm_certs_shadow /d.json serve=on blob=on parse=on;\n" {
		t.Fatalf("off: %q %v", off, err)
	}
	if on, err := SetParam(off, ParamCallback, true); err != nil || on != full {
		t.Fatalf("on: %q %v", on, err)
	}
	s := State{Exists: true, CallbackParam: true, BinCallback: true, MasterPID: 9}
	if m := s.Mismatch(); !strings.Contains(m, "lacks cfm_certs_callback_v1") || s.WayOut() != "cfm edge certs native off" {
		t.Errorf("%q, way out %q", m, s.WayOut())
	}
	s.MasterCallback = true
	if m := s.Mismatch(); m != "" {
		t.Errorf("both read it: %q", m)
	}
}

// Every parameter has a row in Uses, a value in Parsed and a guard line: one
// added to Params alone would be read as absent.
func TestEveryParamIsWired(t *testing.T) {
	guard, err := os.ReadFile("../../scripts/cfm-edge-certs-guard.sh")
	if err != nil {
		t.Fatal(err)
	}
	uses := State{}.Uses()
	if len(uses) != len(Params) {
		t.Fatalf("%d uses, %d params", len(uses), len(Params))
	}
	for i, p := range Params {
		if uses[i].Param != p.Name {
			t.Errorf("Uses[%d] = %s, Params has %s", i, uses[i].Param, p.Name)
		}
		if got, err := Parse("cfm_certs_shadow /d.json " + p.Name + "=on;"); err != nil || got.Value(p.Name) != "on" {
			t.Errorf("%s: %+v %v", p.Name, got, err)
		}
		if !strings.Contains(string(guard), "\nguard_one "+p.Name+" "+p.Symbol+" ") {
			t.Errorf("the start guard has no line for %s", p.Name)
		}
		if OffCommand(p.Name) == "" {
			t.Errorf("no command for %s", p.Name)
		}
	}
}

func TestGuardScriptRemovesCallbackAlone(t *testing.T) {
	script, err := filepath.Abs("../../scripts/cfm-edge-certs-guard.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dropIn, bin := filepath.Join(dir, "cfm-certs.conf"), filepath.Join(dir, "cfm-edge")
	const text = "cfm_certs_shadow /d.json serve=on callback=on parse=on; # callback=on\n"
	for _, c := range []struct{ syms, want string }{
		{"cfm_certs_serve_v1 cfm_certs_blob_v1 cfm_certs_parse_v1", StripParam(text, ParamCallback)},
		{"cfm_certs_serve_v1 cfm_certs_blob_v1 cfm_certs_parse_v1 cfm_certs_callback_v1", text},
	} {
		if err := os.WriteFile(bin, []byte("\x7fELF "+c.syms), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dropIn, []byte(text), 0o640); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", script, "prestart")
		cmd.Env = append(os.Environ(), "CFM_CERTS_DROPIN="+dropIn, "CFM_EDGE_BIN="+bin)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("guard: %v %s", err, out)
		}
		if b, _ := os.ReadFile(dropIn); string(b) != c.want {
			t.Errorf("%s: got %q want %q (%s)", c.syms, b, c.want, out)
		}
	}
}

// alone= (phase 4b): judged on its own symbol, so a downgrade to a cfm-edge
// with callback= only takes alone= away and leaves the rest.
func TestAloneParam(t *testing.T) {
	const full = "cfm_certs_shadow /d.json callback=on alone=on;\n"
	p, err := Parse(full)
	if err != nil || !p.AloneOn() || !p.CallbackOn() {
		t.Fatalf("%+v %v", p, err)
	}
	s := State{Exists: true, CallbackParam: true, AloneParam: true, BinCallback: true, MasterPID: 9, MasterCallback: true, MasterAlone: true}
	if m := s.Mismatch(); !strings.Contains(m, "lacks cfm_certs_alone_v1") || s.WayOut() != "cfm edge certs alone off" {
		t.Errorf("%q, way out %q", m, s.WayOut())
	}
	script, err := filepath.Abs("../../scripts/cfm-edge-certs-guard.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dropIn, bin := filepath.Join(dir, "cfm-certs.conf"), filepath.Join(dir, "cfm-edge")
	for _, c := range []struct{ syms, want string }{
		{"cfm_certs_callback_v1", "cfm_certs_shadow /d.json callback=on;\n"},
		{"cfm_certs_callback_v1 cfm_certs_alone_v1", full},
	} {
		if err := os.WriteFile(bin, []byte("\x7fELF "+c.syms), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dropIn, []byte(full), 0o640); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", script, "prestart")
		cmd.Env = append(os.Environ(), "CFM_CERTS_DROPIN="+dropIn, "CFM_EDGE_BIN="+bin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("guard: %v %s", err, out)
		}
		if b, _ := os.ReadFile(dropIn); string(b) != c.want {
			t.Errorf("%s: got %q", c.syms, b)
		}
	}
}

// own= (phase 4c) implies callback= and alone=, whatever they say, and goes
// alone when a binary cannot read it: 4b is left.
func TestOwnParam(t *testing.T) {
	const full = "cfm_certs_shadow /d.json callback=on alone=on own=on;\n"
	p, err := Parse(full)
	if err != nil || !p.OwnOn() {
		t.Fatalf("%+v %v", p, err)
	}
	if p, err := Parse("cfm_certs_shadow /d.json own=on;"); err != nil || !p.CallbackOn() || !p.AloneOn() || p.Callback != "" {
		t.Fatalf("%+v %v", p, err)
	}
	s := State{Exists: true, CallbackParam: true, AloneParam: true, OwnParam: true, BinCallback: true, BinAlone: true,
		MasterPID: 9, MasterCallback: true, MasterAlone: true, MasterOwn: true}
	if m := s.Mismatch(); !strings.Contains(m, "lacks cfm_certs_own_v1") || s.WayOut() != "cfm edge certs own off" {
		t.Errorf("%q, way out %q", m, s.WayOut())
	}
	script, err := filepath.Abs("../../scripts/cfm-edge-certs-guard.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	dropIn, bin := filepath.Join(dir, "cfm-certs.conf"), filepath.Join(dir, "cfm-edge")
	for _, c := range []struct{ syms, want string }{
		{"cfm_certs_callback_v1 cfm_certs_alone_v1", StripParam(full, ParamOwn)},
		{"cfm_certs_callback_v1 cfm_certs_alone_v1 cfm_certs_own_v1", full},
	} {
		if err := os.WriteFile(bin, []byte("\x7fELF "+c.syms), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dropIn, []byte(full), 0o640); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", script, "prestart")
		cmd.Env = append(os.Environ(), "CFM_CERTS_DROPIN="+dropIn, "CFM_EDGE_BIN="+bin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("guard: %v %s", err, out)
		}
		if b, _ := os.ReadFile(dropIn); string(b) != c.want {
			t.Errorf("%s: got %q", c.syms, b)
		}
	}
}

// Phase 4c step B: CFM's configuration holds the directive, and the drop-in
// beside it is not read.
func TestShipped(t *testing.T) {
	dir := t.TempDir()
	oM, oD := MainConf, DropIn
	defer func() { MainConf, DropIn = oM, oD }()
	MainConf, DropIn = filepath.Join(dir, "nginx.conf"), filepath.Join(dir, "cfm-certs.conf")
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func() State { var s State; s.ReadFile(); return s }

	if s := read(); s.Exists || s.Shipped || s.File() != DropIn {
		t.Fatalf("no files: %+v", s)
	}
	write(DropIn, "cfm_certs_shadow /d.json serve=on;\n")
	write(MainConf, "http {\n    # cfm_certs_shadow /d.json own=on;\n    include /etc/cfm-edge/cfm-certs.con[f];\n}\n")
	if s := read(); !s.Exists || s.Shipped || !s.ServeParam || s.WayOut() == "" {
		t.Fatalf("an older configuration: %+v", s)
	}
	write(MainConf, "http {\n    cfm_certs_shadow /d.json blob=on own=on; # x\n}\n")
	s := read()
	if !s.Shipped || s.ServeParam || !s.Parsed.OwnOn() || s.FileErr != nil || s.File() != MainConf || s.WayOut() != "" {
		t.Fatalf("shipped: %+v", s)
	}
	if on, err := Shipped(); !on || err != nil {
		t.Fatal(on, err)
	}
	// a hand-made shadow line: the Lua still serves
	write(MainConf, "http {\n    cfm_certs_shadow /d.json;\n}\n")
	if on, err := Shipped(); on || err != nil {
		t.Fatal(on, err)
	}
	// unreadable is unknown, never the drop-in's word
	if err := os.Remove(MainConf); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(MainConf, 0o755); err != nil {
		t.Fatal(err)
	}
	if s := read(); !s.Exists || s.FileErr == nil {
		t.Fatalf("unreadable: %+v", s)
	}
	if _, err := Shipped(); err == nil {
		t.Fatal("unreadable: no error")
	}
}

// The configuration CFM ships is one these readers understand.
func TestShippedConfiguration(t *testing.T) {
	oM := MainConf
	defer func() { MainConf = oM }()
	MainConf = "../../configs/cfm-edge.conf"
	var s State
	s.ReadFile()
	if !s.Shipped || s.FileErr != nil || !s.Parsed.OwnOn() || s.Parsed.Path() != "/var/lib/cfm/sslcollector/dump.json" {
		t.Fatalf("%+v", s)
	}
}
