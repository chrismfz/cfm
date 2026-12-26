package edgecerts

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func confAt(t *testing.T, text string) string {
	t.Helper()
	o := MainConf
	t.Cleanup(func() { MainConf = o })
	MainConf = filepath.Join(t.TempDir(), "nginx.conf")
	if text != "" {
		if err := os.WriteFile(MainConf, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return MainConf
}

func TestReadConf(t *testing.T) {
	for _, c := range []struct {
		name, text string
		conf       bool
		line       string
		own        bool
	}{
		{"no file", "", false, "", false},
		{"no line", "http {\n    include /etc/cfm-edge/cfm-certs.con[f];\n}\n", true, "", false},
		{"a comment", "http {\n    # cfm_certs_shadow /d.json own=on;\n  #cfm_certs_shadow /d own=on;\n}\n", true, "", false},
		{"CFM's", "http {\n    cfm_certs_shadow /d.json blob=on own=on; # x\n}\n", true, "cfm_certs_shadow /d.json blob=on own=on;", true},
		{"tabs", "\tcfm_certs_shadow\t/d#1.json\town=on;#own\n", true, "cfm_certs_shadow\t/d#1.json\town=on;", true},
		{"shadow", "cfm_certs_shadow /d.json;\n", true, "cfm_certs_shadow /d.json;", false},
		{"off", "cfm_certs_shadow /d.json own=off;\n", true, "cfm_certs_shadow /d.json own=off;", false},
		{"own=on in the comment only", "cfm_certs_shadow /d.json; # own=on\n", true, "cfm_certs_shadow /d.json;", false},
		{"another directive", "cfm_certs_shadow_x /d.json own=on;\n", true, "", false},
	} {
		confAt(t, c.text)
		var s State
		s.ReadConf()
		if s.Conf != c.conf || s.Line != c.line || s.Own != c.own || s.ConfErr != nil {
			t.Errorf("%s: %+v", c.name, s)
		}
		if on, err := Shipped(); on != c.own || err != nil {
			t.Errorf("%s: Shipped %v %v", c.name, on, err)
		}
	}
	// a directive over two lines is unknown too
	confAt(t, "cfm_certs_shadow /d.json blob=on\n    own=on;\n")
	if on, err := Shipped(); on || err == nil {
		t.Errorf("over two lines: %v %v", on, err)
	}
	// unreadable is unknown, never "no"
	if err := os.Mkdir(confAt(t, ""), 0o755); err != nil {
		t.Fatal(err)
	}
	var s State
	s.ReadConf()
	if _, err := Shipped(); !s.Conf || s.ConfErr == nil || err == nil {
		t.Errorf("unreadable: %+v %v", s, err)
	}
}

// The configuration CFM ships is one these readers understand, and has no
// parameter whose symbol nobody checks.
func TestShippedConfiguration(t *testing.T) {
	o := MainConf
	defer func() { MainConf = o }()
	MainConf = "../../configs/cfm-edge.conf"
	var s State
	s.ReadConf()
	if !s.Own || !has(s.Line, "/var/lib/cfm/sslcollector/dump.json") {
		t.Fatalf("%+v", s)
	}
	for _, f := range fields(s.Line)[2:] {
		name, _, _ := strings.Cut(f, "=")
		if !slices.ContainsFunc(params, func(p struct{ name, symbol string }) bool { return p.name == name }) {
			t.Errorf("%s: not in params", f)
		}
	}
}

func TestBinaries(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler to build the test ELF files")
	}
	dir := t.TempDir()
	build := func(name, src string) string {
		c := filepath.Join(dir, name+".c")
		if err := os.WriteFile(c, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, name)
		if b, err := exec.Command(cc, "-shared", "-fPIC", "-o", out, c).CombinedOutput(); err != nil {
			t.Fatalf("cc %s: %v\n%s", name, err, b)
		}
		return out
	}
	const blob, own = "int cfm_certs_blob_v1(void){return 1;}\n", "int cfm_certs_own_v1(void){return 1;}\n"
	good := build("good.so", blob+own)
	old := build("old.so", blob)
	uses := build("uses.so", blob+"extern int cfm_certs_own_v1(void);\nint f(void){return cfm_certs_own_v1();}\n")

	oB, oP := EdgeBin, procRoot
	defer func() { EdgeBin, procRoot = oB, oP }()
	procRoot = filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(procRoot, "9"), 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(procRoot, "9", "exe")
	for _, c := range []struct {
		name, line, bin, master string
		mismatch                []string // all in it; none: ""
		unknown                 string
	}{
		{"both read it", "x blob=on own=on;", good, good, nil, ""},
		{"installed lacks own", "x blob=on own=on;", old, good, []string{"the installed", "cfm_certs_own_v1"}, ""},
		{"it only uses it", "x own=on;", uses, good, []string{"the installed"}, ""},
		{"master lacks own", "x blob=on own=on;", good, old, []string{"the running master (pid 9)", "cfm_certs_own_v1"}, ""},
		{"no own= to read", "x blob=on;", old, old, nil, ""},
		{"no line", "", old, old, nil, ""},
		{"no installed binary", "x own=on;", filepath.Join(dir, "absent"), good, nil, "the installed binary is unknown"},
		{"not an ELF file", "x own=on;", good, filepath.Join(dir, "good.so.c"), nil, "the running master's binary is unknown"},
	} {
		EdgeBin = c.bin
		_ = os.Remove(exe)
		if err := os.Symlink(c.master, exe); err != nil {
			t.Fatal(err)
		}
		s := State{Conf: true, Line: c.line}
		s.ReadBinaries(9)
		m := s.Mismatch()
		if (len(c.mismatch) == 0) != (m == "") {
			t.Errorf("%s: mismatch %q", c.name, m)
		}
		for _, w := range c.mismatch {
			if !strings.Contains(m, w) {
				t.Errorf("%s: %q lacks %q", c.name, m, w)
			}
		}
		if u := s.Unknown(); (c.unknown == "") != (u == "") || !strings.Contains(u, c.unknown) {
			t.Errorf("%s: unknown %q", c.name, u)
		}
		if s.MasterExe != c.master {
			t.Errorf("%s: exe %q", c.name, s.MasterExe)
		}
	}
	s := State{Line: "x own=on;"}
	EdgeBin = good
	s.ReadBinaries(0)
	if s.Mismatch() != "" || s.Unknown() != "" {
		t.Errorf("no master: %+v", s)
	}
}
