package edgecli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// bodyFake is the outside world of `cfm edge body`: the cfm-edge binary's -V
// and -t, systemd's is-active and reload. Every call is recorded.
type bodyFake struct {
	V        string // -V output ("" = error)
	tErr     bool
	active   string
	reloadOK bool
	calls    []string
}

func setupBody(t *testing.T, f *bodyFake) string {
	t.Helper()
	dir := t.TempDir()
	oldDrop, oldBin, oldRun := bodyDropIn, bodyEdgeBin, bodyRun
	t.Cleanup(func() { bodyDropIn, bodyEdgeBin, bodyRun = oldDrop, oldBin, oldRun })
	bodyDropIn = filepath.Join(dir, "cfm-body.conf")
	bodyEdgeBin = filepath.Join(dir, "cfm-edge")
	if err := os.WriteFile(bodyEdgeBin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	bodyRun = func(name string, args ...string) ([]byte, error) {
		call := filepath.Base(name) + " " + strings.Join(args, " ")
		f.calls = append(f.calls, call)
		switch call {
		case "cfm-edge -V":
			if f.V == "" {
				return nil, errors.New("exit status 1")
			}
			return []byte(f.V), nil
		case "cfm-edge -t":
			if f.tErr {
				return []byte("nginx: [emerg] unknown directive \"cfm_body\"\n"), errors.New("exit status 1")
			}
			return []byte("test is successful\n"), nil
		case "systemctl is-active cfm-edge.service":
			return []byte(f.active + "\n"), nil
		case "systemctl reload cfm-edge.service":
			if !f.reloadOK {
				return []byte("Job failed\n"), errors.New("exit status 1")
			}
			return nil, nil
		}
		t.Fatalf("unexpected command %q", call)
		return nil, nil
	}
	return dir
}

const vWith = "nginx version: cfm-edge/1.31.11\nconfigure arguments: --prefix=/etc/cfm-edge --add-module=/builddir/modules/ngx_cfm\n"
const vWithout = "nginx version: cfm-edge/1.31.10\nconfigure arguments: --prefix=/etc/cfm-edge\n"

func bodyDeps() (deps, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	d := deps{out: &out, errOut: &errOut, body: readBodyState}
	d.setBody = func(on bool) int { return setBody(d, on) }
	return d, &out, &errOut
}

func readDrop(t *testing.T) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(bodyDropIn)
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

func has(calls []string, c string) bool {
	for _, x := range calls {
		if x == c {
			return true
		}
	}
	return false
}

func TestBodyOnWritesTestsAndReloads(t *testing.T) {
	f := &bodyFake{V: vWith, active: "active", reloadOK: true}
	setupBody(t, f)
	d, out, errOut := bodyDeps()
	if rc := run([]string{"body", "on"}, d); rc != 0 {
		t.Fatalf("rc=%d err=%q", rc, errOut)
	}
	if got, ok := readDrop(t); !ok || got != bodyDropInText {
		t.Fatalf("drop-in = %q, %v", got, ok)
	}
	if !has(f.calls, "cfm-edge -t") || !has(f.calls, "systemctl reload cfm-edge.service") {
		t.Errorf("calls %v", f.calls)
	}
	if !strings.Contains(out.String(), "Body facts: on (shadow") {
		t.Errorf("out %q", out)
	}
	// again: already on, nothing tested or reloaded
	f.calls = nil
	out.Reset()
	if rc := run([]string{"body", "on"}, d); rc != 0 || !strings.Contains(out.String(), "already on") {
		t.Errorf("second on: rc=%d out=%q", rc, out)
	}
	if has(f.calls, "cfm-edge -t") || has(f.calls, "systemctl reload cfm-edge.service") {
		t.Errorf("second on tested or reloaded: %v", f.calls)
	}
}

// A failed config test puts back what was there: nothing, or the operator's
// own drop-in, and nothing is reloaded.
func TestBodyOnFailedTestPutsBackTheOldFile(t *testing.T) {
	for _, old := range []string{"", "cfm_body on; # the canary's own\n"} {
		f := &bodyFake{V: vWith, active: "active", reloadOK: true, tErr: true}
		setupBody(t, f)
		if old != "" {
			if err := os.WriteFile(bodyDropIn, []byte(old), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		d, _, errOut := bodyDeps()
		if rc := run([]string{"body", "on"}, d); rc != 1 {
			t.Errorf("old %q: rc=%d", old, rc)
		}
		got, ok := readDrop(t)
		if (old == "") == ok || got != old {
			t.Errorf("old %q: after a failed test the drop-in is %q (present %v)", old, got, ok)
		}
		if has(f.calls, "systemctl reload cfm-edge.service") {
			t.Errorf("old %q: reloaded after a failed test", old)
		}
		if !strings.Contains(errOut.String(), "put "+bodyDropIn+" back") {
			t.Errorf("old %q: err %q", old, errOut)
		}
	}
}

// `on` is refused, writing nothing, without ngx_cfm, when -V cannot say, and
// with cfm-edge not running.
func TestBodyOnRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		f    bodyFake
		want string
	}{
		{"no module", bodyFake{V: vWithout, active: "active"}, "no ngx_cfm"},
		{"-V fails", bodyFake{V: "", active: "active"}, "cannot tell"},
		{"-V odd", bodyFake{V: "something else\n", active: "active"}, "cannot tell"},
		{"not running", bodyFake{V: vWith, active: "inactive"}, "is not running"},
		{"failed", bodyFake{V: vWith, active: "failed"}, "is not running"},
	} {
		f := c.f
		setupBody(t, &f)
		d, _, errOut := bodyDeps()
		if rc := run([]string{"body", "on"}, d); rc != 1 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%s: rc=%d err=%q", c.name, rc, errOut)
		}
		if _, ok := readDrop(t); ok {
			t.Errorf("%s: wrote the drop-in", c.name)
		}
		if has(f.calls, "cfm-edge -t") || has(f.calls, "systemctl reload cfm-edge.service") {
			t.Errorf("%s: calls %v", c.name, f.calls)
		}
	}
}

func TestBodyOnReloadFailureIsLoud(t *testing.T) {
	f := &bodyFake{V: vWith, active: "active", reloadOK: false}
	setupBody(t, f)
	d, _, errOut := bodyDeps()
	if rc := run([]string{"body", "on"}, d); rc != 1 || !strings.Contains(errOut.String(), "reload cfm-edge.service FAILED") {
		t.Errorf("rc=%d err=%q", rc, errOut)
	}
}

// `off` removes CFM's drop-in or the operator's, tests and reloads; it works
// on a cfm-edge without ngx_cfm (the way back before a downgrade) and with
// the edge stopped (nothing reloaded).
func TestBodyOff(t *testing.T) {
	for _, c := range []struct {
		name    string
		f       bodyFake
		old     string
		reload  bool
		wantOut string
	}{
		{"CFM's", bodyFake{V: vWith, active: "active", reloadOK: true}, bodyDropInText, true, "Body facts: off"},
		{"operator's", bodyFake{V: vWith, active: "active", reloadOK: true}, "cfm_body on;\n", true, "Body facts: off"},
		{"no module", bodyFake{V: vWithout, active: "active", reloadOK: true}, bodyDropInText, true, "Body facts: off (cfm edge body off"},
		{"stopped", bodyFake{V: vWith, active: "inactive"}, bodyDropInText, false, "nothing reloaded"},
	} {
		f := c.f
		setupBody(t, &f)
		if err := os.WriteFile(bodyDropIn, []byte(c.old), 0o644); err != nil {
			t.Fatal(err)
		}
		d, out, errOut := bodyDeps()
		if rc := run([]string{"body", "off"}, d); rc != 0 {
			t.Errorf("%s: rc=%d err=%q", c.name, rc, errOut)
		}
		if got, ok := readDrop(t); !ok || got != bodyOffText {
			t.Errorf("%s: want the OFF marker, got %q (present %v)", c.name, got, ok)
		}
		if has(f.calls, "systemctl reload cfm-edge.service") != c.reload {
			t.Errorf("%s: calls %v", c.name, f.calls)
		}
		if !strings.Contains(out.String(), c.wantOut) {
			t.Errorf("%s: out %q", c.name, out)
		}
	}
	// already off (the marker): no write, no test, no reload
	f := &bodyFake{V: vWith, active: "active", reloadOK: true}
	setupBody(t, f)
	if err := os.WriteFile(bodyDropIn, []byte(bodyOffText), 0o644); err != nil {
		t.Fatal(err)
	}
	d, out, _ := bodyDeps()
	if rc := run([]string{"body", "off"}, d); rc != 0 || !strings.Contains(out.String(), "already off") {
		t.Errorf("already off: rc=%d out=%q", rc, out)
	}
	if has(f.calls, "cfm-edge -t") || has(f.calls, "systemctl reload cfm-edge.service") {
		t.Errorf("already off: calls %v", f.calls)
	}
	// no file (never decided): the OFF marker is recorded, nothing reloaded
	f = &bodyFake{V: vWith, active: "active", reloadOK: true}
	setupBody(t, f)
	d, out, _ = bodyDeps()
	if rc := run([]string{"body", "off"}, d); rc != 0 || !strings.Contains(out.String(), "recorded in") {
		t.Errorf("no file: rc=%d out=%q", rc, out)
	}
	if got, ok := readDrop(t); !ok || got != bodyOffText {
		t.Errorf("no file: want the OFF marker, got %q", got)
	}
	if has(f.calls, "cfm-edge -t") || has(f.calls, "systemctl reload cfm-edge.service") {
		t.Errorf("no file: calls %v", f.calls)
	}
}

// `on` over the OFF marker turns it on; a failed test puts the marker back.
func TestBodyOnOverTheOffMarker(t *testing.T) {
	f := &bodyFake{V: vWith, active: "active", reloadOK: true}
	setupBody(t, f)
	if err := os.WriteFile(bodyDropIn, []byte(bodyOffText), 0o644); err != nil {
		t.Fatal(err)
	}
	d, _, errOut := bodyDeps()
	if rc := run([]string{"body", "on"}, d); rc != 0 {
		t.Fatalf("rc=%d err=%q", rc, errOut)
	}
	if got, _ := readDrop(t); got != bodyDropInText {
		t.Errorf("want CFM's drop-in, got %q", got)
	}
	f = &bodyFake{V: vWith, active: "active", reloadOK: true, tErr: true}
	setupBody(t, f)
	if err := os.WriteFile(bodyDropIn, []byte(bodyOffText), 0o644); err != nil {
		t.Fatal(err)
	}
	d, _, _ = bodyDeps()
	if rc := run([]string{"body", "on"}, d); rc != 1 {
		t.Errorf("failed test: rc=%d", rc)
	}
	if got, _ := readDrop(t); got != bodyOffText {
		t.Errorf("failed test: want the OFF marker back, got %q", got)
	}
}

// `default` (the package deploy) turns it on only where nothing was decided,
// cfm-edge has ngx_cfm and runs; it tests, never reloads, and takes the
// drop-in out again when the test fails.
func TestBodyDefault(t *testing.T) {
	for _, c := range []struct {
		name     string
		f        bodyFake
		file     string // "" none
		wantFile string // "" none
		wantRC   int
		wantOut  string
		tested   bool
	}{
		{"not decided, running", bodyFake{V: vWith, active: "active"}, "", bodyDropInText, 0, "turned on by default", true},
		{"operator off", bodyFake{V: vWith, active: "active"}, bodyOffText, bodyOffText, 0, "keeps it off", false},
		{"already on", bodyFake{V: vWith, active: "active"}, bodyDropInText, bodyDropInText, 0, "decided", false},
		{"older CFM text, running: refreshed", bodyFake{V: vWith, active: "active"}, bodyMarker + " (old)\ncfm_body on;\n", bodyDropInText, 0, "refreshed", true},
		{"older CFM text, edge stopped: left", bodyFake{V: vWith, active: "inactive"}, bodyMarker + " (old)\ncfm_body on;\n", bodyMarker + " (old)\ncfm_body on;\n", 0, "decided", false},
		{"older CFM text, module unknown: left", bodyFake{V: "", active: "active"}, bodyMarker + " (old)\ncfm_body on;\n", bodyMarker + " (old)\ncfm_body on;\n", 0, "", false},
		{"older CFM text, test fails: put back", bodyFake{V: vWith, active: "active", tErr: true}, bodyMarker + " (old)\ncfm_body on;\n", bodyMarker + " (old)\ncfm_body on;\n", 1, "put the older", true},
		{"operator's own", bodyFake{V: vWith, active: "active"}, "cfm_body on;\n", "cfm_body on;\n", 0, "decided", false},
		{"no module", bodyFake{V: vWithout, active: "active"}, "", "", 0, "no ngx_cfm", false},
		{"module unknown", bodyFake{V: "", active: "active"}, "", "", 0, "cannot tell", false},
		{"edge stopped", bodyFake{V: vWith, active: "inactive"}, "", "", 0, "not running", false},
		{"test fails", bodyFake{V: vWith, active: "active", tErr: true}, "", "", 1, "", true},
	} {
		f := c.f
		setupBody(t, &f)
		if c.file != "" {
			if err := os.WriteFile(bodyDropIn, []byte(c.file), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		d, out, errOut := bodyDeps()
		rc := run([]string{"body", "default"}, d)
		if rc != c.wantRC || !strings.Contains(out.String()+errOut.String(), c.wantOut) {
			t.Errorf("%s: rc=%d out=%q err=%q", c.name, rc, out, errOut)
		}
		got, ok := readDrop(t)
		if (c.wantFile == "") == ok || got != c.wantFile {
			t.Errorf("%s: file %q (present %v), want %q", c.name, got, ok, c.wantFile)
		}
		if has(f.calls, "systemctl reload cfm-edge.service") {
			t.Errorf("%s: default reloaded", c.name)
		}
		if has(f.calls, "cfm-edge -t") != c.tested {
			t.Errorf("%s: calls %v", c.name, f.calls)
		}
	}
}

// A failing test after `off` is reported and not reloaded; the OFF marker stays
// removed (putting it back could keep a binary without ngx_cfm failing).
func TestBodyOffFailedTest(t *testing.T) {
	f := &bodyFake{V: vWith, active: "active", reloadOK: true, tErr: true}
	setupBody(t, f)
	if err := os.WriteFile(bodyDropIn, []byte(bodyDropInText), 0o644); err != nil {
		t.Fatal(err)
	}
	d, _, errOut := bodyDeps()
	if rc := run([]string{"body", "off"}, d); rc != 1 || !strings.Contains(errOut.String(), "NOT reloaded") {
		t.Errorf("rc=%d err=%q", rc, errOut)
	}
	if got, _ := readDrop(t); got != bodyOffText {
		t.Errorf("want the OFF marker (CFM's drop-in not put back), got %q", got)
	}
	if has(f.calls, "systemctl reload cfm-edge.service") {
		t.Error("reloaded after a failed test")
	}
}

// The status names every state, and an unknown is "not reported" or
// UNKNOWN, never "off".
func TestBodyStatus(t *testing.T) {
	for _, c := range []struct {
		name   string
		f      bodyFake
		file   string // "" none
		noBin  bool
		want   string
		wantRC int
	}{
		{"off, not decided", bodyFake{V: vWith, active: "active"}, "", false, "Body facts: off (not decided", 0},
		{"off, the marker", bodyFake{V: vWith, active: "active"}, bodyOffText, false, "Body facts: off (cfm edge body off", 0},
		{"off marker, no module", bodyFake{V: vWithout, active: "active"}, bodyOffText, false, "Body facts: off (cfm edge body off", 0},
		{"on", bodyFake{V: vWith, active: "active"}, bodyDropInText, false, "Body facts: on (shadow", 0},
		{"operator's", bodyFake{V: vWith, active: "active"}, "cfm_body on;\n", false, "the operator's own drop-in", 0},
		{"older CFM text", bodyFake{V: vWith, active: "active"}, bodyMarker + " (old)\ncfm_body on;\n", false, "an older text", 0},
		{"no module", bodyFake{V: vWithout, active: "active"}, "", false, "not reported (this cfm-edge has no ngx_cfm)", 0},
		{"no binary", bodyFake{active: "inactive"}, "", true, "not reported (no ", 0},
		{"broken", bodyFake{V: vWithout, active: "active"}, bodyDropInText, false, "BROKEN", 1},
		{"on, -V fails", bodyFake{V: "", active: "active"}, bodyDropInText, false, "the module is UNKNOWN", 1},
	} {
		f := c.f
		setupBody(t, &f)
		if c.noBin {
			_ = os.Remove(bodyEdgeBin)
		}
		if c.file != "" {
			if err := os.WriteFile(bodyDropIn, []byte(c.file), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		d, out, _ := bodyDeps()
		rc := run([]string{"body"}, d)
		if rc != c.wantRC || !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: rc=%d out=%q", c.name, rc, out)
		}
		if has(f.calls, "cfm-edge -t") || has(f.calls, "systemctl reload cfm-edge.service") {
			t.Errorf("%s: status changed something: %v", c.name, f.calls)
		}
	}
}

// The drop-in path is what cfm-edge.conf includes, its temp file is not, and
// the text keeps to what the include's note allows: the directive, its
// log_format, its map and an access_log under /var/log/cfm-edge (rotated by
// the cfm-edge package).
func TestBodyDropInMatchesTheInclude(t *testing.T) {
	conf, err := os.ReadFile("../../configs/cfm-edge.conf")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*include\s+(/etc/cfm-edge/cfm-body\.con\[f\]);`).FindSubmatch(conf)
	if m == nil {
		t.Fatal("cfm-edge.conf has no include of /etc/cfm-edge/cfm-body.con[f]")
	}
	glob := string(m[1])
	if ok, _ := filepath.Match(glob, "/etc/cfm-edge/cfm-body.conf"); !ok {
		t.Errorf("%s does not match the drop-in", glob)
	}
	if ok, _ := filepath.Match(glob, "/etc/cfm-edge/.cfm-body.conf.123"); ok {
		t.Errorf("%s matches the temp file", glob)
	}
	allowed := regexp.MustCompile(`^(#.*|cfm_body on;|log_format cfm_body '.*';|map \$cfm_body_facts \$cfm_body_log \{ "" 0; default 1; \}|access_log /var/log/cfm-edge/[a-z_]+\.log cfm_body if=\$cfm_body_log;)$`)
	for _, l := range strings.Split(strings.TrimSuffix(bodyDropInText, "\n"), "\n") {
		if !allowed.MatchString(l) {
			t.Errorf("drop-in line not allowed: %q", l)
		}
	}
	if !strings.HasPrefix(bodyDropInText, bodyMarker) || !strings.Contains(bodyDropInText, "\ncfm_body on;\n") {
		t.Error("drop-in lost its marker or its directive")
	}
}

// `default` on a cfm-edge without ngx_cfm (a downgrade) takes CFM's own
// drop-in out, loudly, back to "not decided"; an operator's file stays.
func TestBodyDefaultDowngradeRemovesCFMsDropIn(t *testing.T) {
	for _, c := range []struct {
		name, file string
		gone       bool
	}{
		{"CFM's", bodyDropInText, true},
		{"older CFM text", bodyMarker + " (old)\ncfm_body on;\n", true},
		{"operator's own", "cfm_body on;\n", false},
		{"OFF marker", bodyOffText, false},
	} {
		f := &bodyFake{V: vWithout, active: "active"}
		setupBody(t, f)
		if err := os.WriteFile(bodyDropIn, []byte(c.file), 0o644); err != nil {
			t.Fatal(err)
		}
		d, _, errOut := bodyDeps()
		rc := run([]string{"body", "default"}, d)
		_, present := readDrop(t)
		if present == c.gone || rc != 0 {
			t.Errorf("%s: present=%v rc=%d err=%q", c.name, present, rc, errOut)
		}
		if c.gone && !strings.Contains(errOut.String(), "WARNING") {
			t.Errorf("%s: removal not loud: %q", c.name, errOut)
		}
		if has(f.calls, "systemctl reload cfm-edge.service") || has(f.calls, "cfm-edge -t") {
			t.Errorf("%s: calls %v", c.name, f.calls)
		}
	}
}

// A file written between `default`'s read and its write (an operator's
// `off`) wins: default never replaces a file.
func TestBodyDefaultNeverReplacesAFile(t *testing.T) {
	f := &bodyFake{V: vWith, active: "active"}
	setupBody(t, f)
	d, out, _ := bodyDeps()
	d.body = func() bodyState {
		s := readBodyState()
		// the operator's off lands right after the read
		if err := os.WriteFile(bodyDropIn, []byte(bodyOffText), 0o644); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if rc := run([]string{"body", "default"}, d); rc != 0 || !strings.Contains(out.String(), "appeared meanwhile") {
		t.Errorf("rc=%d out=%q", rc, out)
	}
	if got, _ := readDrop(t); got != bodyOffText {
		t.Errorf("the operator's OFF marker was replaced: %q", got)
	}
}

// The OFF marker is "off" only while it holds no directive.
func TestBodyOffMarkerWithADirectiveIsNotOff(t *testing.T) {
	f := &bodyFake{V: vWith, active: "active"}
	setupBody(t, f)
	if err := os.WriteFile(bodyDropIn, []byte(bodyOffText+"cfm_body on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s := readBodyState(); s.file != bodyFileOther {
		t.Errorf("want the operator's own, got %v", s.file)
	}
}

// A file replaced between default's read and the refresh (an operator's
// `off`) is left as it is.
func TestBodyDefaultRefreshLeavesAFileChangedMeanwhile(t *testing.T) {
	f := &bodyFake{V: vWith, active: "active"}
	setupBody(t, f)
	if err := os.WriteFile(bodyDropIn, []byte(bodyMarker+" (old)\ncfm_body on;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d, out, _ := bodyDeps()
	d.body = func() bodyState {
		st := readBodyState()
		if err := os.WriteFile(bodyDropIn, []byte(bodyOffText), 0o644); err != nil {
			t.Fatal(err)
		}
		return st
	}
	if rc := run([]string{"body", "default"}, d); rc != 0 || !strings.Contains(out.String(), "changed meanwhile") {
		t.Errorf("rc=%d out=%q", rc, out)
	}
	if got, _ := readDrop(t); got != bodyOffText {
		t.Errorf("the operator's OFF marker was replaced: %q", got)
	}
}
