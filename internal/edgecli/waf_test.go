package edgecli

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// wafFake is the outside world of `cfm edge waf`: the cfm-edge binary (with
// or without the engine's symbol), its -t output, systemd's is-active and
// reload. Every call is recorded.
type wafFake struct {
	engine    bool
	masterOld bool // the running master runs a binary without the engine
	tOut      string
	tErr      bool
	active    string
	reloadOK  bool
	calls     []string
}

// wafTestRules: a rule for engine 1 and one for engine 2.
const wafTestRules = `{"version":1,"rules":[{"id":416},{"id":402,"engine_min":2}]}`

var wafTestSHA = fmt.Sprintf("%x", sha256.Sum256([]byte(wafTestRules)))

var wafLoadOK = "nginx: [warn] 1#1: ngx_cfm: cfm_waf_rules /usr/share/cfm/configs/cfm-waf.rules: engine=2 sha256=" +
	wafTestSHA + " set=" + wafTestSHA[:12] + " window=32768 loaded=2\n" +
	"nginx: configuration file /etc/cfm-edge/nginx.conf test is successful\n"

func setupWaf(t *testing.T, f *wafFake) string {
	t.Helper()
	dir := t.TempDir()
	oldDrop, oldRules, oldBin, oldRun := wafDropIn, wafRulesFile, bodyEdgeBin, bodyRun
	oldSym, oldProc := edgeHasSymbol, edgeProcRoot
	t.Cleanup(func() {
		wafDropIn, wafRulesFile, bodyEdgeBin, bodyRun = oldDrop, oldRules, oldBin, oldRun
		edgeHasSymbol, edgeProcRoot = oldSym, oldProc
	})
	// the fake binaries are not ELF: their "symbols" are the words in them
	edgeHasSymbol = func(path, sym string) (bool, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return false, err
		}
		return strings.Contains(string(b), " "+sym), nil
	}
	edgeProcRoot = filepath.Join(dir, "proc")
	wafDropIn = filepath.Join(dir, "cfm-waf.conf")
	wafRulesFile = filepath.Join(dir, "cfm-waf.rules")
	if err := os.WriteFile(wafRulesFile, []byte(wafTestRules), 0o644); err != nil {
		t.Fatal(err)
	}
	bodyEdgeBin = filepath.Join(dir, "cfm-edge")
	bin := "\x7fELF ngx_http_cfm_module cfm_certs_lookup_v1"
	if f.engine {
		bin += " cfm_waf_loaded_v1 cfm_waf_v1"
	}
	if err := os.WriteFile(bodyEdgeBin, []byte(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	master := bin
	if f.masterOld {
		master = "\x7fELF ngx_http_cfm_module"
	}
	if err := os.MkdirAll(filepath.Join(edgeProcRoot, "4242"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(edgeProcRoot, "4242", "exe"), []byte(master), 0o755); err != nil {
		t.Fatal(err)
	}
	bodyRun = func(name string, args ...string) ([]byte, error) {
		call := filepath.Base(name) + " " + strings.Join(args, " ")
		f.calls = append(f.calls, call)
		switch call {
		case "cfm-edge -t", "cfm-edge -e /dev/null -t":
			if f.tErr {
				return []byte("nginx: [emerg] unknown directive \"cfm_waf_rules\"\n"), errors.New("exit status 1")
			}
			return []byte(f.tOut), nil
		case "systemctl is-active cfm-edge.service":
			return []byte(f.active + "\n"), nil
		case "systemctl show -p MainPID --value cfm-edge.service":
			return []byte("4242\n"), nil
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

func wafDeps() (deps, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	d := deps{out: &out, errOut: &errOut, waf: readWafState}
	d.setWaf = func(on bool) int { return setWaf(d, on) }
	return d, &out, &errOut
}

func wafDrop(t *testing.T) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(wafDropIn)
	if errors.Is(err, os.ErrNotExist) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

func TestWafOnWritesTestsReloads(t *testing.T) {
	f := &wafFake{engine: true, tOut: wafLoadOK, active: "active", reloadOK: true}
	setupWaf(t, f)
	d, out, errOut := wafDeps()
	if rc := runWaf([]string{"on"}, d); rc != 0 {
		t.Fatalf("rc=%d err=%s", rc, errOut)
	}
	got, ok := wafDrop(t)
	if !ok || got != wafDropInText() || !strings.Contains(got, "cfm_waf_rules "+wafRulesFile+";") {
		t.Fatalf("drop-in = %q", got)
	}
	want := "systemctl is-active cfm-edge.service|systemctl show -p MainPID --value cfm-edge.service|cfm-edge -t|systemctl reload cfm-edge.service|systemctl is-active cfm-edge.service|systemctl show -p MainPID --value cfm-edge.service"
	if strings.Join(f.calls, "|") != want {
		t.Errorf("calls %v", f.calls)
	}
	if !strings.Contains(out.String(), "Native WAF: on (") {
		t.Errorf("out %q", out)
	}
	// on again: tested and reloaded again (a failed reload is retried)
	f.calls = nil
	if rc := runWaf([]string{"on"}, d); rc != 0 || strings.Join(f.calls, "|") != want {
		t.Errorf("second on: rc=%d calls %v", rc, f.calls)
	}
}

// A rule for a newer engine is left out as expected: `on` goes through and
// names it, whatever reason the engine printed.
func TestWafOnAnOlderEngine(t *testing.T) {
	f := &wafFake{engine: true, active: "active", reloadOK: true,
		tOut: strings.NewReplacer("engine=2", "engine=1", "loaded=2", "loaded=1 not_loaded=402:rule%3A%20unknown%20field%20legs").Replace(wafLoadOK)}
	setupWaf(t, f)
	d, out, errOut := wafDeps()
	if rc := runWaf([]string{"on"}, d); rc != 0 {
		t.Fatalf("rc=%d err=%s", rc, errOut)
	}
	if !strings.Contains(out.String(), "left out, for a newer cfm-edge: 402") {
		t.Errorf("out %q", out)
	}
	// a rules file CFM cannot read: refused before anything is written
	setupWaf(t, f)
	f.calls = nil
	if err := os.WriteFile(wafRulesFile, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rc := runWaf([]string{"on"}, d); rc != 1 || !strings.Contains(errOut.String(), "cannot use the rules file") {
		t.Errorf("a broken file: rc=%d err=%q", rc, errOut)
	}
	if _, ok := wafDrop(t); ok || strings.Contains(strings.Join(f.calls, "|"), "reload") {
		t.Errorf("a broken file: a drop-in or a reload (%v)", f.calls)
	}
}

func TestWafOnRefusals(t *testing.T) {
	cases := []struct {
		name string
		f    wafFake
		want string
	}{
		{"no engine", wafFake{engine: false, active: "active"}, "no native WAF engine"},
		{"not running", wafFake{engine: true, active: "inactive"}, "is not running"},
		{"old master", wafFake{engine: true, masterOld: true, active: "active"}, "the running master (pid 4242) lacks cfm_waf_v1"},
	}
	for _, c := range cases {
		f := c.f
		setupWaf(t, &f)
		d, _, errOut := wafDeps()
		if rc := runWaf([]string{"on"}, d); rc != 1 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%s: rc=%d err=%q", c.name, rc, errOut)
		}
		if _, ok := wafDrop(t); ok {
			t.Errorf("%s: a drop-in was written", c.name)
		}
		for _, call := range f.calls {
			if strings.HasPrefix(call, "systemctl reload") || strings.HasPrefix(call, "cfm-edge -t") {
				t.Errorf("%s: ran %q", c.name, call)
			}
		}
	}
}

// A rule the engine leaves out, no rule loaded, no load line or a failed
// test: `on` puts the old state back and never reloads.
func TestWafOnPutsBackOnAProblem(t *testing.T) {
	for _, c := range []struct {
		name, tOut string
		tErr       bool
		want       string
	}{
		{"not_loaded", strings.Replace(wafLoadOK, "loaded=2", "loaded=1 not_loaded=416:where.t%20args", 1), false, "left rules out"},
		// an engine 1 that lost 416 as well as the rule that is not for it
		{"engine 1, 416 lost", strings.NewReplacer("engine=2", "engine=1", "loaded=2", "loaded=0 not_loaded=402:x").Replace(wafLoadOK), false, "engine 1 loaded 0 rules, and 1 of"},
		{"another file", strings.Replace(wafLoadOK, wafTestSHA, strings.Repeat("0", 64), 1), false, "another rules file"},
		{"error", strings.Replace(wafLoadOK, "loaded=2", "loaded=0 error=not%20JSON", 1), false, "loaded no rule"},
		{"none", strings.Replace(wafLoadOK, "loaded=2", "loaded=0", 1), false, "engine 2 loaded 0 rules, and 2 of"},
		{"no load line", "nginx: configuration file /etc/cfm-edge/nginx.conf test is successful\n", false, "no cfm_waf_rules load line"},
		{"-t fails", "", true, "-t failed"},
	} {
		f := &wafFake{engine: true, tOut: c.tOut, tErr: c.tErr, active: "active", reloadOK: true}
		setupWaf(t, f)
		d, _, errOut := wafDeps()
		if rc := runWaf([]string{"on"}, d); rc != 1 || !strings.Contains(errOut.String(), c.want) {
			t.Errorf("%s: rc=%d err=%q", c.name, rc, errOut)
		}
		if _, ok := wafDrop(t); ok {
			t.Errorf("%s: the drop-in stayed", c.name)
		}
		for _, call := range f.calls {
			if strings.HasPrefix(call, "systemctl reload") {
				t.Errorf("%s: reloaded", c.name)
			}
		}
	}
	// the operator's own file is put back as it was
	f := &wafFake{engine: true, tOut: strings.Replace(wafLoadOK, "loaded=2", "loaded=0", 1), active: "active"}
	setupWaf(t, f)
	own := "cfm_waf_rules /etc/my.rules;\n"
	if err := os.WriteFile(wafDropIn, []byte(own), 0o644); err != nil {
		t.Fatal(err)
	}
	d, _, _ := wafDeps()
	if rc := runWaf([]string{"on"}, d); rc != 1 {
		t.Errorf("own file: rc=%d", rc)
	}
	if got, _ := wafDrop(t); got != own {
		t.Errorf("own file not put back: %q", got)
	}
}

func TestWafOff(t *testing.T) {
	f := &wafFake{engine: true, tOut: "test is successful\n", active: "active", reloadOK: true}
	setupWaf(t, f)
	d, out, errOut := wafDeps()
	// without a file the decision is recorded, and nothing is tested or reloaded
	if rc := runWaf([]string{"off"}, d); rc != 0 || !strings.Contains(out.String(), "recorded") {
		t.Fatalf("off without a file: rc=%d out=%q", rc, out)
	}
	if got, _ := wafDrop(t); got != wafOffText || strings.Contains(strings.Join(f.calls, "|"), "-t") {
		t.Fatalf("off without a file: %q, calls %v", got, f.calls)
	}
	if rc := runWaf([]string{"off"}, d); rc != 0 || !strings.Contains(out.String(), "already off") {
		t.Fatalf("off twice: rc=%d out=%q", rc, out)
	}
	if err := os.WriteFile(wafDropIn, []byte(wafDropInText()), 0o644); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if rc := runWaf([]string{"off"}, d); rc != 0 {
		t.Fatalf("off: rc=%d err=%s", rc, errOut)
	}
	if got, _ := wafDrop(t); got != wafOffText {
		t.Errorf("after off: %q", got)
	}
	if strings.Join(f.calls, "|") != "systemctl is-active cfm-edge.service|systemctl show -p MainPID --value cfm-edge.service|cfm-edge -t|systemctl reload cfm-edge.service|systemctl is-active cfm-edge.service|systemctl show -p MainPID --value cfm-edge.service" {
		t.Errorf("calls %v", f.calls)
	}
	// off works without the engine too (the way out of a downgrade)
	f2 := &wafFake{engine: false, tOut: "test is successful\n", active: "active", reloadOK: true}
	setupWaf(t, f2)
	if err := os.WriteFile(wafDropIn, []byte(wafDropInText()), 0o644); err != nil {
		t.Fatal(err)
	}
	d2, _, _ := wafDeps()
	if rc := runWaf([]string{"status"}, d2); rc != 1 {
		t.Errorf("status of a drop-in without the engine: rc=%d, want 1 (BROKEN)", rc)
	}
	if rc := runWaf([]string{"off"}, d2); rc != 0 {
		t.Errorf("off without the engine: rc=%d", rc)
	}
	if got, _ := wafDrop(t); got != wafOffText {
		t.Errorf("off without the engine: %q", got)
	}
	// a marker someone added the directive to is not off
	if err := os.WriteFile(wafDropIn, []byte(wafOffText+"cfm_waf_rules /x;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if s := readWafState(); s.file != dropOther {
		t.Errorf("a marker with the directive reads as %v", s.file)
	}
}

// The default: on where nothing was decided, no reload; every decision stays.
func TestWafDefault(t *testing.T) {
	own := "cfm_waf_rules /etc/my.rules;\n"
	for name, c := range map[string]struct {
		f               wafFake
		had, want, says string
		rc              int
		tested, noRules bool
	}{
		"a running edge":       {f: wafFake{engine: true, tOut: wafLoadOK, active: "active"}, want: "on", tested: true, says: "turned on by default"},
		"not running yet":      {f: wafFake{engine: true, tOut: wafLoadOK, active: "inactive"}, want: "on", tested: true, says: "turned on by default"},
		"an older cfm-edge":    {f: wafFake{active: "active"}, says: "no native WAF engine"},
		"an older one running": {f: wafFake{engine: true, masterOld: true, active: "active"}, says: "the running master"},
		"a failed test":        {f: wafFake{engine: true, tErr: true, active: "active"}, rc: 1, tested: true, says: "took"},
		"a rule left out":      {f: wafFake{engine: true, tOut: strings.Replace(wafLoadOK, "loaded=2", "loaded=1 not_loaded=416:x", 1), active: "active"}, rc: 1, tested: true, says: "left rules out"},
		"no rules file":        {f: wafFake{engine: true, active: "active"}, noRules: true, rc: 1, says: "cannot use the rules file"},
		"off":                  {f: wafFake{engine: true, active: "active"}, had: wafOffText, want: wafOffText, says: "keeps it off"},
		"on":                   {f: wafFake{engine: true, active: "active"}, had: "on", want: "on", says: "decided"},
		"the operator's own":   {f: wafFake{engine: true, active: "active"}, had: own, want: own, says: "decided"},
	} {
		t.Run(name, func(t *testing.T) {
			setupWaf(t, &c.f)
			d, out, errOut := wafDeps()
			if c.had == "on" {
				c.had = wafDropInText()
			}
			if c.want == "on" {
				c.want = wafDropInText()
			}
			if c.had != "" {
				if err := os.WriteFile(wafDropIn, []byte(c.had), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if c.noRules {
				if err := os.Remove(wafRulesFile); err != nil {
					t.Fatal(err)
				}
			}
			rc := runWaf([]string{"default"}, d)
			got, _ := wafDrop(t)
			calls := strings.Join(c.f.calls, "|")
			if rc != c.rc || got != c.want || !strings.Contains(out.String()+errOut.String(), c.says) {
				t.Errorf("rc=%d drop=%q\n%s%s", rc, got, out, errOut)
			}
			if strings.Contains(calls, "cfm-edge -e /dev/null -t") != c.tested || strings.Contains(calls, "reload") {
				t.Errorf("calls %v", c.f.calls)
			}
		})
	}
}

func TestWafSummary(t *testing.T) {
	for _, c := range []struct {
		s    dropState
		want string
		bad  bool
	}{
		{dropState{file: dropNone, engine: engineYes}, "off (not decided", false},
		{dropState{file: dropOff, engine: engineNo}, "keeps it off", false},
		{dropState{file: dropNone, engine: engineNo}, "off (this cfm-edge has no native WAF engine)", false},
		{dropState{file: dropCFM, engine: engineNo}, "BROKEN", true},
		{dropState{file: dropCFM, engine: engineYes}, "on (", false},
		{dropState{file: dropOther, engine: engineYes}, "the operator's own drop-in", false},
		{dropState{file: dropCFM, engine: engineUnknown, engErr: errors.New("x")}, "UNKNOWN", true},
		{dropState{file: dropUnreadable, fileErr: errors.New("x")}, "UNKNOWN", true},
	} {
		got, bad := wafSummary(c.s)
		if !strings.Contains(got, c.want) || bad != c.bad {
			t.Errorf("%+v: %q bad=%v", c.s, got, bad)
		}
	}
	// CFM's drop-in with an older comment is nothing to act on; one that names another rules
	// file is
	setupWaf(t, &wafFake{engine: true})
	for path, older := range map[string]bool{wafRulesFile: false, "/another.rules": true} {
		if err := os.WriteFile(wafDropIn, []byte(wafMarker+" (old)\n# as it was said then\ncfm_waf_rules "+path+";\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		s := readWafState()
		got, bad := wafSummary(s)
		if s.file != dropCFMOld || bad || !strings.HasPrefix(got, "on (") || strings.Contains(got, "an older text") != older {
			t.Errorf("%s: %v %q bad=%v", path, s.file, got, bad)
		}
	}
}
