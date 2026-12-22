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
	oldSym, oldProc := wafHasSymbol, wafProcRoot
	t.Cleanup(func() {
		wafDropIn, wafRulesFile, bodyEdgeBin, bodyRun = oldDrop, oldRules, oldBin, oldRun
		wafHasSymbol, wafProcRoot = oldSym, oldProc
	})
	// the fake binaries are not ELF: their "symbols" are the words in them
	wafHasSymbol = func(path, sym string) (bool, error) {
		b, err := os.ReadFile(path)
		if err != nil {
			return false, err
		}
		return strings.Contains(string(b), " "+sym), nil
	}
	wafProcRoot = filepath.Join(dir, "proc")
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
	if err := os.MkdirAll(filepath.Join(wafProcRoot, "4242"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wafProcRoot, "4242", "exe"), []byte(master), 0o755); err != nil {
		t.Fatal(err)
	}
	bodyRun = func(name string, args ...string) ([]byte, error) {
		call := filepath.Base(name) + " " + strings.Join(args, " ")
		f.calls = append(f.calls, call)
		switch call {
		case "cfm-edge -t":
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
	if rc := runWaf([]string{"off"}, d); rc != 0 || !strings.Contains(out.String(), "already off") {
		t.Fatalf("off without a file: rc=%d out=%q", rc, out)
	}
	if err := os.WriteFile(wafDropIn, []byte(wafDropInText()), 0o644); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	if rc := runWaf([]string{"off"}, d); rc != 0 {
		t.Fatalf("off: rc=%d err=%s", rc, errOut)
	}
	if _, ok := wafDrop(t); ok {
		t.Error("the drop-in is still there")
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
	if _, ok := wafDrop(t); ok {
		t.Error("off without the engine left the drop-in")
	}
}

func TestWafSummary(t *testing.T) {
	for _, c := range []struct {
		s    wafState
		want string
		bad  bool
	}{
		{wafState{file: wafFileNone, engine: wafEngineYes}, "off (cfm edge waf on", false},
		{wafState{file: wafFileNone, engine: wafEngineNo}, "off (this cfm-edge has no native WAF engine)", false},
		{wafState{file: wafFileCFM, engine: wafEngineNo}, "BROKEN", true},
		{wafState{file: wafFileCFM, engine: wafEngineYes}, "on (", false},
		{wafState{file: wafFileOther, engine: wafEngineYes}, "the operator's own drop-in", false},
		{wafState{file: wafFileCFM, engine: wafEngineUnknown, engErr: errors.New("x")}, "UNKNOWN", true},
		{wafState{file: wafFileUnreadable, fileErr: errors.New("x")}, "UNKNOWN", true},
	} {
		got, bad := wafSummary(c.s)
		if !strings.Contains(got, c.want) || bad != c.bad {
			t.Errorf("%+v: %q bad=%v", c.s, got, bad)
		}
	}
}
