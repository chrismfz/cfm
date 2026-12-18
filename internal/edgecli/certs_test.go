package edgecli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgecerts"
)

// certsFake is the outside world of `cfm edge certs`: the binaries (as
// symbol answers), the master, cfm-edge -t, systemd's reload, and the lines
// the new workers write after a reload.
type certsFake struct {
	active    bool
	bin       bool  // the installed binary exports the symbol
	binErr    error // it could not be read
	pid       int
	master    bool // the running master exports the symbol
	masterErr error
	tErr      bool
	reloadOK  bool
	logLines  []string // appended to the error log by a successful reload
	calls     []string
}

const canaryDropIn = `# cfm-edge native cert store, shadow (canary).
cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json interval=5s;
`

func setupCerts(t *testing.T, f *certsFake, dropIn string) (deps, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	oDrop, oBin, oRun, oLog, oWait, oPoll := edgecerts.DropIn, bodyEdgeBin, bodyRun, certsErrorLog, certsConfirmWait, certsPoll
	t.Cleanup(func() {
		edgecerts.DropIn, bodyEdgeBin, bodyRun, certsErrorLog, certsConfirmWait, certsPoll = oDrop, oBin, oRun, oLog, oWait, oPoll
	})
	edgecerts.DropIn = filepath.Join(dir, "cfm-certs.conf")
	if dropIn != "" {
		if err := os.WriteFile(edgecerts.DropIn, []byte(dropIn), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	bodyEdgeBin = filepath.Join(dir, "cfm-edge")
	if err := os.WriteFile(bodyEdgeBin, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	certsErrorLog = filepath.Join(dir, "error.log")
	if err := os.WriteFile(certsErrorLog, []byte("2026/12/18 old line\n"+certsLineOn+" (an OLD worker)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	certsConfirmWait, certsPoll = 300*time.Millisecond, 10*time.Millisecond
	bodyRun = func(name string, args ...string) ([]byte, error) {
		call := filepath.Base(name) + " " + strings.Join(args, " ")
		f.calls = append(f.calls, call)
		switch call {
		case "cfm-edge -t":
			if f.tErr {
				return []byte("nginx: [emerg] invalid parameter \"serve=on\"\n"), errors.New("exit status 1")
			}
			return []byte("test is successful\n"), nil
		case "systemctl reload cfm-edge.service":
			if !f.reloadOK {
				return []byte("Job failed\n"), errors.New("exit status 1")
			}
			lf, err := os.OpenFile(certsErrorLog, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range f.logLines {
				_, _ = lf.WriteString(l + "\n")
			}
			_ = lf.Close()
			return nil, nil
		}
		t.Fatalf("unexpected command %q", call)
		return nil, nil
	}
	var out, errOut bytes.Buffer
	d := deps{out: &out, errOut: &errOut}
	d.certs = func() certsState {
		var s certsState
		s.ReadFile()
		s.active = f.active
		s.BinServe, s.BinErr = f.bin, f.binErr
		if f.active {
			s.MasterPID = f.pid
			s.MasterServe, s.MasterExErr = f.master, f.masterErr
			s.MasterExe = "/usr/sbin/cfm-edge"
		}
		return s
	}
	d.setServe = func(on bool) int { return setServe(d, on) }
	return d, &out, &errOut
}

func dropText(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(edgecerts.DropIn)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func healthyCerts() *certsFake {
	return &certsFake{active: true, bin: true, pid: 42, master: true, reloadOK: true,
		logLines: []string{"2026/12/18 [warn] 9#0: [lua] " + certsLineOn + " (serve=on)", "2026/12/18 [warn] 10#0: [lua] " + certsLineOn + " (serve=on)"}}
}

func TestCertsServeOnConfirmed(t *testing.T) {
	f := healthyCerts()
	d, out, errOut := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "serve", "on"}, d); rc != 0 {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
	want := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s serve=on;", 1)
	if got := dropText(t); got != want {
		t.Fatalf("drop-in:\n%s", got)
	}
	if fi, _ := os.Stat(edgecerts.DropIn); fi.Mode().Perm() != 0o640 {
		t.Errorf("mode not kept: %v", fi.Mode().Perm())
	}
	if !has(f.calls, "cfm-edge -t") || !has(f.calls, "systemctl reload cfm-edge.service") {
		t.Fatalf("calls %v", f.calls)
	}
	// the OLD worker's line before the reload is not counted
	if !strings.Contains(out.String(), "2 worker(s) confirmed") {
		t.Fatalf("out=%q", out)
	}
}

func TestCertsServeOnNoHandshakeYet(t *testing.T) {
	f := healthyCerts()
	f.logLines = nil
	d, out, _ := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "serve", "on"}, d); rc != 0 || !strings.Contains(out.String(), "no worker has had a handshake yet") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
}

func TestCertsServeOnWorkerTurnedOff(t *testing.T) {
	f := healthyCerts()
	f.logLines = append(f.logLines, "2026/12/18 [error] 9#0: [lua] "+certsLineSetFail+" sni=a.example: the Lua's pair served")
	d, _, errOut := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "serve", "on"}, d); rc != 1 || !strings.Contains(errOut.String(), "went off or a set failed") {
		t.Fatalf("rc=%d err=%q", rc, errOut)
	}
}

// Every refusal changes nothing and runs nothing.
func TestCertsServeOnRefusals(t *testing.T) {
	cases := map[string]struct {
		mod    func(*certsFake)
		dropIn string
		want   string
	}{
		"no drop-in":            {nil, "", "the native store is off"},
		"edge down":             {func(f *certsFake) { f.active = false }, canaryDropIn, "is not running"},
		"installed lacks":       {func(f *certsFake) { f.bin = false }, canaryDropIn, "upgrade cfm-edge first"},
		"installed unreadable":  {func(f *certsFake) { f.binErr = errors.New("EACCES") }, canaryDropIn, "cannot tell"},
		"master lacks":          {func(f *certsFake) { f.master = false }, canaryDropIn, "restart the edge into the new binary"},
		"master unreadable":     {func(f *certsFake) { f.masterErr = errors.New("EACCES") }, canaryDropIn, "cannot read the running master"},
		"no master":             {func(f *certsFake) { f.pid = 0 }, canaryDropIn, "has no main process"},
		"a shape it won't edit": {nil, "cfm_certs_shadow /d.json;\ncfm_body on;\n", "edit it by hand"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := healthyCerts()
			if c.mod != nil {
				c.mod(f)
			}
			d, _, errOut := setupCerts(t, f, c.dropIn)
			if rc := run([]string{"certs", "serve", "on"}, d); rc != 1 || !strings.Contains(errOut.String(), c.want) {
				t.Fatalf("rc=%d err=%q", rc, errOut)
			}
			if len(f.calls) != 0 {
				t.Fatalf("ran %v", f.calls)
			}
			if c.dropIn != "" && dropText(t) != c.dropIn {
				t.Fatalf("changed the drop-in: %q", dropText(t))
			}
			if c.dropIn == "" {
				if _, err := os.Stat(edgecerts.DropIn); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("created a drop-in")
				}
			}
		})
	}
}

func TestCertsServeOnTestOrReloadFailsPutsBack(t *testing.T) {
	for _, name := range []string{"test", "reload"} {
		t.Run(name, func(t *testing.T) {
			f := healthyCerts()
			if name == "test" {
				f.tErr = true
			} else {
				f.reloadOK = false
			}
			d, _, errOut := setupCerts(t, f, canaryDropIn)
			if rc := run([]string{"certs", "serve", "on"}, d); rc != 1 {
				t.Fatalf("rc=%d", rc)
			}
			if got := dropText(t); got != canaryDropIn {
				t.Fatalf("not put back: %q", got)
			}
			if !strings.Contains(errOut.String(), "put "+edgecerts.DropIn+" back") {
				t.Fatalf("err=%q", errOut)
			}
			if name == "test" && has(f.calls, "systemctl reload cfm-edge.service") {
				t.Fatal("reloaded after a failed test")
			}
		})
	}
}

func TestCertsServeOff(t *testing.T) {
	on := strings.Replace(canaryDropIn, "interval=5s;", "serve=on interval=5s;", 1)
	// off works with an older binary: it is the way out of a mismatch
	f := healthyCerts()
	f.bin, f.master = false, false
	d, out, errOut := setupCerts(t, f, on)
	if rc := run([]string{"certs", "serve", "off"}, d); rc != 0 {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
	if got := dropText(t); got != canaryDropIn || strings.Contains(got, "serve=") {
		t.Fatalf("off wrote %q (never serve=off)", got)
	}
	if !has(f.calls, "systemctl reload cfm-edge.service") {
		t.Fatalf("calls %v", f.calls)
	}
	// already off: nothing runs
	f2 := healthyCerts()
	d2, out2, _ := setupCerts(t, f2, canaryDropIn)
	if rc := run([]string{"certs", "serve", "off"}, d2); rc != 0 || len(f2.calls) != 0 || !strings.Contains(out2.String(), "already not serving") {
		t.Fatalf("rc=%d calls=%v out=%q", rc, f2.calls, out2)
	}
	// edge down: written, tested, nothing reloaded
	f3 := healthyCerts()
	f3.active = false
	d3, out3, _ := setupCerts(t, f3, on)
	if rc := run([]string{"certs", "serve", "off"}, d3); rc != 0 || has(f3.calls, "systemctl reload cfm-edge.service") || dropText(t) != canaryDropIn {
		t.Fatalf("rc=%d calls=%v out=%q", rc, f3.calls, out3)
	}
	// a failed test keeps serve= removed and reloads nothing
	f4 := healthyCerts()
	f4.tErr = true
	d4, _, err4 := setupCerts(t, f4, on)
	if rc := run([]string{"certs", "serve", "off"}, d4); rc != 1 || dropText(t) != canaryDropIn || has(f4.calls, "systemctl reload cfm-edge.service") {
		t.Fatalf("rc=%d calls=%v err=%q", rc, f4.calls, err4)
	}
}

func TestCertsServeOnAlreadyOn(t *testing.T) {
	on := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s serve=on;", 1)
	f := healthyCerts()
	d, out, _ := setupCerts(t, f, on)
	if rc := run([]string{"certs", "serve", "on"}, d); rc != 0 || len(f.calls) != 0 || !strings.Contains(out.String(), "already serving") {
		t.Fatalf("rc=%d calls=%v out=%q", rc, f.calls, out)
	}
}

func TestCertsStatus(t *testing.T) {
	on := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s serve=on;", 1)
	cases := []struct {
		name   string
		dropIn string
		mod    func(*certsFake)
		rc     int
		want   string
	}{
		{"off", "", nil, 0, "off (no "},
		{"shadow", canaryDropIn, nil, 0, "shadow (serves nothing)"},
		{"shadow, old binary", canaryDropIn, func(f *certsFake) { f.bin, f.master = false, false }, 0, "shadow (serves nothing)"},
		{"serving", on, nil, 0, "SERVING"},
		{"serving, installed lacks", on, func(f *certsFake) { f.bin = false }, 1, "BROKEN: the installed"},
		{"serving, master lacks", on, func(f *certsFake) { f.master = false }, 1, "BROKEN: the running master"},
		{"serving, unknown", on, func(f *certsFake) { f.binErr = errors.New("EACCES") }, 1, "UNKNOWN"},
		{"unreadable shape", "garbage;\n", nil, 1, "UNKNOWN"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := healthyCerts()
			if c.mod != nil {
				c.mod(f)
			}
			d, out, _ := setupCerts(t, f, c.dropIn)
			if rc := run([]string{"certs"}, d); rc != c.rc || !strings.Contains(out.String(), c.want) {
				t.Fatalf("rc=%d out=%q", rc, out)
			}
			if len(f.calls) != 0 {
				t.Fatalf("status ran %v", f.calls)
			}
		})
	}
}

func TestCertsUsageErrors(t *testing.T) {
	f := healthyCerts()
	d, _, _ := setupCerts(t, f, canaryDropIn)
	for _, args := range [][]string{{"certs", "serve"}, {"certs", "serve", "maybe"}, {"certs", "serve", "on", "x"}, {"certs", "nope"}, {"certs", "status", "x"}} {
		if rc := run(args, d); rc != 2 {
			t.Errorf("%q: rc=%d", args, rc)
		}
	}
	if len(f.calls) != 0 || dropText(t) != canaryDropIn {
		t.Fatalf("a usage error ran %v", f.calls)
	}
}
