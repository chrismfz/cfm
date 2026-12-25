package edgecli

import (
	"bytes"
	"errors"
	"fmt"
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
	blob      bool  // ... and cfm_certs_blob_v1 (blob=)
	parse     bool  // ... and cfm_certs_parse_v1 (parse=)
	native    bool  // ... and cfm_certs_callback_v1 (callback=)
	noGuard   bool  // the installed cfm-edge has no downgrade guard
	binErr    error // it could not be read
	pid       int
	master    bool   // the running master exports the symbol
	mblob     bool   // ... and cfm_certs_blob_v1
	mparse    bool   // ... and cfm_certs_parse_v1
	mnative   bool   // ... and cfm_certs_callback_v1
	alone     bool   // the installed binary and the master export cfm_certs_alone_v1
	own       bool   // the installed binary and the master export cfm_certs_own_v1
	onReload  func() // called once, after the reload wrote its log lines
	health    string // the daemon's edge-health report, "" = it does not answer
	masterErr error
	tErr      bool
	reloadOK  bool
	logLines  []string // appended to the error log by a successful reload
	later     string   // appended a few polls after the reload
	kids      []int    // the master's children before the reload (old workers)
	calls     []string
}

const canaryDropIn = `# cfm-edge native cert store, shadow (canary).
cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json interval=5s;
`

func setupCerts(t *testing.T, f *certsFake, dropIn string) (deps, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	oMain := edgecerts.MainConf
	t.Cleanup(func() { edgecerts.MainConf = oMain })
	edgecerts.MainConf = filepath.Join(dir, "nginx.conf")
	oDrop, oBin, oRun, oLog, oWait, oPoll, oKids := edgecerts.DropIn, bodyEdgeBin, bodyRun, certsErrorLog, certsConfirmWait, certsPoll, certsChildren
	t.Cleanup(func() {
		edgecerts.DropIn, bodyEdgeBin, bodyRun, certsErrorLog, certsConfirmWait, certsPoll, certsChildren = oDrop, oBin, oRun, oLog, oWait, oPoll, oKids
	})
	certsChildren = func(pid int) ([]int, error) {
		if pid != f.pid {
			t.Fatalf("children of %d, master %d", pid, f.pid)
		}
		return f.kids, nil
	}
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
			if later := f.later; later != "" {
				f.later = ""
				log := certsErrorLog
				time.AfterFunc(100*time.Millisecond, func() {
					if lf, err := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0); err == nil {
						_, _ = lf.WriteString(later + "\n")
						_ = lf.Close()
					}
				})
			}
			f.logLines = nil // a second reload (the way back) writes nothing
			if hook := f.onReload; hook != nil {
				f.onReload = nil
				hook()
			}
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
		s.BinBlob = f.blob
		s.BinParse = f.parse
		s.BinCallback = f.native
		s.BinAlone, s.BinOwn = f.alone, f.own
		s.PkgGuard = !f.noGuard
		if f.active {
			s.MasterPID = f.pid
			s.MasterServe, s.MasterExErr = f.master, f.masterErr
			s.MasterBlob = f.mblob
			s.MasterParse = f.mparse
			s.MasterCallback = f.mnative
			s.MasterAlone, s.MasterOwn = f.alone, f.own
			s.MasterExe = "/usr/sbin/cfm-edge"
		}
		return s
	}
	d.setServe = func(on bool) int { return setServe(d, on) }
	d.setBlob = func(on bool) int { return setBlob(d, on) }
	d.setParse = func(on bool) int { return setParse(d, on) }
	d.setNative = func(on bool) int { return setNative(d, on) }
	d.setAlone = func(on bool) int { return setAlone(d, on) }
	d.setOwn = func(on bool) int { return setOwn(d, on) }
	d.check = func(int) ([]byte, error) {
		if f.health == "" {
			return nil, errors.New("connection refused")
		}
		return []byte(f.health), nil
	}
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
		logLines: []string{luaLine("warn", 9, certsLineOn+" (serve=on)"), luaLine("warn", 10, certsLineOn+" (serve=on)")}}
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
	if !strings.Contains(out.String(), "2 new worker(s) confirmed") {
		t.Fatalf("out=%q", out)
	}
}

func TestCertsServeOnNoHandshakeYet(t *testing.T) {
	f := healthyCerts()
	f.logLines = nil
	d, out, _ := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "serve", "on"}, d); rc != 0 || !strings.Contains(out.String(), "no new worker has had a handshake yet") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
}

func TestCertsServeOnWorkerTurnedOff(t *testing.T) {
	f := healthyCerts()
	f.logLines = append(f.logLines, luaLine("error", 9, certsLineSetFail+" sni=a.example: the Lua's pair served"))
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
		"no package guard":      {func(f *certsFake) { f.noGuard = true }, canaryDropIn, "no downgrade guard"},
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

func reloads(calls []string) int {
	n := 0
	for _, c := range calls {
		if c == "systemctl reload cfm-edge.service" {
			n++
		}
	}
	return n
}

// A new worker dying on a signal: the file goes back and the edge is
// reloaded again, at once (serving off); a worker that died before the
// reload (an old one) is not this switch's.
func TestCertsServeOnNewWorkerCrashTurnsItOff(t *testing.T) {
	f := healthyCerts()
	f.kids = []int{3}
	f.logLines = []string{
		"2026/12/18 18:00:00 [alert] 42#42: worker process 3 exited on signal 9",
		"2026/12/18 18:00:01 [alert] 42#42: worker process 11 exited on signal 11 (core dumped)",
	}
	d, _, errOut := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "serve", "on"}, d); rc != 1 {
		t.Fatalf("rc=%d err=%q", rc, errOut)
	}
	if dropText(t) != canaryDropIn || reloads(f.calls) != 2 || !strings.Contains(errOut.String(), "turned off again") {
		t.Fatalf("drop-in %q, calls %v, err %q", dropText(t), f.calls, errOut)
	}
	if strings.Contains(errOut.String(), "worker process 3 ") {
		t.Fatalf("an old worker's death counted: %q", errOut)
	}
	// only an old worker died: not this switch's
	f2 := healthyCerts()
	f2.kids = []int{3}
	f2.logLines = append(f2.logLines, "2026/12/18 18:00:00 [alert] 42#42: worker process 3 exited on signal 9")
	d2, out2, _ := setupCerts(t, f2, canaryDropIn)
	if rc := run([]string{"certs", "serve", "on"}, d2); rc != 0 || reloads(f2.calls) != 1 || !strings.Contains(out2.String(), "SERVING") {
		t.Fatalf("rc=%d calls=%v out=%q", rc, f2.calls, out2)
	}
}

// The master refusing the new configuration ([emerg] after the reload): the
// file goes back to what runs, and nothing is reloaded again.
func TestCertsServeOnRejectedPutsBack(t *testing.T) {
	f := healthyCerts()
	f.logLines = []string{"2026/12/18 18:00:00 [emerg] 42#42: invalid parameter \"serve=on\" in /etc/cfm-edge/cfm-certs.conf:2"}
	d, _, errOut := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "serve", "on"}, d); rc != 1 || dropText(t) != canaryDropIn || reloads(f.calls) != 1 {
		t.Fatalf("rc=%d drop-in %q calls %v err %q", rc, dropText(t), f.calls, errOut)
	}
}

// Lines from workers that ran before the reload (draining with the old
// configuration) are not the new workers'.
func TestCertsConfirmIgnoresOldWorkers(t *testing.T) {
	f := healthyCerts()
	f.kids = []int{3, 4}
	f.logLines = []string{
		luaLine("error", 3, certsLineSetFail+" sni=a.example"),
		luaLine("warn", 4, certsLineOn+" (serve=on)"),
		luaLine("warn", 12, certsLineOn+" (serve=on)"),
	}
	d, out, errOut := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "serve", "on"}, d); rc != 0 || !strings.Contains(out.String(), "1 new worker(s) confirmed") {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
}

// Off works on a drop-in of a shape on refuses (a statement over two lines,
// a hand edit), through StripServe.
func TestCertsServeOffAnyShape(t *testing.T) {
	odd := "cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json\n    serve=on;\n"
	f := healthyCerts()
	d, out, errOut := setupCerts(t, f, odd)
	if rc := run([]string{"certs", "serve", "off"}, d); rc != 0 {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
	if got := dropText(t); got != "cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json\n;\n" {
		t.Fatalf("off wrote %q", got)
	}
	// status says what it can: unknown shape, serve= next to an old binary
	f2 := healthyCerts()
	f2.bin = false
	d2, out2, _ := setupCerts(t, f2, odd)
	if rc := run([]string{"certs"}, d2); rc != 1 || !strings.Contains(out2.String(), "it has serve=") {
		t.Fatalf("rc=%d out=%q", rc, out2)
	}
	// on refuses that shape
	f3 := healthyCerts()
	d3, _, err3 := setupCerts(t, f3, "cfm_certs_shadow /d.json\n interval=5s;\n")
	if rc := run([]string{"certs", "serve", "on"}, d3); rc != 1 || len(f3.calls) != 0 || !strings.Contains(err3.String(), "edit it by hand") {
		t.Fatalf("rc=%d calls=%v err=%q", rc, f3.calls, err3)
	}
}

// A symlinked drop-in: its target is edited, the link stays.
func TestCertsServeSymlinkedDropIn(t *testing.T) {
	f := healthyCerts()
	d, out, errOut := setupCerts(t, f, "")
	target := filepath.Join(filepath.Dir(edgecerts.DropIn), "real.conf")
	if err := os.WriteFile(target, []byte(canaryDropIn), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, edgecerts.DropIn); err != nil {
		t.Fatal(err)
	}
	if rc := run([]string{"certs", "serve", "on"}, d); rc != 0 {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
	if fi, err := os.Lstat(edgecerts.DropIn); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link was replaced")
	}
	b, _ := os.ReadFile(target)
	if !strings.Contains(string(b), "serve=on") {
		t.Fatalf("target %q", b)
	}
	if fi, _ := os.Stat(target); fi.Mode().Perm() != 0o600 {
		t.Fatalf("target mode %v", fi.Mode().Perm())
	}
}

// luaLine is a line as nginx writes sslcollector.lua's ngx.log.
func luaLine(level string, pid int, msg string) string {
	return fmt.Sprintf("2026/12/18 18:00:00 [%s] %d#%d: *77 [lua] sslcollector.lua:1533: serve_on(): %s, context: ssl_certificate_by_lua*", level, pid, pid, msg)
}

// Text a client chose (a URI, a Host) never counts: only nginx's own head
// and a message that starts right after it.
func TestCertsConfirmIgnoresClientText(t *testing.T) {
	f := healthyCerts()
	f.logLines = []string{
		`2026/12/18 18:00:00 [error] 12#12: *5 client intended to send too large body, client: 1.2.3.4, request: "GET /[emerg] HTTP/1.1", host: "a.example"`,
		`2026/12/18 18:00:00 [warn] 12#12: *6 [lua] cfm_waf.lua:884: host=a.example uri=/x worker process 13 exited on signal 11`,
		`2026/12/18 18:00:00 [error] 12#12: *7 request: "GET /` + certsLineSetFail + ` HTTP/1.1"`,
		`2026/12/18 18:00:00 [warn] 12#12: *8 [lua] cfm_panel_tunnel.lua:362: uri=/` + certsLineOn,
		`2026/12/18 18:00:00 [emerg] 12#12: not the master`,
		`[emerg] 42#42: no date: not nginx's head`,
		luaLine("warn", 12, certsLineOn+" (serve=on)"),
	}
	d, out, errOut := setupCerts(t, f, strings.Replace(canaryDropIn, "interval=5s;", "interval=5s;", 1))
	if rc := run([]string{"certs", "serve", "on"}, d); rc != 0 || !strings.Contains(out.String(), "1 new worker(s) confirmed") || reloads(f.calls) != 1 {
		t.Fatalf("rc=%d calls=%v out=%q err=%q", rc, f.calls, out, errOut)
	}
	if !strings.Contains(dropText(t), "serve=on") {
		t.Fatal("client text put the file back")
	}
}

func blobCerts() *certsFake {
	f := healthyCerts()
	f.blob, f.mblob = true, true
	f.logLines = nil
	return f
}

func TestCertsBlobOnOff(t *testing.T) {
	f := blobCerts()
	d, out, errOut := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "blob", "on"}, d); rc != 0 {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
	on := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s blob=on;", 1)
	if got := dropText(t); got != on {
		t.Fatalf("on wrote %q", got)
	}
	if !has(f.calls, "cfm-edge -t") || !has(f.calls, "systemctl reload cfm-edge.service") || !strings.Contains(out.String(), "blob=used") {
		t.Fatalf("calls=%v out=%q", f.calls, out)
	}
	// already on: nothing runs
	f.calls = nil
	out.Reset()
	if rc := run([]string{"certs", "blob", "on"}, d); rc != 0 || len(f.calls) != 0 || !strings.Contains(out.String(), "already blob=on") {
		t.Fatalf("rc=%d calls=%v out=%q", rc, f.calls, out)
	}
	// off works with a binary that lacks the symbol: the way out
	f.blob, f.mblob = false, false
	if rc := run([]string{"certs", "blob", "off"}, d); rc != 0 || dropText(t) != canaryDropIn {
		t.Fatalf("rc=%d drop=%q err=%q", rc, dropText(t), errOut)
	}
	// serve= is left alone by blob
	both := strings.Replace(canaryDropIn, "interval=5s;", "serve=on interval=5s blob=on;", 1)
	f2 := blobCerts()
	d2, _, _ := setupCerts(t, f2, both)
	if rc := run([]string{"certs", "blob", "off"}, d2); rc != 0 || dropText(t) != strings.Replace(canaryDropIn, "interval=5s;", "serve=on interval=5s;", 1) {
		t.Fatalf("rc=%d drop=%q", rc, dropText(t))
	}
}

func TestCertsBlobOnRefusals(t *testing.T) {
	cases := map[string]struct {
		mod  func(*certsFake)
		want string
	}{
		"installed lacks blob": {func(f *certsFake) { f.blob = false }, "lacks cfm_certs_blob_v1"},
		"master lacks blob":    {func(f *certsFake) { f.mblob = false }, "restart the edge into the new binary"},
		"no package guard":     {func(f *certsFake) { f.noGuard = true }, "leave blob= next to a binary"},
		"edge down":            {func(f *certsFake) { f.active = false }, "is not running"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := blobCerts()
			c.mod(f)
			d, _, errOut := setupCerts(t, f, canaryDropIn)
			if rc := run([]string{"certs", "blob", "on"}, d); rc != 1 || !strings.Contains(errOut.String(), c.want) {
				t.Fatalf("rc=%d err=%q", rc, errOut)
			}
			if len(f.calls) != 0 || dropText(t) != canaryDropIn {
				t.Fatalf("ran %v / changed %q", f.calls, dropText(t))
			}
		})
	}
}

func TestCertsBlobOnFailurePutsBack(t *testing.T) {
	for _, name := range []string{"test", "reload"} {
		t.Run(name, func(t *testing.T) {
			f := blobCerts()
			if name == "test" {
				f.tErr = true
			} else {
				f.reloadOK = false
			}
			d, _, errOut := setupCerts(t, f, canaryDropIn)
			if rc := run([]string{"certs", "blob", "on"}, d); rc != 1 || dropText(t) != canaryDropIn || !strings.Contains(errOut.String(), "back as it was") {
				t.Fatalf("rc=%d drop=%q err=%q", rc, dropText(t), errOut)
			}
		})
	}
}

func TestCertsStatusSaysBlob(t *testing.T) {
	f := blobCerts()
	d, out, _ := setupCerts(t, f, strings.Replace(canaryDropIn, "interval=5s;", "interval=5s serve=on blob=on;", 1))
	if rc := run([]string{"certs"}, d); rc != 0 || !strings.Contains(out.String(), "blob=on") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	// a binary without the symbol: BROKEN, and the way out names blob
	f2 := blobCerts()
	f2.blob = false
	d2, out2, _ := setupCerts(t, f2, strings.Replace(canaryDropIn, "interval=5s;", "interval=5s blob=on;", 1))
	if rc := run([]string{"certs"}, d2); rc != 1 || !strings.Contains(out2.String(), "cfm edge certs blob off") {
		t.Fatalf("rc=%d out=%q", rc, out2)
	}
}

func parseCerts() *certsFake {
	f := blobCerts()
	f.parse, f.mparse = true, true
	return f
}

// parse on|off (cfm-edge #96): the same path as blob, its own symbol; the
// other switches are left alone
func TestCertsParseOnOff(t *testing.T) {
	f := parseCerts()
	start := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s serve=on blob=on;", 1)
	d, out, errOut := setupCerts(t, f, start)
	if rc := run([]string{"certs", "parse", "on"}, d); rc != 0 {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
	on := strings.Replace(start, "blob=on;", "blob=on parse=on;", 1)
	if got := dropText(t); got != on {
		t.Fatalf("on wrote %q", got)
	}
	if !has(f.calls, "cfm-edge -t") || !has(f.calls, "systemctl reload cfm-edge.service") || !strings.Contains(out.String(), "parse_ms=") {
		t.Fatalf("calls=%v out=%q", f.calls, out)
	}
	f.calls = nil
	out.Reset()
	if rc := run([]string{"certs", "parse", "on"}, d); rc != 0 || len(f.calls) != 0 || !strings.Contains(out.String(), "already parse=on") {
		t.Fatalf("rc=%d calls=%v out=%q", rc, f.calls, out)
	}
	// off works with a binary that lacks the symbol (the way out)
	f.parse, f.mparse = false, false
	if rc := run([]string{"certs", "parse", "off"}, d); rc != 0 || dropText(t) != start {
		t.Fatalf("rc=%d drop=%q err=%q", rc, dropText(t), errOut)
	}
	out.Reset()
	if rc := run([]string{"certs", "parse", "off"}, d); rc != 0 || !strings.Contains(out.String(), "parse= already off") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
}

func TestCertsParseOnRefusals(t *testing.T) {
	cases := map[string]struct {
		mod  func(*certsFake)
		want string
	}{
		"installed lacks parse": {func(f *certsFake) { f.parse = false }, "lacks cfm_certs_parse_v1"},
		"master lacks parse":    {func(f *certsFake) { f.mparse = false }, "restart the edge into the new binary"},
		"no package guard":      {func(f *certsFake) { f.noGuard = true }, "leave parse= next to a binary"},
		"edge down":             {func(f *certsFake) { f.active = false }, "is not running"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := parseCerts()
			c.mod(f)
			d, _, errOut := setupCerts(t, f, canaryDropIn)
			if rc := run([]string{"certs", "parse", "on"}, d); rc != 1 || !strings.Contains(errOut.String(), c.want) {
				t.Fatalf("rc=%d err=%q", rc, errOut)
			}
			if len(f.calls) != 0 || dropText(t) != canaryDropIn {
				t.Fatalf("ran %v / changed %q", f.calls, dropText(t))
			}
		})
	}
}

func TestCertsParseOnFailurePutsBack(t *testing.T) {
	for _, name := range []string{"test", "reload"} {
		t.Run(name, func(t *testing.T) {
			f := parseCerts()
			if name == "test" {
				f.tErr = true
			} else {
				f.reloadOK = false
			}
			d, _, errOut := setupCerts(t, f, canaryDropIn)
			if rc := run([]string{"certs", "parse", "on"}, d); rc != 1 || dropText(t) != canaryDropIn || !strings.Contains(errOut.String(), "back as it was") {
				t.Fatalf("rc=%d drop=%q err=%q", rc, dropText(t), errOut)
			}
		})
	}
}

func TestCertsStatusSaysParse(t *testing.T) {
	f := parseCerts()
	d, out, _ := setupCerts(t, f, strings.Replace(canaryDropIn, "interval=5s;", "interval=5s parse=on;", 1))
	if rc := run([]string{"certs"}, d); rc != 0 || !strings.Contains(out.String(), "parse=on") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	f2 := parseCerts()
	f2.parse = false
	d2, out2, _ := setupCerts(t, f2, strings.Replace(canaryDropIn, "interval=5s;", "interval=5s blob=on parse=on;", 1))
	if rc := run([]string{"certs"}, d2); rc != 1 || !strings.Contains(out2.String(), "cfm edge certs parse off") || strings.Contains(out2.String(), "blob off") {
		t.Fatalf("rc=%d out=%q", rc, out2)
	}
}

func TestCertsParseUsage(t *testing.T) {
	f := parseCerts()
	d, _, errOut := setupCerts(t, f, canaryDropIn)
	for _, a := range [][]string{{"certs", "parse"}, {"certs", "parse", "yes"}, {"certs", "parse", "on", "x"}} {
		errOut.Reset()
		if rc := run(a, d); rc != 2 || !strings.Contains(errOut.String(), "parse takes on or off") {
			t.Errorf("%v: rc=%d err=%q", a, rc, errOut)
		}
	}
	if len(f.calls) != 0 {
		t.Fatalf("ran %v", f.calls)
	}
}

// loadedLine is cfm-edge's own loaded line, as a worker writes it
func loadedLine(pid int, parseMS string) string {
	return fmt.Sprintf("2026/12/21 10:00:00 [warn] %d#%d: ngx_cfm: cfm_certs_shadow: loaded ver=v1 complete=1 mode=replace exact=1 wild=0 ok=1 fail=0 pairs=1 bytes=9 gen=2 ms=3 reason=reload blob=none blob_ms=0 kept=0 parse_ms=%s", pid, pid, parseMS)
}

// parse on|off reads the reload's loaded line: parse_ms=<n> under on, "-"
// under off; client text (a request line holding the same words) does not
// count; nothing seen is said, never a failure
func TestCertsParseConfirm(t *testing.T) {
	f := parseCerts()
	f.logLines = []string{loadedLine(9, "12")}
	d, out, _ := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "parse", "on"}, d); rc != 0 || !strings.Contains(out.String(), "confirmed: the edge re-read dump.json with parse=on (parse_ms=12)") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	out.Reset()
	f.logLines = []string{loadedLine(9, "-")}
	if rc := run([]string{"certs", "parse", "off"}, d); rc != 0 || !strings.Contains(out.String(), "confirmed: the edge re-read dump.json without the parse") {
		t.Fatalf("off: rc=%d out=%q", rc, out)
	}
	// a client's text in another line, and a load of the wrong mode: not a
	// confirmation
	f2 := parseCerts()
	f2.logLines = []string{
		`2026/12/21 10:00:00 [error] 9#9: *1 open() "/x" failed, request: "GET /ngx_cfm: cfm_certs_shadow: loaded ver=x a parse_ms=5 HTTP/1.1"`,
		loadedLine(9, "-"),
	}
	d2, out2, _ := setupCerts(t, f2, canaryDropIn)
	if rc := run([]string{"certs", "parse", "on"}, d2); rc != 0 || !strings.Contains(out2.String(), "NOT CONFIRMED") || strings.Contains(out2.String(), "confirmed: the edge") {
		t.Fatalf("spoof: rc=%d out=%q", rc, out2)
	}
	// none of these confirm: a [warn] whose message starts with other text
	// (a Lua line, a connection's), trailing text after parse_ms=, the
	// master's own pid, and a right-mode line already there before the reload
	f3 := parseCerts()
	f3.logLines = []string{
		`2026/12/21 10:00:00 [warn] 9#9: *1 [lua] x.lua:1: ngx_cfm: cfm_certs_shadow: loaded ver=x a parse_ms=5`,
		`2026/12/21 10:00:00 [warn] 9#9: *1 ngx_cfm: cfm_certs_shadow: loaded ver=x a parse_ms=5`,
		loadedLine(9, "5") + `, client: 1.2.3.4`,
		loadedLine(42, "5"),
	}
	d3, out3, _ := setupCerts(t, f3, canaryDropIn)
	lf, err := os.OpenFile(certsErrorLog, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = lf.WriteString(loadedLine(9, "7") + "\n")
	_ = lf.Close()
	if rc := run([]string{"certs", "parse", "on"}, d3); rc != 0 || !strings.Contains(out3.String(), "NOT CONFIRMED") {
		t.Fatalf("not-a-confirmation: rc=%d out=%q", rc, out3)
	}
}

// parse off over an explicit parse=off changes no mode: nothing to confirm,
// no wait
func TestCertsParseOffOverOffNoConfirm(t *testing.T) {
	f := parseCerts()
	d, out, _ := setupCerts(t, f, strings.Replace(canaryDropIn, "interval=5s;", "interval=5s parse=off;", 1))
	if rc := run([]string{"certs", "parse", "off"}, d); rc != 0 || strings.Contains(out.String(), "CONFIRMED") || strings.Contains(out.String(), "confirmed") {
		t.Fatalf("rc=%d out=%q", rc, out)
	}
	if dropText(t) != canaryDropIn {
		t.Fatalf("drop=%q", dropText(t))
	}
}

func nativeCerts() *certsFake {
	f := parseCerts()
	f.native, f.mnative = true, true
	f.logLines = []string{loadedLine(9, "12")}
	return f
}

// native on|off (phase 4a): callback= goes in and out, and `on` is confirmed
// by a new worker's load of dump.json in the callback's mode.
func TestCertsNativeOnOff(t *testing.T) {
	f := nativeCerts()
	d, out, errOut := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "native", "on"}, d); rc != 0 {
		t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
	}
	want := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s callback=on;", 1)
	if dropText(t) != want || !strings.Contains(out.String(), "NATIVE FIRST (callback=on, edge reloaded)") {
		t.Fatalf("%q\n%s", dropText(t), out)
	}
	out.Reset()
	if rc := run([]string{"certs"}, d); rc != 0 || !strings.Contains(out.String(), "NATIVE FIRST (callback=on") || strings.Contains(out.String(), "shadow (serves nothing)") {
		t.Fatalf("status: %s", out)
	}
	out.Reset()
	f.calls = nil
	if rc := run([]string{"certs", "native", "on"}, d); rc != 0 || len(f.calls) != 0 || !strings.Contains(out.String(), "closes it") {
		t.Fatalf("again: %v %s", f.calls, out)
	}
	// off works with a binary that has no such parameter
	f.native, f.mnative = false, false
	out.Reset()
	if rc := run([]string{"certs", "native", "off"}, d); rc != 0 || dropText(t) != canaryDropIn || !strings.Contains(out.String(), "the Lua answers every handshake again") {
		t.Fatalf("off: %q %s", dropText(t), out)
	}
	// off again says what it did not look at: workers a failed reload left on
	out.Reset()
	f.calls = nil
	if rc := run([]string{"certs", "native", "off"}, d); rc != 0 || len(f.calls) != 0 || !strings.Contains(out.String(), "systemctl reload cfm-edge") {
		t.Fatalf("off again: %v %s", f.calls, out)
	}
}

func TestCertsNativeOnRefusedOrPutBack(t *testing.T) {
	const died = "2026/12/22 10:00:00 [alert] 42#42: worker process 9 exited on signal 11 (core dumped)"
	const oldDied = "2026/12/22 10:00:00 [alert] 42#42: worker process 7 exited on signal 11 (core dumped)"
	errLine := "2026/12/22 10:00:00 [error] 9#9: ngx_cfm: cfm_certs_callback: OpenSSL refuses a pair: passed to the Lua (sni=a.example)"
	for name, c := range map[string]struct {
		mod    func(*certsFake)
		rc     int
		back   bool // the drop-in is as it was
		reload int
		want   string
	}{
		"installed lacks it": {func(f *certsFake) { f.native = false }, 1, true, 0, "lacks cfm_certs_callback_v1"},
		"master lacks it":    {func(f *certsFake) { f.mnative = false }, 1, true, 0, "restart the edge into the new binary"},
		"-t refuses":         {func(f *certsFake) { f.tErr = true }, 1, true, 0, "back as it was"},
		"a new worker dies":  {func(f *certsFake) { f.logLines = append(f.logLines, died) }, 1, true, 2, "native answering turned off again"},
		"an old worker dies": {func(f *certsFake) { f.kids = []int{7}; f.logLines = append(f.logLines, oldDied) }, 0, false, 1, ""},
		"it complains, then a new worker dies": {func(f *certsFake) { f.logLines, f.later = append(f.logLines, errLine), died }, 1, true, 2,
			"native answering turned off again"},
		"the callback complains": {func(f *certsFake) { f.logLines = append(f.logLines, errLine) }, 1, false, 1,
			"cfm edge certs native off"},
	} {
		t.Run(name, func(t *testing.T) {
			f := nativeCerts()
			c.mod(f)
			d, out, errOut := setupCerts(t, f, canaryDropIn)
			if rc := run([]string{"certs", "native", "on"}, d); rc != c.rc || !strings.Contains(errOut.String(), c.want) {
				t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
			}
			if (dropText(t) == canaryDropIn) != c.back {
				t.Errorf("drop-in %q", dropText(t))
			}
			n := 0
			for _, call := range f.calls {
				if strings.HasPrefix(call, "systemctl reload") {
					n++
				}
			}
			if n != c.reload {
				t.Errorf("%d reloads: %v", n, f.calls)
			}
		})
	}
}

func TestCertsNativeNotConfirmedAndUsage(t *testing.T) {
	f := nativeCerts()
	f.logLines = nil
	d, out, errOut := setupCerts(t, f, canaryDropIn)
	if rc := run([]string{"certs", "native", "on"}, d); rc != 0 || !strings.Contains(out.String(), "NOT CONFIRMED") {
		t.Fatalf("%s", out)
	}
	for _, a := range [][]string{{"certs", "native"}, {"certs", "native", "yes"}, {"certs", "native", "on", "x"}} {
		errOut.Reset()
		if rc := run(a, d); rc != 2 || !strings.Contains(errOut.String(), "native takes on or off") {
			t.Errorf("%v: rc=%d %q", a, rc, errOut)
		}
	}
	f.calls = nil
	if rc := run([]string{"certs", "native", "--help"}, d); rc != 0 || len(f.calls) != 0 {
		t.Errorf("help ran something: %v", f.calls)
	}
}

// parse= changes no load mode under callback=: said, and nothing waited for.
func TestCertsParseUnderNative(t *testing.T) {
	start := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s callback=on;", 1)
	d, out, _ := setupCerts(t, nativeCerts(), start)
	for _, w := range []string{"on", "off"} {
		out.Reset()
		if rc := run([]string{"certs", "parse", w}, d); rc != 0 || !strings.Contains(out.String(), "changes nothing while callback=on") || strings.Contains(out.String(), "CONFIRMED") {
			t.Errorf("%s: %d %s", w, rc, out)
		}
	}
	if dropText(t) != start {
		t.Errorf("%q", dropText(t))
	}
}

// The log rotated during the watch: what the edge wrote to the old file, also
// after the rename (it reopens its logs later), is still judged.
func TestCertsWatchSurvivesARotation(t *testing.T) {
	const died = "2026/12/22 10:00:00 [alert] 42#42: worker process 9 exited on signal 11 (core dumped)"
	errLine := "2026/12/22 10:00:00 [error] 9#9: ngx_cfm: cfm_certs_callback: OpenSSL refuses a pair: passed to the Lua (sni=a.example)"
	for name, c := range map[string]struct {
		line, renamed string // before the rename, and to the old file after it
		create        bool   // the new file appears
		back          bool
		want          string
	}{
		"an error, then a new file":           {errLine, "", true, false, "cfm edge certs native off"},
		"an error, then no file":              {errLine, "", false, false, "cfm edge certs native off"},
		"a death written to the renamed file": {"", died, true, true, "native answering turned off again"},
	} {
		t.Run(name, func(t *testing.T) {
			f := nativeCerts()
			if c.line != "" {
				f.logLines = append(f.logLines, c.line)
			}
			d, out, errOut := setupCerts(t, f, canaryDropIn)
			log, done := certsErrorLog, make(chan struct{})
			// from the reload on: a slow run must not rotate before it
			f.onReload = func() {
				time.AfterFunc(100*time.Millisecond, func() {
					defer close(done)
					_ = os.Rename(log, log+".1")
					if c.create {
						_ = os.WriteFile(log, []byte("2026/12/22 10:00:01 [notice] 42#42: reopening logs\n"), 0o644)
					}
					if c.renamed != "" {
						if lf, err := os.OpenFile(log+".1", os.O_APPEND|os.O_WRONLY, 0); err == nil {
							_, _ = lf.WriteString(c.renamed + "\n")
							_ = lf.Close()
						}
					}
				})
			}
			rc := run([]string{"certs", "native", "on"}, d)
			if f.onReload != nil {
				t.Fatalf("no reload: rc=%d out=%q err=%q", rc, out, errOut)
			}
			<-done
			if rc != 1 || !strings.Contains(errOut.String(), c.want) {
				t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
			}
			if (dropText(t) == canaryDropIn) != c.back {
				t.Errorf("drop-in %q", dropText(t))
			}
		})
	}
}

// aloneCerts is a node where native is on and the store holds the index.
func aloneCerts() *certsFake {
	f := nativeCerts()
	f.alone = true
	f.health = aloneHealth("ok", "v1", "v1", "on")
	f.logLines = []string{luaLine("warn", 9, certsLineSleeps+", the native one answers alone")}
	return f
}

func aloneHealth(native, ver, index, callback string) string {
	return `{"ok":true,"findings":[{"check":"served-cert"},{"check":"certs-native-fresh","severity":"ok","summary":"THE SUMMARY","evidence":{"native":"` +
		native + `","native_version":"` + ver + `","index_version":"` + index + `","native_callback":"` + callback + `"}}]}`
}

// alone on|off (phase 4b): only over a native store that is on, and
// confirmed by a new worker's Lua saying it sleeps; native off takes it along.
func TestCertsAloneOnOff(t *testing.T) {
	nativeOn := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s callback=on;", 1)
	both := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s callback=on alone=on;", 1)
	f := aloneCerts()
	d, out, errOut := setupCerts(t, f, nativeOn)
	if rc := run([]string{"certs", "alone", "on"}, d); rc != 0 || dropText(t) != both || !strings.Contains(out.String(), "NATIVE ALONE") {
		t.Fatalf("rc=%d %q out=%q err=%q", rc, dropText(t), out, errOut)
	}
	out.Reset()
	if rc := run([]string{"certs"}, d); rc != 0 || !strings.Contains(out.String(), "alone=on (the Lua's own store sleeps") {
		t.Fatalf("status: %s", out)
	}
	f.calls = nil
	if rc := run([]string{"certs", "alone", "on"}, d); rc != 0 || len(f.calls) != 0 {
		t.Fatalf("again: %v", f.calls)
	}
	// off asks nobody: the way out works with the daemon down
	f.health = ""
	out.Reset()
	if rc := run([]string{"certs", "alone", "off"}, d); rc != 0 || dropText(t) != nativeOn || !strings.Contains(out.String(), "loads the Lua's store again") {
		t.Fatalf("off: %q %s", dropText(t), out)
	}
	if err := os.WriteFile(edgecerts.DropIn, []byte(both), 0o640); err != nil {
		t.Fatal(err)
	}
	if rc := run([]string{"certs", "native", "off"}, d); rc != 0 || dropText(t) != canaryDropIn {
		t.Fatalf("native off: %q %s", dropText(t), errOut)
	}
}

// An alone= without callback= (a hand edit, an older CFM's native off) never
// comes on with native on, and native off takes it away.
func TestCertsNativeTakesALeftoverAloneAway(t *testing.T) {
	left := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s alone=on;", 1)
	for _, c := range []struct{ word, want string }{
		{"on", strings.Replace(canaryDropIn, "interval=5s;", "interval=5s callback=on;", 1)},
		{"off", canaryDropIn},
	} {
		d, out, errOut := setupCerts(t, nativeCerts(), left)
		if rc := run([]string{"certs", "native", c.word}, d); rc != 0 || dropText(t) != c.want || !strings.Contains(out.String(), "alone= removed with it") {
			t.Errorf("%s: %q out=%q err=%q", c.word, dropText(t), out, errOut)
		}
	}
}

func TestCertsAloneOnRefusedOrPutBack(t *testing.T) {
	const died = "2026/12/23 10:00:00 [alert] 42#42: worker process 9 exited on signal 11 (core dumped)"
	nativeOn := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s callback=on;", 1)
	for name, c := range map[string]struct {
		start  string
		mod    func(*certsFake)
		back   bool // the drop-in is as it was
		reload int
		want   string
	}{
		"native is off": {canaryDropIn, func(*certsFake) {}, true, 0, "native on comes first"},
		"no symbol":     {nativeOn, func(f *certsFake) { f.alone, f.health = false, "" }, true, 0, "lacks cfm_certs_alone_v1"},
		"no daemon":     {nativeOn, func(f *certsFake) { f.health = "" }, true, 0, "cannot ask the daemon"},
		"not a report":  {nativeOn, func(f *certsFake) { f.health = "<html>" }, true, 0, "cannot read"},
		"no such check": {nativeOn, func(f *certsFake) { f.health = `{"findings":[]}` }, true, 0, "has no certs-native-fresh"},
		"breaker open":  {nativeOn, func(f *certsFake) { f.health = aloneHealth("ok", "v1", "v1", "open") }, true, 0, `"open", not on`},
		"store behind":  {nativeOn, func(f *certsFake) { f.health = aloneHealth("ok", "v0", "v1", "on") }, true, 0, "THE SUMMARY"},
		"a hold": {nativeOn, func(f *certsFake) {
			h := "held-" + strings.Repeat("a", 64)
			f.health = aloneHealth("ok", h, "v1", "on")
		}, true, 0, "wait until that is over"},
		"store empty":          {nativeOn, func(f *certsFake) { f.health = aloneHealth("empty", "", "", "on") }, true, 0, "THE SUMMARY"},
		"a new worker dies":    {nativeOn, func(f *certsFake) { f.logLines = append(f.logLines, died) }, true, 2, "alone= turned off again"},
		"a worker's Lua wakes": {nativeOn, func(f *certsFake) { f.logLines = append(f.logLines, luaLine("error", 10, certsLineWakes+" (empty)")) }, false, 1, "alone off"},
	} {
		t.Run(name, func(t *testing.T) {
			f := aloneCerts()
			c.mod(f)
			d, out, errOut := setupCerts(t, f, c.start)
			if rc := run([]string{"certs", "alone", "on"}, d); rc != 1 || !strings.Contains(errOut.String(), c.want) {
				t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
			}
			if (dropText(t) == c.start) != c.back {
				t.Errorf("drop-in %q", dropText(t))
			}
			n := 0
			for _, call := range f.calls {
				if strings.HasPrefix(call, "systemctl reload") {
					n++
				}
			}
			if n != c.reload {
				t.Errorf("%d reloads: %v", n, f.calls)
			}
		})
	}
	// an edge Lua that does not say it sleeps: not confirmed, not failed
	f := aloneCerts()
	f.logLines = nil
	d, out, errOut := setupCerts(t, f, nativeOn)
	if rc := run([]string{"certs", "alone", "on"}, d); rc != 0 || !strings.Contains(out.String(), "NOT CONFIRMED") {
		t.Fatalf("%s", out)
	}
	if rc := run([]string{"certs", "alone", "yes"}, d); rc != 2 || !strings.Contains(errOut.String(), "alone takes on or off") {
		t.Errorf("usage: %s", errOut)
	}
	f.calls = nil
	if rc := run([]string{"certs", "alone", "--help"}, d); rc != 0 || len(f.calls) != 0 {
		t.Errorf("help ran something: %v", f.calls)
	}
}

// ownCerts is a node where alone is on and well.
func ownCerts() *certsFake {
	f := aloneCerts()
	f.own = true
	f.health = ownHealth("on", "asleep", true)
	f.logLines = nil
	return f
}

func ownHealth(own, lua string, probe bool) string {
	return fmt.Sprintf(`{"findings":[{"check":"certs-native-fresh","summary":"THE SUMMARY","evidence":{"native":"ok","native_version":"v1","index_version":"v1","native_callback":"on","lua_store":%q,"native_own":%q,"probe_503":%t}}]}`, lua, own, probe)
}

// own on|off (phase 4c): only over alone=on running well, and alone off and
// native off take it away.
func TestCertsOwnOnOff(t *testing.T) {
	with := func(p string) string {
		return strings.Replace(canaryDropIn, "interval=5s;", "interval=5s"+p+";", 1)
	}
	alone, all := with(" callback=on alone=on"), with(" callback=on alone=on own=on")
	f := ownCerts()
	d, out, errOut := setupCerts(t, f, alone)
	if rc := run([]string{"certs", "own", "on"}, d); rc != 0 || dropText(t) != all || !strings.Contains(out.String(), "NATIVE ONLY (own=on, edge reloaded)") {
		t.Fatalf("on: %q out=%q err=%q", dropText(t), out, errOut)
	}
	out.Reset()
	if rc := run([]string{"certs"}, d); rc != 0 || !strings.Contains(out.String(), "NATIVE ONLY (own=on") {
		t.Errorf("status: %s", out)
	}
	f.calls = nil
	for _, w := range []string{"own", "alone", "native"} {
		if rc := run([]string{"certs", w, "on"}, d); rc != 0 || len(f.calls) != 0 || dropText(t) != all {
			t.Errorf("%s on again: rc=%d %v %q", w, rc, f.calls, dropText(t))
		}
	}
	if rc := run([]string{"certs", "own", "off"}, d); rc != 0 || dropText(t) != alone {
		t.Fatalf("off: %q %s", dropText(t), errOut)
	}
	for _, c := range []struct{ start, word, want string }{
		{all, "alone", with(" callback=on")},
		{all, "native", canaryDropIn},
		{with(" own=on"), "native", canaryDropIn},
		{with(" own=on"), "alone", canaryDropIn},
		{with(" own=on"), "own", canaryDropIn},
	} {
		d, out, errOut := setupCerts(t, ownCerts(), c.start)
		if rc := run([]string{"certs", c.word, "off"}, d); rc != 0 || dropText(t) != c.want {
			t.Errorf("%s off over %q: %q out=%q err=%q", c.word, c.start, dropText(t), out, errOut)
		}
	}
	// a file with own=on by itself is complete: on adds nothing
	d, _, _ = setupCerts(t, ownCerts(), with(" own=on"))
	for _, w := range []string{"alone", "native", "own"} {
		if rc := run([]string{"certs", w, "on"}, d); rc != 0 || dropText(t) != with(" own=on") {
			t.Errorf("%s on: rc=%d %q", w, rc, dropText(t))
		}
	}
}

func TestCertsOwnOnRefusedOrPutBack(t *testing.T) {
	const died = "2026/12/24 10:00:00 [alert] 42#42: worker process 9 exited on signal 11 (core dumped)"
	alone := strings.Replace(canaryDropIn, "interval=5s;", "interval=5s callback=on alone=on;", 1)
	for name, c := range map[string]struct {
		start  string
		mod    func(*certsFake)
		back   bool
		reload int
		want   string
	}{
		"alone is off":      {strings.Replace(alone, " alone=on", "", 1), func(*certsFake) {}, true, 0, "alone on comes first"},
		"no symbol":         {alone, func(f *certsFake) { f.own = false }, true, 0, "lacks cfm_certs_own_v1"},
		"no daemon":         {alone, func(f *certsFake) { f.health = "" }, true, 0, "cannot ask the daemon"},
		"a woken Lua":       {alone, func(f *certsFake) { f.health = ownHealth("", "woken:empty", true) }, true, 0, "does not sleep"},
		"an old config":     {alone, func(f *certsFake) { f.health = ownHealth("", "asleep", false) }, true, 0, "cannot say 503"},
		"a new worker dies": {alone, func(f *certsFake) { f.logLines = []string{died} }, true, 2, "own= turned off again"},
		"cannot serve":      {alone, func(f *certsFake) { f.health = ownHealth("damaged", "asleep", true) }, false, 1, "own off"},
	} {
		t.Run(name, func(t *testing.T) {
			f := ownCerts()
			c.mod(f)
			d, out, errOut := setupCerts(t, f, c.start)
			if rc := run([]string{"certs", "own", "on"}, d); rc != 1 || !strings.Contains(errOut.String(), c.want) {
				t.Fatalf("rc=%d out=%q err=%q", rc, out, errOut)
			}
			if (dropText(t) == c.start) != c.back {
				t.Errorf("drop-in %q", dropText(t))
			}
			n := 0
			for _, call := range f.calls {
				if strings.HasPrefix(call, "systemctl reload") {
					n++
				}
			}
			if n != c.reload {
				t.Errorf("%d reloads: %v", n, f.calls)
			}
		})
	}
	f := ownCerts()
	d, out, errOut := setupCerts(t, f, alone)
	if rc := run([]string{"certs", "own", "yes"}, d); rc != 2 || !strings.Contains(errOut.String(), "own takes on or off") {
		t.Errorf("usage: %s", errOut)
	}
	if rc := run([]string{"certs", "own", "--help"}, d); rc != 0 || len(f.calls) != 0 {
		t.Errorf("help ran something: %v", f.calls)
	}
	f.health = ownHealth("", "asleep", true)
	if rc := run([]string{"certs", "own", "on"}, d); rc != 0 || !strings.Contains(out.String(), "NOT CONFIRMED") {
		t.Errorf("not confirmed: %s", out)
	}
}

// Phase 4c step B: the directive is CFM's own configuration. Status judges
// it; no switch touches the drop-in, which nobody reads any more.
// these tests are of a node whose CFM still has the Lua store
func init() { luaStoreGone = func() bool { return false } }

// An older configuration live under a CFM without the Lua store: no off that
// would leave every site without a certificate.
func TestCertsOffWithoutTheLuaStore(t *testing.T) {
	luaStoreGone = func() bool { return true }
	defer func() { luaStoreGone = func() bool { return false } }()
	for sub, refused := range map[string]bool{"own": true, "alone": true, "native": true, "serve": true, "blob": false} {
		f := healthyCerts()
		f.blob, f.mblob = true, true
		d, _, errOut := setupCerts(t, f, canaryDropIn)
		rc := run([]string{"certs", sub, "off"}, d)
		got := strings.Contains(errOut.String(), "no Lua certificate store")
		if got != refused || refused && rc != 1 {
			t.Errorf("%s off: rc=%d %q", sub, rc, errOut)
		}
		if b, _ := os.ReadFile(edgecerts.DropIn); refused && (string(b) != canaryDropIn || len(f.calls) != 0) {
			t.Errorf("%s off: drop-in %q, ran %v", sub, b, f.calls)
		}
	}
}

func TestCertsShipped(t *testing.T) {
	const shipped = "http {\n    cfm_certs_shadow /var/lib/cfm/sslcollector/dump.json blob=on own=on;\n}\n"
	setup := func(f *certsFake) (deps, *bytes.Buffer, *bytes.Buffer) {
		d, out, errOut := setupCerts(t, f, canaryDropIn)
		if err := os.WriteFile(edgecerts.MainConf, []byte(shipped), 0o644); err != nil {
			t.Fatal(err)
		}
		return d, out, errOut
	}
	fake := func() *certsFake {
		f := healthyCerts()
		f.blob, f.mblob, f.parse, f.mparse, f.native, f.mnative, f.alone, f.own = true, true, true, true, true, true, true, true
		return f
	}
	f := fake()
	d, out, _ := setup(f)
	if rc := run([]string{"certs"}, d); rc != 0 || !strings.Contains(out.String(), "it is CFM's own configuration") {
		t.Fatalf("status rc=%d %q", rc, out)
	}
	for _, args := range [][]string{{"serve", "on"}, {"blob", "off"}, {"parse", "off"}, {"native", "off"}, {"alone", "off"}, {"own", "off"}, {"own", "on"}} {
		f := fake()
		d, _, errOut := setup(f)
		if rc := run(append([]string{"certs"}, args...), d); rc != 1 || !strings.Contains(errOut.String(), "previous CFM package") {
			t.Errorf("%v: rc=%d %q", args, rc, errOut)
		}
		if b, _ := os.ReadFile(edgecerts.DropIn); string(b) != canaryDropIn || len(f.calls) != 0 {
			t.Errorf("%v: drop-in %q, ran %v", args, b, f.calls)
		}
	}
	// an edge that lacks own=: the way out is never a switch
	f = fake()
	f.own = false
	d, out, _ = setup(f)
	if rc := run([]string{"certs"}, d); rc != 1 || !strings.Contains(out.String(), "upgrade cfm-edge") || strings.Contains(out.String(), "certs own off") {
		t.Fatalf("old edge: rc=%d %q", rc, out)
	}
}
