package apiserver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// rigel, 2026-12-08 (EET = UTC+2): booted 09:24, cfm-edge started 09:25:05,
// securetmp replaced /tmp at 09:58:57, the 16:00:48 upgrade installed the Lua
// and its reload failed (twice).
var (
	rigelMasterStart = time.Date(2026, 12, 8, 7, 25, 5, 0, time.UTC)
	rigelLuaInstall  = time.Date(2026, 12, 8, 14, 0, 48, 0, time.UTC)
	rigelReloadFail  = time.Date(2026, 12, 8, 14, 0, 51, 0, time.UTC)
	rigelNow         = time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC)
)

func healthyReloadProbe() edgeReloadProbe {
	return edgeReloadProbe{
		Unit: "cfm-edge.service", MainPID: 1200,
		MasterStart: rigelMasterStart, OldestWorker: rigelLuaInstall.Add(5 * time.Second), Workers: 4,
		LuaNewest: rigelLuaInstall, LuaFile: "cfm_waf.lua", LuaCount: len(edgePackagedLuaModules),
		Jobs: []reloadJob{{At: rigelLuaInstall.Add(5 * time.Second), OK: true, Msg: "Reloaded cfm-edge."}},
	}
}

// rigelProbe is rigel between 16:00 and 23:51: workers from 09:25, the Lua
// from 16:00, the upgrade's two reloads failed.
func rigelProbe() edgeReloadProbe {
	return edgeReloadProbe{
		Unit: "cfm-edge.service", MainPID: 1200,
		MasterStart: rigelMasterStart, OldestWorker: rigelMasterStart.Add(time.Second), Workers: 4,
		LuaNewest: rigelLuaInstall, LuaFile: "cfm_waf.lua", LuaCount: len(edgePackagedLuaModules),
		Jobs: []reloadJob{
			{At: rigelReloadFail, Msg: "Reload failed for cfm-edge. (cfm-edge.service: Control process exited, code=exited, status=226/NAMESPACE)"},
			{At: rigelReloadFail.Add(2 * time.Second), Msg: "Reload failed for cfm-edge. (cfm-edge.service: Control process exited, code=exited, status=226/NAMESPACE)"},
		},
	}
}

func reloadFinding(p edgeReloadProbe, now time.Time) map[string]any {
	sev := severityTracker{}
	return edgeReloadFinding("cfm-edge", p, now, &sev)
}

func TestEdgeReload_RigelWarns(t *testing.T) {
	f := reloadFinding(rigelProbe(), rigelNow)
	if f["severity"] != "warn" {
		t.Fatalf("rigel's state must warn: %v", f)
	}
	sum := f["summary"].(string)
	for _, want := range []string{"OLD Lua", "2026-12-08T07:25:06Z", "2026-12-08T14:00:48Z", "status=226/NAMESPACE", "2 failed reload"} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q: %s", want, sum)
		}
	}
	next := f["next"].(string)
	for _, want := range []string{"cfm-edge -t", "cfm edge off", "systemctl restart cfm-edge.service", "cfm edge on"} {
		if !strings.Contains(next, want) {
			t.Errorf("next lacks %q: %s", want, next)
		}
	}
	if ev := f["evidence"].(map[string]any); ev["stale_workers"] != true || ev["reloads_failed"] != 2 {
		t.Fatalf("evidence: %v", ev)
	}
}

// After the hand HUP at 23:51 the workers are new, but the unit still cannot
// reload: the next upgrade would fail the same way.
func TestEdgeReload_HUPdButUnitBrokenStillWarns(t *testing.T) {
	p := rigelProbe()
	p.OldestWorker = time.Date(2026, 12, 8, 21, 51, 0, 0, time.UTC)
	f := reloadFinding(p, p.OldestWorker.Add(time.Hour))
	if f["severity"] != "warn" || strings.Contains(f["summary"].(string), "OLD Lua") {
		t.Fatalf("a failed last reload alone must warn, without the stale-worker text: %v", f)
	}
	if f["evidence"].(map[string]any)["stale_workers"] != false {
		t.Fatalf("evidence: %v", f["evidence"])
	}
}

// Stale workers with no failed reload in the journal (a reload never asked
// for, or one that did not reach systemd) still warn.
func TestEdgeReload_StaleWithoutFailedJob(t *testing.T) {
	p := rigelProbe()
	p.Jobs = nil
	if f := reloadFinding(p, rigelNow); f["severity"] != "warn" || !strings.Contains(f["summary"].(string), "OLD Lua") {
		t.Fatalf("stale workers must warn: %v", f)
	}
	// An unreadable journal does not hide stale workers either.
	p.JournalErr = errors.New("journalctl: exit status 1")
	if f := reloadFinding(p, rigelNow); f["severity"] != "warn" {
		t.Fatalf("stale workers must warn with the journal unread: %v", f)
	}
}

func TestEdgeReload_Healthy(t *testing.T) {
	if f := reloadFinding(healthyReloadProbe(), rigelNow); f["severity"] != "ok" {
		t.Fatalf("healthy: %v", f)
	}
	// A failed reload followed by a successful one is over.
	p := healthyReloadProbe()
	p.Jobs = append([]reloadJob{{At: rigelReloadFail.Add(-time.Hour), Msg: "Reload failed for cfm-edge."}}, p.Jobs...)
	if f := reloadFinding(p, rigelNow); f["severity"] != "ok" {
		t.Fatalf("a reload that succeeded after the failure: %v", f)
	}
}

// An upgrade installs the Lua, then reloads: inside the grace the older
// workers are expected.
func TestEdgeReload_WithinGrace(t *testing.T) {
	p := rigelProbe()
	p.Jobs = nil
	f := reloadFinding(p, rigelLuaInstall.Add(edgeHealthReloadGrace-time.Second))
	if f["severity"] != "ok" || !strings.Contains(f["summary"].(string), "a reload is expected") {
		t.Fatalf("within the grace: %v", f)
	}
	if f := reloadFinding(p, rigelLuaInstall.Add(edgeHealthReloadGrace)); f["severity"] != "warn" {
		t.Fatalf("past the grace: %v", f)
	}
}

func TestEdgeReload_UnknownNeverOK(t *testing.T) {
	for name, mut := range map[string]func(*edgeReloadProbe){
		"proc":    func(p *edgeReloadProbe) { p.ProcErr, p.Workers, p.Jobs = errors.New("no main process"), 0, nil },
		"lua":     func(p *edgeReloadProbe) { p.LuaErr = errors.New("no packaged Lua module") },
		"journal": func(p *edgeReloadProbe) { p.JournalErr, p.Jobs = errors.New("exit status 1"), nil },
	} {
		p := healthyReloadProbe()
		mut(&p)
		if f := reloadFinding(p, rigelNow); f["severity"] != "unknown" {
			t.Errorf("%s unreadable must be unknown: %v", name, f)
		}
	}
	// No engine active: nothing runs stale Lua.
	sev := severityTracker{}
	if f := edgeReloadFinding("", edgeReloadProbe{}, rigelNow, &sev); f["severity"] != "ok" {
		t.Fatalf("no engine: %v", f)
	}
}

// The journal as systemd 239 (EL8) writes a failed and a successful reload:
// the structured JOB_TYPE / JOB_RESULT, plus the text-only fallback.
func TestParseReloadJobs(t *testing.T) {
	in := strings.Join([]string{
		`{"__REALTIME_TIMESTAMP":"1765202705000000","MESSAGE":"Started cfm-edge.","JOB_TYPE":"start","JOB_RESULT":"done"}`,
		`{"__REALTIME_TIMESTAMP":"1765202706000000","MESSAGE":"Reloading cfm-edge."}`,
		`{"__REALTIME_TIMESTAMP":"1765202707000000","MESSAGE":"Reloaded cfm-edge.","JOB_TYPE":"reload","JOB_RESULT":"done"}`,
		`{"__REALTIME_TIMESTAMP":"1765202850000000","MESSAGE":"Reloading cfm-edge."}`,
		`{"__REALTIME_TIMESTAMP":"1765202850100000","MESSAGE":"cfm-edge.service: Failed to set up mount namespacing: /run/systemd/unit-root/var/tmp: No such file or directory"}`,
		`{"__REALTIME_TIMESTAMP":"1765202850200000","MESSAGE":"cfm-edge.service: Control process exited, code=exited status=226"}`,
		`{"__REALTIME_TIMESTAMP":"1765202850300000","MESSAGE":"Reload failed for cfm-edge.","JOB_TYPE":"reload","JOB_RESULT":"failed"}`,
		`not json`,
		`{"__REALTIME_TIMESTAMP":"1765202899000000","MESSAGE":"Reloading cfm-edge."}`,
		`{"__REALTIME_TIMESTAMP":"1765202900000000","MESSAGE":"Reload failed for cfm-edge."}`,
		`{"__REALTIME_TIMESTAMP":"1765202950000000","MESSAGE":[82,101,108,111,97,100,101,100,32,120,46]}`,
		`{"__REALTIME_TIMESTAMP":"1765202960000000","MESSAGE":"Reload canceled","JOB_TYPE":"reload","JOB_RESULT":"canceled"}`,
	}, "\n")
	got, err := parseReloadJobs([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("jobs = %+v", got)
	}
	if !got[0].OK || got[1].OK || got[2].OK || !got[3].OK {
		t.Fatalf("results = %+v", got)
	}
	if !strings.Contains(got[1].Msg, "status=226") {
		t.Fatalf("the failure's cause is the line before it: %q", got[1].Msg)
	}
	if got[2].Msg != "Reload failed for cfm-edge." {
		t.Fatalf("an earlier reload's cause must not carry over: %q", got[2].Msg)
	}
	if !got[1].At.Equal(time.UnixMicro(1765202850300000)) {
		t.Fatalf("time: %v", got[1].At)
	}
	if got[3].Msg != "Reloaded x." {
		t.Fatalf("a byte-array MESSAGE: %q", got[3].Msg)
	}
	// A line past the scanner's limit ends the read: an error, never a
	// shorter clean answer.
	huge := `{"MESSAGE":"` + strings.Repeat("x", 2<<20) + `"}` + "\n" +
		`{"__REALTIME_TIMESTAMP":"1765202850300000","MESSAGE":"Reload failed for cfm-edge.","JOB_TYPE":"reload","JOB_RESULT":"failed"}`
	if _, err := parseReloadJobs([]byte(huge)); err == nil {
		t.Fatal("a truncated read must be an error")
	}
}

func TestNewestPackagedLua(t *testing.T) {
	dir := t.TempDir()
	if _, _, _, err := newestPackagedLua(dir); err == nil {
		t.Fatal("a dir with no packaged module must be an error")
	}
	if _, _, _, err := newestPackagedLua(filepath.Join(dir, "absent")); err == nil {
		t.Fatal("an absent dir must be an error")
	}
	// A file the daemon writes at run time is not a packaged module.
	for _, n := range []string{"cfm.lua", "cfm_waf.lua", "cfm_bridge_config.lua"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("--"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-48 * time.Hour)
	for _, n := range []string{"cfm.lua", "cfm_waf.lua", "cfm_bridge_config.lua"} {
		_ = os.Chtimes(filepath.Join(dir, n), old, old)
	}
	newest, file, count, err := newestPackagedLua(dir)
	if err != nil || count != 2 {
		t.Fatalf("newest=%v file=%q count=%d err=%v", newest, file, count, err)
	}
	// rpm and dpkg set the mtime from the package; the ctime is the install.
	if time.Since(newest) > time.Hour {
		t.Fatalf("the ctime must win over an old package mtime: %v", newest)
	}
	// A build host whose clock ran ahead stamps a FUTURE mtime: it must not
	// put the Lua after a reload that took (only the ctime counts).
	future := time.Now().Add(6 * time.Hour)
	_ = os.Chtimes(filepath.Join(dir, "cfm_waf.lua"), future, future)
	newest, _, _, err = newestPackagedLua(dir)
	if err != nil || newest.After(time.Now().Add(time.Minute)) {
		t.Fatalf("a future package mtime leaked into the newest change: %v err=%v", newest, err)
	}
}

func TestProbeEdgeReload_Seams(t *testing.T) {
	oPID, oStart, oKids, oJ, oDir, oCmd := edgeHealthMainPID, edgeHealthProcStart, edgeHealthProcChildren, edgeHealthJournal, edgeHealthLuaDir, edgeHealthProcCmdline
	t.Cleanup(func() {
		edgeHealthMainPID, edgeHealthProcStart, edgeHealthProcChildren, edgeHealthJournal, edgeHealthLuaDir, edgeHealthProcCmdline = oPID, oStart, oKids, oJ, oDir, oCmd
	})
	titles := map[int]string{}
	edgeHealthProcCmdline = func(pid int) (string, error) {
		if t, ok := titles[pid]; ok {
			return t, nil
		}
		return "nginx: worker process ", nil
	}
	edgeHealthLuaDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(edgeHealthLuaDir, "cfm.lua"), []byte("--"), 0o640); err != nil {
		t.Fatal(err)
	}
	var unit string
	var since time.Time
	edgeHealthMainPID = func(_ context.Context, u string) (int, error) { unit = u; return 100, nil }
	starts := map[int]time.Time{100: rigelMasterStart, 101: rigelMasterStart.Add(time.Second), 102: rigelMasterStart.Add(3 * time.Second)}
	edgeHealthProcStart = func(pid int) (time.Time, error) {
		if t, ok := starts[pid]; ok {
			return t, nil
		}
		return time.Time{}, os.ErrNotExist
	}
	edgeHealthProcChildren = func(int) ([]int, error) { return []int{101, 102, 103}, nil }
	edgeHealthJournal = func(_ context.Context, _ string, s time.Time) ([]byte, error) {
		since = s
		return []byte(`{"__REALTIME_TIMESTAMP":"1765202850300000","MESSAGE":"Reload failed for cfm-edge.","JOB_TYPE":"reload","JOB_RESULT":"failed"}`), nil
	}
	p := probeEdgeReload(context.Background(), "cfm-edge")
	if unit != "cfm-edge.service" || p.ProcErr != nil || p.Workers != 2 || !p.OldestWorker.Equal(starts[101]) {
		t.Fatalf("probe = %+v (unit %q)", p, unit)
	}
	if !since.Equal(rigelMasterStart.Add(-time.Second)) || len(p.Jobs) != 1 || p.LuaCount != 1 {
		t.Fatalf("since=%v probe=%+v", since, p)
	}
	// A worker that crashed and was respawned (from the master's OLD cycle)
	// has a fresh start: the oldest live worker still shows the stale ones.
	starts[103] = rigelNow
	if p := probeEdgeReload(context.Background(), "cfm-edge"); p.Workers != 3 || !p.OldestWorker.Equal(starts[101]) {
		t.Fatalf("a respawned worker must not hide the old ones: %+v", p)
	}
	// After a successful reload the old workers finishing their connections
	// ("is shutting down") are skipped.
	titles[101], titles[102] = "nginx: worker process is shutting down ", "nginx: worker process is shutting down "
	if p := probeEdgeReload(context.Background(), "cfm-edge"); p.Workers != 1 || !p.OldestWorker.Equal(rigelNow) {
		t.Fatalf("shutting-down workers must be skipped: %+v", p)
	}
	titles[103] = "nginx: worker process is shutting down "
	if p := probeEdgeReload(context.Background(), "cfm-edge"); p.ProcErr == nil {
		t.Fatal("no live worker must be a probe error")
	}
	delete(titles, 101)
	delete(titles, 102)
	delete(titles, 103)
	delete(starts, 103)
	// A master without a single worker is unknown, never ok.
	edgeHealthProcChildren = func(int) ([]int, error) { return nil, nil }
	if p := probeEdgeReload(context.Background(), "cfm-edge"); p.ProcErr == nil {
		t.Fatal("no worker must be a probe error")
	}
	edgeHealthMainPID = func(context.Context, string) (int, error) { return 0, nil }
	if p := probeEdgeReload(context.Background(), "cfm-edge"); p.ProcErr == nil {
		t.Fatal("MainPID=0 must be a probe error")
	}
}

func TestEdgeReload_InReport(t *testing.T) {
	defer stubEdgeHealth(t)()
	edgeHealthDetect = func(context.Context) (string, string, bool) { return "cfm-edge", "1.31.9", true }
	edgeHealthNow = func() int64 { return rigelNow.Unix() }
	var asked string
	edgeHealthReloadProbe = func(_ context.Context, engine string) edgeReloadProbe { asked = engine; return rigelProbe() }
	rep := buildEdgeHealthReport(context.Background(), 1000)
	if f := findFinding(t, rep, "edge-reload-stale"); f["severity"] != "warn" || asked != "cfm-edge" {
		t.Fatalf("finding %v (engine asked %q)", f, asked)
	}
	// No active edge: the probe is not run.
	asked = ""
	edgeHealthDetect = func(context.Context) (string, string, bool) { return "", "", true }
	rep = buildEdgeHealthReport(context.Background(), 1000)
	if f := findFinding(t, rep, "edge-reload-stale"); f["severity"] != "ok" || asked != "" {
		t.Fatalf("no engine: %v (probe ran for %q)", f, asked)
	}
}

// edgePackagedLuaModules is configs/lua/*.lua, what the package installs.
func TestEdgePackagedLuaModulesMatchConfigsLua(t *testing.T) {
	m, err := filepath.Glob("../../configs/lua/*.lua")
	if err != nil || len(m) == 0 {
		t.Fatalf("glob configs/lua: %v %v", m, err)
	}
	var want []string
	for _, f := range m {
		want = append(want, filepath.Base(f))
	}
	got := append([]string(nil), edgePackagedLuaModules...)
	sort.Strings(want)
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("edgePackagedLuaModules = %v\nconfigs/lua/*.lua    = %v\n(update the list in edge_health_reload.go)", got, want)
	}
}
