package apiserver

// Check I: does the edge run the Lua CFM gave it (`edge-reload-stale`)?
//
// A package upgrade replaces CFM's Lua modules under /var/lib/cfm/lua and then
// reloads the edge; the workers the reload starts load the new modules. When
// that reload fails, the upgrade still succeeds, and the edge's old workers
// go on running the old Lua (WAF rules, challenge, bans) with nothing saying
// so. rigel, 2026-12-08: after an unclean power loss securetmp mounted a new
// /tmp over the one cfm-edge's PrivateTmp had bound, every `systemctl reload
// cfm-edge` then failed in namespace setup (`status=226/NAMESPACE`), and the
// 16:00 upgrade's reload failed twice; the workers ran the old Lua until a
// hand `kill -HUP` at 23:51. Only a restart of the unit recreates its private
// dirs, so the unit stayed unable to reload even after that HUP.
//
// Two signals, from the running edge and the journal; either one warns:
//   - stale workers: the edge's OLDEST live worker started before the newest
//     change (ctime) of a packaged Lua module, longer ago than
//     edgeHealthReloadGrace (an upgrade installs the files, then reloads; the
//     grace covers that window). A successful reload starts every worker
//     anew; the old ones it leaves finishing their connections say "is
//     shutting down" in their title and are skipped. Not the NEWEST worker:
//     a worker that crashed is respawned from the master's OLD cycle with a
//     fresh start time, and would hide the stale ones.
//   - a failed reload: the newest reload job systemd recorded for the unit
//     since its main process started failed (no successful one after it).
//     That holds after a hand HUP too, and the next upgrade's reload would
//     fail the same way.
// The packaged modules are configs/lua/*.lua (edgePackagedLuaModules, pinned
// to that directory by a test). The files the daemon writes there at run time
// (cfm_bridge_config.lua, tokens, self IPs, ...) are not among them: the edge
// rereads those itself, and the daemon rewrites them without a reload.
//
// A probe that cannot be read is `unknown`, never `ok`.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"cfm/internal/edgeengine"
	"cfm/internal/procstart"
)

// edgePackagedLuaModules is the Lua the package installs in /var/lib/cfm/lua:
// configs/lua/*.lua (TestEdgePackagedLuaModulesMatchConfigsLua pins it).
var edgePackagedLuaModules = []string{
	"cfm.lua", "cfm_body_facts.lua", "cfm_bridge_cfg.lua", "cfm_cache.lua",
	"cfm_cache_log.lua", "cfm_certs.lua", "cfm_cfg.lua", "cfm_clamav.lua", "cfm_clearance.lua", "cfm_client_deny.lua",
	"cfm_decision.lua", "cfm_edgeban.lua", "cfm_filecache.lua", "cfm_fppolicy.lua",
	"cfm_h3_config.lua", "cfm_hostmatch.lua", "cfm_ipkey.lua",
	"cfm_lockdown.lua", "cfm_native.lua", "cfm_origin_ka.lua", "cfm_panel.lua",
	"cfm_panel_hosts.lua", "cfm_panel_tunnel.lua", "cfm_pcw.lua", "cfm_purge.lua",
	"cfm_rules.lua", "cfm_selfip.lua", "cfm_shdict.lua", "cfm_stats.lua", "cfm_tables.lua",
	"cfm_tlsfp.lua", "cfm_ua_emergency.lua", "cfm_waf.lua", "cfm_waf_detectors.lua",
	"cfm_waf_excl.lua", "cfm_waf_modes.lua", "cfm_waf_native_request.lua", "cfm_waf_util.lua", "log-cfm.lua",
}

// edgeHealthReloadGrace is how long after a Lua change the edge may still run
// older workers (the package's own reload comes seconds after it installs the
// files; a later reload by hand is the operator's).
const edgeHealthReloadGrace = 15 * time.Minute

// edgeHealthReloadJournalLines bounds the journal read (newest lines since the
// edge's main process started; reload results are a handful a day).
const edgeHealthReloadJournalLines = 5000

var (
	edgeHealthLuaDir = "/var/lib/cfm/lua"
	// edgeHealthReloadProbe reads the running edge (a seam: tests stub it).
	edgeHealthReloadProbe = probeEdgeReload
	// The probe's own seams.
	edgeHealthMainPID = func(ctx context.Context, unit string) (int, error) {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		out, err := exec.CommandContext(cctx, "systemctl", "show", "-p", "MainPID", "--value", unit).Output()
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(strings.TrimSpace(string(out)))
	}
	edgeHealthProcStart    = procstart.StartTime
	edgeHealthProcChildren = procstart.Children
	edgeHealthProcCmdline  = func(pid int) (string, error) {
		b, err := os.ReadFile(filepath.Join(procstart.Root, strconv.Itoa(pid), "cmdline"))
		return strings.ReplaceAll(string(b), "\x00", " "), err
	}
	// The manager's own lines about the unit only (_PID=1 + UNIT=): the reload
	// jobs and their "Control process exited ... status=226/NAMESPACE". With
	// `-u` the edge's own stderr (an `error_log stderr`) would fill the line
	// cap and push the failed job out of it.
	edgeHealthJournal = func(ctx context.Context, unit string, since time.Time) ([]byte, error) {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return exec.CommandContext(cctx, "journalctl", "_PID=1", "UNIT="+unit,
			"--since", "@"+strconv.FormatInt(since.Unix(), 10),
			"-n", strconv.Itoa(edgeHealthReloadJournalLines),
			"-o", "json", "--output-fields=MESSAGE,JOB_TYPE,JOB_RESULT",
			"--no-pager", "-q").Output()
	}
)

// reloadJob is one reload job systemd finished for the unit.
type reloadJob struct {
	At  time.Time
	OK  bool
	Msg string
}

// edgeReloadProbe is what Check I read from the running edge.
type edgeReloadProbe struct {
	Unit         string
	MainPID      int
	MasterStart  time.Time
	OldestWorker time.Time // the oldest live (not shutting down) child's start
	Workers      int       // live children
	ProcErr      error

	LuaNewest time.Time // newest ctime (or mtime) of a packaged module
	LuaFile   string
	LuaCount  int
	LuaErr    error

	Jobs       []reloadJob // since MasterStart, oldest first
	JournalErr error
}

func probeEdgeReload(ctx context.Context, engine string) edgeReloadProbe {
	p := edgeReloadProbe{Unit: engine + ".service"}
	if prof, ok := edgeengine.Lookup(engine); ok {
		p.Unit = prof.Unit()
	}
	p.LuaNewest, p.LuaFile, p.LuaCount, p.LuaErr = newestPackagedLua(edgeHealthLuaDir)

	pid, err := edgeHealthMainPID(ctx, p.Unit)
	switch {
	case err != nil:
		p.ProcErr = errors.New("systemctl show MainPID: " + err.Error())
		return p
	case pid <= 0:
		p.ProcErr = errors.New(p.Unit + " has no main process (MainPID=0)")
		return p
	}
	p.MainPID = pid
	if p.MasterStart, err = edgeHealthProcStart(pid); err != nil {
		p.ProcErr = errors.New("master start time: " + err.Error())
		return p
	}
	kids, err := edgeHealthProcChildren(pid)
	if err != nil {
		p.ProcErr = errors.New("worker list: " + err.Error())
		return p
	}
	for _, k := range kids {
		if title, err := edgeHealthProcCmdline(k); err != nil || strings.Contains(title, "shutting down") {
			continue // exited meanwhile, or an old worker finishing its connections
		}
		st, err := edgeHealthProcStart(k)
		if err != nil {
			continue // exited meanwhile
		}
		if p.Workers == 0 || st.Before(p.OldestWorker) {
			p.OldestWorker = st
		}
		p.Workers++
	}
	if p.Workers == 0 {
		// A master without live workers is not an edge serving anything we can age.
		p.ProcErr = errors.New("no live worker process under the master (pid " + strconv.Itoa(pid) + ")")
		return p
	}

	// One second early: the master starts just before systemd records the job.
	out, err := edgeHealthJournal(ctx, p.Unit, p.MasterStart.Add(-time.Second))
	if err != nil {
		p.JournalErr = errors.New("journalctl _PID=1 UNIT=" + p.Unit + ": " + err.Error())
		return p
	}
	if p.Jobs, err = parseReloadJobs(out); err != nil {
		p.JournalErr = errors.New("reading journalctl's output: " + err.Error())
	}
	return p
}

// newestPackagedLua returns the newest change of a packaged module in dir:
// its ctime, the time this node installed it. The mtime is never read: rpm
// and dpkg set it from the package, i.e. the build host's clock, and a build
// host ahead of the node would put the Lua "after" a reload that took.
func newestPackagedLua(dir string) (newest time.Time, file string, count int, err error) {
	for _, name := range edgePackagedLuaModules {
		fi, serr := os.Stat(filepath.Join(dir, name))
		if serr != nil {
			continue
		}
		count++
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return time.Time{}, "", 0, errors.New("no ctime for " + filepath.Join(dir, name))
		}
		t := time.Unix(int64(st.Ctim.Sec), int64(st.Ctim.Nsec))
		if t.After(newest) {
			newest, file = t, name
		}
	}
	if count == 0 {
		if _, derr := os.Stat(dir); derr != nil {
			return time.Time{}, "", 0, derr
		}
		return time.Time{}, "", 0, errors.New("no packaged Lua module in " + dir)
	}
	return newest, file, count, nil
}

// parseReloadJobs reads `journalctl -o json` lines and keeps the reload jobs:
// systemd's JOB_TYPE=reload with JOB_RESULT, or, where those fields are
// missing, its "Reloaded <unit>." / "Reload failed for <unit>." text. The
// last non-job line between a reload's start and its failure is kept as its
// cause (the manager's "Control process exited, code=exited,
// status=226/NAMESPACE"; the child's own "Failed to set up mount
// namespacing" line is not in a _PID=1 read).
// A read that stops early is an error, never a shorter clean answer.
func parseReloadJobs(out []byte) ([]reloadJob, error) {
	var jobs []reloadJob
	lastOther := ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e map[string]json.RawMessage
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		msg := journalString(e["MESSAGE"])
		at := time.Time{}
		if us, err := strconv.ParseInt(journalString(e["__REALTIME_TIMESTAMP"]), 10, 64); err == nil {
			at = time.UnixMicro(us)
		}
		jobType, result := journalString(e["JOB_TYPE"]), journalString(e["JOB_RESULT"])
		switch {
		case jobType == "reload" && result == "done":
			jobs = append(jobs, reloadJob{At: at, OK: true, Msg: msg})
		case jobType == "reload" && (result == "failed" || result == "timeout"):
			jobs = append(jobs, reloadJob{At: at, Msg: joinCause(msg, lastOther)})
		case jobType != "":
			// another job (start, stop) or a reload canceled by one
		case strings.HasPrefix(msg, "Reloaded "):
			jobs = append(jobs, reloadJob{At: at, OK: true, Msg: msg})
		case strings.Contains(msg, "Reload failed"):
			jobs = append(jobs, reloadJob{At: at, Msg: joinCause(msg, lastOther)})
		case strings.HasPrefix(msg, "Reloading "):
			lastOther = "" // a new reload: its own lines are its cause
		case msg != "":
			lastOther = msg
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return jobs, nil
}

func joinCause(msg, cause string) string {
	if cause == "" {
		return msg
	}
	return msg + " (" + cause + ")"
}

// journalString reads a journal JSON field: a string, or the byte array
// journalctl prints for a value that is not valid UTF-8.
func journalString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var b []byte
	var ints []int
	if json.Unmarshal(raw, &ints) == nil {
		for _, n := range ints {
			b = append(b, byte(n))
		}
		return strings.ToValidUTF8(string(b), "?")
	}
	return ""
}

// edgeReloadFinding turns the probe into Check I's finding.
func edgeReloadFinding(engine string, p edgeReloadProbe, now time.Time, sev *severityTracker) map[string]any {
	const check = "edge-reload-stale"
	if engine == "" {
		return sev.add(check, "ok", "no edge engine is active here, so none can run stale Lua",
			map[string]any{"measured": false}, "")
	}
	ts := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	ago := func(t time.Time) string { return now.Sub(t).Truncate(time.Minute).String() }
	ev := map[string]any{"unit": p.Unit, "grace_sec": int(edgeHealthReloadGrace / time.Second), "lua_dir": edgeHealthLuaDir}
	if p.MainPID > 0 {
		ev["main_pid"] = p.MainPID
	}
	if !p.MasterStart.IsZero() {
		ev["master_started"] = ts(p.MasterStart)
	}
	if p.Workers > 0 {
		ev["workers"], ev["oldest_worker_started"] = p.Workers, ts(p.OldestWorker)
	}
	if p.LuaErr != nil {
		ev["lua_error"] = p.LuaErr.Error()
	} else {
		ev["lua_modules"], ev["lua_newest_change"], ev["lua_newest_file"] = p.LuaCount, ts(p.LuaNewest), p.LuaFile
	}
	if p.ProcErr != nil {
		ev["proc_error"] = p.ProcErr.Error()
	}
	if p.JournalErr != nil {
		ev["journal_error"] = p.JournalErr.Error()
	}

	var lastFailed, lastDone *reloadJob
	failed, done := 0, 0
	for i := range p.Jobs {
		if p.Jobs[i].OK {
			done++
			lastDone = &p.Jobs[i]
		} else {
			failed++
			lastFailed = &p.Jobs[i]
		}
	}
	if p.ProcErr == nil && p.JournalErr == nil {
		ev["reloads_done"], ev["reloads_failed"] = done, failed
	}
	if lastDone != nil {
		ev["last_reload_done"] = ts(lastDone.At)
	}
	// The newest reload job failed: none succeeded after it.
	reloadBroken := lastFailed != nil && (lastDone == nil || lastDone.At.Before(lastFailed.At))
	if lastFailed != nil {
		ev["last_reload_failed"], ev["last_reload_failed_message"] = ts(lastFailed.At), lastFailed.Msg
	}

	behind := p.ProcErr == nil && p.LuaErr == nil && p.LuaNewest.After(p.OldestWorker)
	stale := behind && now.Sub(p.LuaNewest) >= edgeHealthReloadGrace
	ev["stale_workers"] = stale

	testCmd := engine
	if prof, ok := edgeengine.Lookup(engine); ok && len(prof.Commands) > 0 {
		testCmd = prof.Commands[0]
	}
	next := "first `" + testCmd + " -t`: a config that fails it is why the reload failed, and a restart would fail too and leave the edge down; fix the config and reload. When it passes, the failure was in the unit's own setup (such as `status=226/NAMESPACE` after securetmp replaced /tmp under its PrivateTmp), which no reload gets past: restart it, `cfm edge off` (80/443 straight to the origin), `systemctl restart " + p.Unit + "`, `cfm edge on` (with the panel ports through the edge, `cfm edge panel off` / `on` around it too); `journalctl -u " + p.Unit + "` shows why the reload failed"
	var parts []string
	if stale {
		parts = append(parts, p.Unit+"'s oldest live worker started "+ts(p.OldestWorker)+", before CFM's Lua changed at "+ts(p.LuaNewest)+" ("+p.LuaFile+", "+ago(p.LuaNewest)+" ago): the edge is running the OLD Lua, the reload after that change did not take")
	}
	if reloadBroken {
		parts = append(parts, "the last `systemctl reload "+p.Unit+"` failed at "+ts(lastFailed.At)+" ("+itoa(failed)+" failed reload(s) since the unit started, none succeeded after): "+lastFailed.Msg+"; until a `systemctl reload` succeeds, the next one (the next CFM upgrade's) may fail the same way")
	}
	if len(parts) > 0 {
		return sev.add(check, "warn", strings.Join(parts, "; "), ev, next)
	}

	var unknown []string
	if p.ProcErr != nil {
		unknown = append(unknown, "cannot read the edge's worker start times ("+p.ProcErr.Error()+")")
	}
	if p.LuaErr != nil {
		unknown = append(unknown, "cannot read CFM's Lua modules ("+p.LuaErr.Error()+")")
	}
	if p.JournalErr != nil {
		unknown = append(unknown, "cannot read the unit's reload results ("+p.JournalErr.Error()+")")
	}
	if len(unknown) > 0 {
		return sev.add(check, "unknown", strings.Join(unknown, "; "), ev, "")
	}
	if behind {
		return sev.add(check, "ok", "CFM's Lua changed "+ago(p.LuaNewest)+" ago ("+p.LuaFile+") and the edge's workers are older: a reload is expected within "+edgeHealthReloadGrace.String()+" of the change (an upgrade's own reload comes seconds after it)", ev, "")
	}
	return sev.add(check, "ok", p.Unit+"'s workers started "+ts(p.OldestWorker)+" or later, after CFM's Lua last changed ("+ts(p.LuaNewest)+"), and no reload failed since the unit started", ev, "")
}
