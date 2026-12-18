package edgecli

import (
	"bytes"
	"cfm/internal/clihelp"
	"cfm/internal/edgecerts"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// cfm edge certs [status] | cfm edge certs serve on|off: cfm-edge's native
// certificate store (`cfm_certs_shadow`, docs/ssl-collector.md "Phase 3b").
//
// `serve on` lets the edge's Lua serve the native store's objects, only for
// the pair the worker's own store would serve. It is refused unless the
// drop-in is there (the store runs in shadow), the edge runs, and BOTH the
// installed cfm-edge and the running master export cfm_certs_serve_v1: an
// older binary refuses `serve=` and would fail the reload (the master) or the
// next start (the installed one). It edits only the `serve=` of the drop-in's
// line, tests the config (putting the old file back on a failure), reloads,
// and watches the edge's error log for the workers saying so.
//
// `serve off` removes `serve=` (never writes serve=off, which an older binary
// refuses too), tests and reloads. The store goes on in shadow.
//
// The drop-in itself (the store on or off) stays the operator's: this
// command never creates or removes it.

// certsUnit is the unit a running edge is reloaded through.
const certsUnit = "cfm-edge.service"

// certsErrorLog is where the edge's Lua says a worker serves natively.
var certsErrorLog = "/var/log/cfm-edge/error.log"

// certsConfirmWait bounds the wait for the workers' lines after a reload:
// a worker says it on its first handshake, so a quiet node may say nothing.
var certsConfirmWait = 20 * time.Second

// certsPoll is the pause between two reads of the log.
var certsPoll = time.Second

// The Lua's lines (configs/lua/sslcollector.lua, serve_on and set_cert).
const (
	certsLineOn      = "[sslcollector] native serving on in this worker"
	certsLineOffErr  = "[sslcollector] native serving off in this worker"
	certsLineSetFail = "[sslcollector] native set failed"
)

// certsMainPID is the edge's master, 0 when it has none (a seam for tests).
var certsMainPID = func() (int, error) {
	out, err := bodyRun("systemctl", "show", "-p", "MainPID", "--value", certsUnit)
	if err != nil {
		return 0, fmt.Errorf("systemctl show MainPID: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return 0, fmt.Errorf("systemctl show MainPID: %q", strings.TrimSpace(string(out)))
	}
	return pid, nil
}

type certsState struct {
	edgecerts.State
	active bool
}

func readCertsState() certsState {
	var s certsState
	s.ReadFile()
	s.active = edgeActive()
	pid := 0
	if s.active {
		p, err := certsMainPID()
		if err != nil {
			s.MasterErr = err
		} else {
			pid = p
		}
	}
	s.ReadBinaries(pid)
	return s
}

// certsSummary is the one-line state for `cfm edge` and `cfm edge certs`.
func certsSummary(s certsState) (line string, bad bool) {
	switch {
	case !s.Exists:
		return "off (no " + edgecerts.DropIn + ")", false
	case s.FileErr != nil:
		return fmt.Sprintf("UNKNOWN (%s: %v)", edgecerts.DropIn, s.FileErr), true
	}
	mode := "shadow (serves nothing)"
	if s.Parsed.ServeOn() {
		mode = "SERVING (serve=on: the Lua serves the native pair when it is its own)"
	}
	if m := s.Mismatch(); m != "" {
		return mode + "; BROKEN: " + m + ": run cfm edge certs serve off", true
	}
	var unk []string
	if s.Parsed.Serve != "" {
		if s.BinErr != nil {
			unk = append(unk, fmt.Sprintf("the installed binary is UNKNOWN (%v)", s.BinErr))
		}
		if s.MasterErr != nil {
			unk = append(unk, fmt.Sprintf("the running master is UNKNOWN (%v)", s.MasterErr))
		} else if s.MasterPID > 0 && s.MasterExErr != nil {
			unk = append(unk, fmt.Sprintf("the running master's binary is UNKNOWN (%v)", s.MasterExErr))
		}
	}
	if len(unk) > 0 {
		return mode + "; " + strings.Join(unk, "; "), true
	}
	return mode, false
}

const certsUsage = `Usage: cfm edge certs [status]
       cfm edge certs serve on|off
  status      the native certificate store: off, shadow or serving (changes nothing)
  serve on    let the edge serve the native store's certificates, only the pair
              the worker's own store would serve: adds serve=on to the
              cfm_certs_shadow line of /etc/cfm-edge/cfm-certs.conf, tests the
              config and RELOADS the edge. Refused unless the store runs (the
              drop-in is there), cfm-edge runs, and both the installed binary
              and the running master export cfm_certs_serve_v1. A failed test
              or reload puts the old file back.
  serve off   remove serve= (the store goes on in shadow), test and RELOAD
The drop-in itself is the operator's: this never creates or removes it.
Turning serving on is a canary decision (docs/ssl-collector.md, "Phase 3b").
`

func runCerts(args []string, d deps) int {
	if clihelp.Any(args) {
		fmt.Fprint(d.out, certsUsage)
		return 0
	}
	sub := "status"
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "status":
		if len(args) > 1 {
			fmt.Fprintln(d.errOut, "edge certs: status takes no arguments")
			return 2
		}
		line, bad := certsSummary(d.certs())
		fmt.Fprintln(d.out, "Native certificates: "+line)
		if bad {
			return 1
		}
		return 0
	case "serve":
		if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
			fmt.Fprintf(d.errOut, "edge certs: serve takes on or off\n\n%s", certsUsage)
			return 2
		}
		return d.setServe(args[1] == "on")
	default:
		fmt.Fprintf(d.errOut, "edge certs: unknown subcommand %q\n\n%s", sub, certsUsage)
		return 2
	}
}

// setServe edits the drop-in's serve=, tests, reloads and confirms.
func setServe(d deps, on bool) int {
	s := d.certs()
	switch {
	case !s.Exists:
		if on {
			fmt.Fprintf(d.errOut, "edge certs: no %s: the native store is off (it must run in shadow first, cfm-edge ROADMAP §4)\n", edgecerts.DropIn)
			return 1
		}
		fmt.Fprintln(d.out, "Native certificates: already not serving (no drop-in)")
		return 0
	case s.FileErr != nil:
		fmt.Fprintf(d.errOut, "edge certs: %s: %v; edit it by hand\n", edgecerts.DropIn, s.FileErr)
		return 1
	}
	if on && s.Parsed.Serve == "on" {
		fmt.Fprintln(d.out, "Native certificates: already serving (serve=on)")
		return 0
	}
	if !on && s.Parsed.Serve == "" {
		fmt.Fprintln(d.out, "Native certificates: already not serving (shadow)")
		return 0
	}
	if on {
		if !s.active {
			fmt.Fprintf(d.errOut, "edge certs: %s is not running: nothing to serve from\n", certsUnit)
			return 1
		}
		if msg := certsServeRefusal(s); msg != "" {
			fmt.Fprintln(d.errOut, "edge certs: "+msg)
			return 1
		}
	}

	old, err := os.ReadFile(edgecerts.DropIn)
	if err != nil {
		fmt.Fprintf(d.errOut, "edge certs: cannot read %s: %v\n", edgecerts.DropIn, err)
		return 1
	}
	text, err := edgecerts.SetServe(string(old), on)
	if err != nil {
		fmt.Fprintf(d.errOut, "edge certs: %s: %v; edit it by hand\n", edgecerts.DropIn, err)
		return 1
	}
	perm := os.FileMode(0o644)
	if fi, serr := os.Stat(edgecerts.DropIn); serr == nil {
		perm = fi.Mode().Perm()
	}
	if err := writeFileAtomic(edgecerts.DropIn, []byte(text), perm); err != nil {
		fmt.Fprintf(d.errOut, "edge certs: %v\n", err)
		return 1
	}
	restore := func() bool {
		if rerr := writeFileAtomic(edgecerts.DropIn, old, perm); rerr != nil {
			fmt.Fprintf(d.errOut, "edge certs: COULD NOT PUT BACK %s: %v; check it by hand before the next reload\n", edgecerts.DropIn, rerr)
			return false
		}
		fmt.Fprintf(d.errOut, "edge certs: put %s back as it was\n", edgecerts.DropIn)
		return true
	}

	if _, statErr := os.Stat(bodyEdgeBin); statErr == nil {
		if out, terr := bodyRun(bodyEdgeBin, "-t"); terr != nil {
			fmt.Fprintf(d.errOut, "edge certs: %s -t failed: %v\n%s", bodyEdgeBin, terr, out)
			if on {
				restore()
				return 1
			}
			// Removing serve= cannot be what fails the test (an older binary
			// fails WITH it): keep it removed, report.
			fmt.Fprintln(d.errOut, "edge certs: serve= is removed; the config fails its test for another reason: the edge was NOT reloaded")
			return 1
		}
	}
	if !s.active {
		fmt.Fprintf(d.out, "Native certificates: serve= removed; %s is not running: nothing reloaded\n", certsUnit)
		return 0
	}

	logAt := certsLogSize()
	if out, rerr := bodyRun("systemctl", "reload", certsUnit); rerr != nil {
		fmt.Fprintf(d.errOut, "edge certs: systemctl reload %s FAILED: %v\n%s", certsUnit, rerr, out)
		if on && restore() {
			// the running edge kept its old configuration; the file says so
			// again, so the next start or reload does not serve unasked
			fmt.Fprintln(d.errOut, "edge certs: the running edge did not take serve=on: see journalctl -u "+certsUnit)
			return 1
		}
		fmt.Fprintln(d.errOut, "edge certs: the drop-in is written but the running edge did not take it: see journalctl -u "+certsUnit)
		return 1
	}
	if !on {
		fmt.Fprintln(d.out, "Native certificates: shadow (serve= removed, edge reloaded); the new workers serve their own pairs")
		return 0
	}
	return certsConfirm(d, logAt)
}

// certsServeRefusal says why serve on must not go ahead, or "".
func certsServeRefusal(s certsState) string {
	switch {
	case s.BinErr != nil:
		return fmt.Sprintf("cannot tell whether %s exports %s (%v)", edgecerts.EdgeBin, edgecerts.ServeSymbol, s.BinErr)
	case !s.BinServe:
		return fmt.Sprintf("the installed %s lacks %s (a cfm-edge older than 2026-12-18): upgrade cfm-edge first", edgecerts.EdgeBin, edgecerts.ServeSymbol)
	case s.MasterErr != nil:
		return fmt.Sprintf("cannot find the running master: %v", s.MasterErr)
	case s.MasterPID <= 0:
		return certsUnit + " has no main process"
	case s.MasterExErr != nil:
		return fmt.Sprintf("cannot read the running master's binary (pid %d): %v", s.MasterPID, s.MasterExErr)
	case !s.MasterServe:
		return fmt.Sprintf("the running master (pid %d, %s) lacks %s: it runs an older cfm-edge than the installed one; restart the edge into the new binary first (out of the path: cfm edge off, restart, cfm edge on)", s.MasterPID, s.MasterExe, edgecerts.ServeSymbol)
	}
	return ""
}

// certsLogSize is the error log's size now (where to read new lines from).
func certsLogSize() int64 {
	fi, err := os.Stat(certsErrorLog)
	if err != nil {
		return 0
	}
	return fi.Size()
}

// certsNewLog reads what the error log gained since at (from 0 when it was
// rotated meanwhile), at most 4 MiB.
func certsNewLog(at int64) ([]byte, error) {
	f, err := os.Open(certsErrorLog)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() < at {
		at = 0
	}
	if _, err := f.Seek(at, io.SeekStart); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 4<<20))
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return b, nil
}

// certsConfirm watches the error log after the reload: each new worker
// says `native serving on` at its first handshake; a worker that turns it
// off says so on an ERR line.
func certsConfirm(d deps, at int64) int {
	deadline := time.Now().Add(certsConfirmWait)
	var on, off int
	var offLines []string
	for {
		b, err := certsNewLog(at)
		if err != nil {
			fmt.Fprintf(d.out, "Native certificates: serve=on, edge reloaded; cannot read %s to confirm (%v)\n", certsErrorLog, err)
			return 0
		}
		on, off, offLines = 0, 0, offLines[:0]
		for _, l := range bytes.Split(b, []byte("\n")) {
			switch {
			case bytes.Contains(l, []byte(certsLineOn)):
				on++
			case bytes.Contains(l, []byte(certsLineOffErr)), bytes.Contains(l, []byte(certsLineSetFail)):
				off++
				if len(offLines) < 3 {
					offLines = append(offLines, string(l))
				}
			}
		}
		if off > 0 || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(certsPoll)
	}
	if off > 0 {
		fmt.Fprintf(d.errOut, "edge certs: serve=on, but %d worker line(s) say native serving went off or a set failed (those workers serve their own pairs):\n%s\n",
			off, strings.Join(offLines, "\n"))
		fmt.Fprintln(d.errOut, "edge certs: look at the error log, and turn it off with cfm edge certs serve off")
		return 1
	}
	if on == 0 {
		fmt.Fprintf(d.out, "Native certificates: SERVING (serve=on, edge reloaded); no worker has had a handshake yet in %s: each says %q at its first\n",
			certsConfirmWait, certsLineOn)
		return 0
	}
	fmt.Fprintf(d.out, "Native certificates: SERVING (serve=on, edge reloaded); %d worker(s) confirmed in %s; the summary line every 10 min says how many handshakes each served (| 3b serve=on native=…)\n",
		on, certsErrorLog)
	return 0
}
