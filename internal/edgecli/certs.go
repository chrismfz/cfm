package edgecli

import (
	"bytes"
	"cfm/internal/clihelp"
	"cfm/internal/edgecerts"
	"cfm/internal/procstart"
	"cfm/internal/sslcollector"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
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
// `blob on|off` (phase 3c step 3, docs/ssl-collector.md "Phase 3c") adds or
// removes `blob=on`: the store then loads the daemon's dump.blob bound to
// dump.json in place of parsing it. Refused on the same terms as `serve on`,
// with cfm_certs_blob_v1 as the symbol; nothing in the Lua changes, so a
// reload's test is the confirmation (the next load says blob=used).
//
// `parse on|off` (cfm-edge #96, a phase 4 prerequisite) adds or removes
// `parse=on`: the store then parses every pair with OpenSSL at load, as the
// Lua's store_pair, refuses one that does not parse (its name keeps its
// current pair) and says `parse_ms=` on its loaded line. Refused on the same
// terms, with cfm_certs_parse_v1; the reload re-reads the file (the mode is
// part of a load), so the confirmation is that load's line.
//
// `native on|off` (phase 4a, docs/ssl-collector.md "Phase 4a") adds or
// removes `callback=on`: the native store answers a handshake first and the
// Lua answers what it passes. Refused on the same terms, with
// cfm_certs_callback_v1; after the reload it watches the error log for
// certsConfirmWait as `serve on` does: a new worker dying on a signal puts the
// old file back at once. It never needs serve= or parse=: callback= parses
// (and checks) every pair by itself, and serve= is about what the Lua does with a
// handshake it gets.
//
// `alone on|off` (phase 4b, docs/ssl-collector.md "Phase 4b") adds or removes
// `alone=on`: the Lua's own store is not loaded while the native one answers.
// Refused on the same terms with cfm_certs_alone_v1, and unless callback=on
// runs with its breaker closed and the store holds the daemon's version (the
// daemon's edge-health report, certs-native-fresh). `native off` removes
// alone= with callback=.
//
// `own on|off` (phase 4c step A, docs/ssl-collector.md "Phase 4c") adds or
// removes `own=on`: the certificate callback is cfm-edge's own and the Lua's
// is never asked. It comes over `alone on`, refused on the same terms with
// cfm_certs_own_v1, and unless the edge's /__ssl_debug can answer 503 (the
// running config is new enough): that is what takes a node whose store
// cannot serve out of the path. `alone off` and `native off` remove own= too.
//
// Where CFM's configuration holds the directive itself (phase 4c step B,
// State.Shipped) every switch is refused: there is no Lua store behind it.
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

// The Lua's lines (edge-native/0002-certificate-store/original/sslcollector.lua, serve_on and set_cert).
const (
	certsLineOn      = "[sslcollector] native serving on in this worker"
	certsLineOffErr  = "[sslcollector] native serving off in this worker"
	certsLineSetFail = "[sslcollector] native set failed"
	certsLineSleeps  = "[sslcollector] alone=on: this worker's store sleeps"
	certsLineWakes   = "[sslcollector] alone=on: this worker's store wakes"
)

// certsChildren lists a process's children (a seam for tests): the workers
// the master had before the reload, whose lines are not the new ones'.
var certsChildren = procstart.Children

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

// certsBringUpToDate is the way out of a mismatch where the directive is
// CFM's own configuration.
const certsBringUpToDate = "upgrade cfm-edge, or restart the edge into the installed binary out of the path (cfm edge off, systemctl restart cfm-edge, cfm edge on)"

// certsWayOut is what ends s's mismatch.
func certsWayOut(s certsState) string {
	if s.Shipped {
		return certsBringUpToDate
	}
	return "run " + s.WayOut()
}

// certsSummary is the one-line state for `cfm edge` and `cfm edge certs`.
func certsSummary(s certsState) (line string, bad bool) {
	line, bad = certsMode(s)
	if s.Shipped {
		line += "; it is CFM's own configuration (" + edgecerts.MainConf + "), not switched here"
	}
	return line, bad
}

func certsMode(s certsState) (line string, bad bool) {
	switch {
	case !s.Exists:
		return "off (no " + edgecerts.DropIn + ")", false
	case s.FileErr != nil:
		line := fmt.Sprintf("UNKNOWN (%s: %v)", s.File(), s.FileErr)
		if m := s.Mismatch(); m != "" {
			line += "; it has " + strings.Join(s.MismatchParams(), "= and ") + "=, and " + m + ": " + certsWayOut(s)
		}
		return line, true
	}
	mode := "shadow (serves nothing)"
	if s.Parsed.CallbackOn() {
		mode = "NATIVE FIRST (callback=on: the native store answers a handshake, the Lua what it passes; its line every 10 min says since start set=…)"
	}
	if s.Parsed.OwnOn() {
		mode = "NATIVE ONLY (own=on: cfm-edge's own callback answers every handshake and the Lua's is never asked; when the store cannot serve the node, the DNAT failsafe takes the edge out of the path)"
	} else if s.Parsed.AloneOn() {
		if s.Parsed.CallbackOn() {
			mode += "; alone=on (the Lua's own store sleeps, and wakes by itself when the native one cannot answer)"
		} else {
			mode += "; alone=on does nothing without callback=on"
		}
	}
	if s.Parsed.ServeOn() {
		serving := "SERVING (serve=on: the Lua serves the native pair when it is its own)"
		if s.Parsed.OwnOn() {
			mode += "; serve=on does nothing with own=on"
		} else if s.Parsed.CallbackOn() {
			mode += "; " + serving
		} else {
			mode = serving
		}
	}
	if s.Parsed.BlobOn() {
		mode += "; blob=on (a load for a new dump.json takes the daemon's dump.blob; its line says blob=used)"
	}
	if s.Parsed.ParseOn() {
		mode += "; parse=on (every pair parsed with OpenSSL at load; its line says parse_ms=)"
	}
	if m := s.Mismatch(); m != "" {
		return mode + "; BROKEN: " + m + ": " + certsWayOut(s), true
	}
	var unk []string
	if len(s.Present()) > 0 {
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
       cfm edge certs blob on|off
       cfm edge certs parse on|off
       cfm edge certs native on|off
       cfm edge certs alone on|off
       cfm edge certs own on|off
  status      the native certificate store: off, shadow or serving (changes nothing)
  serve on    let the edge serve the native store's certificates, only the pair
              the worker's own store would serve: adds serve=on to the
              cfm_certs_shadow line of /etc/cfm-edge/cfm-certs.conf, tests the
              config and RELOADS the edge. Refused unless the store runs (the
              drop-in is there), cfm-edge runs, and both the installed binary
              and the running master export cfm_certs_serve_v1. A failed test
              or reload puts the old file back.
  serve off   remove serve= (the store goes on in shadow), test and RELOAD
  blob on     load the daemon's dump.blob (bound to dump.json by dump.manifest)
              in place of parsing dump.json: adds blob=on, tests and RELOADS;
              refused on the same terms as serve on, the symbol being
              cfm_certs_blob_v1. The next load says blob=used.
  blob off    remove blob= (loads parse dump.json again), test and RELOAD
  parse on    parse every pair with OpenSSL at load, as the edge's Lua does: a
              pair that does not parse is refused and its name keeps its
              current pair; adds parse=on, tests and RELOADS (the reload
              re-reads dump.json; its loaded line says parse_ms=). Refused
              on the same terms, the symbol being cfm_certs_parse_v1
  parse off   remove parse= (loads check a PEM's shape only), test and RELOAD
  native on   the native store answers a handshake first, and passes it to the
              edge's Lua when it cannot or should not (a name it lacks, a store
              behind the daemon, 1 in 64 on purpose): adds callback=on, tests
              and RELOADS, then watches the new workers for 20 s; one that dies
              puts the old file back. It parses every pair at load, like parse
              on, and refuses one whose key is not its certificate's. Refused
              on the same terms, the symbol being cfm_certs_callback_v1
  native off  remove callback=, and alone= and own= with it (the Lua answers every
              handshake), test and RELOAD; off and then on again also closes the breaker, which two
              workers dying in the native callback open
  alone on    the edge's Lua no longer loads the certificates a second time: its
              store sleeps while the native one answers, and wakes by itself
              if that one is empty, damaged or shut off by its breaker (that
              worker serves the self-signed certificate until it has loaded,
              usually a few seconds). Adds alone=on, tests and RELOADS, then watches
              the new workers as native on does. Refused unless native is on,
              its breaker is closed and the store holds the daemon's version;
              the symbol is cfm_certs_alone_v1
  alone off   remove alone= (every worker loads the Lua's store again), test
              and RELOAD; own= goes with it
  own on      the certificate callback is cfm-edge's own, and the edge's Lua is
              never asked for a certificate: nothing wakes behind the native
              store. When that store is empty, damaged or shut off by its
              breaker, /__ssl_debug answers 503 and the DNAT failsafe takes the
              edge out of the path (the sites stay up from the origin, without
              WAF and challenge) until it serves again. Adds own=on, tests and
              RELOADS, then watches the new workers. Refused unless alone is
              on and well, on the same terms as alone on; the symbol is
              cfm_certs_own_v1
  own off     remove own= (back to alone on), test and RELOAD
Where CFM's own configuration holds the directive (own=on, since phase 4c's
step B) only status does anything: the switches are for a node whose live
configuration is older.
The drop-in itself is the operator's: this never creates or removes it.
Turning serving or native on is a canary decision (docs/ssl-collector.md,
"Phase 3b", "Phase 4a", "Phase 4b", "Phase 4c").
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
	if sub != "status" && (certsShippedRefusal(d, args) || luaGoneRefusal(d, args)) {
		return 1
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
	case "blob":
		if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
			fmt.Fprintf(d.errOut, "edge certs: blob takes on or off\n\n%s", certsUsage)
			return 2
		}
		return d.setBlob(args[1] == "on")
	case "parse":
		if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
			fmt.Fprintf(d.errOut, "edge certs: parse takes on or off\n\n%s", certsUsage)
			return 2
		}
		return d.setParse(args[1] == "on")
	case "native":
		if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
			fmt.Fprintf(d.errOut, "edge certs: native takes on or off\n\n%s", certsUsage)
			return 2
		}
		return d.setNative(args[1] == "on")
	case "alone":
		if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
			fmt.Fprintf(d.errOut, "edge certs: alone takes on or off\n\n%s", certsUsage)
			return 2
		}
		return d.setAlone(args[1] == "on")
	case "own":
		if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
			fmt.Fprintf(d.errOut, "edge certs: own takes on or off\n\n%s", certsUsage)
			return 2
		}
		return d.setOwn(args[1] == "on")
	default:
		fmt.Fprintf(d.errOut, "edge certs: unknown subcommand %q\n\n%s", sub, certsUsage)
		return 2
	}
}

// certsShippedRefusal says, for a well-formed switch, that there is nothing
// to switch: the directive is CFM's own configuration (phase 4c, step B).
func certsShippedRefusal(d deps, args []string) bool {
	if len(args) != 2 || (args[1] != "on" && args[1] != "off") {
		return false
	}
	known := false
	for _, p := range edgecerts.Params {
		known = known || p.Command == args[0]
	}
	if !known || !d.certs().Shipped {
		return false
	}
	fmt.Fprintf(d.errOut, "edge certs: %s %s: nothing to switch here, nothing changed: cfm-edge's own store answers every handshake by CFM's configuration (%s) and there is no Lua store to go back to; %s\n",
		args[0], args[1], edgecerts.MainConf, edgecerts.ShippedWayBack)
	return true
}

// luaStoreGone reports whether this CFM has no Lua certificate store (it left
// the package on 2026-12-25). An error that is not "no such file" says nothing.
var luaStoreGone = func() bool {
	_, err := os.Stat("/var/lib/cfm/lua/sslcollector.lua")
	return errors.Is(err, os.ErrNotExist)
}

// luaGoneRefusal refuses an off that would hand handshakes to a Lua store that
// is not there: every site would get the self-signed certificate. That is an
// older live configuration (its deploy was refused) under a CFM without it.
func luaGoneRefusal(d deps, args []string) bool {
	if len(args) != 2 || args[1] != "off" {
		return false
	}
	switch args[0] {
	case "own", "alone", "native", "serve":
	default:
		return false
	}
	s := d.certs()
	if !s.Exists || !luaStoreGone() {
		return false
	}
	fmt.Fprintf(d.errOut, "edge certs: %s off: refused, nothing changed: this CFM has no Lua certificate store, so every site would lose its certificate; %s still has an older configuration: deploy CFM's (/usr/share/cfm/scripts/package-proxy-config-deploy.sh), or install the previous CFM package\n", args[0], edgecerts.MainConf)
	return true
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
	case s.FileErr != nil && (on || !errors.Is(s.FileErr, edgecerts.ErrShape)):
		// off needs no shape (StripServe), only a readable file
		fmt.Fprintf(d.errOut, "edge certs: %s: %v; edit it by hand\n", edgecerts.DropIn, s.FileErr)
		return 1
	}
	if on && s.Parsed.Serve == "on" {
		fmt.Fprintln(d.out, "Native certificates: already serving (serve=on)")
		return 0
	}
	if !on && !s.ServeParam {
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

	path, err := edgecerts.Resolve()
	if err != nil {
		fmt.Fprintf(d.errOut, "edge certs: %s: %v\n", edgecerts.DropIn, err)
		return 1
	}
	old, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(d.errOut, "edge certs: cannot read %s: %v\n", path, err)
		return 1
	}
	text, err := edgecerts.SetServe(string(old), on)
	if err != nil {
		fmt.Fprintf(d.errOut, "edge certs: %s: %v; edit it by hand\n", path, err)
		return 1
	}
	perm := os.FileMode(0o644)
	if fi, serr := os.Stat(path); serr == nil {
		perm = fi.Mode().Perm()
	}
	if err := writeFileAtomic(path, []byte(text), perm); err != nil {
		fmt.Fprintf(d.errOut, "edge certs: %v\n", err)
		return 1
	}
	restore := func() bool {
		if rerr := writeFileAtomic(path, old, perm); rerr != nil {
			fmt.Fprintf(d.errOut, "edge certs: COULD NOT PUT BACK %s: %v; check it by hand before the next reload\n", path, rerr)
			return false
		}
		fmt.Fprintf(d.errOut, "edge certs: put %s back as it was\n", path)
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
			// fails WITH it): keep it removed, report. Until the config
			// passes again no reload can take it, and the running workers
			// go on serving natively.
			fmt.Fprintln(d.errOut, "edge certs: serve= is removed, but the config fails its test for another reason, so the edge was NOT reloaded and its workers still serve natively: fix the config, then systemctl reload "+certsUnit)
			return 1
		}
	}
	if !s.active {
		fmt.Fprintf(d.out, "Native certificates: serve= removed; %s is not running: nothing reloaded\n", certsUnit)
		return 0
	}

	tail := certsLogTail()
	defer tail.close()
	before := certsOldWorkers(s.MasterPID)
	if out, rerr := bodyRun("systemctl", "reload", certsUnit); rerr != nil {
		fmt.Fprintf(d.errOut, "edge certs: systemctl reload %s did not complete: %v\n%s", certsUnit, rerr, out)
		if on && restore() {
			// The file is back as the running edge had it before; whether
			// the reload's HUP went out (a timeout) is not known: one more
			// reload makes the edge and the file agree.
			fmt.Fprintln(d.errOut, "edge certs: the edge may or may not have taken serve=on: run systemctl reload "+certsUnit+" once the unit can reload again (journalctl -u "+certsUnit+")")
			return 1
		}
		fmt.Fprintln(d.errOut, "edge certs: the drop-in is written but the running edge did not take it: see journalctl -u "+certsUnit)
		return 1
	}
	if !on {
		fmt.Fprintln(d.out, "Native certificates: shadow (serve= removed, edge reloaded); the new workers serve their own pairs")
		return 0
	}
	switch r := certsConfirm(d, tail, s.MasterPID, before, s.Parsed.CallbackOn()); r {
	case confirmCrash:
		// a new worker died: off again, at once
		certsWayBack(d, restore, "serving")
		return 1
	case confirmRejected:
		// the master refused the new config and runs the old one: the file
		// must say what runs, or the next reload or start serves unasked
		restore()
		return 1
	case confirmOff:
		return 1
	}
	return 0
}

// certsOldWorkers are the master's children now, before a reload.
func certsOldWorkers(master int) map[int]bool {
	before := map[int]bool{}
	if master > 0 {
		if kids, err := certsChildren(master); err == nil {
			for _, k := range kids {
				before[k] = true
			}
		}
	}
	return before
}

// certsWayBack puts the old file back and reloads, after a new worker died.
func certsWayBack(d deps, restore func() bool, what string) {
	if !restore() {
		return
	}
	if out, rerr := bodyRun("systemctl", "reload", certsUnit); rerr != nil {
		fmt.Fprintf(d.errOut, "edge certs: the reload that turns %s off again FAILED: %v\n%s", what, rerr, out)
	} else {
		fmt.Fprintf(d.errOut, "edge certs: %s turned off again (file put back, edge reloaded)\n", what)
	}
}

// certsServeRefusal says why serve on must not go ahead, or "".
func certsServeRefusal(s certsState) string {
	return certsRefusal(s, edgecerts.ParamServe)
}

// certsRefusal says why `<param> on` must not go ahead, or "": the
// installed binary and the running master must export param's symbol, and
// the installed cfm-edge carry its downgrade guard (every build that
// exports cfm_certs_blob_v1 ships a guard that knows blob=, every one that
// exports cfm_certs_parse_v1 one that knows parse=, and every one that
// exports cfm_certs_callback_v1 one that knows callback=).
func certsRefusal(s certsState, param string) string {
	sym := edgecerts.SymbolOf(param)
	u := s.UsesOf(param)
	older := "a cfm-edge older than 2026-12-18"
	switch param {
	case edgecerts.ParamBlob:
		older = "a cfm-edge without phase 3c step 3"
	case edgecerts.ParamParse:
		older = "a cfm-edge without parse= (cfm-edge #96)"
	case edgecerts.ParamCallback:
		older = "a cfm-edge without callback= (cfm-edge #105)"
	case edgecerts.ParamAlone:
		older = "a cfm-edge without alone= (its phase 4b)"
	case edgecerts.ParamOwn:
		older = "a cfm-edge without own= (its phase 4c)"
	}
	switch {
	case s.BinErr != nil:
		return fmt.Sprintf("cannot tell whether %s exports %s (%v)", edgecerts.EdgeBin, sym, s.BinErr)
	case !u.Bin:
		return fmt.Sprintf("the installed %s lacks %s (%s): upgrade cfm-edge first", edgecerts.EdgeBin, sym, older)
	case !s.PkgGuard:
		return fmt.Sprintf("the installed cfm-edge has no downgrade guard (%s): a later downgrade would leave %s= next to a binary that refuses it; upgrade cfm-edge first", edgecerts.PackageGuardGlob, param)
	case s.MasterErr != nil:
		return fmt.Sprintf("cannot find the running master: %v", s.MasterErr)
	case s.MasterPID <= 0:
		return certsUnit + " has no main process"
	case s.MasterExErr != nil:
		return fmt.Sprintf("cannot read the running master's binary (pid %d): %v", s.MasterPID, s.MasterExErr)
	case !u.Master:
		return fmt.Sprintf("the running master (pid %d, %s) lacks %s: it runs an older cfm-edge than the installed one; restart the edge into the new binary first (out of the path: cfm edge off, restart, cfm edge on)", s.MasterPID, s.MasterExe, sym)
	}
	return ""
}

// setBlob edits the drop-in's blob=, tests and reloads (phase 3c step 3).
// Like setServe without the Lua's confirmation: nothing in the Lua reads
// blob=, and the store takes it at its next load (the reload keeps the
// loaded blob); a refused config puts the old file back.
func setBlob(d deps, on bool) int { return setParam(d, edgecerts.ParamBlob, on) }

// setParse edits the drop-in's parse= the same way (cfm-edge #96).
func setParse(d deps, on bool) int { return setParam(d, edgecerts.ParamParse, on) }

// setNative edits the drop-in's callback= the same way (phase 4a), and
// watches the new workers (nativeConfirm).
func setNative(d deps, on bool) int { return setParam(d, edgecerts.ParamCallback, on) }

// setAlone edits the drop-in's alone= the same way (phase 4b). `on` first
// asks the daemon whether the native store is fit to answer alone.
func setAlone(d deps, on bool) int {
	if on {
		s := d.certs()
		if s.Exists && s.FileErr == nil && s.Parsed.OwnOn() && s.Parsed.Alone != "on" {
			fmt.Fprintln(d.out, "Native certificates: own=on is more than alone=on (the Lua is never asked): nothing to add")
			return 0
		}
		if s.Exists && s.FileErr == nil && !s.Parsed.AloneOn() {
			if !s.Parsed.CallbackOn() {
				fmt.Fprintln(d.errOut, "edge certs: the native store does not answer handshakes (no callback=on): cfm edge certs native on comes first, and a day of it clean")
				return 1
			}
			// what the binaries lack is said first (setParam says it again)
			if s.active && certsRefusal(s, edgecerts.ParamAlone) == "" {
				if msg := aloneRefusal(d, false); msg != "" {
					fmt.Fprintln(d.errOut, "edge certs: "+msg)
					return 1
				}
			}
		}
	}
	return setParam(d, edgecerts.ParamAlone, on)
}

// setOwn edits the drop-in's own= the same way (phase 4c). `on` needs
// alone=on running well: that is the way back.
func setOwn(d deps, on bool) int {
	if on {
		s := d.certs()
		if s.Exists && s.FileErr == nil && !s.Parsed.OwnOn() {
			if !s.Parsed.CallbackOn() || !s.Parsed.AloneOn() {
				fmt.Fprintln(d.errOut, "edge certs: the native store does not answer alone yet (no callback=on alone=on): cfm edge certs alone on comes first, and some days of it clean")
				return 1
			}
			if s.active && certsRefusal(s, edgecerts.ParamOwn) == "" {
				if msg := aloneRefusal(d, true); msg != "" {
					fmt.Fprintln(d.errOut, "edge certs: "+msg)
					return 1
				}
			}
		}
	}
	return setParam(d, edgecerts.ParamOwn, on)
}

// certsFresh is the daemon's certs-native-fresh finding, as far as it is
// read here.
type certsFresh struct {
	Check    string `json:"check"`
	Summary  string `json:"summary"`
	Evidence struct {
		Native   string `json:"native"`
		Version  string `json:"native_version"`
		Index    string `json:"index_version"`
		Callback string `json:"native_callback"`
		LuaStore string `json:"lua_store"`
		Own      string `json:"native_own"`
		Probe503 bool   `json:"probe_503"`
	} `json:"evidence"`
}

const certsFreshCheck = "certs-native-fresh"

// readCertsFresh asks the daemon for it; msg says why there is none.
func readCertsFresh(d deps) (f certsFresh, msg string) {
	b, err := d.check(0)
	if err != nil {
		return f, fmt.Sprintf("cannot ask the daemon whether the native store holds its certificates (%v)", err)
	}
	var rep struct {
		Findings []certsFresh `json:"findings"`
	}
	if err := json.Unmarshal(b, &rep); err != nil {
		return f, fmt.Sprintf("cannot read the daemon's edge-health report (%v)", err)
	}
	for _, f := range rep.Findings {
		if f.Check == certsFreshCheck {
			return f, ""
		}
	}
	return f, "the daemon's edge-health report has no " + certsFreshCheck + " check"
}

// aloneRefusal says why the native store must not answer alone now (with
// own: with no Lua behind it), or "": from the daemon's own report
// (edge_health's certs-native-fresh), which holds the index it is compared
// with. Anything it cannot tell refuses.
func aloneRefusal(d deps, own bool) string {
	f, msg := readCertsFresh(d)
	if msg != "" {
		return msg
	}
	e := f.Evidence
	switch {
	case sslcollector.IsHeldVersion(e.Version):
		return "the last certificate scan lost many names, whose previous certificates the daemon keeps for an hour or two (cfm edge check, certs-native-fresh): wait until that is over"
	case e.Callback != "on":
		return fmt.Sprintf("the running workers' native callback is %q, not on: %s", e.Callback, f.Summary)
	case e.Native != "ok" || e.Version == "" || e.Version != e.Index:
		return "the native store does not hold the daemon's version now, and nothing would stand behind it: " + f.Summary + " (cfm edge check; if a scan has just changed the certificates, try again in a minute)"
	case own && e.LuaStore != "asleep":
		return fmt.Sprintf("the Lua's store does not sleep in the worker that answered (lua_store=%q), so alone=on is not running well there: %s", e.LuaStore, f.Summary)
	case own && !e.Probe503:
		return "the running edge's /__ssl_debug cannot say 503 (its config is older than own=), so nothing would take the edge out of the path if the store could not serve: deploy CFM's edge config and reload the edge first"
	}
	return ""
}

// paramWords are setParam's messages for a parameter: what on and off say
// once done, and what "already off" means.
var paramWords = map[string]struct{ already, on, off string }{
	edgecerts.ParamBlob: {
		already: "loads parse dump.json",
		on:      "Native certificates: blob=on (edge reloaded). The reload keeps the loaded store, so the blob is first used when dump.json next changes (a certificate added or renewed); that load's line in " + certsErrorLog + " says blob=used (or why not). While blob=on the edge compares the blob with dump.json only when it parses (a fallback); blob off turns the compare back on",
		off:     "Native certificates: blob= removed (edge reloaded); loads parse dump.json again",
	},
	edgecerts.ParamParse: {
		already: "loads check a PEM's shape only",
		on:      "Native certificates: parse=on (edge reloaded). The reload re-reads dump.json and parses every pair (the mode is part of a load): that load's line in " + certsErrorLog + " says parse_ms=, and a pair that does not parse is named on a warn line (\"entries refused\"); its name keeps its current pair",
		off:     "Native certificates: parse= removed (edge reloaded); the reload re-reads dump.json, checking a PEM's shape only",
	},
	edgecerts.ParamCallback: {
		already: "the Lua answers every handshake",
		// on: nativeConfirm says it, once the new workers were watched
		off: "Native certificates: callback= removed (edge reloaded); the Lua answers every handshake again",
	},
	edgecerts.ParamAlone: {
		already: "every worker keeps the Lua's store loaded",
		// on: aloneConfirm says it
		off: "Native certificates: alone= removed (edge reloaded); every worker loads the Lua's store again",
	},
	edgecerts.ParamOwn: {
		already: "the Lua's callback is asked for what the native one passes",
		// on: ownConfirm says it
		off: "Native certificates: own= removed (edge reloaded); the Lua's callback is back behind the native one, and its store wakes when it is needed",
	},
}

// goesWith are the parameters that `<param> off` also removes: each does
// nothing without it, or (own=on) would go on implying it.
var goesWith = map[string][]string{
	edgecerts.ParamCallback: {edgecerts.ParamAlone, edgecerts.ParamOwn},
	edgecerts.ParamAlone:    {edgecerts.ParamOwn},
}

// setParam edits one of the drop-in's switches other than serve= (blob=,
// parse=, callback=, alone=, own=), tests and reloads; a refused config puts the old file
// back.
func setParam(d deps, param string, on bool) int {
	words, ok := paramWords[param]
	if !ok {
		// serve= has its own path (setServe, with the Lua's confirmation)
		fmt.Fprintf(d.errOut, "edge certs: %s= is not switched here\n", param)
		return 2
	}
	s := d.certs()
	switch {
	case !s.Exists:
		if on {
			fmt.Fprintf(d.errOut, "edge certs: no %s: the native store is off (it must run first, cfm-edge ROADMAP §4)\n", edgecerts.DropIn)
			return 1
		}
		fmt.Fprintf(d.out, "Native certificates: %s= already off (no drop-in)\n", param)
		return 0
	case s.FileErr != nil && (on || !errors.Is(s.FileErr, edgecerts.ErrShape)):
		fmt.Fprintf(d.errOut, "edge certs: %s: %v; edit it by hand\n", edgecerts.DropIn, s.FileErr)
		return 1
	}
	if on && s.Parsed.Value(param) == "on" {
		fmt.Fprintf(d.out, "Native certificates: already %s=on\n", param)
		if param == edgecerts.ParamCallback {
			fmt.Fprintln(d.out, "Native certificates: if the breaker is open (cfm edge check, certs-native-fresh), native off and then on closes it")
		}
		return 0
	}
	if on && param == edgecerts.ParamCallback && s.Parsed.OwnOn() {
		fmt.Fprintln(d.out, "Native certificates: own=on is more than callback=on (the Lua is never asked): nothing to add")
		return 0
	}
	// one left without what it needs (a hand edit, an older CFM's native off)
	// goes too: with `off`, and with an `on` of what it needs, or it would
	// come back by itself, unchecked
	var left []string
	for _, p := range goesWith[param] {
		if s.UsesOf(p).Has {
			left = append(left, p)
		}
	}
	if !on && !s.UsesOf(param).Has && len(left) == 0 {
		fmt.Fprintf(d.out, "Native certificates: %s= already off (%s)\n", param, words.already)
		if param == edgecerts.ParamCallback && s.active {
			// the file is all this read: after a failed reload the workers
			// may still run with callback=on
			fmt.Fprintf(d.out, "Native certificates: that is the drop-in; if an earlier reload failed, the running workers may still answer natively (/__ssl_debug says native_callback=on): systemctl reload %s\n", certsUnit)
		}
		return 0
	}
	if on {
		if !s.active {
			fmt.Fprintf(d.errOut, "edge certs: %s is not running\n", certsUnit)
			return 1
		}
		if msg := certsRefusal(s, param); msg != "" {
			fmt.Fprintln(d.errOut, "edge certs: "+msg)
			return 1
		}
	}
	path, err := edgecerts.Resolve()
	if err != nil {
		fmt.Fprintf(d.errOut, "edge certs: %s: %v\n", edgecerts.DropIn, err)
		return 1
	}
	old, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(d.errOut, "edge certs: cannot read %s: %v\n", path, err)
		return 1
	}
	text, err := edgecerts.SetParam(string(old), param, on)
	if err != nil {
		fmt.Fprintf(d.errOut, "edge certs: %s: %v; edit it by hand\n", path, err)
		return 1
	}
	for _, p := range left {
		fmt.Fprintf(d.out, "Native certificates: %s= removed with it; cfm edge certs %s on brings it back\n", p, p)
		text = edgecerts.StripParam(text, p)
	}
	perm := os.FileMode(0o644)
	if fi, serr := os.Stat(path); serr == nil {
		perm = fi.Mode().Perm()
	}
	if err := writeFileAtomic(path, []byte(text), perm); err != nil {
		fmt.Fprintf(d.errOut, "edge certs: %v\n", err)
		return 1
	}
	restore := func() bool {
		if rerr := writeFileAtomic(path, old, perm); rerr != nil {
			fmt.Fprintf(d.errOut, "edge certs: COULD NOT PUT BACK %s: %v; check it by hand before the next reload\n", path, rerr)
			return false
		}
		fmt.Fprintf(d.errOut, "edge certs: put %s back as it was\n", path)
		return true
	}
	if _, statErr := os.Stat(bodyEdgeBin); statErr == nil {
		if out, terr := bodyRun(bodyEdgeBin, "-t"); terr != nil {
			fmt.Fprintf(d.errOut, "edge certs: %s -t failed: %v\n%s", bodyEdgeBin, terr, out)
			if on {
				restore()
				return 1
			}
			fmt.Fprintf(d.errOut, "edge certs: %s= is removed, but the config fails its test for another reason, so the edge was NOT reloaded: fix the config, then systemctl reload %s\n", param, certsUnit)
			return 1
		}
	}
	if !s.active {
		fmt.Fprintf(d.out, "Native certificates: %s= removed; %s is not running: nothing reloaded\n", param, certsUnit)
		return 0
	}
	tail := certsLogTail()
	defer tail.close()
	before := certsOldWorkers(s.MasterPID)
	if out, rerr := bodyRun("systemctl", "reload", certsUnit); rerr != nil {
		fmt.Fprintf(d.errOut, "edge certs: systemctl reload %s did not complete: %v\n%s", certsUnit, rerr, out)
		if on {
			restore()
			fmt.Fprintf(d.errOut, "edge certs: the edge may or may not have taken %s=on: run systemctl reload %s once the unit can reload again (journalctl -u %s)\n", param, certsUnit, certsUnit)
		}
		return 1
	}
	if on && (param == edgecerts.ParamCallback || param == edgecerts.ParamAlone || param == edgecerts.ParamOwn) {
		confirm, what := nativeConfirm, "native answering"
		switch param {
		case edgecerts.ParamAlone:
			confirm, what = aloneConfirm, "alone="
		case edgecerts.ParamOwn:
			confirm, what = ownConfirm, "own="
		}
		switch confirm(d, tail, s.MasterPID, before) {
		case confirmCrash:
			certsWayBack(d, restore, what)
			return 1
		case confirmRejected:
			// the master runs the old config: the file must say so
			restore()
			return 1
		case confirmOff:
			return 1
		}
		return 0
	}
	if param == edgecerts.ParamParse && s.Parsed.CallbackOn() {
		// callback= parses (and checks) every pair whatever parse= says: the
		// load mode does not change, and nothing is re-read
		fmt.Fprintf(d.out, "Native certificates: parse=%s, edge reloaded; it changes nothing while callback=on, which parses and checks every pair itself\n", map[bool]string{true: "on", false: " removed"}[on])
		return 0
	}
	if on {
		fmt.Fprintln(d.out, words.on)
	} else {
		fmt.Fprintln(d.out, words.off)
	}
	// the reload re-reads dump.json under the new mode (cfm-edge keeps the
	// mode with a load): its loaded line says whether the workers took it.
	// Not when the mode does not change (an explicit parse=off removed):
	// nothing is re-read then
	if param == edgecerts.ParamParse && (on || s.Parsed.ParseOn()) {
		parseConfirm(d, tail, s.MasterPID, on)
	}
	return 0
}

// certsLoadedMsg is cfm-edge's own `loaded` line (ngx_cfm, a worker's warn),
// and the parse_ms= it ends with: a number under parse=on, "-" without.
var certsLoadedMsg = regexp.MustCompile(`^ngx_cfm: cfm_certs_shadow: loaded ver=\S+ .* parse_ms=([0-9]+|-)$`)

// parseConfirm watches the error log after a parse= reload for the new
// workers' load of dump.json: its parse_ms= says which mode loaded it. A
// line is judged only by nginx's own head and a message that starts with
// ngx_cfm's: client text on a line nginx started cannot make one (only a raw
// line feed inside some logged message could, and that would only print a
// wrong "confirmed" to the operator; it enforces nothing). Nothing seen in certsConfirmWait
// is said, not failed: a node whose dump.json is unreadable loads nothing.
func parseConfirm(d deps, tail *certsTail, master int, on bool) {
	deadline := time.Now().Add(certsConfirmWait)
	for {
		b, err := tail.read()
		if err != nil {
			fmt.Fprintf(d.out, "Native certificates: cannot read %s to confirm (%v)\n", certsErrorLog, err)
			return
		}
		for _, l := range bytes.Split(b, []byte("\n")) {
			level, pid, msg, ok := certsParse(string(l))
			if !ok || level != "warn" || pid == master {
				continue
			}
			m := certsLoadedMsg.FindStringSubmatch(strings.TrimRight(msg, "\r"))
			if m == nil {
				continue
			}
			switch {
			case on && m[1] != "-":
				fmt.Fprintf(d.out, "Native certificates: confirmed: the edge re-read dump.json with parse=on (parse_ms=%s)\n", m[1])
				return
			case !on && m[1] == "-":
				fmt.Fprintln(d.out, "Native certificates: confirmed: the edge re-read dump.json without the parse (parse_ms=-)")
				return
			}
		}
		if !time.Now().Before(deadline) {
			fmt.Fprintf(d.out, "Native certificates: NOT CONFIRMED in %s: no load of dump.json in %s says parse_ms=%s yet; look there (and at journalctl -u %s) before relying on it\n",
				certsConfirmWait, certsErrorLog, map[bool]string{true: "<ms>", false: "-"}[on], certsUnit)
			return
		}
		time.Sleep(certsPoll)
	}
}

// certsLogReadMax is the most read of one log file at a time.
const certsLogReadMax = 4 << 20

// certsTail is the error log from one moment on. It keeps the file it
// started with open: logrotate renames it, the edge goes on writing to it
// until it reopens its logs, and only then writes to the new one, so a line
// (a worker's death among them) may be in either.
type certsTail struct {
	f  *os.File // nil: there was no log then, or it could not be read
	at int64    // its size then
}

// certsLogTail starts one, now; close it.
func certsLogTail() *certsTail {
	f, err := os.Open(certsErrorLog)
	if err != nil {
		return &certsTail{}
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return &certsTail{}
	}
	return &certsTail{f: f, at: fi.Size()}
}

func (t *certsTail) close() {
	if t.f != nil {
		t.f.Close()
	}
}

// read is everything the log gained since the tail began: the rest of the
// file it began with (from 0 when that was truncated), then, once the log
// was rotated, the new file, at most certsLogReadMax of each. With the first
// file in hand, a log that is not there (between the two steps of a
// rotation) is no error.
func (t *certsTail) read() ([]byte, error) {
	var b []byte
	var first os.FileInfo
	if t.f != nil {
		fi, err := t.f.Stat()
		if err != nil {
			return nil, err
		}
		if fi.Size() < t.at {
			t.at = 0
		}
		if b, err = io.ReadAll(io.NewSectionReader(t.f, t.at, certsLogReadMax)); err != nil {
			return nil, err
		}
		first = fi
	}
	f, err := os.Open(certsErrorLog)
	if err != nil {
		if first != nil && errors.Is(err, os.ErrNotExist) {
			return b, nil
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if first != nil && os.SameFile(first, fi) {
		return b, nil
	}
	n, err := io.ReadAll(io.LimitReader(f, certsLogReadMax))
	if err != nil {
		return nil, err
	}
	if len(b) > 0 && b[len(b)-1] != '\n' {
		b = append(b, '\n')
	}
	return append(b, n...), nil
}

type confirmResult int

const (
	confirmOK       confirmResult = iota
	confirmOff                    // a new worker turned native serving off (it serves its own pairs)
	confirmCrash                  // a new worker died on a signal
	confirmRejected               // the master refused the new configuration ([emerg])
)

// certsLineHead is nginx's own start of a line: "YYYY/MM/DD HH:MM:SS
// [level] PID#TID: ". Everything after it may hold text a client chose (a
// URI, a Host, an SNI), so a line is judged only by this head and by a
// message that STARTS right after it.
var certsLineHead = regexp.MustCompile(`^[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} \[([a-z]+)\] ([0-9]+)#[0-9]+: `)

// certsSignalMsg is the master's own [alert] when a worker dies.
var certsSignalMsg = regexp.MustCompile(`^worker process ([0-9]+) exited on signal [0-9]+`)

// certsLuaMsg is sslcollector.lua's own line: "[*CONN ]?[lua] sslcollector.lua:
// LINE: [func(): ]" and then the marker.
var certsLuaMsg = regexp.MustCompile(`^(?:\*[0-9]+ )?\[lua\] sslcollector\.lua:[0-9]+: (?:[A-Za-z_][A-Za-z0-9_.:]*\(\): )?`)

// certsParse splits a line into nginx's level, pid and message, or ok false
// for a line nginx did not start (a continuation of a multi-line message).
func certsParse(line string) (level string, pid int, msg string, ok bool) {
	m := certsLineHead.FindStringSubmatchIndex(line)
	if m == nil {
		return "", 0, "", false
	}
	pid, _ = strconv.Atoi(line[m[4]:m[5]])
	return line[m[2]:m[3]], pid, line[m[1]:], true
}

// certsLuaIs: msg is sslcollector.lua's line starting with marker.
func certsLuaIs(msg, marker string) bool {
	m := certsLuaMsg.FindStringIndex(msg)
	return m != nil && strings.HasPrefix(msg[m[1]:], marker)
}

// certsVerdict is what a new worker's own line says.
type certsVerdict int

const (
	verdictNone certsVerdict = iota
	verdictGood              // it does what was asked
	verdictBad               // it turned it off, or a pair failed
)

// certsWatch reads the error log for certsConfirmWait after the reload and
// judges the new workers' lines: judge says what one of them means. Lines
// from workers that ran BEFORE the reload (in before: they drain with the old
// configuration) are not counted. A new worker dying on a signal, or an
// [emerg] (the master refusing the new configuration), ends the wait at once;
// a verdictBad does not, or a death after it would not be put back. good is how many lines were verdictGood; bad the
// lines (3 at most) behind a result other than confirmOK.
func certsWatch(tail *certsTail, master int, before map[int]bool, judge func(level, msg string) certsVerdict) (res confirmResult, good int, bad []string, err error) {
	deadline := time.Now().Add(certsConfirmWait)
	for {
		b, err := tail.read()
		if err != nil {
			return confirmOK, 0, nil, err
		}
		var fatal []string // the lines behind a crash or a refusal: first
		good, bad, res = 0, bad[:0], confirmOK
		for _, l := range bytes.Split(b, []byte("\n")) {
			line := string(l)
			level, pid, msg, ok := certsParse(line)
			if !ok {
				continue
			}
			if pid == master {
				// the master's own lines: a worker's death, or the
				// configuration refused
				switch level {
				case "alert":
					if m := certsSignalMsg.FindStringSubmatch(msg); m != nil {
						if w, _ := strconv.Atoi(m[1]); !before[w] {
							res, fatal = confirmCrash, append(fatal, line)
						}
					}
				case "emerg":
					if res != confirmCrash {
						res = confirmRejected
					}
					fatal = append(fatal, line)
				}
				continue
			}
			if before[pid] {
				continue
			}
			switch judge(level, msg) {
			case verdictGood:
				good++
			case verdictBad:
				if res == confirmOK {
					res = confirmOff
				}
				bad = append(bad, line)
			}
		}
		if len(fatal) > 0 {
			bad = fatal
		}
		if res == confirmCrash || res == confirmRejected || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(certsPoll)
	}
	if len(bad) > 3 {
		bad = bad[:3]
	}
	return res, good, bad, nil
}

// certsConfirm watches the reload that turned serve= on. Each new worker says
// `native serving on` at its first handshake; one that turns it off says so
// on an ERR line.
func certsConfirm(d deps, tail *certsTail, master int, before map[int]bool, callback bool) confirmResult {
	res, on, bad, err := certsWatch(tail, master, before, func(level, msg string) certsVerdict {
		switch {
		case level == "warn" && certsLuaIs(msg, certsLineOn):
			return verdictGood
		case level == "error" && (certsLuaIs(msg, certsLineOffErr) || certsLuaIs(msg, certsLineSetFail)):
			return verdictBad
		}
		return verdictNone
	})
	if err != nil {
		fmt.Fprintf(d.out, "Native certificates: serve=on, edge reloaded; cannot read %s to confirm (%v)\n", certsErrorLog, err)
		return confirmOK
	}
	switch res {
	case confirmCrash:
		fmt.Fprintf(d.errOut, "edge certs: serve=on, and a NEW worker died on a signal:\n%s\n", strings.Join(bad, "\n"))
	case confirmRejected:
		fmt.Fprintf(d.errOut, "edge certs: the edge refused the new configuration after the reload (it runs the old one, not serving):\n%s\n", strings.Join(bad, "\n"))
	case confirmOff:
		fmt.Fprintf(d.errOut, "edge certs: serve=on, but a new worker says native serving went off or a set failed (it serves its own pairs):\n%s\n", strings.Join(bad, "\n"))
		fmt.Fprintln(d.errOut, "edge certs: look at the error log, and turn it off with cfm edge certs serve off")
	case confirmOK:
		if on == 0 && callback {
			fmt.Fprintf(d.out, "Native certificates: SERVING (serve=on, edge reloaded); no handshake was passed to the Lua in %s (callback=on answers most of them first): each new worker says %q at its first\n",
				certsConfirmWait, certsLineOn)
		} else if on == 0 {
			fmt.Fprintf(d.out, "Native certificates: SERVING (serve=on, edge reloaded); no new worker has had a handshake yet in %s: each says %q at its first\n",
				certsConfirmWait, certsLineOn)
		} else {
			fmt.Fprintf(d.out, "Native certificates: SERVING (serve=on, edge reloaded); %d new worker(s) confirmed in %s; the summary line every 10 min says how many handshakes each served (| 3b serve=on native=…)\n",
				on, certsErrorLog)
		}
	}
	return res
}

// certsCallbackHead starts every line of cfm-edge's native callback (ngx_cfm,
// certs/callback.rs). At error level each one is a stop signal: the breaker,
// a worker dead in it, a pair OpenSSL refuses, a store behind.
const certsCallbackHead = "ngx_cfm: cfm_certs_callback: "

// nativeConfirm watches the reload that turned callback= on. callback= is a
// load mode of its own (it also checks each key against its certificate), so
// the first new worker re-reads dump.json: its loaded line says the edge took
// the new configuration. What it answers is in its summary, every 10 min.
func nativeConfirm(d deps, tail *certsTail, master int, before map[int]bool) confirmResult {
	res, loaded, bad, err := certsWatch(tail, master, before, func(level, msg string) certsVerdict {
		msg = strings.TrimRight(msg, "\r")
		if level == "warn" {
			if m := certsLoadedMsg.FindStringSubmatch(msg); m != nil && m[1] != "-" {
				return verdictGood
			}
		}
		if level == "error" && strings.HasPrefix(msg, certsCallbackHead) {
			return verdictBad
		}
		return verdictNone
	})
	if err != nil {
		fmt.Fprintf(d.out, "Native certificates: callback=on, edge reloaded; cannot read %s to confirm (%v)\n", certsErrorLog, err)
		return confirmOK
	}
	lines := strings.Join(bad, "\n")
	switch res {
	case confirmCrash:
		fmt.Fprintf(d.errOut, "edge certs: callback=on, and a NEW worker died on a signal:\n%s\n", lines)
	case confirmRejected:
		fmt.Fprintf(d.errOut, "edge certs: the edge refused the new configuration after the reload (it runs the old one):\n%s\n", lines)
	case confirmOff:
		fmt.Fprintf(d.errOut, "edge certs: callback=on, but the native callback reports a problem (the Lua answers those handshakes):\n%s\n", lines)
		fmt.Fprintln(d.errOut, "edge certs: look at the error log, and turn it off with cfm edge certs native off")
	case confirmOK:
		if loaded == 0 {
			fmt.Fprintf(d.out, "Native certificates: callback=on (edge reloaded), NOT CONFIRMED in %s: no load of dump.json by a new worker in %s yet; look there (and at journalctl -u %s) before relying on it. Right after a native off nothing may have to be loaded again: then %q says native_callback=on\n",
				certsConfirmWait, certsErrorLog, certsUnit, "/__ssl_debug")
		} else {
			fmt.Fprintf(d.out, "Native certificates: NATIVE FIRST (callback=on, edge reloaded): a new worker re-read dump.json for it, and no worker died in %s. Every 10 min each worker says `%ssince start set=… …` in %s: set is what the native store answered, the rest what it passed to the Lua and why\n",
				certsConfirmWait, certsCallbackHead, certsErrorLog)
		}
	}
	return res
}

// aloneConfirm watches the reload that turned alone= on: each new worker's
// Lua says its store sleeps, or that it had to wake and why.
func aloneConfirm(d deps, tail *certsTail, master int, before map[int]bool) confirmResult {
	res, asleep, bad, err := certsWatch(tail, master, before, func(level, msg string) certsVerdict {
		switch {
		case level == "warn" && certsLuaIs(msg, certsLineSleeps):
			return verdictGood
		case level == "error" && (certsLuaIs(msg, certsLineWakes) || strings.HasPrefix(msg, certsCallbackHead)):
			return verdictBad
		}
		return verdictNone
	})
	if err != nil {
		fmt.Fprintf(d.out, "Native certificates: alone=on, edge reloaded; cannot read %s to confirm (%v)\n", certsErrorLog, err)
		return confirmOK
	}
	lines := strings.Join(bad, "\n")
	switch res {
	case confirmCrash:
		fmt.Fprintf(d.errOut, "edge certs: alone=on, and a NEW worker died on a signal:\n%s\n", lines)
	case confirmRejected:
		fmt.Fprintf(d.errOut, "edge certs: the edge refused the new configuration after the reload (it runs the old one):\n%s\n", lines)
	case confirmOff:
		fmt.Fprintf(d.errOut, "edge certs: alone=on, but a new worker's Lua store had to wake, or the native callback reports a problem:\n%s\n", lines)
		fmt.Fprintln(d.errOut, "edge certs: look at the error log, and turn it off with cfm edge certs alone off")
	case confirmOK:
		if asleep == 0 {
			fmt.Fprintf(d.out, "Native certificates: alone=on (edge reloaded), NOT CONFIRMED in %s: no new worker says its Lua store sleeps in %s; the edge's Lua may be older than this command\n",
				certsConfirmWait, certsErrorLog)
		} else {
			fmt.Fprintf(d.out, "Native certificates: NATIVE ALONE (alone=on, edge reloaded): the Lua's store sleeps in %d new worker(s), and none died in %s. cfm edge check (certs-native-fresh) says if one wakes or the store falls behind; a memory comparison needs the old workers gone and the same age\n",
				asleep, certsConfirmWait)
		}
	}
	return res
}

// ownConfirm watches the reload that turned own= on for a death or a line of
// the native callback's at error level, then asks the daemon what the running
// edge says: cfm-edge's own line about the callback is at info, below the
// edge's log level.
func ownConfirm(d deps, tail *certsTail, master int, before map[int]bool) confirmResult {
	res, _, bad, err := certsWatch(tail, master, before, func(level, msg string) certsVerdict {
		if level == "error" && strings.HasPrefix(msg, certsCallbackHead) {
			return verdictBad
		}
		return verdictNone
	})
	lines := strings.Join(bad, "\n")
	switch {
	case err != nil:
		fmt.Fprintf(d.out, "Native certificates: cannot read %s to watch the new workers (%v)\n", certsErrorLog, err)
	case res == confirmCrash:
		fmt.Fprintf(d.errOut, "edge certs: own=on, and a NEW worker died on a signal:\n%s\n", lines)
		return res
	case res == confirmRejected:
		fmt.Fprintf(d.errOut, "edge certs: the edge refused the new configuration after the reload (it runs the old one):\n%s\n", lines)
		return res
	case res == confirmOff:
		fmt.Fprintf(d.errOut, "edge certs: own=on, but the native callback reports a problem, and no Lua is behind it:\n%s\n", lines)
		fmt.Fprintln(d.errOut, "edge certs: look at the error log, and turn it off with cfm edge certs own off")
		return res
	}
	f, msg := readCertsFresh(d)
	switch {
	case msg != "":
		fmt.Fprintf(d.out, "Native certificates: own=on (edge reloaded), NOT CONFIRMED: %s\n", msg)
	case f.Evidence.Own == "on":
		fmt.Fprintf(d.out, "Native certificates: NATIVE ONLY (own=on, edge reloaded): cfm-edge's own callback answers every handshake, and no worker died in %s. When the store cannot serve the node the DNAT failsafe takes the edge out of the path; cfm edge check (certs-native-fresh) says how it is. The way back: cfm edge certs own off\n", certsConfirmWait)
	case f.Evidence.Own == "breaker" || f.Evidence.Own == "empty" || f.Evidence.Own == "damaged":
		fmt.Fprintf(d.errOut, "edge certs: own=on, and the native store cannot serve this node (%s): the DNAT failsafe takes the edge out of the path; turn it off with cfm edge certs own off\n", f.Evidence.Own)
		return confirmOff
	default:
		fmt.Fprintf(d.out, "Native certificates: own=on (edge reloaded), NOT CONFIRMED: the running edge says native_own=%q\n", f.Evidence.Own)
	}
	return confirmOK
}
