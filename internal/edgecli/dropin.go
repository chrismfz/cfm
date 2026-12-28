package edgecli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"cfm/internal/edgecerts"
)

// What `cfm edge waf` and `cfm edge geo` share: a drop-in of one directive
// that only some builds of cfm-edge know, told by a symbol they export.

// engineHas is whether a cfm-edge binary has the symbol.
type engineHas int

const (
	engineUnknown engineHas = iota
	engineYes
	engineNo
)

// edgeProcRoot is /proc (a seam for tests).
var edgeProcRoot = "/proc"

// edgeHasSymbol: the ELF's dynamic symbols (a seam for tests). A path under
// /proc/<pid>/exe reads the running binary, even one replaced on disk.
var edgeHasSymbol = edgecerts.HasSymbol

// engineOf: whether the ELF at path exports symbol (exported with -Wl,-E).
// The guard script, which has no ELF reader, greps for the name.
func engineOf(path, symbol string) (engineHas, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return engineUnknown, fmt.Errorf("no %s", path)
	}
	ok, err := edgeHasSymbol(path, symbol)
	switch {
	case err != nil:
		return engineUnknown, err
	case ok:
		return engineYes, nil
	}
	return engineNo, nil
}

// dropFile is what a drop-in's path holds.
type dropFile int

const (
	dropNone   dropFile = iota
	dropCFM             // CFM's, current
	dropCFMOld          // CFM's, an older text
	dropOther           // the operator's own
	dropUnreadable
	dropOff // the operator's OFF marker (no directive)
)

type dropState struct {
	file    dropFile
	fileErr error
	engine  engineHas // the installed binary
	engErr  error
	runningEdge
}

// readDropState: text is what `on` writes at path now, marker how CFM's own
// file begins.
func readDropState(path, text, marker, symbol string) dropState {
	var s dropState
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.file = dropNone
	case err != nil:
		s.file, s.fileErr = dropUnreadable, err
	case string(b) == text:
		s.file = dropCFM
	case strings.HasPrefix(string(b), marker):
		s.file = dropCFMOld
	default:
		s.file = dropOther
	}
	s.engine, s.engErr = engineOf(bodyEdgeBin, symbol)
	s.runningEdge = readRunningEdge(symbol)
	return s
}

// runningEdge is the running master (when active): an upgrade the edge was
// not restarted into leaves the old binary running, which refuses the
// directive at the reload `on` would send it.
type runningEdge struct {
	active       bool
	masterPID    int
	masterErr    error
	masterEngine engineHas
}

func readRunningEdge(symbol string) runningEdge {
	r := runningEdge{active: edgeActive()}
	if r.active {
		r.masterPID, r.masterErr = certsMainPID()
		if r.masterErr == nil && r.masterPID > 0 {
			r.masterEngine, r.masterErr = engineOf(fmt.Sprintf("%s/%d/exe", edgeProcRoot, r.masterPID), symbol)
		}
	}
	return r
}

// problem is why the running edge cannot take the directive, "" when it can.
func (r runningEdge) problem(symbol string) string {
	switch {
	case !r.active:
		return bodyUnit + " is not running"
	case r.masterErr != nil:
		return fmt.Sprintf("cannot tell whether the running master has the engine: %v", r.masterErr)
	case r.masterPID <= 0:
		return bodyUnit + " has no main process"
	case r.masterEngine != engineYes:
		return fmt.Sprintf("the running master (pid %d) lacks %s: it runs an older cfm-edge than the installed one; restart the edge into the new binary first (out of the path: cfm edge off, restart, cfm edge on)", r.masterPID, symbol)
	}
	return ""
}

// dropInSwap is one change of a drop-in.
type dropInSwap struct {
	name, path, text string // `cfm edge <name>`, the file, what `on` writes
	// offText is what `off` writes ("" = it removes the file)
	offText         string
	on, had, active bool
	// test is the config test's flag: "" is -t; -T also prints the files read
	test string
	// loadProblem reads what the test printed for `on`: "" is good
	loadProblem func(testOut []byte) string
}

// swapDropIn writes or removes the drop-in, tests the config (putting the old
// file back when `on` fails) and reloads a running edge. 0, or the exit
// status after saying why.
func swapDropIn(d deps, w dropInSwap) int {
	say := func(format string, a ...any) { fmt.Fprintf(d.errOut, "edge "+w.name+": "+format, a...) }
	var old []byte
	if w.had {
		b, err := os.ReadFile(w.path)
		if err != nil {
			say("cannot read %s: %v\n", w.path, err)
			return 1
		}
		old = b
	}
	var err error
	switch {
	case w.on:
		err = writeFileAtomic(w.path, []byte(w.text), 0o644)
	case w.offText != "":
		err = writeFileAtomic(w.path, []byte(w.offText), 0o644)
	default:
		err = os.Remove(w.path)
	}
	if err != nil {
		say("%v\n", err)
		return 1
	}
	restore := func() {
		var rerr error
		if w.had {
			rerr = writeFileAtomic(w.path, old, 0o644)
		} else {
			rerr = os.Remove(w.path)
		}
		if rerr != nil {
			say("COULD NOT PUT BACK %s: %v; check it by hand before the next reload\n", w.path, rerr)
		} else {
			say("put %s back as it was\n", w.path)
		}
	}
	if _, statErr := os.Stat(bodyEdgeBin); statErr == nil {
		test := w.test
		if test == "" {
			test = "-t"
		}
		out, terr := bodyRun(bodyEdgeBin, test)
		if terr != nil {
			say("%s %s failed: %v\n%s", bodyEdgeBin, test, terr, out)
			if w.on {
				restore()
				return 1
			}
			say("the drop-in is off; the config fails its test for another reason: the edge was NOT reloaded\n")
			return 1
		}
		if w.on && w.loadProblem != nil {
			if p := w.loadProblem(out); p != "" {
				say("%s\n", p)
				restore()
				return 1
			}
		}
	}
	if w.active {
		if out, rerr := bodyRun("systemctl", "reload", bodyUnit); rerr != nil {
			say("systemctl reload %s FAILED: %v\n%s", bodyUnit, rerr, out)
			say("the drop-in is changed but the running edge did not take it: see journalctl -u %s\n", bodyUnit)
			return 1
		}
	}
	return 0
}
