package edgecli

import (
	"cfm/internal/clihelp"
	"cfm/internal/edgecerts"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"
)

// cfm edge waf [status] | on | off: cfm-edge's native WAF engine (ngx_cfm's
// `cfm_waf_rules`, cfm-edge NATIVE-WAF.md, phase 1). `on` writes the drop-in
// cfm-edge.conf includes as /etc/cfm-edge/cfm-waf.con[f], naming the rules
// file this package ships (/usr/share/cfm/configs/cfm-waf.rules); `off`
// removes it. Each tests the config and reloads a running edge.
//
// The engine decides nothing: cfm_waf.lua reads $cfm_waf_hits and, per rule,
// its CFG.native_source says who decides (phase 1: rule 416 in shadow, the
// Lua decides and a disagreement is logged kind=waf_parity). Off by default:
// it goes on by hand, on a canary first.
//
// The drop-in is the state; there is no cfm.conf key. A cfm-edge without the
// engine (no cfm_waf_v1) refuses the directive: scripts/cfm-edge-waf-guard.sh
// removes CFM's drop-in before an edge start or a deploy on such a binary.

// wafDropIn is the drop-in cfm-edge.conf includes (a glob: absent = off).
var wafDropIn = "/etc/cfm-edge/cfm-waf.conf"

// wafRulesFile is the rules file the package ships (configs/cfm-waf.rules).
var wafRulesFile = "/usr/share/cfm/configs/cfm-waf.rules"

// wafSymbol is the export a cfm-edge with the engine has (its engine version).
const wafSymbol = "cfm_waf_v1"

// wafMarker opens the drop-in CFM writes; a file without it is the
// operator's own.
const wafMarker = "# Written by `cfm edge waf on`"

func wafDropInText() string {
	return wafMarker + ` (CFM, cfm-edge NATIVE-WAF.md).
# cfm-edge's native WAF engine reads CFM's rules and writes $cfm_waf_hits; it
# decides nothing (cfm_waf.lua does, per rule: CFG.native_source). Off: cfm edge
# waf off. A cfm-edge without the engine refuses cfm_waf_rules: the edge's
# start and the package deploy remove this file then (cfm-edge-waf-guard.sh).
cfm_waf_rules ` + wafRulesFile + `;
`
}

// wafFile is what the drop-in path holds.
type wafFile int

const (
	wafFileNone   wafFile = iota
	wafFileCFM            // CFM's, current
	wafFileCFMOld         // CFM's, an older text
	wafFileOther          // the operator's own
	wafFileUnreadable
)

// wafEngine is whether the installed cfm-edge has the engine.
type wafEngine int

const (
	wafEngineUnknown wafEngine = iota
	wafEngineYes
	wafEngineNo
)

type wafState struct {
	file    wafFile
	fileErr error
	engine  wafEngine // the installed binary
	engErr  error
	active  bool

	// the running master (when active): an upgrade the edge was not
	// restarted into leaves the old binary running, which refuses the
	// directive at the reload `on` would send it
	masterPID    int
	masterErr    error
	masterEngine wafEngine
}

func readWafState() wafState {
	var s wafState
	b, err := os.ReadFile(wafDropIn)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.file = wafFileNone
	case err != nil:
		s.file, s.fileErr = wafFileUnreadable, err
	case string(b) == wafDropInText():
		s.file = wafFileCFM
	case strings.HasPrefix(string(b), wafMarker):
		s.file = wafFileCFMOld
	default:
		s.file = wafFileOther
	}
	s.engine, s.engErr = wafEngineOf(bodyEdgeBin)
	s.active = edgeActive()
	if s.active {
		s.masterPID, s.masterErr = certsMainPID()
		if s.masterErr == nil && s.masterPID > 0 {
			s.masterEngine, s.masterErr = wafEngineOf(fmt.Sprintf("%s/%d/exe", wafProcRoot, s.masterPID))
		}
	}
	return s
}

// wafProcRoot is /proc (a seam for tests).
var wafProcRoot = "/proc"

// wafHasSymbol: the ELF's dynamic symbols (a seam for tests). A path under
// /proc/<pid>/exe reads the running binary, even one replaced on disk.
var wafHasSymbol = edgecerts.HasSymbol

// wafEngineOf: whether the ELF at path exports cfm_waf_v1 (exported with
// -Wl,-E). The guard script, which has no ELF reader, greps for the name.
func wafEngineOf(path string) (wafEngine, error) {
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return wafEngineUnknown, fmt.Errorf("no %s", path)
	}
	ok, err := wafHasSymbol(path, wafSymbol)
	switch {
	case err != nil:
		return wafEngineUnknown, err
	case ok:
		return wafEngineYes, nil
	}
	return wafEngineNo, nil
}

func wafSummary(s wafState) (line string, bad bool) {
	switch {
	case s.file == wafFileUnreadable:
		return fmt.Sprintf("UNKNOWN (%s: %v)", wafDropIn, s.fileErr), true
	case s.file != wafFileNone && s.engine == wafEngineNo:
		return "BROKEN: " + wafDropIn + " is there but this cfm-edge has no native WAF engine, so its config test fails: run cfm edge waf off", true
	case s.file == wafFileNone && s.engine == wafEngineNo:
		return "off (this cfm-edge has no native WAF engine)", false
	case s.file == wafFileNone:
		return "off (cfm edge waf on: shadow, rule by rule; NATIVE-WAF.md)", false
	}
	where := ""
	switch s.file {
	case wafFileCFMOld:
		where = ", an older text: cfm edge waf on rewrites it"
	case wafFileOther:
		where = ", the operator's own drop-in: cfm edge waf on replaces it with CFM's"
	}
	if s.engine == wafEngineUnknown {
		return fmt.Sprintf("on (%s%s); the engine is UNKNOWN (%v)", wafRulesFile, where, s.engErr), true
	}
	return fmt.Sprintf("on (%s%s; who decides per rule: cfm_waf.lua native_source)", wafRulesFile, where), false
}

const wafUsage = `Usage: cfm edge waf [status]
       cfm edge waf on|off
  status    is cfm-edge's native WAF engine on (changes nothing)
  on        write /etc/cfm-edge/cfm-waf.conf (cfm_waf_rules with the rules this
            package ships), test the config and RELOAD the running edge;
            refused without the engine in cfm-edge, with cfm-edge not
            running, or when the engine leaves a rule out (not_loaded=). A
            failed test puts the old file back.
  off       remove it, test the config and RELOAD the running edge
The engine decides nothing: cfm_waf.lua's native_source says who decides
per rule (phase 1: rule 416 in shadow, cfm-edge NATIVE-WAF.md).
`

func runWaf(args []string, d deps) int {
	if clihelp.Any(args) {
		fmt.Fprint(d.out, wafUsage)
		return 0
	}
	sub := "status"
	if len(args) > 0 {
		sub = args[0]
	}
	if len(args) > 1 {
		fmt.Fprintf(d.errOut, "edge waf: %s takes no arguments\n", sub)
		return 2
	}
	switch sub {
	case "status":
		line, bad := wafSummary(d.waf())
		fmt.Fprintln(d.out, "Native WAF: "+line)
		if bad {
			return 1
		}
		return 0
	case "on", "off":
		return d.setWaf(sub == "on")
	default:
		fmt.Fprintf(d.errOut, "edge waf: unknown subcommand %q\n\n%s", sub, wafUsage)
		return 2
	}
}

// wafLoadLineRE finds the engine's load line in `cfm-edge -t`'s output.
var wafLoadLineRE = regexp.MustCompile(`ngx_cfm: cfm_waf_rules \S+: engine=\d+ [^\n]*`)

// wafLoadProblem: what in the load line keeps `on` from going through (a
// rule left out, or no rule loaded), or "" when every rule loaded. No load
// line at all is a problem too: the test did not read the file.
func wafLoadProblem(out []byte) string {
	l := wafLoadLineRE.Find(out)
	if l == nil {
		return "the config test printed no cfm_waf_rules load line"
	}
	s := string(l)
	if i := strings.Index(s, " error="); i >= 0 {
		return "the engine loaded no rule:" + s[i:]
	}
	if i := strings.Index(s, " not_loaded="); i >= 0 {
		return "the engine left rules out:" + s[i:]
	}
	if strings.Contains(s, " loaded=0") {
		return "the engine loaded no rule"
	}
	return ""
}

// setWaf writes or removes the drop-in, tests the config (putting the old
// file back when `on`'s test fails or leaves a rule out) and reloads a
// running edge.
func setWaf(d deps, on bool) int {
	s := d.waf()
	if s.file == wafFileUnreadable {
		fmt.Fprintf(d.errOut, "edge waf: cannot read %s: %v\n", wafDropIn, s.fileErr)
		return 1
	}
	if on {
		switch s.engine {
		case wafEngineNo:
			fmt.Fprintln(d.errOut, "edge waf: this cfm-edge has no native WAF engine: upgrade cfm-edge first")
			return 1
		case wafEngineUnknown:
			fmt.Fprintf(d.errOut, "edge waf: cannot tell whether cfm-edge has the native WAF engine (%v)\n", s.engErr)
			return 1
		}
		if !s.active {
			fmt.Fprintf(d.errOut, "edge waf: %s is not running\n", bodyUnit)
			return 1
		}
		switch {
		case s.masterErr != nil:
			fmt.Fprintf(d.errOut, "edge waf: cannot tell whether the running master has the engine: %v\n", s.masterErr)
			return 1
		case s.masterPID <= 0:
			fmt.Fprintf(d.errOut, "edge waf: %s has no main process\n", bodyUnit)
			return 1
		case s.masterEngine != wafEngineYes:
			fmt.Fprintf(d.errOut, "edge waf: the running master (pid %d) lacks %s: it runs an older cfm-edge than the installed one; restart the edge into the new binary first (out of the path: cfm edge off, restart, cfm edge on)\n", s.masterPID, wafSymbol)
			return 1
		}
		if _, err := os.Stat(wafRulesFile); err != nil {
			fmt.Fprintf(d.errOut, "edge waf: no rules file: %v\n", err)
			return 1
		}
		// already CFM's text: tested and reloaded again all the same, so a
		// reload that failed before is retried
	} else if s.file == wafFileNone {
		fmt.Fprintln(d.out, "Native WAF: already off")
		return 0
	}

	old, hadOld := []byte(nil), s.file != wafFileNone
	if hadOld {
		b, err := os.ReadFile(wafDropIn)
		if err != nil {
			fmt.Fprintf(d.errOut, "edge waf: cannot read %s: %v\n", wafDropIn, err)
			return 1
		}
		old = b
	}
	var err error
	if on {
		err = writeFileAtomic(wafDropIn, []byte(wafDropInText()), 0o644)
	} else {
		err = os.Remove(wafDropIn)
	}
	if err != nil {
		fmt.Fprintf(d.errOut, "edge waf: %v\n", err)
		return 1
	}
	restore := func() {
		var rerr error
		if hadOld {
			rerr = writeFileAtomic(wafDropIn, old, 0o644)
		} else {
			rerr = os.Remove(wafDropIn)
		}
		if rerr != nil {
			fmt.Fprintf(d.errOut, "edge waf: COULD NOT PUT BACK %s: %v; check it by hand before the next reload\n", wafDropIn, rerr)
		} else {
			fmt.Fprintf(d.errOut, "edge waf: put %s back as it was\n", wafDropIn)
		}
	}

	if _, statErr := os.Stat(bodyEdgeBin); statErr == nil {
		out, terr := bodyRun(bodyEdgeBin, "-t")
		if terr != nil {
			fmt.Fprintf(d.errOut, "edge waf: %s -t failed: %v\n%s", bodyEdgeBin, terr, out)
			if on {
				restore()
				return 1
			}
			fmt.Fprintln(d.errOut, "edge waf: the drop-in is removed; the config fails its test for another reason: the edge was NOT reloaded")
			return 1
		}
		if on {
			if p := wafLoadProblem(out); p != "" {
				fmt.Fprintf(d.errOut, "edge waf: %s\n", p)
				restore()
				return 1
			}
		}
	}
	if s.active {
		if out, rerr := bodyRun("systemctl", "reload", bodyUnit); rerr != nil {
			fmt.Fprintf(d.errOut, "edge waf: systemctl reload %s FAILED: %v\n%s", bodyUnit, rerr, out)
			fmt.Fprintln(d.errOut, "edge waf: the drop-in is changed but the running edge did not take it: see journalctl -u "+bodyUnit)
			return 1
		}
	}
	line, bad := wafSummary(d.waf())
	fmt.Fprintln(d.out, "Native WAF: "+line)
	if !s.active {
		fmt.Fprintf(d.out, "(%s is not running: nothing reloaded)\n", bodyUnit)
	}
	if bad {
		return 1
	}
	return 0
}
