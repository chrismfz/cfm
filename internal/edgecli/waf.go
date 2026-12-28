package edgecli

import (
	"cfm/internal/clihelp"
	"cfm/internal/edgewaf"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// cfm edge waf [status] | on | off | default: cfm-edge's native WAF engine
// (ngx_cfm's `cfm_waf_rules`, cfm-edge NATIVE-WAF.md). `on` writes the drop-in
// cfm-edge.conf includes as /etc/cfm-edge/cfm-waf.con[f], naming the rules
// file this package ships (/usr/share/cfm/configs/cfm-waf.rules); `off` writes
// the OFF marker there (no directive). Each tests the config and reloads a
// running edge. `default` (install-edge.sh and every package deploy) turns it
// on where nothing was decided: no file at all.
//
// The engine blocks nothing itself: cfm_waf.lua asks it (a body rule through
// $cfm_waf_hits, one on the request alone through cfm_waf_native_request.lua) and,
// per rule, its CFG.native_source says who decides (the engine, with the Lua behind it, or
// nothing behind it for the rules whose Lua is gone: native_request.lua ALONE;
// and a disagreement is logged kind=waf_parity). What
// 426 (logonly) says of an upload past its first 32 KB only the engine reads:
// off, nobody does.
//
// The drop-in is the state, the operator's "off" included; there is no
// cfm.conf key. A cfm-edge without the
// engine (no cfm_waf_v1) refuses the directive: scripts/cfm-edge-waf-guard.sh
// removes CFM's drop-in before an edge start or a deploy on such a binary.

// wafDropIn is the drop-in cfm-edge.conf includes (a glob: absent = off).
var wafDropIn = edgewaf.DropIn

// wafRulesFile is the rules file the package ships (configs/cfm-waf.rules).
var wafRulesFile = edgewaf.RulesFile

// wafSymbol is the export a cfm-edge with the engine has (its engine version).
const wafSymbol = "cfm_waf_v1"

// wafMarker opens the drop-in CFM writes; a file without it is the
// operator's own.
const wafMarker = "# Written by `cfm edge waf on`"

// wafOffMarker opens what `cfm edge waf off` writes: the operator's decision,
// which the default keeps.
const wafOffMarker = "# Written by `cfm edge waf off`"

// wafOffText holds no directive: any cfm-edge accepts it.
const wafOffText = wafOffMarker + ` (CFM, cfm-edge NATIVE-WAF.md).
# cfm-edge's native WAF engine is OFF on this node by the operator's choice:
# the package deploy (cfm edge waf default) leaves it off, and CFM's Lua decides
# the rules it still has; the others do not run. On again: cfm edge waf on. This file holds no directive.
`

func wafDropInText() string {
	return wafMarker + ` (CFM, cfm-edge NATIVE-WAF.md).
# cfm-edge's native WAF engine reads CFM's rules and writes $cfm_waf_hits; it
# decides nothing (cfm_waf.lua does, per rule: CFG.native_source). Off: cfm edge
# waf off. A cfm-edge without the engine refuses cfm_waf_rules: the edge's
# start and the package deploy remove this file then (cfm-edge-waf-guard.sh).
cfm_waf_rules ` + wafRulesFile + `;
`
}

func readWafState() dropState {
	s := readDropState(wafDropIn, wafDropInText(), wafMarker, wafSymbol)
	if s.file == dropOther {
		b, err := os.ReadFile(wafDropIn)
		// a marker someone added the directive to is no longer "off"
		if _, on := edgewaf.DirectivePath(b); err == nil && !on && strings.HasPrefix(string(b), wafOffMarker) {
			s.file = dropOff
		}
	}
	return s
}

func wafSummary(s dropState) (line string, bad bool) {
	switch {
	case s.file == dropUnreadable:
		return fmt.Sprintf("UNKNOWN (%s: %v)", wafDropIn, s.fileErr), true
	case s.file == dropOff:
		return "off (cfm edge waf off; the package deploy keeps it off): the Lua decides the rules it still has, and the others do not run", false
	case s.file != dropNone && s.engine == engineNo:
		return "BROKEN: " + wafDropIn + " is there but this cfm-edge has no native WAF engine, so its config test fails: run cfm edge waf off", true
	case s.file == dropNone && s.engine == engineNo:
		return "off (this cfm-edge has no native WAF engine)", false
	case s.file == dropNone:
		return "off (not decided: the next cfm package deploy, or cfm edge waf on, turns it on; until then only the rules the Lua still has run)", false
	}
	where := ""
	switch s.file {
	case dropCFMOld:
		where = ", an older text: cfm edge waf on rewrites it"
	case dropOther:
		where = ", the operator's own drop-in: cfm edge waf on replaces it with CFM's"
	}
	if s.engine == engineUnknown {
		return fmt.Sprintf("on (%s%s); the engine is UNKNOWN (%v)", wafRulesFile, where, s.engErr), true
	}
	return fmt.Sprintf("on (%s%s; who decides per rule: cfm_waf.lua native_source)", wafRulesFile, where), false
}

const wafUsage = `Usage: cfm edge waf [status]
       cfm edge waf on|off|default
  status    is cfm-edge's native WAF engine on (changes nothing)
  on        write /etc/cfm-edge/cfm-waf.conf (cfm_waf_rules with the rules this
            package ships), test the config and RELOAD the running edge;
            refused without the engine in cfm-edge, with cfm-edge not
            running, or when the engine leaves out a rule that is for it (one
            whose engine_min is above the engine's is expected to be left out:
            its Lua twin decides, if it has one). A failed test puts the old file back.
  off       write the OFF marker there (no directive), test the config and
            RELOAD the running edge; the package deploy keeps it off
  default   what install-edge.sh and the package deploy run: turn it on only
            where nothing was decided (no file) and cfm-edge has the engine;
            test the config, never reload
The engine blocks nothing itself: cfm_waf.lua's native_source says who decides
per rule (as shipped the engine, and the Lua where it has no answer; docs/waf.md).
With it off the Lua decides the rules it still has, rule 426 (logonly) reads only the
first 32 KB of an upload, and the rules that only the engine has do not run (docs/waf.md).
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
	case "default":
		return setWafDefault(d)
	default:
		fmt.Fprintf(d.errOut, "edge waf: unknown subcommand %q\n\n%s", sub, wafUsage)
		return 2
	}
}

// setWaf writes or removes the drop-in, tests the config (putting the old
// file back when `on`'s test fails or leaves out a rule it should have
// loaded: edgewaf.Rules.LoadProblem) and reloads a
// running edge.
func setWaf(d deps, on bool) int {
	s := d.waf()
	if s.file == dropUnreadable {
		fmt.Fprintf(d.errOut, "edge waf: cannot read %s: %v\n", wafDropIn, s.fileErr)
		return 1
	}
	var rules edgewaf.Rules
	if on {
		switch s.engine {
		case engineNo:
			fmt.Fprintln(d.errOut, "edge waf: this cfm-edge has no native WAF engine: upgrade cfm-edge first")
			return 1
		case engineUnknown:
			fmt.Fprintf(d.errOut, "edge waf: cannot tell whether cfm-edge has the native WAF engine (%v)\n", s.engErr)
			return 1
		}
		if p := s.runningEdge.problem(wafSymbol); p != "" {
			fmt.Fprintf(d.errOut, "edge waf: %s\n", p)
			return 1
		}
		var err error
		if rules, err = edgewaf.Read(wafRulesFile); err != nil {
			fmt.Fprintf(d.errOut, "edge waf: cannot use the rules file: %v\n", err)
			return 1
		}
		// already CFM's text: tested and reloaded again all the same, so a
		// reload that failed before is retried
	} else if s.file == dropOff {
		fmt.Fprintln(d.out, "Native WAF: already off")
		return 0
	} else if s.file == dropNone {
		// Nothing to unload: only record the decision, so the default does not
		// turn it on (also before cfm-edge is installed).
		err := os.MkdirAll(filepath.Dir(wafDropIn), 0o755)
		if err == nil {
			err = createFileExclusive(wafDropIn, []byte(wafOffText), 0o644)
		}
		if err != nil {
			fmt.Fprintf(d.errOut, "edge waf: %v\n", err)
			return 1
		}
		fmt.Fprintln(d.out, "Native WAF: off (recorded in "+wafDropIn+": the package deploy keeps it off)")
		return 0
	}

	var newer []int
	rc := swapDropIn(d, dropInSwap{
		name: "waf", path: wafDropIn, text: wafDropInText(), offText: wafOffText, on: on,
		had: s.file != dropNone, active: s.active,
		loadProblem: func(out []byte) (p string) {
			p, newer = rules.LoadProblem(out)
			return p
		},
	})
	if rc != 0 {
		return rc
	}
	line, bad := wafSummary(d.waf())
	fmt.Fprintln(d.out, "Native WAF: "+line)
	if len(newer) > 0 {
		fmt.Fprintf(d.out, "(left out, for a newer cfm-edge: %s; the Lua decides those it still has)\n", edgewaf.IDs(newer))
	}
	if !s.active {
		fmt.Fprintf(d.out, "(%s is not running: nothing reloaded)\n", bodyUnit)
	}
	if bad {
		return 1
	}
	return 0
}

// setWafDefault is the package deploy's step (and install-edge.sh's): on where
// nothing was decided, that is no file at all. CFM's text, the OFF marker and the
// operator's own file are decisions and stay. It tests the config and never
// reloads: the caller does. A skipped case is rc 0; rc 1 only when it tried and
// failed.
func setWafDefault(d deps) int {
	s := d.waf()
	skip := func(why string) int {
		fmt.Fprintf(d.out, "Native WAF: not turned on (%s)\n", why)
		return 0
	}
	switch {
	case s.file == dropUnreadable:
		fmt.Fprintf(d.errOut, "edge waf default: cannot read %s: %v; left as it is\n", wafDropIn, s.fileErr)
		return 1
	case s.file != dropNone:
		line, _ := wafSummary(s)
		fmt.Fprintln(d.out, "Native WAF: "+line+" (decided; the default leaves it)")
		return 0
	case s.engine == engineNo:
		return skip("this cfm-edge has no native WAF engine")
	case s.engine != engineYes:
		return skip(fmt.Sprintf("cannot tell whether cfm-edge has the engine: %v", s.engErr))
	}
	if s.active {
		// an old binary still running would refuse the reload that follows
		if p := s.runningEdge.problem(wafSymbol); p != "" {
			return skip(p)
		}
	}
	rules, err := edgewaf.Read(wafRulesFile)
	if err != nil {
		fmt.Fprintf(d.errOut, "edge waf default: cannot use the rules file: %v\n", err)
		return 1
	}
	if err := createFileExclusive(wafDropIn, []byte(wafDropInText()), 0o644); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return skip(wafDropIn + " appeared meanwhile")
		}
		fmt.Fprintf(d.errOut, "edge waf default: %v\n", err)
		return 1
	}
	// -e: as setGeoDefault. The load line is a warning, which nginx prints on
	// stderr too.
	out, terr := bodyRun(bodyEdgeBin, "-e", "/dev/null", "-t")
	problem := ""
	if terr != nil {
		problem = fmt.Sprintf("%s -t failed with the drop-in: %v\n%s", bodyEdgeBin, terr, out)
	} else {
		problem, _ = rules.LoadProblem(out)
	}
	if problem != "" {
		fmt.Fprintf(d.errOut, "WARNING: edge waf default: %s\n", problem)
		if rerr := os.Remove(wafDropIn); rerr != nil {
			fmt.Fprintf(d.errOut, "WARNING: edge waf default: COULD NOT REMOVE %s: %v; remove it before the next reload\n", wafDropIn, rerr)
		} else {
			fmt.Fprintf(d.errOut, "edge waf default: took %s out again; only the rules the Lua still has run\n", wafDropIn)
		}
		return 1
	}
	fmt.Fprintf(d.out, "Native WAF: turned on by default (%s; applies at the edge's next reload or start; off: cfm edge waf off)\n", wafDropIn)
	return 0
}
