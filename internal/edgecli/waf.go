package edgecli

import (
	"cfm/internal/clihelp"
	"cfm/internal/edgewaf"
	"fmt"
)

// cfm edge waf [status] | on | off: cfm-edge's native WAF engine (ngx_cfm's
// `cfm_waf_rules`, cfm-edge NATIVE-WAF.md, phase 1). `on` writes the drop-in
// cfm-edge.conf includes as /etc/cfm-edge/cfm-waf.con[f], naming the rules
// file this package ships (/usr/share/cfm/configs/cfm-waf.rules); `off`
// removes it. Each tests the config and reloads a running edge.
//
// The engine blocks nothing itself: cfm_waf.lua asks it (a body rule through
// $cfm_waf_hits, one on the request alone through cfm_waf_native_request.lua) and,
// per rule, its CFG.native_source says who decides (the engine, with the Lua behind it
// and a disagreement is logged kind=waf_parity). What
// 426 (logonly) says of an upload past its first 32 KB only the engine reads:
// off, nobody does. Off by default: it goes on by hand, on a canary first.
//
// The drop-in is the state; there is no cfm.conf key. A cfm-edge without the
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

func wafDropInText() string {
	return wafMarker + ` (CFM, cfm-edge NATIVE-WAF.md).
# cfm-edge's native WAF engine reads CFM's rules and writes $cfm_waf_hits; it
# decides nothing (cfm_waf.lua does, per rule: CFG.native_source). Off: cfm edge
# waf off. A cfm-edge without the engine refuses cfm_waf_rules: the edge's
# start and the package deploy remove this file then (cfm-edge-waf-guard.sh).
cfm_waf_rules ` + wafRulesFile + `;
`
}

func readWafState() dropState { return readDropState(wafDropIn, wafDropInText(), wafMarker, wafSymbol) }

func wafSummary(s dropState) (line string, bad bool) {
	switch {
	case s.file == dropUnreadable:
		return fmt.Sprintf("UNKNOWN (%s: %v)", wafDropIn, s.fileErr), true
	case s.file != dropNone && s.engine == engineNo:
		return "BROKEN: " + wafDropIn + " is there but this cfm-edge has no native WAF engine, so its config test fails: run cfm edge waf off", true
	case s.file == dropNone && s.engine == engineNo:
		return "off (this cfm-edge has no native WAF engine)", false
	case s.file == dropNone:
		return "off (cfm edge waf on; until then the Lua decides every rule)", false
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
       cfm edge waf on|off
  status    is cfm-edge's native WAF engine on (changes nothing)
  on        write /etc/cfm-edge/cfm-waf.conf (cfm_waf_rules with the rules this
            package ships), test the config and RELOAD the running edge;
            refused without the engine in cfm-edge, with cfm-edge not
            running, or when the engine leaves out a rule that is for it (one
            whose engine_min is above the engine's is expected to be left out:
            its Lua twin decides, if it has one). A failed test puts the old file back.
  off       remove it, test the config and RELOAD the running edge
The engine blocks nothing itself: cfm_waf.lua's native_source says who decides
per rule (as shipped the engine, and the Lua where it has no answer; docs/waf.md).
With it off the Lua decides them, rule 426 (logonly) reads only the first 32 KB of an
upload, and rules 427, 428 and 441 to 443 (logonly), which only the engine has, do not run.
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
	} else if s.file == dropNone {
		fmt.Fprintln(d.out, "Native WAF: already off")
		return 0
	}

	var newer []int
	rc := swapDropIn(d, dropInSwap{
		name: "waf", path: wafDropIn, text: wafDropInText(), on: on,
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
		fmt.Fprintf(d.out, "(left out, for a newer cfm-edge: %s; the Lua decides them)\n", edgewaf.IDs(newer))
	}
	if !s.active {
		fmt.Fprintf(d.out, "(%s is not running: nothing reloaded)\n", bodyUnit)
	}
	if bad {
		return 1
	}
	return 0
}
