package edgecli

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"strings"
	"time"

	"cfm/internal/clihelp"
	"cfm/internal/edgenative"
	"cfm/internal/edgetables"
)

// cfm edge tables [status] | find <address> | on | off | native on|off: the file of bans, denies
// and policies the daemon writes for cfm-edge (internal/edgetables, cfm-edge
// NATIVE-TABLES.md). status gives counts, never an entry: the lists hold
// visitors' addresses.
//
// `on` writes the drop-in cfm-edge.conf includes as
// /etc/cfm-edge/cfm-tables.con[f], and cfm-edge answers from the file next to
// the Lua, which decides (cfm_tables.lua compares; edge_health native-tables).
// `native on`: cfm-edge's answers decide, the Lua behind them (T2, T3).
// The drop-in is the state; there is no cfm.conf key. Off by default. A
// cfm-edge without it refuses the directive: scripts/cfm-edge-waf-guard.sh.

// tablesPath is the file (a seam for tests).
var tablesPath = edgetables.Path

// tablesOld is when the daemon should have written it again, twice over.
const tablesOld = 2*time.Minute + 30*time.Second

// tablesDropIn is the drop-in (a seam for tests).
var tablesDropIn = edgenative.TablesDropIn

// tablesSymbol is the export of a cfm-edge that answers for all six lists. (The
// directive came a build earlier, with four: cfm-edge-waf-guard.sh asks for the
// first one's.)
const tablesSymbol = "cfm_tables_ua_v1"

const tablesMarker = "# Written by `cfm edge tables on`"

func tablesDropInText(native bool) string {
	head, who, tail := tablesMarker+" (CFM, cfm-edge NATIVE-TABLES.md)", `next to the Lua. Shadow: the Lua decides
# and counts where the two differ`, ""
	if native {
		head += ", native on"
		who = `and its answers decide, the Lua
# behind them; where the two differ is counted`
		tail = edgenative.TablesNativeLine + "\n"
	}
	return head + `.
# cfm-edge answers from the daemon's file of edge bans, client denies, vhost
# lockdowns, clearances taken back, fingerprint policies and user-agent rules,
# ` + who + ` (cfm edge check: native-tables). Off: cfm edge
# tables off. A cfm-edge without it refuses the directive: the edge's start and
# the package deploy move this file aside then (cfm-edge-waf-guard.sh).
` + edgenative.TablesDirective + " " + tablesPath + ";\n" + tail
}

// tablesState is the drop-in's state and whether it lets cfm-edge decide.
type tablesState struct {
	dropState
	native bool
}

func readTablesState() tablesState {
	b, _ := os.ReadFile(tablesDropIn) // an error is readDropState's to say
	native := edgenative.TablesNative(b)
	return tablesState{readDropState(tablesDropIn, tablesDropInText(native), tablesMarker, tablesSymbol), native}
}

func tablesEdgeSummary(s tablesState) (line string, bad bool) {
	switch {
	case s.file == dropUnreadable:
		return fmt.Sprintf("UNKNOWN (%s: %v)", tablesDropIn, s.fileErr), true
	case s.file != dropNone && s.engine == engineNo:
		return "BROKEN: " + tablesDropIn + " is there but this cfm-edge cannot read the tables, so its config test fails: run cfm edge tables off", true
	case s.file == dropNone && s.engine == engineNo:
		return "no (this cfm-edge cannot); the Lua asks the daemon for each list", false
	case s.file == dropNone:
		return "no (cfm edge tables on); the Lua asks the daemon for each list", false
	}
	where := ""
	switch s.file {
	case dropCFMOld:
		where = ", an older text: cfm edge tables on rewrites it"
		if s.native {
			where = ", an older text: cfm edge tables native on rewrites it"
		}
	case dropOther:
		where = ", the operator's own drop-in: cfm edge tables on replaces it with CFM's"
	}
	if s.engine == engineUnknown {
		return fmt.Sprintf("yes (%s%s); whether this cfm-edge can is UNKNOWN (%v)", tablesDropIn, where, s.engErr), true
	}
	if s.native {
		return fmt.Sprintf("yes, and its answers DECIDE, the Lua behind them (%s%s; cfm edge check: native-tables)", tablesDropIn, where), false
	}
	return fmt.Sprintf("yes, shadow (%s%s): the Lua decides, cfm edge check: native-tables says how the two compare", tablesDropIn, where), false
}

// setTables writes or removes the drop-in, tests the config and reloads a
// running edge. native: cfm-edge's answers decide.
func setTables(d deps, on, native bool) int {
	s := d.tables()
	if s.file == dropUnreadable {
		fmt.Fprintf(d.errOut, "edge tables: cannot read %s: %v\n", tablesDropIn, s.fileErr)
		return 1
	}
	if on {
		problem := ""
		switch s.engine {
		case engineNo:
			problem = "this cfm-edge cannot read the tables: upgrade cfm-edge first"
		case engineUnknown:
			problem = fmt.Sprintf("cannot tell whether cfm-edge can read the tables (%v)", s.engErr)
		default:
			problem = s.runningEdge.problem(tablesSymbol)
		}
		// (a step back from `native on` needs no good file)
		if problem == "" && (native || s.file == dropNone) {
			if _, err := edgetables.Load(tablesPath); err != nil {
				problem = fmt.Sprintf("there is no file to read (%v): the daemon writes it within a minute of its start", err)
			}
		}
		if problem != "" {
			fmt.Fprintf(d.errOut, "edge tables: %s\n", problem)
			return 1
		}
	} else if s.file == dropNone {
		fmt.Fprintln(d.out, "Edge reads it: already off")
		return 0
	}
	if rc := swapDropIn(d, dropInSwap{
		name: "tables", path: tablesDropIn, text: tablesDropInText(native), on: on,
		had: s.file != dropNone, active: s.active,
		test: "-T", loadProblem: func(out []byte) string {
			if strings.Contains(string(out), "# configuration file "+tablesDropIn+":") {
				return ""
			}
			return "the edge's config does not include " + tablesDropIn + ": deploy CFM's edge config (the package's deploy) first"
		},
	}); rc != 0 {
		return rc
	}
	line, bad := tablesEdgeSummary(d.tables())
	fmt.Fprintln(d.out, "Edge reads it: "+line)
	if !s.active {
		fmt.Fprintf(d.out, "(%s is not running: nothing reloaded)\n", bodyUnit)
	}
	if bad {
		return 1
	}
	return 0
}

const tablesUsage = `Usage: cfm edge tables [status]
       cfm edge tables find <address>
       cfm edge tables on|off
       cfm edge tables native on|off
  status  the file the daemon writes for cfm-edge (edge bans, client denies,
          fingerprint policies, vhost lockdowns, clearances taken back,
          user-agent rules): how many of each, the mode, when it was
          written, and whether cfm-edge reads it (cfm-edge NATIVE-TABLES.md)
  find    whether an address is in the file's edge bans (under itself or its
          IPv6 /64) or its clearances taken back (itself only)
  on      write /etc/cfm-edge/cfm-tables.conf: cfm-edge answers from the file
          too. The Lua decides as before and counts where the two differ. Tests the
          config and RELOADS the running edge; refused with a cfm-edge that
          cannot read it, one that is not running, or no file. A failed test
          puts the old file back
  off     remove it, test the config and RELOAD the running edge
  native on   cfm-edge's answers decide; the Lua answers where cfm-edge has none
              (an old or missing file). It turns the reading on too
  native off  back to the comparison: as on. Both test the config and RELOAD
status and find change nothing.
`

func runTables(args []string, d deps) int {
	if clihelp.Any(args) {
		fmt.Fprint(d.out, tablesUsage)
		return 0
	}
	if len(args) == 1 && (args[0] == "on" || args[0] == "off") {
		return setTables(d, args[0] == "on", false)
	}
	if len(args) == 2 && args[0] == "native" && (args[1] == "on" || args[1] == "off") {
		if args[1] == "off" && d.tables().file == dropNone {
			fmt.Fprintln(d.out, "Edge reads it: not at all; cfm edge tables on turns the comparison on")
			return 0
		}
		return setTables(d, true, args[1] == "on")
	}
	find := len(args) == 2 && args[0] == "find"
	if !find && len(args) > 0 && !(len(args) == 1 && args[0] == "status") {
		fmt.Fprintf(d.errOut, "edge tables: status, find with one address, on, off, native on or native off\n\n%s", tablesUsage)
		return 2
	}
	var ip netip.Addr
	if find {
		var err error
		if ip, err = netip.ParseAddr(args[1]); err != nil {
			fmt.Fprintf(d.errOut, "edge tables find: %q is not an address\n", args[1])
			return 2
		}
	}
	t, err := edgetables.Load(tablesPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(d.out, "Edge tables: none (%s; the daemon writes it within a minute of its start, where cfm-edge is installed)\n", tablesPath)
		return 1
	case err != nil:
		fmt.Fprintf(d.out, "Edge tables: NOT USABLE: %v\n", err)
		return 1
	}
	now := time.Now()
	if find {
		tablesFind(d, t, ip, now)
		return 0
	}
	rc := tablesStatus(d, t, now)
	line, bad := tablesEdgeSummary(d.tables())
	fmt.Fprintln(d.out, "Edge reads it: "+line)
	if bad {
		return 1
	}
	return rc
}

func tablesFind(d deps, t *edgetables.Tables, ip netip.Addr, now time.Time) {
	for _, l := range []struct {
		name string
		a    *edgetables.Addrs
		find func(*edgetables.Addrs, netip.Addr, int64) (string, int64)
	}{{"Edge ban", t.Bans, (*edgetables.Addrs).Find}, {"Clearance taken back", t.Revoked, (*edgetables.Addrs).At}} {
		key, until := l.find(l.a, ip, now.Unix())
		switch {
		case l.a == nil:
			fmt.Fprintf(d.out, "%s: not reported\n", l.name)
		case key == "":
			fmt.Fprintf(d.out, "%s: no\n", l.name)
		case until == 0:
			fmt.Fprintf(d.out, "%s: yes, %s, until it is lifted\n", l.name, key)
		default:
			fmt.Fprintf(d.out, "%s: yes, %s, until %s\n", l.name, key, time.Unix(until, 0).Format(time.RFC3339))
		}
	}
}

func tablesStatus(d deps, t *edgetables.Tables, now time.Time) int {
	rc := 0
	written := time.Unix(t.Written, 0)
	fmt.Fprintf(d.out, "Edge tables: %s, content %d, written %s\n", tablesPath, t.Seq, written.Format(time.RFC3339))
	if age := now.Sub(written); age > tablesOld {
		fmt.Fprintf(d.out, "  OLD: the daemon writes it at least once a minute, and the last was %s ago\n", age.Round(time.Second))
		rc = 1
	}
	line := func(name string, there bool, h edgetables.Head, what string) {
		if !there {
			fmt.Fprintf(d.out, "  %-22s not reported\n", name)
			return
		}
		kept := ""
		if h.Confirmed < t.Written {
			kept = fmt.Sprintf(" (kept from %s: its source has not answered since)", time.Unix(h.Confirmed, 0).Format(time.RFC3339))
		}
		fmt.Fprintf(d.out, "  %-22s %s, %s%s\n", name, h.Mode, what, kept)
	}
	addrs := func(name string, a *edgetables.Addrs) {
		if a == nil {
			line(name, false, edgetables.Head{}, "")
			return
		}
		line(name, true, a.Head, fmt.Sprintf("%d", len(a.Until)))
	}
	addrs("Edge bans:", t.Bans)
	if v := t.Denies; v != nil {
		line("Client denies:", true, v.Head, fmt.Sprintf("%d countries, %d ASNs, %d addresses or networks", len(v.Country), len(v.ASN), len(v.Net)))
	} else {
		line("Client denies:", false, edgetables.Head{}, "")
	}
	if v := t.Policies; v != nil {
		line("Fingerprint policies:", true, v.Head, fmt.Sprintf("%d", len(v.ByID)))
	} else {
		line("Fingerprint policies:", false, edgetables.Head{}, "")
	}
	if v := t.Lockdown; v != nil {
		line("Vhost lockdowns:", true, v.Head, fmt.Sprintf("%d", len(v.Until)))
	} else {
		line("Vhost lockdowns:", false, edgetables.Head{}, "")
	}
	addrs("Clearances taken back:", t.Revoked)
	if v := t.UA; v != nil {
		line("User-agent rules:", true, v.Head, fmt.Sprintf("%d", len(v.Rules)))
	} else {
		line("User-agent rules:", false, edgetables.Head{}, "")
	}
	return rc
}
