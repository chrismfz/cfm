package edgecli

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"strings"
	"time"

	"cfm/internal/clihelp"
	"cfm/internal/edgenative"
	"cfm/internal/edgetables"
)

// cfm edge tables [status] | find <address> | on | off: the file of bans, denies
// and policies the daemon writes for cfm-edge (internal/edgetables, cfm-edge
// NATIVE-TABLES.md). status gives counts, never an entry: the lists hold
// visitors' addresses.
//
// Phase T1: `on` writes the drop-in cfm-edge.conf includes as
// /etc/cfm-edge/cfm-tables.con[f], and cfm-edge answers from the file next to
// the Lua, which decides (cfm_tables.lua compares; edge_health native-tables).
// The drop-in is the state; there is no cfm.conf key. Off by default. A
// cfm-edge without it refuses the directive: scripts/cfm-edge-waf-guard.sh.

// tablesPath is the file (a seam for tests).
var tablesPath = edgetables.Path

// tablesOld is when the daemon should have written it again, twice over.
const tablesOld = 2*time.Minute + 30*time.Second

// tablesDropIn is the drop-in (a seam for tests).
var tablesDropIn = edgenative.TablesDropIn

// tablesSymbol is the export a cfm-edge with the directive has.
const tablesSymbol = "cfm_tables_ban_v1"

const tablesMarker = "# Written by `cfm edge tables on`"

func tablesDropInText() string {
	return tablesMarker + ` (CFM, cfm-edge NATIVE-TABLES.md).
# cfm-edge answers from the daemon's list of edge bans, client denies, vhost
# lockdowns and clearances taken back, next to the Lua. Shadow: the Lua decides
# and counts where the two differ (cfm edge check: native-tables). Off: cfm edge
# tables off. A cfm-edge without it refuses the directive: the edge's start and
# the package deploy move this file aside then (cfm-edge-waf-guard.sh).
` + edgenative.TablesDirective + " " + tablesPath + ";\n"
}

func readTablesState() dropState {
	return readDropState(tablesDropIn, tablesDropInText(), tablesMarker, tablesSymbol)
}

func tablesEdgeSummary(s dropState) (line string, bad bool) {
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
	case dropOther:
		where = ", the operator's own drop-in: cfm edge tables on replaces it with CFM's"
	}
	if s.engine == engineUnknown {
		return fmt.Sprintf("yes (%s%s); whether this cfm-edge can is UNKNOWN (%v)", tablesDropIn, where, s.engErr), true
	}
	return fmt.Sprintf("yes, shadow (%s%s): the Lua decides, cfm edge check: native-tables says how the two compare", tablesDropIn, where), false
}

// setTables writes or removes the drop-in, tests the config and reloads a
// running edge.
func setTables(d deps, on bool) int {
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
		if problem == "" {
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
		name: "tables", path: tablesDropIn, text: tablesDropInText(), on: on,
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
  status  the file the daemon writes for cfm-edge (edge bans, client denies,
          fingerprint policies, vhost lockdowns, clearances taken back,
          user-agent rules): how many of each, the mode, when it was
          written, and whether cfm-edge reads it (cfm-edge NATIVE-TABLES.md)
  find    whether an address is in the file's edge bans (under itself or its
          IPv6 /64) or its clearances taken back (itself only)
  on      write /etc/cfm-edge/cfm-tables.conf: cfm-edge answers from the file
          too, for the edge bans, client denies, lockdowns and clearances. The
          Lua decides as before and counts where the two differ. Tests the
          config and RELOADS the running edge; refused with a cfm-edge that
          cannot read it, one that is not running, or no file. A failed test
          puts the old file back
  off     remove it, test the config and RELOAD the running edge
status and find change nothing.
`

func runTables(args []string, d deps) int {
	if clihelp.Any(args) {
		fmt.Fprint(d.out, tablesUsage)
		return 0
	}
	if len(args) == 1 && (args[0] == "on" || args[0] == "off") {
		return setTables(d, args[0] == "on")
	}
	find := len(args) == 2 && args[0] == "find"
	if !find && len(args) > 0 && !(len(args) == 1 && args[0] == "status") {
		fmt.Fprintf(d.errOut, "edge tables: status, find with one address, on or off\n\n%s", tablesUsage)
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
