package edgecli

import (
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"time"

	"cfm/internal/clihelp"
	"cfm/internal/edgetables"
)

// cfm edge tables [status] | find <address>: the file of bans, denies and
// policies the daemon writes for cfm-edge (internal/edgetables, cfm-edge
// NATIVE-TABLES.md), which cfm-edge answers from alone. status gives counts, never
// an entry: the lists hold visitors' addresses.

// tablesPath is the file, tablesSpare where it is while the disk takes no write
// (seams for tests).
var tablesPath, tablesSpare = edgetables.Path, edgetables.SparePath

// tablesOld is when the daemon should have written it again, twice over.
const tablesOld = 2*time.Minute + 30*time.Second

// tablesSymbol is the export of a cfm-edge that answers for the six lists nothing else is
// behind. (The addresses: the daemon writes them only for one that knows them.)
const tablesSymbol = "cfm_tables_ua_v1"

// tablesState: can this cfm-edge, the installed and the running one?
type tablesState struct {
	engine engineHas
	engErr error
	runningEdge
}

func readTablesState() tablesState {
	s := tablesState{runningEdge: readRunningEdge(tablesSymbol)}
	s.engine, s.engErr = engineOf(bodyEdgeBin, tablesSymbol)
	return s
}

func tablesEdgeSummary(s tablesState) (line string, bad bool) {
	switch s.engine {
	case engineNo:
		return "NO: this cfm-edge cannot, and none of these lists acts at the edge: upgrade cfm-edge", true
	case engineUnknown:
		return fmt.Sprintf("UNKNOWN (%v)", s.engErr), true
	}
	if !s.active {
		return "the edge is not running; this cfm-edge can", false
	}
	if p := s.runningEdge.problem(tablesSymbol); p != "" {
		return "NOT NOW: " + p, true
	}
	return "it can; whether it has this content: cfm edge check, native-tables", false
}

const tablesUsage = `Usage: cfm edge tables [status]
       cfm edge tables find <address>
  status  the file the daemon writes for cfm-edge (edge bans, client denies,
          fingerprint policies, vhost lockdowns, clearances taken back,
          user-agent rules, clients left alone, trusted proxies): how
          many of each, the mode, when it was
          written, and whether this cfm-edge can read it (cfm-edge
          NATIVE-TABLES.md)
  find    whether an address is in the file's edge bans (under itself or its
          IPv6 /64) or its clearances taken back (itself only), left alone
          (this server's addresses, IGNORE_IPS, IGNORE_NETS) or a trusted proxy
Both change nothing. cfm-edge always answers from the file: there is no on or off.
`

func runTables(args []string, d deps) int {
	if clihelp.Any(args) {
		fmt.Fprint(d.out, tablesUsage)
		return 0
	}
	find := len(args) == 2 && args[0] == "find"
	if !find && len(args) > 0 && !(len(args) == 1 && args[0] == "status") {
		fmt.Fprintf(d.errOut, "edge tables: status, or find with one address\n\n%s", tablesUsage)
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
	t, spare, err := edgetables.Newest(tablesPath, tablesSpare)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		fmt.Fprintf(d.out, "Edge tables: none (%s; the daemon writes it within a minute of its start, where cfm-edge is installed)\n", tablesPath)
		return 1
	case err != nil:
		fmt.Fprintf(d.out, "Edge tables: NOT USABLE: %v\n", err)
		return 1
	}
	if spare {
		fmt.Fprintf(d.out, "The daemon cannot write %s (is the disk full?): this is %s, in memory, which cfm-edge reads too\n", tablesPath, tablesSpare)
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
	six := ip.Unmap()
	for _, l := range []struct {
		name string
		n    *edgetables.Nets
	}{{"Left alone", t.Alone}, {"Trusted proxy", t.Proxies}} {
		p, ok := l.n.Of(ip)
		switch {
		case l.n == nil:
			fmt.Fprintf(d.out, "%s: not reported\n", l.name)
		case l.n == t.Alone && (six.IsLoopback() || six.Is4() && six.IsLinkLocalUnicast()):
			fmt.Fprintf(d.out, "%s: yes, always\n", l.name)
		case l.n == t.Alone && six.IsLinkLocalUnicast():
			fmt.Fprintf(d.out, "%s: no, an IPv6 link-local address never is\n", l.name)
		case ok:
			fmt.Fprintf(d.out, "%s: yes, %s\n", l.name, p)
		default:
			fmt.Fprintf(d.out, "%s: no\n", l.name)
		}
	}
}

func tablesStatus(d deps, t *edgetables.Tables, now time.Time) int {
	rc := 0
	written := time.Unix(t.Written, 0)
	fmt.Fprintf(d.out, "Edge tables: content %d, written %s\n", t.Seq, written.Format(time.RFC3339))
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
	nets := func(name string, n *edgetables.Nets) {
		if n == nil {
			line(name, false, edgetables.Head{}, "")
			return
		}
		line(name, true, n.Head, fmt.Sprintf("%d addresses or networks", len(n.Nets)))
	}
	nets("Left alone:", t.Alone)
	nets("Trusted proxies:", t.Proxies)
	return rc
}
