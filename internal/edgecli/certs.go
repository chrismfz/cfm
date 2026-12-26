package edgecli

import (
	"cfm/internal/clihelp"
	"cfm/internal/edgecerts"
	"fmt"
	"strconv"
	"strings"
)

// cfm edge certs [status]: cfm-edge's native certificate store, the only one
// there is (docs/ssl-collector.md). Its line is CFM's own configuration and
// nothing switches it: the switches of its phases (serve, blob, parse,
// native, alone, own) went with the edge's Lua store
// (edge-native/0002-certificate-store).

// certsUnit is the unit a running edge is reloaded through.
const certsUnit = "cfm-edge.service"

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
	s.ReadConf()
	s.active = edgeActive()
	if s.Line == "" {
		return s
	}
	pid := 0
	if s.active {
		pid, s.MasterErr = certsMainPID()
	}
	s.ReadBinaries(pid)
	return s
}

// certsSummary is the one-line state for `cfm edge` and `cfm edge certs`.
func certsSummary(s certsState) (line string, bad bool) {
	switch {
	case s.ConfErr != nil:
		return fmt.Sprintf("UNKNOWN (%s: %v)", edgecerts.MainConf, s.ConfErr), true
	case !s.Conf:
		return "none (no " + edgecerts.MainConf + ")", false
	case !s.Own && !s.active:
		return "none (" + edgecerts.MainConf + " has no certificate store that answers, and cfm-edge is not running)", false
	case !s.Own:
		return "NOT CFM's: " + edgecerts.MainConf + " has no certificate store line of its own (cfm_certs_shadow … own=on), so it is an older configuration than this CFM's: " + edgecerts.Deploy, true
	}
	line = "cfm-edge's own store answers every handshake (own=on in " + edgecerts.MainConf + "); when it cannot serve the node, the DNAT failsafe takes the edge out of the path. `cfm edge check` says whether it holds the daemon's certificates"
	if m := s.Mismatch(); m != "" {
		return line + "; BROKEN: " + m + ": " + edgecerts.UpToDate, true
	}
	if u := s.Unknown(); u != "" {
		return line + "; UNKNOWN: " + u, true
	}
	return line, false
}

const certsUsage = `Usage: cfm edge certs [status]
  status      cfm-edge's own certificate store: whether the edge's live
              configuration has it answering, and whether the installed and the
              running cfm-edge can read that line (changes nothing)
There is nothing to switch: the line is CFM's own configuration, and no other
certificate store stands behind it. When the store cannot serve the node, the
DNAT failsafe takes the edge out of the path by itself; by hand that is
'cfm edge off'. The older (Lua) store and its switches are in the CFM package
2026.12.25-1.195219 and before, not in any later one: edge-native/
0002-certificate-store in CFM's source has the steps (docs/ssl-collector.md).
`

func runCerts(args []string, d deps) int {
	if clihelp.Any(args) {
		fmt.Fprint(d.out, certsUsage)
		return 0
	}
	if len(args) > 0 && args[0] != "status" {
		fmt.Fprintf(d.errOut, "edge certs: unknown subcommand %q\n\n%s", args[0], certsUsage)
		return 2
	}
	if len(args) > 1 {
		fmt.Fprintln(d.errOut, "edge certs: status takes no arguments")
		return 2
	}
	line, bad := certsSummary(d.certs())
	fmt.Fprintln(d.out, "Certificates: "+line)
	if bad {
		return 1
	}
	return 0
}
