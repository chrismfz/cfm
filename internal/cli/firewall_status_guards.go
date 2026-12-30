package cli

import (
	"context"
	"fmt"
	"time"

	"cfm/internal/firewall/guardtable"
)

// guardReadState reads a kernel-bug guard from the kernel (netlink, never the
// nft CLI). Tests replace it.
var guardReadState = func(ctx context.Context, g *guardtable.Guard) (guardtable.State, error) {
	return g.ReadState(ctx)
}

// fwGuard is one kernel-bug guard's part of `cfm firewall status`.
type fwGuard struct {
	// Wanted: "on", "off", or "on (default)" when cfm.conf could not be read.
	Wanted string `json:"wanted"`
	// State: "current", "absent", "not_current" or "unread".
	State   string `json:"state"`
	Rules   int    `json:"rules"`
	ChainOK bool   `json:"chain_ok"`
	Drops   uint64 `json:"drops"`
	Error   string `json:"error,omitempty"`
}

// collectGuard reads guard spec and returns it with the findings it warrants.
// A wrong state is a warning, never a fail: the rest of the firewall does not
// depend on it.
func collectGuard(spec *guardtable.Guard, wantOn, fromConfig bool) (fwGuard, []fwFinding) {
	g := fwGuard{Wanted: "off"}
	switch {
	case !fromConfig:
		g.Wanted = "on (default)"
	case wantOn:
		g.Wanted = "on"
	}
	label := fmt.Sprintf("guard %s %s", spec.Family, spec.Table)
	logHint := fmt.Sprintf("see `grep %s /var/log/cfm/cfm.log`", spec.Tag)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := guardReadState(ctx, spec)
	if err != nil {
		g.State, g.Error = "unread", err.Error()
		return g, []fwFinding{{"warn", label + " state unread: " + err.Error()}}
	}
	g.Rules, g.ChainOK, g.Drops = st.Rules, st.ChainOK, st.Drops
	switch {
	case st.Current():
		g.State = "current"
	case st.TablePresent:
		g.State = "not_current"
	default:
		g.State = "absent"
	}
	var out []fwFinding
	switch {
	case wantOn && g.State == "absent":
		out = append(out, fwFinding{"warn", fmt.Sprintf("%s missing although %s is on: %s; the daemon installs it within a minute of its start (is it running? %s)", label, spec.Key, spec.Removed, logHint)})
	case wantOn && g.State == "not_current":
		out = append(out, fwFinding{"warn", fmt.Sprintf("%s is not the current guard (chain_ok=%t rules=%d tagged=%d counter=%t); the daemon replaces it within a minute unless it is stuck (%s)", label, st.ChainOK, st.Rules, st.TaggedRules, st.CounterPresent, logHint)})
	case !wantOn && st.TablePresent:
		out = append(out, fwFinding{"warn", fmt.Sprintf("%s is still present although %s = 0; the daemon removes it on its next check", label, spec.Key)})
	}
	if st.Drops > 0 {
		out = append(out, fwFinding{"info", fmt.Sprintf("%s has dropped %d %s since it was installed", label, st.Drops, spec.Dropped)})
	}
	return g, out
}
