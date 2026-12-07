package cli

import (
	"context"
	"fmt"
	"time"

	"cfm/internal/firewall/frag6guard"
)

// frag6ReadState reads the CVE-2026-139281 guard from the kernel (netlink,
// never the nft CLI). Tests replace it.
var frag6ReadState = frag6guard.ReadState

// fwFrag6Guard is the guard's part of `cfm firewall status`.
type fwFrag6Guard struct {
	// Wanted: "on", "off", or "on (default)" when cfm.conf could not be read.
	Wanted string `json:"wanted"`
	// State: "current", "absent", "not_current" or "unread".
	State   string `json:"state"`
	Rules   int    `json:"rules"`
	ChainOK bool   `json:"chain_ok"`
	Drops   uint64 `json:"drops"`
	Error   string `json:"error,omitempty"`
}

// collectFrag6Guard reads the guard and returns it with the findings it
// warrants. A wrong state is a warning, never a fail: the rest of the
// firewall does not depend on it.
func collectFrag6Guard(wantOn, fromConfig bool) (fwFrag6Guard, []fwFinding) {
	g := fwFrag6Guard{Wanted: "off"}
	switch {
	case !fromConfig:
		g.Wanted = "on (default)"
	case wantOn:
		g.Wanted = "on"
	}
	label := fmt.Sprintf("frag6 guard %s %s", frag6guard.Family, frag6guard.Table)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := frag6ReadState(ctx)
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
		out = append(out, fwFinding{"warn", label + " missing although FRAG6_GUARD is on: IPv6 fragments behind extension headers reach conntrack reassembly (CVE-2026-139281 on an unpatched kernel); the daemon installs it within a minute of its start (is it running? see `grep frag6guard /var/log/cfm/cfm.log`)"})
	case wantOn && g.State == "not_current":
		out = append(out, fwFinding{"warn", fmt.Sprintf("%s is not the current guard (chain_ok=%t rules=%d tagged=%d counter=%t); the daemon replaces it within a minute unless it is stuck (see `grep frag6guard /var/log/cfm/cfm.log`)", label, st.ChainOK, st.Rules, st.TaggedRules, st.CounterPresent)})
	case !wantOn && st.TablePresent:
		out = append(out, fwFinding{"warn", label + " is still present although FRAG6_GUARD = 0; the daemon removes it on its next check"})
	}
	if st.Drops > 0 {
		out = append(out, fwFinding{"info", fmt.Sprintf("%s has dropped %d IPv6 fragment(s) behind extension headers since it was installed", label, st.Drops)})
	}
	return g, out
}
