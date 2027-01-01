package dnat

import (
	"cfm/internal/firewall"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// RestoreOnStartup re-applies the persisted DNAT intent for the given scope
// when the cfm daemon starts. It refuses to re-enable DNAT until the edge
// proxy (cfm-edge) is actually healthy (TCP listening AND
// /__ssl_debug returns 200 over both http and https). This avoids the
// classic "DNAT was on, system rebooted, edge isn't up yet, all traffic
// drops" failure mode.
//
// The function blocks until intent is honored or the wait deadline expires,
// so callers typically run it in a goroutine. On timeout the failsafe loop
// will pick up the recovery as soon as the edge starts serving traffic.
func RestoreOnStartup(ctx context.Context, scope DNATScope, backend firewall.Backend) {
	if backend == nil {
		return
	}
	if enabled, present := LoadIntent(scope); !present || !enabled {
		return
	}

	waitTotal := time.Duration(getenvInt("CFM_DNAT_STARTUP_WAIT_MS", 60000)) * time.Millisecond
	step := time.Duration(getenvInt("CFM_DNAT_STARTUP_STEP_MS", 2000)) * time.Millisecond
	if step <= 0 {
		step = 2 * time.Second
	}

	ports := WebEdgePorts()
	if scope == ScopeCPanel {
		ports = CPanelEdgePorts()
	}

	deadline := time.Now().Add(waitTotal)
	var lastReason string
	first := true
	for {
		// Re-read intent each tick. The polling window is up to
		// ~60s during which the operator can run `cfm dnat off` to
		// flip intent to OFF (e.g. boot-time triage). Without this
		// re-check, the cached "intent was ON at startup" value
		// would silently revert that decision once the edge comes up.
		// The failsafe loop already does the same per-tick re-check
		// via IntentCheck; restore should match.
		if enabled, present := LoadIntent(scope); !present || !enabled {
			return
		}
		on, statusErr := scopeStatus(scope, backend)
		if on {
			// Only a chain the previous run left in place (on at the first
			// check): one that came up while we waited was installed now, by
			// the operator (`cfm dnat on --priority X`) or the failsafe.
			if scope == ScopeWeb && first {
				reapplyWebPriorityIfChanged(backend)
			}
			if scope == ScopeCPanel && first {
				reapplyPanelPortsIfChanged(backend)
			}
			return
		}
		if statusErr == nil {
			first = false // it was off; one that could not be read is asked again
		}
		probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ok, reason := probeEdgeHealthy(probeCtx, scope, ports)
		cancel()
		if ok {
			if err := scopeEnable(scope, backend); err != nil {
				LogTransition(scope, "OFF", "startup", fmt.Sprintf("enable failed: %v", err))
				return
			}
			LogTransition(scope, "ON", "startup", "")
			return
		}
		lastReason = reason
		if time.Now().After(deadline) {
			LogTransition(scope, "OFF", "startup-timeout", lastReason)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(step):
		}
	}
}

// minNATChainPriority: nft rejects a nat base chain at this priority or below
// ("Chains of type "nat" must have a priority value above -200").
const minNATChainPriority = -200

// reapplyWebPriorityIfChanged re-installs a web DNAT chain that the previous
// run left in place (the nft table outlives a daemon restart) when its hook
// priority differs from cfm.conf's NFT_DNAT_PRIORITY. Without it, changing the
// priority and restarting cfm kept the old one (the restore saw DNAT on and
// stopped), and only `cfm dnat off; cfm dnat on` applied it. A hook priority
// can't change in place; DNATOn rebuilds the table, with the bypass entries.
//
// It leaves the chain alone unless the backend's priority came from an
// applied cfm.conf: with no config (cfm.conf failed to parse) the backend
// falls back to -99, and re-applying that would silently undo the operator's
// choice. The chain's current ports are kept: only the priority changes.
func reapplyWebPriorityIfChanged(backend firewall.Backend) {
	pr, ok := backend.(firewall.DNATPriorityReporter)
	if !ok {
		return
	}
	want, fromConfig := pr.ConfiguredDNATPriority()
	if !fromConfig {
		return
	}
	want = clampNFTPriority(want)
	if want <= minNATChainPriority {
		// nft refuses a nat chain at -200 or below. Both backends replace
		// the table in one transaction, so trying would only fail and keep
		// the working chain; skip it and say why.
		LogTransition(ScopeWeb, "ON", "startup", fmt.Sprintf("kept the installed chain: NFT_DNAT_PRIORITY %d is not a valid nat priority (must be above %d)", want, minNATChainPriority))
		return
	}
	show, err := backend.DNATShow(DefaultFamily, DefaultTable)
	if err != nil {
		return
	}
	have, ok := parseDNATChainPriority(show)
	if !ok || have == want {
		return
	}
	httpPort, httpsPort := currentWebDNATPorts(backend)
	if err := backend.DNATOn(DefaultFamily, DefaultTable, httpPort, httpsPort); err != nil {
		state := "ON"
		if on, _ := scopeStatus(ScopeWeb, backend); !on {
			state = "OFF"
		}
		LogTransition(ScopeWeb, state, "startup", fmt.Sprintf("re-apply NFT_DNAT_PRIORITY %d (was %d) failed: %v", want, have, err))
		return
	}
	// Say why: the old priority may have been a `cfm dnat on --priority`
	// override, which never persists (cfm.conf is where the choice lives).
	LogTransition(ScopeWeb, "ON", "startup", fmt.Sprintf("re-applied: NFT_DNAT_PRIORITY %d (was %d); cfm.conf is where the priority persists, a `cfm dnat on --priority` override lasts until the next restart", want, have))
}

// panelDNATRuleRe finds a panel redirect's port, in both engines' text of the live table.
var panelDNATRuleRe = regexp.MustCompile(`(?m)^\s*tcp dport (\d+) dnat to `)

// reapplyPanelPortsIfChanged re-installs a panel redirect that the previous run
// left in place when it does not redirect the ports this node needs now
// (firewall.ActivePanelDNATMappings: an older CFM redirected DirectAdmin's port
// everywhere; a DirectAdmin may have been installed since). The table is
// replaced in one transaction, at the saved priority, and one that lists no
// redirect this can read is left alone.
func reapplyPanelPortsIfChanged(backend firewall.Backend) {
	_, show, err := backend.PanelDNATStatus()
	if err != nil {
		return
	}
	have := map[string]bool{}
	for _, m := range panelDNATRuleRe.FindAllStringSubmatch(show, -1) {
		have[m[1]] = true
	}
	want := map[string]bool{}
	for _, m := range firewall.ActivePanelDNATMappings() {
		want[strconv.Itoa(m.From)] = true
	}
	if len(have) == 0 || maps.Equal(have, want) {
		return
	}
	// `cfm dnat cpanel off` takes the table away and writes its intent right behind it: looked at once more right before, and after.
	off := func() bool { enabled, present := LoadIntent(ScopeCPanel); return !present || !enabled }
	if on, err := scopeStatus(ScopeCPanel, backend); err != nil || !on || off() {
		return
	}
	if err := scopeEnable(ScopeCPanel, backend); err != nil {
		state := "ON"
		if on, _ := scopeStatus(ScopeCPanel, backend); !on {
			state = "OFF"
		}
		LogTransition(ScopeCPanel, state, "startup", fmt.Sprintf("re-apply the panel ports failed: %v", err))
		return
	}
	if off() {
		err := backend.PanelDNATOff()
		if err == nil {
			_, err = backend.RemovePanelDNATAccepts()
		}
		LogTransition(ScopeCPanel, "OFF", "startup", fmt.Sprintf("re-applied the panel ports, and took them away again: it was switched off meanwhile (%v)", err))
		return
	}
	LogTransition(ScopeCPanel, "ON", "startup", fmt.Sprintf("re-applied: the redirected panel ports are %s now", strings.Join(slices.Sorted(maps.Keys(want)), ", ")))
}

func scopeStatus(scope DNATScope, backend firewall.Backend) (bool, error) {
	if scope == ScopeCPanel {
		on, _, err := backend.PanelDNATStatus()
		return on, err
	}
	return backend.DNATStatus(DefaultFamily, DefaultTable)
}

func scopeEnable(scope DNATScope, backend firewall.Backend) error {
	if scope == ScopeCPanel {
		if err := backend.PanelDNATOn(PanelStartupPriority()); err != nil {
			return err
		}
		// PanelDNATOn only reinstalls the redirect table; the input-chain
		// accept rules live separately and must be reasserted here so
		// redirected traffic isn't dropped by the firewall after a reboot.
		_, err := backend.EnsurePanelDNATAccepts()
		return err
	}
	// backend.DNATOn already calls ensureScopedDNATAccepts internally, so
	// the web path needs no extra accept reassert here.
	return backend.DNATOn(DefaultFamily, DefaultTable, getenvInt("HTTP_PORT", 9080), getenvInt("HTTPS_PORT", 9043))
}
