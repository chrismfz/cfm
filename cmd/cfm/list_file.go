package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"cfm/internal/allowlist"
	"cfm/internal/edgeban"
	"cfm/internal/logging"
	"cfm/internal/proxyipfilter"
)

// listSets is what cfm.allow and cfm.deny need from the firewall backend. A
// nil ttl is a permanent element.
type listSets interface {
	AddAllow(ip net.IP, ttl *time.Duration) error
	AddAllowNet(cidr string, ttl *time.Duration) error
	AddBlock(ip net.IP, comment string, ttl *time.Duration) error
	AddBlockNet(cidr string, ttl *time.Duration) error
}

// applyListFile applies cfm.allow (isAllow) or cfm.deny to nft. seen is that
// file's memory between calls (applyListEntries).
func applyListFile(be listSets, filePath string, isAllow bool, seen map[string]string) {
	entries, _, err := allowlist.ReadEntriesFromFile(context.Background(), filePath, allowlist.ReadOptions{ResolveHostnames: isAllow, ResolverTimeout: 2 * time.Second})
	if err != nil {
		fmt.Fprintln(os.Stderr, "read config error:", err)
		return
	}
	now := time.Now() // after the read: resolving the hostnames can take seconds

	if isAllow {
		applyListEntries("allow", entries, seen, now, func(e allowlist.Entry, ttl *time.Duration) error {
			if e.Kind == allowlist.KindCIDR {
				if err := be.AddAllowNet(e.CIDR, ttl); err != nil {
					return err
				}
				// nft accepts the network now: so does the proxied-client
				// filter, before its next read of allow_v4_nets.
				proxyipfilter.Forget(e.CIDR)
				return nil
			}
			if err := be.AddAllow(e.IP, ttl); err != nil {
				return err
			}
			edgeban.Unban(e.IP.String()) // nft accepts it now: so does the edge
			return nil
		})
		return
	}

	// Fast path for cfm.deny: reconcile the permanent host entries in bulk nft
	// transactions instead of forking nft twice per IP in the loop below (the
	// single most expensive startup step on a large block list). Whatever it
	// applies is marked seen so the loop then handles only the remainder —
	// CIDRs, TTL'd entries and the allow list stay per-IP. See
	// bulkPreapplyDenyHosts; backends without the bulk reconcile fall through.
	if bb, ok := be.(manualBulkBlocker); ok {
		bulkPreapplyDenyHosts(entries, seen, bb)
	}
	applyListEntries("block", entries, seen, now, func(e allowlist.Entry, ttl *time.Duration) error {
		if e.Kind == allowlist.KindCIDR {
			return be.AddBlockNet(e.CIDR, ttl)
		}
		return be.AddBlock(e.IP, "", ttl)
	})
}

// applyListEntries is applyListFile's loop. It hands each entry in force to add, with its time (nil =
// permanent), in file order. An entry whose until= has passed is skipped. seen
// holds what was applied (element -> perm|ttl=…|until=…), so an unchanged line
// is not applied again, which would restart a ttl=.
func applyListEntries(list string, entries []allowlist.Entry, seen map[string]string, now time.Time, add func(allowlist.Entry, *time.Duration) error) {
	over := 0
	for _, e := range entries {
		if e.Over(now) {
			over++
			continue
		}
		spec := "perm"
		if e.Until != nil {
			spec = "until=" + e.Until.UTC().Format(time.RFC3339)
		} else if e.TTL != nil {
			spec = "ttl=" + e.TTL.String()
		}
		key := "ip|" + e.IP.String()
		if e.Kind == allowlist.KindCIDR {
			key = "cidr|" + e.CIDR
		}
		if prev, ok := seen[key]; ok && prev == spec {
			continue
		}
		if err := add(e, allowlist.DurationFromEntryNow(e, now)); err != nil {
			fmt.Fprintln(os.Stderr, list, "apply error:", err)
			continue
		}
		seen[key] = spec
	}
	if over > 0 {
		logging.Logf("[%s] %d expired until= entries skipped", list, over)
	}
}
