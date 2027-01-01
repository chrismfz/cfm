package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"cfm/internal/allowlist"
	"cfm/internal/clam"
	"cfm/internal/detectors"
	"cfm/internal/edgeban"
	"cfm/internal/firewall"
	"cfm/internal/logging"
	"cfm/internal/proxyipfilter"
	"cfm/internal/ttlban"
)

// ttlBanExcludeSets are the sets whose addresses a restored ban must not
// cover: everything `inet cfm input` accepts before its block drops (the
// edge ban reconcile's allow list), plus cfm.ignore's sets.
var ttlBanExcludeSets = append(append([]string(nil), edgeBanAllowSets...),
	"ignore_v4", "ignore_v6", "ignore_v4_nets", "ignore_v6_nets")

// ttlBanShutdownBudget bounds the SIGTERM snapshot, well inside the unit's
// TimeoutStopSec (30s).
const ttlBanShutdownBudget = 10 * time.Second

// ttlBanExclude builds the restore's "must not be blocked" test: nft's allow
// and ignore sets as they are now (a warm restart), cfm.allow / cfm.ignore
// (a fresh table: the daemon loads them only later in startup), the IGNORE
// feeds (their saved copies, PreloadNoBan) and [global] IGNORE_IPS /
// IGNORE_NETS. An unreadable source is logged and skipped: the
// others still apply, and nft's own allow accepts come before its drops.
//
// The second matcher is the same test for an IPv6 client /64 ban: any
// address of it in those sources (the firewall's own guard cannot see them
// yet at boot: cfm.ignore and IGNORE_IPS load later in startup).
func ttlBanExclude(be firewall.Backend, cfgDir string) (func(net.IP) bool, func(netip.Prefix) bool) {
	var elems []string
	for _, set := range ttlBanExcludeSets {
		got, err := be.ListSetElementsTimed(set)
		if err != nil {
			logging.Logf("[ttlban] restore: cannot read %s (%v); not excluded from it", set, err)
			continue
		}
		for _, e := range got {
			elems = append(elems, e.Elem)
		}
	}
	var ig *detectors.IPIgnore
	if cfgDir != "" {
		// Hostnames resolved as the daemon's own cfm.allow apply does.
		opts := allowlist.ReadOptions{ResolveHostnames: true, ResolverTimeout: 2 * time.Second}
		entries, _, err := allowlist.ReadEntriesFromFile(context.Background(), filepath.Join(cfgDir, "cfm.allow"), opts)
		if err != nil {
			logging.Logf("[ttlban] restore: cannot read cfm.allow (%v); not excluded from it", err)
		}
		now := time.Now()
		for _, e := range entries {
			if e.Over(now) {
				continue // allows nothing any more
			}
			if e.Kind == allowlist.KindCIDR {
				elems = append(elems, e.CIDR)
			} else if e.IP != nil {
				elems = append(elems, e.IP.String())
			}
		}
		// As the ignore list itself reads it: a line it skips excludes nothing.
		lines, err := readIgnoreFile(filepath.Join(cfgDir, "cfm.ignore"), time.Now(), logging.Logf)
		if err != nil {
			logging.Logf("[ttlban] restore: cannot read cfm.ignore (%v); not excluded from it", err)
		}
		for _, l := range lines {
			elems = append(elems, l.Elem)
		}
		if ig, err = detectors.GlobalIgnoreFromFile(filepath.Join(cfgDir, "detectors.conf")); err != nil {
			logging.Logf("[ttlban] restore: cannot read IGNORE_IPS (%v); not excluded from it", err)
		}
	}
	inSets, overlaps := edgeban.AddrMatcher(elems), edgeban.AddrOverlapMatcher(elems)
	return func(ip net.IP) bool {
			return inSets(ip) || ig.ShouldIgnore(ip.String()) || len(proxyipfilter.NoBan(ip.String())) > 0
		}, func(p netip.Prefix) bool {
			return overlaps(p) || ig.OverlapsPrefix(p) || proxyipfilter.NoBanOverlaps(p)
		}
}

// ttlBanRestoreWait bounds how long the first edge ban reconcile waits for
// the restore (a hung nft must not keep the edge from answering bans
// forever; the store stays unarmed, so nothing is saved over the file).
// Until then the edge answers no ban (as before every first reconcile); an
// empty store returns at once.
const ttlBanRestoreWait = 30 * time.Second

// edgeBanSaveDelay bounds how often the edge ban store rewrites its file
// (edgeban.Store.SetSaveDelay). The edge sees a ban at once either way (the
// version moves with the change). The pending write is flushed by
// watchTTLBanShutdown, which catches the stop signals once the TTL ban restore
// is done: a crash, an os.Exit, or a stop during that restore loses the bans
// of the last edgeBanSaveDelay from the file (nft still holds them; the edge
// answers them again from the next ban of that client). Each write marshals
// the whole store (52 000 bans on earth): at 30 s that was 7 % of the
// daemon's CPU there (2026-11-26), for a file that is read only at the next
// start.
const edgeBanSaveDelay = 5 * time.Minute

// restoreTTLBans loads the persisted TTL bans, re-adds those with time left
// and installs the store as the default (Forget, the snapshots). Called once,
// after EnsureBase and before the first edge ban reconcile reads nft.
func restoreTTLBans(be firewall.Backend, cfgDir string) *ttlban.Store {
	s := ttlban.New(ttlban.DefaultPath)
	if err := s.Load(); err != nil {
		logging.Logf("[ttlban] %v; starting empty", err)
	}
	// Installed first: an unblock during the restore must reach the store.
	ttlban.SetDefault(s)
	exclude := func(net.IP) bool { return false }
	if s.Len() > 0 { // the exclude reads 16 sets: only when there is something to restore
		exclude, s.ExcludeNet = ttlBanExclude(be, cfgDir)
	}
	res, err := s.Restore(be, exclude)
	b := res.Batch
	logging.Logf("[ttlban] restore: stored=%d expired=%d excluded=%d flushed=%d added=%d extended=%d kept=%d present=%d skipped=%d",
		res.Stored, res.Expired, res.Excluded, res.Flushed, b.Added, b.Extended, b.Kept, b.Present, b.Skipped)
	if err != nil {
		logging.Logf("[ttlban] restore failed: %v", err)
		fmt.Fprintln(os.Stderr, "ttlban restore error:", err)
	}
	return s
}

// startTTLBans runs the restore in the background (on the exec backend each
// set read is an nft process; startup must not wait on them) and returns a
// channel closed when it is done.
func startTTLBans(be firewall.Backend, cfgDir string) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchTTLBanShutdown(restoreTTLBans(be, cfgDir), be)
	}()
	return done
}

// waitTTLBanRestore blocks until the restore is done, or ttlBanRestoreWait.
func waitTTLBanRestore(done <-chan struct{}) {
	select {
	case <-done:
	case <-time.After(ttlBanRestoreWait):
		logging.Logf("[ttlban] restore still running after %s; the edge ban reconcile starts without it", ttlBanRestoreWait)
	}
}

// snapshotTTLBans is the shutdown snapshot: it reads the block sets and
// always rewrites the file. Any set failing to read skips the save: a
// partial read would drop real bans.
func snapshotTTLBans(s *ttlban.Store, be firewall.Backend) error {
	readAt, elems, err := readBlockSets(be)
	if err != nil {
		return err
	}
	return s.SnapshotFinal(readAt, elems)
}

// watchTTLBanShutdown takes a last snapshot when the daemon is told to stop
// (systemctl stop/restart, an upgrade, a reboot), so a ban added since the
// last edge ban reconcile survives too. It then dies of the same signal, as
// it did before it caught any.
func watchTTLBanShutdown(s *ttlban.Store, be firewall.Backend) {
	sigs := []os.Signal{syscall.SIGTERM}
	// Catching a signal the process was started with ignored (nohup) would
	// un-ignore it: leave those alone.
	for _, sig := range []os.Signal{syscall.SIGINT, syscall.SIGHUP} {
		if !signal.Ignored(sig) {
			sigs = append(sigs, sig)
		}
	}
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, sigs...)
	go func() {
		sig := <-ch
		// A second signal during the snapshot ends the process at once (a
		// second Ctrl-C, systemd's SIGKILL aside).
		signal.Reset(sigs...)
		// The edge ban store coalesces its file writes (SetSaveDelay): the
		// bans of the last few minutes are written now, before the nft read.
		edgeban.Default().Flush()
		// So do the ClamAV per-day scan counters (one write a minute).
		clam.FlushDaily()
		done := make(chan error, 1)
		go func() { done <- snapshotTTLBans(s, be) }()
		select {
		case err := <-done:
			if err != nil {
				logging.Logf("[ttlban] shutdown snapshot skipped (%s): %v", sig, err)
			} else {
				logging.Logf("[ttlban] shutdown snapshot saved (%s): %d bans", sig, s.Len())
			}
		case <-time.After(ttlBanShutdownBudget):
			logging.Logf("[ttlban] shutdown snapshot timed out after %s (%s); the last periodic one stands", ttlBanShutdownBudget, sig)
		}
		// The traffic mix rides the same handler (the daemon's one catch of
		// the stop signals): after the bans, bounded.
		saveTrafficMixOnShutdown(sig.String())
		saveChallengeGroupsOnShutdown(sig.String())
		saveFormAbuseOnShutdown(sig.String())
		saveAsnRepOnShutdown(sig.String())
		saveChallengeFlowOnShutdown(sig.String())
		saveCrowdFilesOnShutdown(sig.String())
		saveVhostArmsOnShutdown(sig.String())
		saveVhostVolumeOnShutdown(sig.String())
		saveSiteCacheHistoryOnShutdown(sig.String())
		saveClientRepeatOnShutdown(sig.String())
		if ss, ok := sig.(syscall.Signal); ok {
			_ = syscall.Kill(os.Getpid(), ss)
		}
		time.Sleep(time.Second) // the re-raised signal ends the process
		os.Exit(1)
	}()
}
