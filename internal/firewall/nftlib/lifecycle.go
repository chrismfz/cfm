//go:build linux

package nftlib

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"syscall"
	"time"

	"cfm/internal/firewall"
	"cfm/internal/logging"
	"github.com/google/nftables"
)

// EnsureBase creates all core CFM-owned tables, chains, and sets using netlink.
// The local set handle cache is invalidated so the next nftlib operation
// re-fetches handles from the kernel.
func (b *Backend) EnsureBase() (err error) { return b.ensureBase(false) }

// ensureBaseAfterAbsent is EnsureBase for a repair that knows the table is
// absent (the kernel's ENOENT to GETTABLE, or the table this backend just
// deleted): the input chain is then new even when the chain list fails, so
// its base rules are written rather than given up on (no daemon restart
// would retry a tick's repair).
func (b *Backend) ensureBaseAfterAbsent() error { return b.ensureBase(true) }

func (b *Backend) ensureBase(tableWasAbsent bool) (err error) {
	start := time.Now()
	b.logPhase("EnsureBase", "start", 0, nil, "")
	// Split the timing so the self-test can tell contention (lock_wait) from
	// slow kernel round-trips (nl_work) from the nft CLI part (cli_work).
	var lockWait, nlWork, cliWork time.Duration
	var rulesErr error // base input rules left incomplete; not fatal, but recorded
	defer func() {
		st := "ok"
		if err != nil {
			st = "fail"
		}
		recErr := err
		if recErr == nil {
			recErr = rulesErr
		}
		b.recordEnsureBase(lockWait, nlWork, cliWork, recErr)
		extra := fmt.Sprintf("lock_wait=%s nl_work=%s cli_work=%s",
			lockWait.Round(time.Millisecond), nlWork.Round(time.Millisecond), cliWork.Round(time.Millisecond))
		if rulesErr != nil {
			extra += fmt.Sprintf(" base_rules_err=%q", rulesErr.Error())
		}
		b.logPhase("EnsureBase", st, time.Since(start), err, extra)
	}()
	// Baseline lock_wait immediately before Lock (not from `start`) so it measures
	// ONLY mutex acquisition — otherwise the pre-lock logPhase/log write latency
	// would be misattributed to contention, which is exactly the signal this tool
	// exists to read cleanly.
	lockStart := time.Now()
	b.mu.Lock()
	lockWait = time.Since(lockStart)
	nlStart := time.Now()

	table := &nftables.Table{Name: cfmTableName, Family: nftables.TableFamilyINet}
	b.conn.AddTable(table)

	prio := -50
	if b.cfg != nil && b.cfg.NFT.InputPriority != 0 {
		prio = b.cfg.NFT.InputPriority
	}
	// Defence-in-depth: nftables.ChainPriority is int32. prio is operator
	// config so this should never trip in practice, but a wildly out-of-
	// range value would silently wrap on conversion, producing a
	// surprising chain ordering rather than an error. Clamp at the
	// boundary so the misconfiguration is bounded to a sane priority.
	// (CodeQL #711, 2026-05-09 triage.)
	if prio > math.MaxInt32 {
		prio = math.MaxInt32
	} else if prio < math.MinInt32 {
		prio = math.MinInt32
	}
	inputPrio := nftables.ChainPriority(prio)

	acceptPolicy := nftables.ChainPolicyAccept

	// Keep an existing input chain as it is, as the nft backend does.
	// Re-declaring a base chain with another priority fails the whole batch
	// (EOPNOTSUPP), so every later EnsureBase — and every DNATOn, which calls
	// it — would fail. The priority differs whenever this process has no
	// config (a one-shot `cfm dnat on`, which builds its backend without one)
	// or NFT_INPUT_PRIORITY changed after the chain was created.
	cur, listed := b.existingInputChain()
	inputState := inputStateOf(listed, cur != nil, tableWasAbsent)
	if cur == nil {
		b.conn.AddChain(&nftables.Chain{
			Table:    table,
			Name:     "input",
			Type:     nftables.ChainTypeFilter,
			Hooknum:  nftables.ChainHookInput,
			Priority: &inputPrio,
			Policy:   &acceptPolicy,
		})
	} else if b.cfg != nil && cur.Priority != nil && *cur.Priority != inputPrio {
		logging.Logf("[nftlib] WARNING: input chain priority is %d, config wants %d; keeping the existing chain (NFT_INPUT_PRIORITY applies only when the chain is created)",
			*cur.Priority, inputPrio)
	}
	b.conn.AddChain(&nftables.Chain{Table: table, Name: "flood"})
	dstNatPrio := *nftables.ChainPriorityNATDest
	b.conn.AddChain(&nftables.Chain{
		Table:    table,
		Name:     "prerouting",
		Type:     nftables.ChainTypeNAT,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: &dstNatPrio,
		Policy:   &acceptPolicy,
	})

	for _, spec := range []struct {
		name       string
		keyType    nftables.SetDatatype
		hasTimeout bool
		interval   bool
	}{
		{name: setAllowV4, keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: setAllowV6, keyType: nftables.TypeIP6Addr, hasTimeout: true},
		{name: setBlockV4, keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: setBlockV6, keyType: nftables.TypeIP6Addr, hasTimeout: true},
		{name: setAllowV4Net, keyType: nftables.TypeIPAddr, hasTimeout: true, interval: true},
		{name: setAllowV6Net, keyType: nftables.TypeIP6Addr, hasTimeout: true, interval: true},
		{name: setBlockV4Net, keyType: nftables.TypeIPAddr, hasTimeout: true, interval: true},
		{name: setBlockV6Net, keyType: nftables.TypeIP6Addr, hasTimeout: true, interval: true},
		// The automatic IPv6 client /64 bans (firewall/client_block.go).
		{name: firewall.BlockV6Clients, keyType: nftables.TypeIP6Addr, hasTimeout: true, interval: true},
		{name: setIgnoreV4, keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: setIgnoreV6, keyType: nftables.TypeIP6Addr, hasTimeout: true},
		{name: setIgnoreV4Net, keyType: nftables.TypeIPAddr, hasTimeout: true, interval: true},
		{name: setIgnoreV6Net, keyType: nftables.TypeIP6Addr, hasTimeout: true, interval: true},
		// self (loopback + local IPs) — interval set for CIDR entries
		{name: "self_v4", keyType: nftables.TypeIPAddr, hasTimeout: true, interval: true},
		{name: "self_v6", keyType: nftables.TypeIP6Addr, hasTimeout: true, interval: true},
		// dyn allow (DynDNS)
		{name: "allow_dyn_v4", keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: "allow_dyn_v6", keyType: nftables.TypeIP6Addr, hasTimeout: true},
		// debug API (restricted to debug port only)
		{name: firewall.SetDebugAPIV4, keyType: nftables.TypeIPAddr},
		{name: firewall.SetDebugAPIV6, keyType: nftables.TypeIP6Addr},
		// external allow/block unions (populated by feeds)
		{name: "allow_ext_v4_hosts", keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: "allow_ext_v6_hosts", keyType: nftables.TypeIP6Addr, hasTimeout: true},
		{name: "allow_ext_v4_nets", keyType: nftables.TypeIPAddr, hasTimeout: true, interval: true},
		{name: "allow_ext_v6_nets", keyType: nftables.TypeIP6Addr, hasTimeout: true, interval: true},
		{name: "block_ext_v4_hosts", keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: "block_ext_v6_hosts", keyType: nftables.TypeIP6Addr, hasTimeout: true},
		{name: "block_ext_v4_nets", keyType: nftables.TypeIPAddr, hasTimeout: true, interval: true},
		{name: "block_ext_v6_nets", keyType: nftables.TypeIP6Addr, hasTimeout: true, interval: true},
		// throttling sets
		{name: "th_syn_v4", keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: "th_syn_v6", keyType: nftables.TypeIP6Addr, hasTimeout: true},
		{name: "th_pps_v4", keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: "th_pps_v6", keyType: nftables.TypeIP6Addr, hasTimeout: true},
		{name: "th_pf_tcp_v4", keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: "th_pf_tcp_v6", keyType: nftables.TypeIP6Addr, hasTimeout: true},
		{name: "th_pf_udp_v4", keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: "th_pf_udp_v6", keyType: nftables.TypeIP6Addr, hasTimeout: true},
		{name: "throttled_v4", keyType: nftables.TypeIPAddr, hasTimeout: true},
		{name: "throttled_v6", keyType: nftables.TypeIP6Addr, hasTimeout: true},
	} {
		b.conn.AddSet(&nftables.Set{
			Table:      table,
			Name:       spec.name,
			KeyType:    spec.keyType,
			HasTimeout: spec.hasTimeout,
			Interval:   spec.interval,
		}, nil)
	}

	if err := b.conn.Flush(); err != nil {
		if isAlreadyExists(err) {
			// preserve idempotency for repeated EnsureBase calls
		} else {
			nlWork = time.Since(nlStart)
			b.mu.Unlock()
			return fmt.Errorf("nftlib: ensure base: %w", err)
		}
	}

	b.invalidateCache()

	nlWork = time.Since(nlStart)
	b.mu.Unlock()

	// Legacy cleanup (runs each EnsureBase; no-op once clean): earlier
	// versions created the retired per-IP challenge-DNAT sets unconditionally.
	// Drop them if still present so upgraded nodes shed the stale (empty)
	// sets; tolerant when absent, and a hypothetical node with rules still
	// referencing them just keeps them (delete fails EBUSY, ignored) until
	// the next full table reset.
	_ = b.DeleteSetIfExists("challenge_v4")
	_ = b.DeleteSetIfExists("challenge_v6")

	// Populate self_v4 / self_v6 with loopback + local interface IPs (netlink;
	// each write is recorded with the feed writes).
	b.refreshSelfSets()

	// Install base input chain rules (idempotent).
	cliStart := time.Now()
	rulesErr = b.applyBaseInputRules(inputState)
	cliWork = time.Since(cliStart)
	// Unlisted chains AND unread rules: the chain may be new and empty
	// (policy accept, no allow/block rule), and nothing repairs a chain
	// whose table is there. That one is not best effort: fail, as the nft
	// backend does, so the daemon's start fails and systemd retries it.
	if errors.Is(rulesErr, errInputChainUnknown) {
		err := rulesErr
		rulesErr = nil
		return err
	}

	return nil
}

// inputChainState is what EnsureBase knows of the input chain before it reads
// the chain's rules.
type inputChainState int

const (
	inputChainExisted inputChainState = iota // listed: it holds rules
	inputChainNew                            // listed absent, created by this EnsureBase: empty
	inputChainUnknown                        // the chain list failed: declared blind, may be either
)

// inputStateOf is what EnsureBase knows of the input chain: listed says the
// chain list was read, found that it held the chain, tableWasAbsent that the
// caller knows the table was absent (then the chain is new, listed or not).
func inputStateOf(listed, found, tableWasAbsent bool) inputChainState {
	switch {
	case !listed && tableWasAbsent:
		return inputChainNew
	case !listed:
		return inputChainUnknown
	case !found:
		return inputChainNew
	}
	return inputChainExisted
}

// errInputChainUnknown: neither the chain list nor the chain's rules could be
// read, so the input chain may be new and empty.
var errInputChainUnknown = errors.New("neither the chain list nor the input chain could be read; the input chain may be new and empty, so its base rules are unknown")

// existingInputChain returns inet cfm's input chain (nil when it doesn't
// exist) and whether the chain list was read at all (false: EnsureBase
// declares the chain, as it always did, but cannot tell a new one from an
// existing one). Only chains are listed: never the input chain's rules, which
// google/nftables can't decode (see panel_dnat_accepts.go). Must be called
// with b.mu held.
func (b *Backend) existingInputChain() (*nftables.Chain, bool) {
	chains, err := b.conn.ListChainsOfTableFamily(nftables.TableFamilyINet)
	if err != nil {
		return nil, false
	}
	for _, ch := range chains {
		if ch.Table != nil && ch.Table.Name == cfmTableName && ch.Name == "input" {
			return ch, true
		}
	}
	return nil, true
}

// refreshSelfSets loads self_v4/self_v6 over netlink, for EnsureBase (always
// writes). They used to take one nft process per statement — two flushes,
// the static ranges, one add per local address — and on a node with large
// feed sets each nft process costs over a second (the CLI loads the whole
// ruleset, set elements included).
func (b *Backend) refreshSelfSets() {
	if err := b.selfResolver.Refresh(); err != nil {
		logging.Logf("[nftlib] self sets: %v; writing the addresses last read", err)
	}
	b.selfSets.Write(b.selfResolver.LocalIPs(), true, b.writeSelfSets)
}

// SyncSelfSets (firewall.SelfSetSyncer) re-reads the local addresses and
// rewrites self_v4/self_v6 when they changed since the last write, or the
// last write failed: an address that comes up after the daemon started
// reaches the sets within firewall.SelfSetSyncInterval.
func (b *Backend) SyncSelfSets() (bool, []string, error) {
	if err := b.selfResolver.Refresh(); err != nil {
		return false, nil, err
	}
	local := b.selfResolver.LocalIPs()
	return b.selfSets.Write(local, false, b.writeSelfSets), local, nil
}

// writeSelfSets replaces both sets (each in one netlink transaction) and the
// edge's self-IP file (firewall.WriteSelfIPsLua, which this engine never
// wrote before 2026-12), and reports whether all three writes succeeded.
func (b *Backend) writeSelfSets(local []string) bool {
	v4, v6 := firewall.SelfSetElems(local)
	err4 := b.ReplaceSetFlushAdd("self_v4", v4, nil) // logs its own failure
	err6 := b.ReplaceSetFlushAdd("self_v6", v6, nil)
	errLua := firewall.WriteSelfIPsLua(local)
	if errLua != nil {
		logging.Logf("[nftlib] %v", errLua)
	}
	return err4 == nil && err6 == nil && errLua == nil
}

// applyBaseInputRules installs all permanent set-matching rules in the input chain.
// Each rule is added only if it is not already present (idempotent): one read
// of the chain, then the missing rules in one nft run (baseRulesScript), with
// the extra copies of every base rule deleted in the same run.
// state says what EnsureBase knows of the chain: inputChainNew (created by
// this EnsureBase, so it holds no rules yet), inputChainExisted, or
// inputChainUnknown (the chain list failed). The error says the rules may be
// incomplete; they are best effort, except errInputChainUnknown (an unread
// chain that may be new and empty), which EnsureBase returns.
//
// The rules and their order are the nft backend's (firewall.BaseEarlyRules,
// firewall.BaseLateRules, firewall.BaseFloodJump): the early group inserted
// at position 0 in reverse so the first ends on top, the late group appended,
// the flood jump last (before the ports policy's rules).
func (b *Backend) applyBaseInputRules(state inputChainState) error {
	early := firewall.BaseEarlyRules(b.cfg != nil && b.cfg.Hardening.ICMPRate > 0)
	ins := make([]string, 0, len(early))
	for i := len(early) - 1; i >= 0; i-- {
		ins = append(ins, early[i])
	}
	adds := append(firewall.BaseLateRules(), firewall.BaseFloodJump)

	// Rules are added (only piled-up copies are ever deleted), so an unread
	// chain must not be taken for an empty one — that would add every rule a
	// second time — unless this
	// EnsureBase just created it: then it is empty, and leaving it so would
	// leave the node without its allow/block rules.
	chain, err := b.inputChainTextCLI()
	if err != nil && state != inputChainNew {
		if state == inputChainUnknown {
			err = fmt.Errorf("%w (%v)", errInputChainUnknown, err)
		} else {
			err = fmt.Errorf("can't read the input chain, left as is: %w", err)
		}
		logging.Logf("[nftlib] base input rules: %v", err)
		return err
	}
	stmts := baseRulesScript(chain, ins, adds)
	if len(stmts) == 0 {
		return nil
	}
	err = b.nftExecTimeout(strings.Join(stmts, "\n"), firewall.BaseScriptTimeout(len(stmts)))
	if err == nil {
		if n := countPrefix(stmts, "delete rule "); n > 0 {
			logging.Logf("[nftlib] EnsureBase: removed %d duplicate base rules", n)
		}
		return nil
	}
	// Best effort, as before: a statement nft refuses mustn't keep the others
	// out. Re-read first — the run may have committed before failing (e.g.
	// killed at its timeout), and running the statements again would
	// duplicate them.
	runErr := fmt.Errorf("one nft run of %d statements failed: %s", len(stmts), errTail(err, 300))
	chain, err = b.inputChainTextCLI()
	if err != nil {
		err = fmt.Errorf("%v; can't re-read the input chain, left as is: %w", runErr, err)
		logging.Logf("[nftlib] base input rules: %v", err)
		return err
	}
	stmts = baseRulesScript(chain, ins, adds)
	// The deletes stay one transaction (a node can hold thousands, and on EL8
	// every nft run costs seconds); only the rules to add go one by one.
	dels := countPrefix(stmts, "delete rule ") // baseRulesScript puts them first
	logging.Logf("[nftlib] base input rules: %v; applying %d deletes in one run, %d statements one by one", runErr, dels, len(stmts)-dels)
	var fails []string
	if dels > 0 {
		if err := b.nftExecTimeout(strings.Join(stmts[:dels], "\n"), firewall.BaseScriptTimeout(dels)); err != nil {
			logging.Logf("[nftlib] EnsureBase: removing %d duplicate base rules failed: %s", dels, errTail(err, 300))
			fails = append(fails, fmt.Sprintf("the run deleting %d duplicate base rules failed too", dels))
		} else {
			logging.Logf("[nftlib] EnsureBase: removed %d duplicate base rules", dels)
		}
	}
	failed := 0
	for _, st := range stmts[dels:] {
		if b.nftExec(st) != nil {
			failed++
		}
	}
	if failed > 0 {
		fails = append(fails, fmt.Sprintf("%d of %d single statements failed too", failed, len(stmts)-dels))
	}
	if len(fails) > 0 {
		return fmt.Errorf("%v; %s", runErr, strings.Join(fails, "; "))
	}
	return nil
}

func countPrefix(stmts []string, prefix string) int {
	n := 0
	for _, s := range stmts {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

// errTail is the end of err's message, where nft's own reason is (nftExec
// quotes the whole script before it), cut to at most n bytes.
func errTail(err error, n int) string {
	s := err.Error()
	if len(s) > n {
		s = "…" + s[len(s)-n:]
	}
	return s
}

// baseRulesScript returns the statements that install the rules the input
// chain (as `nft -a list chain` prints it) lacks: ins inserted at the top in
// the order given (each lands above the previous one), adds appended. A rule
// counts as present per firewall.ChainRules, the rules queued before it
// included — the check the one-nft-process-per-rule version made against the
// chain as it grew, except that `jump flood` must be a whole rule. Extra
// copies of every base rule (firewall.BaseDedupeExprs: all but the ports
// policy's established accept) are deleted first, the top-most of each kept,
// so the whole script is one transaction: a packet sees all the copies or
// one, never none.
func baseRulesScript(chain string, ins, adds []string) []string {
	have := firewall.ParseChainRules(chain)
	missing := func(expr string) bool {
		if have.Present(expr) {
			return false
		}
		have.Add(expr)
		return true
	}
	var stmts []string
	dups := have.DuplicateHandles(firewall.BaseDedupeExprs()...)
	for _, h := range dups {
		stmts = append(stmts, "delete rule inet cfm input handle "+h)
	}
	have.Forget(dups)
	// A rule written after the rest (firewall.BaseRuleAnchors) goes right
	// after its anchor on a chain that already holds it: an insert at 0
	// would put it above the self / allow accepts, an append below the ports
	// policy's accepts.
	// A missing early rule on a chain that holds the rest goes right after
	// the nearest early rule above it (EarlyAnchorHandle): an insert at 0
	// would put a re-added drop above the allow accepts. ins is the early
	// group bottom-up; EarlyAnchorHandle wants it top-down.
	early := make([]string, len(ins))
	for i, e := range ins {
		early[len(ins)-1-i] = e
	}
	for _, e := range ins {
		if missing(e) {
			if h := have.EarlyAnchorHandle(e, early); h != "" {
				stmts = append(stmts, "add rule inet cfm input position "+h+" "+e)
			} else {
				stmts = append(stmts, "insert rule inet cfm input position 0 "+e)
			}
		}
	}
	for _, e := range adds {
		if missing(e) {
			if h := have.AnchorHandle(e); h != "" {
				stmts = append(stmts, "add rule inet cfm input position "+h+" "+e)
			} else {
				stmts = append(stmts, "add rule inet cfm input "+e)
			}
		}
	}
	return stmts
}

// DropEverything removes all CFM-owned firewall state.
func (b *Backend) DropEverything() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	table, err := b.lookupTable()
	if err != nil {
		if isNotFound(err) {
			return nil
		}
		return fmt.Errorf("nftlib: drop everything: %w", err)
	}

	b.conn.DelTable(table)
	err = b.conn.Flush()
	if err != nil && !isNotFound(err) {
		return fmt.Errorf("nftlib: drop everything: %w", err)
	}
	b.invalidateCache()
	return nil
}

// ResetTable rebuilds CFM table state via native lifecycle operations only.
//
// It emits explicit timing instrumentation so delegated-vs-native migration
// comparisons can be tracked in production logs.
func (b *Backend) ResetTable() error {
	start := time.Now()

	dropStart := time.Now()
	if err := b.DropEverything(); err != nil {
		return fmt.Errorf("nftlib: reset table (drop): %w", err)
	}
	dropDur := time.Since(dropStart)

	ensureStart := time.Now()
	if err := b.ensureBaseAfterAbsent(); err != nil { // the table was just deleted
		return fmt.Errorf("nftlib: reset table (ensure): %w", err)
	}
	ensureDur := time.Since(ensureStart)

	logging.Logf("[nftlib] reset table timing: drop=%s ensure=%s total=%s", dropDur, ensureDur, time.Since(start))
	return nil
}

// EnsureSetDynamic creates a named dynamic set if it does not exist.
// The cache entry for that set is cleared so the next lookup re-fetches it.
func (b *Backend) EnsureSetDynamic(name string, v6 bool, isNet bool) error {
	keyType, interval := setShape(v6, isNet)
	table := &nftables.Table{Name: cfmTableName, Family: nftables.TableFamilyINet}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.conn.AddSet(&nftables.Set{
		Table:      table,
		Name:       name,
		KeyType:    keyType,
		HasTimeout: true,
		Interval:   interval,
	}, nil)
	err := b.conn.Flush()
	if err != nil && !isAlreadyExists(err) {
		return fmt.Errorf("nftlib: ensure dynamic set %q: %w", name, err)
	}
	delete(b.namedSets, name)
	return nil
}

// DeleteSetIfExists removes a named set, ignoring not-found errors.
func (b *Backend) DeleteSetIfExists(name string) error {
	table := &nftables.Table{Name: cfmTableName, Family: nftables.TableFamilyINet}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.conn.DelSet(&nftables.Set{Table: table, Name: name})
	if err := b.conn.Flush(); err != nil && !isNotFound(err) {
		return fmt.Errorf("nftlib: delete set %q: %w", name, err)
	}
	delete(b.namedSets, name)
	delete(b.appliedHash, name) // set is gone → its applied-content hash is stale
	return nil
}

func setShape(v6 bool, isNet bool) (nftables.SetDatatype, bool) {
	if v6 {
		return nftables.TypeIP6Addr, isNet
	}
	return nftables.TypeIPAddr, isNet
}

// FlushSet empties a named set in place. It used to delete and recreate the
// set, which the kernel refuses (EBUSY) for any set a rule references — and
// the sets `cfm flush` empties, block_v4/block_v6, always are. A missing
// table or set is a no-op.
func (b *Backend) FlushSet(family, table, set string) error {
	if !strings.EqualFold(family, "inet") || table != cfmTableName {
		return fmt.Errorf("nftlib: unsupported set path %s %s %s", family, table, set)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ns, err := b.lookupSet(set)
	if err != nil {
		if isNotFound(err) {
			return nil
		}
		return fmt.Errorf("nftlib: flush set %s %s %s: %w", family, table, set, err)
	}
	b.conn.FlushSet(ns)
	if err := b.conn.Flush(); err != nil {
		if isNotFound(err) {
			b.invalidateCache()
			return nil
		}
		return fmt.Errorf("nftlib: flush set %s %s %s: %w", family, table, set, err)
	}
	delete(b.appliedHash, set) // set was just emptied → drop its applied-content hash
	return nil
}

func isNotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.ESRCH) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "no such") || strings.Contains(s, "not found")
}

func isAlreadyExists(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EEXIST) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "file exists") || strings.Contains(s, "already exists")
}
