package firewall

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"cfm/internal/config"
	"cfm/internal/firewall/nlcounters"
)

// SMTP_BLOCK (cfm.conf): local users' outgoing SMTP connections are rejected
// (or redirected to a local port) unless the socket's owner is allowed, or,
// with SMTP_ALLOWLOCAL, the destination is this server itself. ONE plan for
// both engines, run as ONE nft transaction:
//
//   - The nftlib engine used to install `add rule inet cfm smtpblock drop`, a
//     drop of EVERY packet the host sends (output hook, no port match, no
//     allow): SMTP_BLOCK = 1 on an nftlib node cut it off the network.
//   - SMTP_BLOCK = 0 removed nothing: the daemon applied the block only when
//     it was on, so the chain kept rejecting until someone deleted it by hand.
//   - The exec engine ran each statement on its own and ignored every error,
//     so a refused accept (self_v4 missing) left the reject in place without
//     it. A refused transaction now changes nothing.
//   - Redirect mode named its sets `@cfm:smtp_ports`, which nft refuses, so
//     no rule of it was ever installed.

// The objects SMTP_BLOCK owns in table inet cfm.
const (
	SMTPBlockChain    = "smtpblock"  // filter, hook output, priority -100
	SMTPRedirectChain = "smtp_redir" // nat, hook output, priority 0
)

var (
	smtpBlockSets     = []string{"smtp_ports", "smtp_allow_uids", "smtp_allow_gids"}
	smtpBlockCounters = []string{"smtpblock_hits", "smtpblock_denied"}
)

// SMTPBlockNFTTimeout bounds the SMTP block's transaction. The script adds
// elements next to the table's large interval sets, which on EL8's nft 1.0.4
// loads every set element first (CLAUDE.md §2), the same cost the ports
// policy's transaction pays.
var SMTPBlockNFTTimeout = PortsPolicyNFTTimeout

// SMTPBlockState is what the table holds of the SMTP block's objects.
type SMTPBlockState struct {
	Chains   map[string]bool
	Sets     map[string]bool
	Counters map[string]bool
}

// SMTPBlockReads are the reads SMTPBlockStateOf makes.
type SMTPBlockReads struct {
	// Chains names the table's chains (the cheap `nft list chains inet`).
	Chains func() (names map[string]bool, ok bool)
	// Read runs a read-only nft command (used for `-t list sets inet`).
	Read NFTRead
	// Counters names the table's named counters (netlink, never `nft list
	// counters`, which loads every set element on EL8).
	Counters func() (map[string]bool, error)
}

// SMTPBlockStateOf reads what the table holds of the SMTP block. A read that
// fails is an error: an unknown never reads as "nothing to remove".
func SMTPBlockStateOf(r SMTPBlockReads) (SMTPBlockState, error) {
	var st SMTPBlockState
	if r.Chains == nil || r.Read == nil || r.Counters == nil {
		return st, fmt.Errorf("smtp block: incomplete reads")
	}
	chains, ok := r.Chains()
	if !ok {
		return st, fmt.Errorf("smtp block: the chain list could not be read")
	}
	st.Chains = chains
	sets, err := r.Read(0, "-t", "list", "sets", "inet")
	if err != nil {
		return st, fmt.Errorf("smtp block: listing the sets: %w", err)
	}
	st.Sets = SetNamesInTable(sets, "inet", "cfm")
	if st.Counters, err = r.Counters(); err != nil {
		return st, fmt.Errorf("smtp block: listing the counters: %w", err)
	}
	return st, nil
}

// SMTPBlockScript plans SMTP_BLOCK as one nft script from what the table
// holds: the whole block when cfg is enabled (the other mode's chain, if
// any, is removed in the same transaction), otherwise the removal of every
// object it owns that is still there. "" means nothing to do.
func SMTPBlockScript(cfg *config.SMTPBlockConfig, st SMTPBlockState) string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	removeChain := func(name string) {
		if st.Chains[name] {
			// A chain is flushed before its delete: kernels before 5.x
			// refuse to delete a chain that still holds rules.
			line("flush chain inet cfm %s", name)
			line("delete chain inet cfm %s", name)
		}
	}

	if cfg == nil || !cfg.Enabled {
		removeChain(SMTPBlockChain)
		removeChain(SMTPRedirectChain)
		// The sets and counters after the chains whose rules use them.
		for _, s := range smtpBlockSets {
			if st.Sets[s] {
				line("delete set inet cfm %s", s)
			}
		}
		for _, c := range smtpBlockCounters {
			if st.Counters[c] {
				line("delete counter inet cfm %s", c)
			}
		}
		return b.String()
	}

	chain, other := SMTPBlockChain, SMTPRedirectChain
	hook := "type filter hook output priority -100; policy accept;"
	if cfg.Redirect {
		chain, other = SMTPRedirectChain, SMTPBlockChain
		hook = "type nat hook output priority 0; policy accept;"
	}
	removeChain(other)

	// Sets.
	ports := make([]string, 0, len(cfg.Ports))
	for _, p := range cfg.Ports {
		ports = append(ports, strconv.FormatUint(uint64(p), 10))
	}
	if len(ports) == 0 {
		ports = []string{"25", "465", "587"}
	}
	line("add set inet cfm smtp_ports { type inet_service; }")
	line("flush set inet cfm smtp_ports")
	line("add element inet cfm smtp_ports { %s }", strings.Join(ports, ", "))

	line("add set inet cfm smtp_allow_uids { type uid; flags interval; }")
	line("flush set inet cfm smtp_allow_uids")
	// root is always allowed.
	line("add element inet cfm smtp_allow_uids { %s }", joinIDs(append([]uint32{0}, cfg.AllowUIDs...)))
	line("add set inet cfm smtp_allow_gids { type gid; flags interval; }")
	line("flush set inet cfm smtp_allow_gids")
	if len(cfg.AllowGIDs) > 0 {
		line("add element inet cfm smtp_allow_gids { %s }", joinIDs(cfg.AllowGIDs))
	}

	line("add counter inet cfm smtpblock_hits")
	line("add counter inet cfm smtpblock_denied")

	// The chain, rebuilt from empty.
	if !st.Chains[chain] {
		line("add chain inet cfm %s { %s }", chain, hook)
	}
	line("flush chain inet cfm %s", chain)
	rule := func(expr string) { line("add rule inet cfm %s %s", chain, expr) }
	rule("meta skuid 0 tcp dport @smtp_ports accept")
	rule("meta skgid 0 tcp dport @smtp_ports accept")
	if cfg.AllowLocal {
		rule("ip daddr 127.0.0.0/8 tcp dport @smtp_ports accept")
		rule("ip6 daddr ::1 tcp dport @smtp_ports accept")
		// This server's own addresses: self_v4/self_v6, kept current by
		// EnsureBase and the daemon's self-set sync (SelfSetSyncer).
		rule("ip daddr @self_v4 tcp dport @smtp_ports accept")
		rule("ip6 daddr @self_v6 tcp dport @smtp_ports accept")
	}
	rule("meta skuid @smtp_allow_uids tcp dport @smtp_ports accept")
	rule("meta skgid @smtp_allow_gids tcp dport @smtp_ports accept")
	if cfg.LogEnabled {
		// Only the first packet of a connection (keeps RST/ACK noise out).
		log := `log prefix "CFM SMTPBLOCK "`
		if cfg.LogNFLOG > 0 {
			log = fmt.Sprintf(`log prefix "CFM SMTPBLOCK " group %d snaplen 512`, cfg.LogNFLOG)
		}
		if cfg.LogLimit != "" && cfg.LogBurst > 0 {
			log += fmt.Sprintf(" limit rate %s burst %d packets", cfg.LogLimit, cfg.LogBurst)
		} else if cfg.LogLimit != "" {
			log += " limit rate " + cfg.LogLimit
		}
		rule("ct state new tcp dport @smtp_ports counter name smtpblock_hits " + log)
	}
	if cfg.Redirect {
		port := cfg.RedirectPort
		if port == 0 {
			port = 25
		}
		rule(fmt.Sprintf("ct state new tcp dport @smtp_ports counter name smtpblock_denied redirect to :%d", port))
	} else {
		rule("ct state new tcp dport @smtp_ports counter name smtpblock_denied reject with tcp reset")
	}
	return b.String()
}

func joinIDs(ids []uint32) string {
	seen := map[uint32]bool{}
	out := make([]uint32, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	s := make([]string, len(out))
	for i, v := range out {
		s[i] = strconv.FormatUint(uint64(v), 10)
	}
	return strings.Join(s, ", ")
}

// ApplySMTPBlockScript reads the table, plans with SMTPBlockScript and runs
// the plan as one transaction (exec must bound it by SMTPBlockNFTTimeout and
// mark a run out of time with context.DeadlineExceeded). A refused
// transaction changes nothing, so it is planned again from a fresh read and
// retried once, like the ports policy; one that ran out of time is not (a
// retry waits for the same busy nft, on the config load's path). Nothing to
// do runs nothing: a node that never had the block pays three cheap reads per
// config load.
func ApplySMTPBlockScript(cfg *config.SMTPBlockConfig, reads SMTPBlockReads, exec func(script string) error) error {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		st, err := SMTPBlockStateOf(reads)
		if err != nil {
			return err
		}
		script := SMTPBlockScript(cfg, st)
		if script == "" {
			return nil
		}
		if last = exec(script); last == nil {
			return nil
		}
		last = fmt.Errorf("smtp block transaction (attempt %d): %w", attempt+1, last)
		if errors.Is(last, context.DeadlineExceeded) {
			return last
		}
	}
	return last
}

// CFMCounterNames names table inet cfm's named counters over netlink (0.3–1.2
// ms where `nft list counters` took 2.8–18.5 s on EL8), for
// SMTPBlockReads.Counters.
func CFMCounterNames() (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cs, err := nlcounters.Dump(ctx, "cfm")
	if err != nil {
		return nil, err
	}
	names := make(map[string]bool, len(cs))
	for n := range cs {
		names[n] = true
	}
	return names, nil
}
