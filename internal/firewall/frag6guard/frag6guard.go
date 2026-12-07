// Package frag6guard keeps CVE-2026-139281 out of reach of the IPv6
// conntrack reassembly, without turning IPv6 off.
//
// The bug (net/ipv6/netfilter/nf_conntrack_reasm.c, 2.6.15 up to the stable
// fixes 5.10.275 / 5.15.226 / 6.1.193 / 6.6.163 / 6.12.119 / 6.18.65 / 7.3.6,
// EL8 4.18.0-553.193.1.el8_10): find_prev_fhdr() hands back the offset of the
// Next Header byte in front of the Fragment header, and the caller keeps it in
// a u8. An extension-header chain that puts that byte past offset 255 wraps
// it, reassembly writes the wrong byte, and conntrack records another
// transport tuple than the one the packet is delivered to (the record's
// example: tracked as UDP 53, delivered to UDP 9999), so a stateful firewall
// is bypassed. CFM's own input chain runs at priority -50, after the defrag
// hook (-400): every CFM rule sees the already corrupted packet.
//
// The guard is a base chain BEFORE the defrag hook (prerouting, priority
// -450) that drops every IPv6 fragment whose Fragment header is not the first
// header after the fixed IPv6 header. Only Hop-by-Hop (0), Routing (43), AH
// (51) and Destination Options (60) can sit in front of it (they are exactly
// the headers find_prev_fhdr walks), and the wrap needs more than 200 bytes
// of them, so a fragment whose first header is anything else never reaches
// the bug. Matching the base header's raw next-header byte (`ip6 nexthdr`)
// rather than one extension type at a time covers AH too, which nft's exthdr
// expression has no name for. Legitimate traffic does not put extension
// headers in front of a Fragment header: ordinary fragments (big UDP DNS
// answers, tunnels) carry the Fragment header first and pass untouched.
//
// It lives in its own table, ip6 cfm_frag6_guard, so nothing that rebuilds
// or empties inet cfm (EnsureBase, `cfm reset`, `cfm disable`) touches it, and
// it is the same nft text for both firewall engines. The ip6 family (not inet)
// keeps IPv4 out of it entirely: the hook is registered for IPv6 only, and
// every inbound IPv6 packet passes one rule whose first test is a byte compare. The daemon installs it
// at start, re-checks it every minute over netlink (never the nft CLI's list
// commands, which load every set element on EL8's nft 1.0.4), repairs it when
// it is missing or not the current version, and removes it when cfm.conf says
// FRAG6_GUARD = 0. A failed read is never taken for an absent table; the one
// write without a read is the daemon's first install (Manager.Check).
//
// It does not cover reassembly outside the IPv6 PRE_ROUTING defrag hook:
// bridge-family conntrack (nf_conntrack_bridge), Open vSwitch and tc act_ct
// call nf_ct_frag6_gather themselves. A host that uses those needs the kernel
// fix.
package frag6guard

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

const (
	// Family is the guard table's nftables family.
	Family = "ip6"
	// Table is the guard's own table.
	Table = "cfm_frag6_guard"
	// Chain is its one base chain.
	Chain = "pre"
	// Counter is the named counter of the drop rule.
	Counter = "frag6_drop"
	// Priority runs the chain before nf_defrag_ipv6
	// (NF_IP6_PRI_CONNTRACK_DEFRAG = -400). nft's "raw" (-300) is too late.
	Priority = -450
	// RuleComment tags the drop rule with the guard's version. A rule that
	// does not carry it (an older guard after an upgrade) is replaced.
	RuleComment = "cfm-frag6-guard v1"
)

// ruleText is the drop rule. The next-header values are HOPOPT (0),
// IPv6-Route (43), AH (51) and IPv6-Opts (60); nft prints 0 as "ip" (the
// /etc/protocols name), the value is the same.
const ruleText = `ip6 nexthdr { 0, 43, 51, 60 } exthdr frag exists counter name "` + Counter + `" drop comment "` + RuleComment + `"`

// Script is the whole guard as ONE nft transaction that replaces any old copy
// of the table: the add-then-delete prologue makes the delete safe on a node
// that has no table yet, and either the new guard is in place or nothing
// changed.
func Script() string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table %s %s\n", Family, Table)
	fmt.Fprintf(&b, "delete table %s %s\n", Family, Table)
	fmt.Fprintf(&b, "table %s %s {\n", Family, Table)
	fmt.Fprintf(&b, "\tcounter %s {\n\t}\n", Counter)
	fmt.Fprintf(&b, "\tchain %s {\n", Chain)
	fmt.Fprintf(&b, "\t\ttype filter hook prerouting priority %d; policy accept;\n", Priority)
	fmt.Fprintf(&b, "\t\t%s\n", ruleText)
	b.WriteString("\t}\n}\n")
	return b.String()
}

// RemoveScript deletes the guard's table.
func RemoveScript() string {
	return fmt.Sprintf("delete table %s %s\n", Family, Table)
}

// State is what a read of the kernel found.
type State struct {
	// TablePresent: ip6 cfm_frag6_guard exists (it has a chain or a counter).
	TablePresent bool
	// ChainOK: the chain exists as a filter chain on prerouting at Priority.
	ChainOK bool
	// Rules is the number of rules in the chain; TaggedRules of them carry
	// RuleComment.
	Rules, TaggedRules int
	// CounterPresent: the named counter exists; Drops is its packet count.
	CounterPresent bool
	Drops          uint64
}

// Current reports whether the kernel holds exactly the guard Script installs.
func (s State) Current() bool {
	return s.ChainOK && s.Rules == 1 && s.TaggedRules == 1 && s.CounterPresent
}

// Ops is what Ensure and Remove need from the system: the live ones are
// LiveOps (netlink reads, `nft -f -` writes); tests pass fakes.
type Ops struct {
	// Read returns the guard's state. An error means "unknown", never
	// "absent".
	Read func(ctx context.Context) (State, error)
	// Run runs an nft script as one transaction.
	Run func(ctx context.Context, script string) error
}

// Action says what Ensure or Remove did.
type Action string

const (
	ActionNone      Action = "none"
	ActionInstalled Action = "installed" // there was no guard
	ActionReplaced  Action = "replaced"  // a guard that was not current
	ActionRemoved   Action = "removed"
)

// ErrUnread is returned (wrapped) when the state could not be read: the
// caller writes nothing.
var ErrUnread = errors.New("frag6guard: state unread")

// Ensure installs or repairs the guard. A current guard is left as it is
// (its counter keeps counting); an unreadable state changes nothing.
func Ensure(ctx context.Context, ops Ops) (Action, State, error) {
	st, err := ops.Read(ctx)
	if err != nil {
		return ActionNone, st, fmt.Errorf("%w: %v", ErrUnread, err)
	}
	act, err := Apply(ctx, ops, st)
	return act, st, err
}

// Apply installs or replaces the guard unless st (a state just read) shows it
// current.
func Apply(ctx context.Context, ops Ops, st State) (Action, error) {
	if st.Current() {
		return ActionNone, nil
	}
	act := ActionInstalled
	if st.TablePresent {
		act = ActionReplaced
	}
	if err := ops.Run(ctx, Script()); err != nil {
		return ActionNone, fmt.Errorf("frag6guard: install: %w", err)
	}
	return act, nil
}

// Remove deletes the guard when the state shows it. An unreadable state
// changes nothing.
func Remove(ctx context.Context, ops Ops) (Action, error) {
	st, err := ops.Read(ctx)
	if err != nil {
		return ActionNone, fmt.Errorf("%w: %v", ErrUnread, err)
	}
	if !st.TablePresent {
		return ActionNone, nil
	}
	if err := ops.Run(ctx, RemoveScript()); err != nil {
		return ActionNone, fmt.Errorf("frag6guard: remove: %w", err)
	}
	return ActionRemoved, nil
}

// ruleComment returns the comment in a rule's userdata: libnftnl's TLVs
// (1-byte type, 1-byte length, value), type 0 = NFTNL_UDATA_RULE_COMMENT,
// NUL-terminated. A malformed or absent one yields "".
func ruleComment(ud []byte) string {
	for len(ud) >= 2 {
		typ, n := ud[0], int(ud[1])
		if len(ud) < 2+n {
			return ""
		}
		if typ == 0 {
			return strings.TrimRight(string(ud[2:2+n]), "\x00")
		}
		ud = ud[2+n:]
	}
	return ""
}
