// Package guardtable keeps one small nftables table in place next to CFM's
// own `inet cfm`: a kernel-bug mitigation that is one base chain, one drop
// rule and one named counter (frag6guard, icmperrguard).
//
// A guard has its own table, so nothing that rebuilds or empties inet cfm
// (EnsureBase, `cfm reset`, `cfm disable`) touches it, and it is the same nft
// text for both firewall engines. The daemon installs it at start, re-checks
// it every minute over netlink (never the nft CLI's list commands, which load
// every set element on EL8's nft 1.0.4), repairs it when it is missing or not
// the current version, and removes it when its cfm.conf key says 0. A failed
// read is never taken for an absent table; the one write without a read is
// the daemon's first install (Manager.Check).
package guardtable

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Guard describes one guard: what it installs and how its log lines name it.
type Guard struct {
	// Tag prefixes the log lines and errors ("frag6guard"); Key is the
	// cfm.conf switch ("FRAG6_GUARD").
	Tag, Key string

	// Family is the table's nftables family: "ip" or "ip6". Never "inet":
	// a guard registers its hook for the one protocol it is about.
	Family string
	// Table, Chain and Counter name its table, its one base chain (a filter
	// chain on Hook, "prerouting" or "input", at Priority) and the named
	// counter Match's drops are counted in.
	Table, Chain, Counter string
	Hook                  string
	Priority              int
	// Match is the rule's match; the counter, the drop and the comment are
	// added to it. RuleComment carries the guard's version: a rule without it
	// (an older guard after an upgrade) is replaced.
	Match, RuleComment string

	// Installed says what holds once the guard is in, Removed what holds once
	// it is gone, Dropped what it drops ("IPv6 fragment(s) behind extension
	// headers"): the tails of the log lines.
	Installed, Removed, Dropped string
}

// Rule is the guard's drop rule.
func (g *Guard) Rule() string {
	return fmt.Sprintf("%s counter name %q drop comment %q", g.Match, g.Counter, g.RuleComment)
}

// Script is the whole guard as ONE nft transaction that replaces any old copy
// of the table: the add-then-delete prologue makes the delete safe on a node
// that has no table yet, and either the new guard is in place or nothing
// changed.
func (g *Guard) Script() string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table %s %s\n", g.Family, g.Table)
	fmt.Fprintf(&b, "delete table %s %s\n", g.Family, g.Table)
	fmt.Fprintf(&b, "table %s %s {\n", g.Family, g.Table)
	fmt.Fprintf(&b, "\tcounter %s {\n\t}\n", g.Counter)
	fmt.Fprintf(&b, "\tchain %s {\n", g.Chain)
	fmt.Fprintf(&b, "\t\ttype filter hook %s priority %d; policy accept;\n", g.Hook, g.Priority)
	fmt.Fprintf(&b, "\t\t%s\n", g.Rule())
	b.WriteString("\t}\n}\n")
	return b.String()
}

// RemoveScript deletes the guard's table.
func (g *Guard) RemoveScript() string {
	return fmt.Sprintf("delete table %s %s\n", g.Family, g.Table)
}

// State is what a read of the kernel found.
type State struct {
	// TablePresent: the guard's table exists (it has a chain or a counter).
	TablePresent bool
	// ChainOK: the chain exists as a filter chain on the guard's hook at its
	// priority.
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
// Guard.LiveOps (netlink reads, `nft -f -` writes); tests pass fakes.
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
var ErrUnread = errors.New("state unread")

// Ensure installs or repairs the guard. A current guard is left as it is
// (its counter keeps counting); an unreadable state changes nothing.
func (g *Guard) Ensure(ctx context.Context, ops Ops) (Action, State, error) {
	st, err := ops.Read(ctx)
	if err != nil {
		return ActionNone, st, fmt.Errorf("%s: %w: %v", g.Tag, ErrUnread, err)
	}
	act, err := g.Apply(ctx, ops, st)
	return act, st, err
}

// Apply installs or replaces the guard unless st (a state just read) shows it
// current.
func (g *Guard) Apply(ctx context.Context, ops Ops, st State) (Action, error) {
	if st.Current() {
		return ActionNone, nil
	}
	act := ActionInstalled
	if st.TablePresent {
		act = ActionReplaced
	}
	if err := ops.Run(ctx, g.Script()); err != nil {
		return ActionNone, fmt.Errorf("%s: install: %w", g.Tag, err)
	}
	return act, nil
}

// Remove deletes the guard when the state shows it. An unreadable state
// changes nothing.
func (g *Guard) Remove(ctx context.Context, ops Ops) (Action, error) {
	st, err := ops.Read(ctx)
	if err != nil {
		return ActionNone, fmt.Errorf("%s: %w: %v", g.Tag, ErrUnread, err)
	}
	if !st.TablePresent {
		return ActionNone, nil
	}
	if err := ops.Run(ctx, g.RemoveScript()); err != nil {
		return ActionNone, fmt.Errorf("%s: remove: %w", g.Tag, err)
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
