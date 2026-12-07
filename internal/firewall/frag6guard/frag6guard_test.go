package frag6guard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type fakeKernel struct {
	st      State
	readErr error
	runErr  error
	runs    []string
}

func (f *fakeKernel) ops() Ops {
	return Ops{
		Read: func(context.Context) (State, error) { return f.st, f.readErr },
		Run: func(_ context.Context, s string) error {
			f.runs = append(f.runs, s)
			if f.runErr != nil {
				return f.runErr
			}
			switch s {
			case Script():
				f.st = current()
			case RemoveScript():
				f.st = State{}
			}
			return nil
		},
	}
}

func current() State {
	return State{TablePresent: true, ChainOK: true, Rules: 1, TaggedRules: 1, CounterPresent: true}
}

func TestScript_IsOneReplacingTransactionBeforeDefrag(t *testing.T) {
	s := Script()
	for _, want := range []string{
		"add table inet cfm_frag6_guard\ndelete table inet cfm_frag6_guard\ntable inet cfm_frag6_guard {",
		"counter frag6_drop {",
		"type filter hook prerouting priority -450; policy accept;",
		`ip6 nexthdr { 0, 43, 51, 60 } exthdr frag exists counter name "frag6_drop" drop comment "cfm-frag6-guard v1"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	// Before nf_defrag_ipv6 (NF_IP6_PRI_CONNTRACK_DEFRAG = -400), or the
	// chain sees the reassembled packet and the guard is useless.
	if Priority >= -400 {
		t.Fatalf("Priority %d does not run before the IPv6 defrag hook (-400)", Priority)
	}
	if strings.Contains(s, "inet cfm ") || strings.Contains(s, "table inet cfm {") {
		t.Fatalf("the guard must never touch inet cfm:\n%s", s)
	}
}

func TestEnsure(t *testing.T) {
	cases := []struct {
		name     string
		st       State
		readErr  error
		wantAct  Action
		wantRuns int
		wantErr  error
	}{
		{"absent installs", State{}, nil, ActionInstalled, 1, nil},
		{"current is left alone", current(), nil, ActionNone, 0, nil},
		{"old version is replaced", State{TablePresent: true, ChainOK: true, Rules: 1, CounterPresent: true}, nil, ActionReplaced, 1, nil},
		{"wrong priority is replaced", State{TablePresent: true, Rules: 1, TaggedRules: 1, CounterPresent: true}, nil, ActionReplaced, 1, nil},
		{"flushed chain is replaced", State{TablePresent: true, ChainOK: true, CounterPresent: true}, nil, ActionReplaced, 1, nil},
		{"duplicate rule is replaced", State{TablePresent: true, ChainOK: true, Rules: 2, TaggedRules: 2, CounterPresent: true}, nil, ActionReplaced, 1, nil},
		{"unread writes nothing", State{}, errors.New("netlink: busy"), ActionNone, 0, ErrUnread},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := &fakeKernel{st: tc.st, readErr: tc.readErr}
			act, _, err := Ensure(context.Background(), k.ops())
			if act != tc.wantAct || len(k.runs) != tc.wantRuns {
				t.Fatalf("act=%s runs=%d, want %s %d", act, len(k.runs), tc.wantAct, tc.wantRuns)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err=%v, want %v", err, tc.wantErr)
			}
			if tc.wantErr == nil && err != nil {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestRemove(t *testing.T) {
	k := &fakeKernel{st: current()}
	if act, err := Remove(context.Background(), k.ops()); err != nil || act != ActionRemoved {
		t.Fatalf("present: act=%s err=%v", act, err)
	}
	if act, err := Remove(context.Background(), k.ops()); err != nil || act != ActionNone || len(k.runs) != 1 {
		t.Fatalf("absent: act=%s err=%v runs=%d", act, err, len(k.runs))
	}
	k = &fakeKernel{readErr: errors.New("x")}
	if _, err := Remove(context.Background(), k.ops()); !errors.Is(err, ErrUnread) || len(k.runs) != 0 {
		t.Fatalf("unread: err=%v runs=%d", err, len(k.runs))
	}
}

func TestManager_NothingBeforeTheConfigIsRead(t *testing.T) {
	k := &fakeKernel{st: current()}
	m := NewManager(k.ops(), func(string, ...any) {})
	m.Check(context.Background())
	if len(k.runs) != 0 {
		t.Fatalf("wrote %d scripts before SetEnabled", len(k.runs))
	}
}

func TestManager_OnOffAndDropLog(t *testing.T) {
	k := &fakeKernel{}
	var logs []string
	m := NewManager(k.ops(), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	ctx := context.Background()

	m.SetEnabled(true)
	m.Check(ctx)
	if len(k.runs) != 1 || k.runs[0] != Script() {
		t.Fatalf("on: runs=%q", k.runs)
	}
	m.Check(ctx) // current: no write
	if len(k.runs) != 1 {
		t.Fatalf("a current guard was rewritten: runs=%d", len(k.runs))
	}
	k.st.Drops = 3
	logs = nil
	m.Check(ctx)
	if len(logs) != 1 || !strings.Contains(logs[0], "dropped 3 IPv6 fragment(s)") {
		t.Fatalf("drop log: %q", logs)
	}
	logs = nil
	m.Check(ctx) // no new drops: no line
	if len(logs) != 0 {
		t.Fatalf("logged with no new drops: %q", logs)
	}

	m.SetEnabled(false)
	m.Check(ctx)
	if k.runs[len(k.runs)-1] != RemoveScript() || k.st.TablePresent {
		t.Fatalf("off: runs=%q st=%+v", k.runs, k.st)
	}
}

func TestRuleComment(t *testing.T) {
	ud := append([]byte{0, byte(len(RuleComment) + 1)}, append([]byte(RuleComment), 0)...)
	if got := ruleComment(ud); got != RuleComment {
		t.Fatalf("got %q", got)
	}
	// Another TLV first, then the comment.
	ud2 := append([]byte{7, 2, 1, 2}, ud...)
	if got := ruleComment(ud2); got != RuleComment {
		t.Fatalf("after another TLV: got %q", got)
	}
	if got := ruleComment([]byte{0, 50, 'x'}); got != "" {
		t.Fatalf("truncated: got %q", got)
	}
}

// An unreadable state must not leave a node unprotected: until this process
// has seen the guard current, it installs it blind (the script only replaces
// the guard's own table). Once confirmed, an unread state writes nothing.
func TestManager_UnreadInstallsUntilConfirmed(t *testing.T) {
	k := &fakeKernel{readErr: errors.New("netlink: permission denied")}
	var logs []string
	m := NewManager(k.ops(), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	ctx := context.Background()
	m.SetEnabled(true)

	m.Check(ctx)
	if len(k.runs) != 1 || k.runs[0] != Script() {
		t.Fatalf("unconfirmed + unread: runs=%q, want one blind install", k.runs)
	}
	m.Check(ctx)
	if len(k.runs) != 1 {
		t.Fatalf("confirmed + unread: wrote again (runs=%d)", len(k.runs))
	}

	// A failed blind install is logged once per hour, not every minute.
	k2 := &fakeKernel{readErr: errors.New("x"), runErr: errors.New("nft: syntax error")}
	logs = nil
	m2 := NewManager(k2.ops(), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	m2.SetEnabled(true)
	for i := 0; i < 5; i++ {
		m2.Check(ctx)
	}
	if len(logs) != 1 {
		t.Fatalf("a repeated failure logged %d times, want 1: %q", len(logs), logs)
	}
}
