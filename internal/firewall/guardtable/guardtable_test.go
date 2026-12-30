package guardtable

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// tg is the guard these tests run: the Manager and Ensure must not depend on
// which one it is.
var tg = &Guard{
	Tag: "testguard", Key: "TEST_GUARD",
	Family: "ip6", Table: "cfm_test_guard", Chain: "c", Counter: "test_drop",
	Hook: "prerouting", Priority: -450,
	Match: "ip6 nexthdr 60", RuleComment: "cfm-test-guard v1",
	Installed: "installed text", Removed: "removed text", Dropped: "test packet(s)",
}

type fakeKernel struct {
	st      State
	readErr error
	runErr  error
	runs    []string
	// broken: a write "succeeds" but the kernel then reads as this state.
	broken *State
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
			case tg.Script():
				f.st = current()
				if f.broken != nil {
					f.st = *f.broken
				}
			case tg.RemoveScript():
				f.st = State{}
			}
			return nil
		},
	}
}

func current() State {
	return State{TablePresent: true, ChainOK: true, Rules: 1, TaggedRules: 1, CounterPresent: true}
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
			act, _, err := tg.Ensure(context.Background(), k.ops())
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
	if act, err := tg.Remove(context.Background(), k.ops()); err != nil || act != ActionRemoved {
		t.Fatalf("present: act=%s err=%v", act, err)
	}
	if act, err := tg.Remove(context.Background(), k.ops()); err != nil || act != ActionNone || len(k.runs) != 1 {
		t.Fatalf("absent: act=%s err=%v runs=%d", act, err, len(k.runs))
	}
	k = &fakeKernel{readErr: errors.New("x")}
	if _, err := tg.Remove(context.Background(), k.ops()); !errors.Is(err, ErrUnread) || len(k.runs) != 0 {
		t.Fatalf("unread: err=%v runs=%d", err, len(k.runs))
	}
}

func TestManager_NothingBeforeTheConfigIsRead(t *testing.T) {
	k := &fakeKernel{st: current()}
	m := tg.NewManager(k.ops(), func(string, ...any) {})
	m.Check(context.Background())
	if len(k.runs) != 0 {
		t.Fatalf("wrote %d scripts before SetEnabled", len(k.runs))
	}
}

func TestManager_OnOffAndDropLog(t *testing.T) {
	k := &fakeKernel{}
	var logs []string
	m := tg.NewManager(k.ops(), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	ctx := context.Background()

	m.SetEnabled(true)
	m.Check(ctx)
	if len(k.runs) != 1 || k.runs[0] != tg.Script() {
		t.Fatalf("on: runs=%q", k.runs)
	}
	m.Check(ctx) // current: no write
	if len(k.runs) != 1 {
		t.Fatalf("a current guard was rewritten: runs=%d", len(k.runs))
	}
	k.st.Drops = 3
	logs = nil
	m.Check(ctx)
	if len(logs) != 1 || !strings.Contains(logs[0], "[testguard] dropped 3 test packet(s)") {
		t.Fatalf("drop log: %q", logs)
	}
	logs = nil
	m.Check(ctx) // no new drops: no line
	if len(logs) != 0 {
		t.Fatalf("logged with no new drops: %q", logs)
	}

	m.SetEnabled(false)
	m.Check(ctx)
	if k.runs[len(k.runs)-1] != tg.RemoveScript() || k.st.TablePresent {
		t.Fatalf("off: runs=%q st=%+v", k.runs, k.st)
	}
}

func TestRuleComment(t *testing.T) {
	ud := append([]byte{0, byte(len(tg.RuleComment) + 1)}, append([]byte(tg.RuleComment), 0)...)
	if got := ruleComment(ud); got != tg.RuleComment {
		t.Fatalf("got %q", got)
	}
	// Another TLV first, then the comment.
	ud2 := append([]byte{7, 2, 1, 2}, ud...)
	if got := ruleComment(ud2); got != tg.RuleComment {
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
	m := tg.NewManager(k.ops(), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	ctx := context.Background()
	m.SetEnabled(true)

	m.Check(ctx)
	if len(k.runs) != 1 || k.runs[0] != tg.Script() {
		t.Fatalf("unconfirmed + unread: runs=%q, want one blind install", k.runs)
	}
	m.Check(ctx)
	if len(k.runs) != 1 {
		t.Fatalf("confirmed + unread: wrote again (runs=%d)", len(k.runs))
	}

	// A failed blind install is logged once per hour, not every minute.
	k2 := &fakeKernel{readErr: errors.New("x"), runErr: errors.New("nft: syntax error")}
	logs = nil
	m2 := tg.NewManager(k2.ops(), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	m2.SetEnabled(true)
	for i := 0; i < 5; i++ {
		m2.Check(ctx)
	}
	if len(logs) != 1 {
		t.Fatalf("a repeated failure logged %d times, want 1: %q", len(logs), logs)
	}
}

// A kernel that never reads as current right after a write must not get the
// table deleted and re-added every minute: one write, then "stuck" until the
// state changes, with one log line (repeated hourly at most).
func TestManager_NoReplaceLoop(t *testing.T) {
	broken := State{TablePresent: true, Rules: 1, TaggedRules: 1, CounterPresent: true} // chain never reads ok
	k := &fakeKernel{broken: &broken}
	var logs []string
	m := tg.NewManager(k.ops(), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	ctx := context.Background()
	m.SetEnabled(true)
	for i := 0; i < 10; i++ {
		m.Check(ctx)
	}
	if len(k.runs) != 1 {
		t.Fatalf("rewrote %d times, want 1", len(k.runs))
	}
	if got := m.Snapshot().State; got != "stuck" {
		t.Fatalf("snapshot state %q, want stuck", got)
	}
	stuckLines := 0
	for _, l := range logs {
		if strings.Contains(l, "not rewriting") {
			stuckLines++
		}
	}
	if stuckLines != 1 {
		t.Fatalf("stuck logged %d times, want 1: %q", stuckLines, logs)
	}
	// The state changes (someone deleted the table): writing resumes.
	k.broken = nil
	k.st = State{}
	m.Check(ctx)
	if len(k.runs) != 2 || m.Snapshot().State != "current" {
		t.Fatalf("after the state changed: runs=%d snap=%+v", len(k.runs), m.Snapshot())
	}
}

// No config load at all (a cfm.conf that never parses): nothing during
// ConfigWait, then the default (on), logged once.
func TestManager_DefaultOnWithoutConfig(t *testing.T) {
	k := &fakeKernel{}
	var logs []string
	m := tg.NewManager(k.ops(), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	now := time.Unix(1_000_000, 0)
	m.now = func() time.Time { return now }
	ctx := context.Background()
	m.Check(ctx)
	now = now.Add(ConfigWait - time.Second)
	m.Check(ctx)
	if len(k.runs) != 0 {
		t.Fatalf("wrote before ConfigWait: %d", len(k.runs))
	}
	now = now.Add(2 * time.Second)
	m.Check(ctx)
	m.Check(ctx)
	if len(k.runs) != 1 || k.runs[0] != tg.Script() {
		t.Fatalf("after ConfigWait: runs=%q", k.runs)
	}
	defaults := 0
	for _, l := range logs {
		if strings.Contains(l, "default (on)") {
			defaults++
		}
	}
	if defaults != 1 {
		t.Fatalf("default logged %d times: %q", defaults, logs)
	}
	if w := m.Snapshot().Wanted; !strings.Contains(w, "default") {
		t.Fatalf("snapshot wanted %q", w)
	}
	// A config that arrives later wins, including off.
	m.SetEnabled(false)
	m.Check(ctx)
	if k.st.TablePresent || m.Snapshot().Wanted != "off" {
		t.Fatalf("config off after default: st=%+v snap=%+v", k.st, m.Snapshot())
	}
}

// The log callback runs after the Manager's lock is released: a slow log
// write must not block SetEnabled (the config-apply path).
func TestManager_LogsOutsideTheLock(t *testing.T) {
	k := &fakeKernel{}
	var m *Manager
	m = tg.NewManager(k.ops(), func(string, ...any) {
		done := make(chan struct{})
		go func() { m.SetEnabled(true); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("SetEnabled blocked while a log line was written")
		}
	})
	m.SetEnabled(true)
	m.Check(context.Background()) // installs and logs
}

// Two guards on one node: a log line, a script and a removal always name the
// guard they are about.
func TestScript_IsOneReplacingTransaction(t *testing.T) {
	want := "add table ip6 cfm_test_guard\ndelete table ip6 cfm_test_guard\n" +
		"table ip6 cfm_test_guard {\n\tcounter test_drop {\n\t}\n\tchain c {\n" +
		"\t\ttype filter hook prerouting priority -450; policy accept;\n" +
		"\t\tip6 nexthdr 60 counter name \"test_drop\" drop comment \"cfm-test-guard v1\"\n\t}\n}\n"
	if got := tg.Script(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := tg.RemoveScript(); got != "delete table ip6 cfm_test_guard\n" {
		t.Fatalf("remove: %q", got)
	}
}

func TestManager_LogsNameTheGuard(t *testing.T) {
	var logs []string
	k := &fakeKernel{}
	m := tg.NewManager(k.ops(), func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) })
	for _, on := range []bool{true, false} {
		m.SetEnabled(on)
		m.Check(context.Background())
	}
	want := []string{
		"[testguard] installed ip6 cfm_test_guard (prerouting priority -450): installed text",
		"[testguard] removed ip6 cfm_test_guard (TEST_GUARD=0): removed text",
	}
	if fmt.Sprint(logs) != fmt.Sprint(want) {
		t.Fatalf("got %q\nwant %q", logs, want)
	}
}
