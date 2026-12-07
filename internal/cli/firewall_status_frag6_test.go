package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cfm/internal/firewall/frag6guard"
)

func TestCollectFrag6Guard(t *testing.T) {
	cur := frag6guard.State{TablePresent: true, ChainOK: true, Rules: 1, TaggedRules: 1, CounterPresent: true}
	old := frag6ReadState
	t.Cleanup(func() { frag6ReadState = old })
	cases := []struct {
		name               string
		st                 frag6guard.State
		err                error
		wantOn, fromConfig bool
		wantState, wanted  string
		warn               string // substring of the one warning, "" = none
	}{
		{"current", cur, nil, true, true, "current", "on", ""},
		{"absent while on", frag6guard.State{}, nil, true, true, "absent", "on", "missing although FRAG6_GUARD is on"},
		{"absent, no config = default on", frag6guard.State{}, nil, true, false, "absent", "on (default)", "missing"},
		{"not current", frag6guard.State{TablePresent: true, ChainOK: true, CounterPresent: true}, nil, true, true, "not_current", "on", "not the current guard"},
		{"off and absent", frag6guard.State{}, nil, false, true, "absent", "off", ""},
		{"off but present", cur, nil, false, true, "current", "off", "still present although FRAG6_GUARD = 0"},
		{"unread", frag6guard.State{}, errors.New("netlink: EPERM"), true, true, "unread", "on", "state unread"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frag6ReadState = func(context.Context) (frag6guard.State, error) { return tc.st, tc.err }
			g, fs := collectFrag6Guard(tc.wantOn, tc.fromConfig)
			if g.State != tc.wantState || g.Wanted != tc.wanted {
				t.Fatalf("got %+v", g)
			}
			var warns []string
			for _, f := range fs {
				if f.Level == "fail" {
					t.Fatalf("the guard must never fail the report: %+v", f)
				}
				if f.Level == "warn" {
					warns = append(warns, f.Message)
				}
			}
			if tc.warn == "" && len(warns) != 0 || tc.warn != "" && (len(warns) != 1 || !strings.Contains(warns[0], tc.warn)) {
				t.Fatalf("warnings %q, want %q", warns, tc.warn)
			}
		})
	}
	frag6ReadState = func(context.Context) (frag6guard.State, error) { s := cur; s.Drops = 4; return s, nil }
	if _, fs := collectFrag6Guard(true, true); len(fs) != 1 || fs[0].Level != "info" || !strings.Contains(fs[0].Message, "dropped 4") {
		t.Fatalf("drops: %+v", fs)
	}
}

func TestCollectFirewallStatusReportsFrag6Guard(t *testing.T) {
	r := collectFirewallStatus(mockEngineDiag{mockDiagBE{dnat: true, sets: map[string][]string{}}}, "", "nft", "default", false)
	if r.Frag6Guard == nil || r.Frag6Guard.State != "current" || r.Frag6Guard.Wanted != "on (default)" {
		t.Fatalf("frag6_guard: %+v", r.Frag6Guard)
	}
	if !strings.Contains(MarshalFirewallReport(r), `"frag6_guard"`) {
		t.Fatalf("JSON lacks frag6_guard")
	}
}
