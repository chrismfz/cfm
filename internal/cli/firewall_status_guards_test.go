package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cfm/internal/firewall/frag6guard"
	"cfm/internal/firewall/guardtable"
	"cfm/internal/firewall/icmperrguard"
)

func TestCollectGuard(t *testing.T) {
	cur := guardtable.State{TablePresent: true, ChainOK: true, Rules: 1, TaggedRules: 1, CounterPresent: true}
	old := guardReadState
	t.Cleanup(func() { guardReadState = old })
	cases := []struct {
		name               string
		st                 guardtable.State
		err                error
		wantOn, fromConfig bool
		wantState, wanted  string
		warn               string // substring of the one warning, "" = none
	}{
		{"current", cur, nil, true, true, "current", "on", ""},
		{"absent while on", guardtable.State{}, nil, true, true, "absent", "on", "missing although FRAG6_GUARD is on"},
		{"absent, no config = default on", guardtable.State{}, nil, true, false, "absent", "on (default)", "missing"},
		{"not current", guardtable.State{TablePresent: true, ChainOK: true, CounterPresent: true}, nil, true, true, "not_current", "on", "not the current guard"},
		{"off and absent", guardtable.State{}, nil, false, true, "absent", "off", ""},
		{"off but present", cur, nil, false, true, "current", "off", "still present although FRAG6_GUARD = 0"},
		{"unread", guardtable.State{}, errors.New("netlink: EPERM"), true, true, "unread", "on", "state unread"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			guardReadState = func(context.Context, *guardtable.Guard) (guardtable.State, error) { return tc.st, tc.err }
			g, fs := collectGuard(frag6guard.Guard, tc.wantOn, tc.fromConfig)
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
	guardReadState = func(context.Context, *guardtable.Guard) (guardtable.State, error) {
		s := cur
		s.Drops = 4
		return s, nil
	}
	if _, fs := collectGuard(frag6guard.Guard, true, true); len(fs) != 1 || fs[0].Level != "info" || !strings.Contains(fs[0].Message, "dropped 4") {
		t.Fatalf("drops: %+v", fs)
	}
}

// Each guard is read as itself and reported under its own key.
func TestCollectFirewallStatusReportsTheGuards(t *testing.T) {
	old := guardReadState
	t.Cleanup(func() { guardReadState = old })
	guardReadState = func(_ context.Context, g *guardtable.Guard) (guardtable.State, error) {
		if g == icmperrguard.Guard {
			return guardtable.State{}, nil
		}
		return guardtable.State{TablePresent: true, ChainOK: true, Rules: 1, TaggedRules: 1, CounterPresent: true}, nil
	}
	r := collectFirewallStatus(mockEngineDiag{mockDiagBE{dnat: true, sets: map[string][]string{}}}, "", "nft", "default", false)
	if r.Frag6Guard == nil || r.Frag6Guard.State != "current" || r.Frag6Guard.Wanted != "on (default)" {
		t.Fatalf("frag6_guard: %+v", r.Frag6Guard)
	}
	if r.ICMPErrGuard == nil || r.ICMPErrGuard.State != "absent" || r.ICMPErrGuard.Wanted != "on (default)" {
		t.Fatalf("icmp_err_guard: %+v", r.ICMPErrGuard)
	}
	warned := false
	for _, f := range r.Findings {
		warned = warned || f.Level == "warn" && strings.Contains(f.Message, "cfm_icmp_err_guard missing although ICMP_ERR_GUARD is on")
	}
	if !warned {
		t.Fatalf("no warning for the absent guard: %+v", r.Findings)
	}
	j := MarshalFirewallReport(r)
	if !strings.Contains(j, `"frag6_guard"`) || !strings.Contains(j, `"icmp_err_guard"`) {
		t.Fatalf("JSON lacks a guard: %s", j)
	}
}
