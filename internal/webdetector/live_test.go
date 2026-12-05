package webdetector

import (
	"strings"
	"testing"
)

// sigLetters is a fixed-slot presence cell: f/c/d/s when active, '·' otherwise,
// so the SIG column scans vertically (each signal keeps its column position).
func TestSigLetters(t *testing.T) {
	cases := []struct {
		facet, cost, dc, shadow int
		anomaly                 bool
		want                    string
	}{
		{0, 0, 0, 0, false, "·····"},
		{5, 0, 0, 0, false, "f····"},
		{0, 12, 0, 0, false, "·c···"},
		{0, 0, 90, 0, false, "··d··"},
		{0, 0, 0, 3, false, "···s·"},
		{0, 0, 0, 0, true, "····a"},
		{5, 12, 90, 3, true, "fcdsa"},
		{5, 0, 90, 0, false, "f·d··"},
	}
	for _, tc := range cases {
		if got := sigLetters(tc.facet, tc.cost, tc.dc, tc.shadow, tc.anomaly); got != tc.want {
			t.Errorf("sigLetters(%d,%d,%d,%d)=%q, want %q", tc.facet, tc.cost, tc.dc, tc.shadow, got, tc.want)
		}
	}
}

// sigTokens are the bottom-panel REASONS tokens, in a stable order, only for
// active signals, with the % suffix on the ratio signals.
func TestSigTokens(t *testing.T) {
	if got := sigTokens(0, 0, 0, 0, false, nil); len(got) != 0 {
		t.Fatalf("no signals should yield no tokens, got %v", got)
	}
	got := strings.Join(sigTokens(805, 40, 90, 2, true, []string{"oneshot", "cc_spread"}), ",")
	want := "anomaly=oneshot+cc_spread,farm,facet=805,cost=40%,dc=90%,shadow=2"
	if got != want {
		t.Fatalf("sigTokens = %q, want %q", got, want)
	}
	// Only the active ones appear, order preserved.
	// A bots-only crowd is no token.
	if got := sigTokens(0, 0, 0, 0, false, []string{"bots"}); len(got) != 0 {
		t.Fatalf("bots-only tokens: %v", got)
	}
	got2 := strings.Join(sigTokens(0, 0, 90, 0, false, nil), ",")
	if got2 != "dc=90%" {
		t.Fatalf("single-signal tokens = %q, want %q", got2, "dc=90%")
	}
}
