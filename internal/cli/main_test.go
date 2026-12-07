package cli

import (
	"context"
	"os"
	"testing"

	"cfm/internal/firewall/frag6guard"
)

// TestMain keeps `cfm firewall status` from reading the test host's own
// ruleset: the frag6 guard reads as current unless a test says otherwise.
func TestMain(m *testing.M) {
	frag6ReadState = func(context.Context) (frag6guard.State, error) {
		return frag6guard.State{TablePresent: true, ChainOK: true, Rules: 1, TaggedRules: 1, CounterPresent: true}, nil
	}
	os.Exit(m.Run())
}
