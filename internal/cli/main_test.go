package cli

import (
	"context"
	"os"
	"testing"

	"cfm/internal/firewall/guardtable"
)

// TestMain keeps `cfm firewall status` from reading the test host's own
// ruleset: the kernel-bug guards read as current unless a test says otherwise.
func TestMain(m *testing.M) {
	guardReadState = func(context.Context, *guardtable.Guard) (guardtable.State, error) {
		return guardtable.State{TablePresent: true, ChainOK: true, Rules: 1, TaggedRules: 1, CounterPresent: true}, nil
	}
	os.Exit(m.Run())
}
