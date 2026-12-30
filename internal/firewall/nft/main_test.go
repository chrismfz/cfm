package nft

import (
	"os"
	"testing"
)

// TestMain turns the reads of the host's own sets off.
func TestMain(m *testing.M) {
	// Off by default, so a unit test that reaches a block batch without the
	// fake-nft helper (which turns it off itself, integration run or not) never
	// reads the host's own block sets. The live tests keep it, against the
	// netns they run in.
	if os.Getenv("CFM_NFT_INTEGRATION") != "1" {
		hostProbe = nil
		clientNetProbe = nil
	}
	os.Exit(m.Run())
}
