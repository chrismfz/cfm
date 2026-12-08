package nft

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"cfm/internal/firewall"
)

// TestMain points the self-IPs Lua snapshot at a temp dir for the whole
// package: EnsureBase rewrites it (refreshSelfSets), so a test driving
// EnsureBase through a fake runner replaced the live
// /var/lib/cfm/lua/cfm_self_ips.lua — the list the edge's local-origin bypass
// trusts — with test data.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cfm-nft-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "nft TestMain:", err)
		os.Exit(1)
	}
	firewall.SelfIPsLuaPath = filepath.Join(dir, "lua", "cfm_self_ips.lua")
	// Off by default, so a unit test that reaches a block batch without the
	// fake-nft helper (which turns it off itself, integration run or not) never
	// reads the host's own block sets. The live tests keep it, against the
	// netns they run in.
	if os.Getenv("CFM_NFT_INTEGRATION") != "1" {
		hostProbe = nil
		clientNetProbe = nil
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
