package nftlib

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"cfm/internal/firewall"
)

// TestMain points the edge's self-IP file at a temp dir for the whole
// package: EnsureBase and the self-set sync rewrite it (writeSelfSets), and a
// test run as root would otherwise replace the live
// /var/lib/cfm/lua/cfm_self_ips.lua, the list the edge's self-origin bypass
// trusts, with test data.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cfm-nftlib-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "nftlib TestMain:", err)
		os.Exit(1)
	}
	firewall.SelfIPsLuaPath = filepath.Join(dir, "lua", "cfm_self_ips.lua")
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}
