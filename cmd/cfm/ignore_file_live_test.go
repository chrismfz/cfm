//go:build linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"cfm/internal/firewall"
	"cfm/internal/firewall/nft"
	"cfm/internal/firewall/nftlib"
	"cfm/internal/proxyipfilter"
)

// cfm.ignore against the real sets, on both engines:
//
//	unshare -rn env CFM_NFT_INTEGRATION=1 go test ./cmd/cfm/ -run LiveNFTIgnoreFile -v
func TestLiveNFTIgnoreFile(t *testing.T) {
	if os.Getenv("CFM_NFT_INTEGRATION") != "1" || os.Geteuid() != 0 {
		t.Skip("set CFM_NFT_INTEGRATION=1 (root + nft, isolated netns) to run")
	}
	if rs, err := exec.Command("nft", "list", "ruleset").CombinedOutput(); err != nil || strings.TrimSpace(string(rs)) != "" {
		t.Fatalf("refusing to run: not an empty ruleset (%v): use an isolated netns (unshare -rn)", err)
	}
	old := firewall.SelfIPsLuaPath
	firewall.SelfIPsLuaPath = filepath.Join(t.TempDir(), "self.lua")
	t.Cleanup(func() { firewall.SelfIPsLuaPath = old })
	for _, engine := range []string{"nft", "nftlib"} {
		t.Run(engine, func(t *testing.T) {
			proxyipfilter.ResetForTest()
			t.Cleanup(func() {
				proxyipfilter.ResetForTest()
				_ = exec.Command("nft", "flush", "ruleset").Run() // our own netns
			})
			var be firewall.Backend = nft.New()
			if engine == "nftlib" {
				b, err := nftlib.New()
				if err != nil {
					t.Fatal(err)
				}
				be = b
			}
			if err := be.EnsureBase(); err != nil {
				t.Fatal(err)
			}
			held := func() string {
				t.Helper()
				var out []string
				for _, set := range []string{"ignore_v4", "ignore_v6", "ignore_v4_nets", "ignore_v6_nets"} {
					l, err := be.ListSetElementsRaw(set)
					if err != nil {
						t.Fatalf("%s: %v", set, err)
					}
					out = append(out, l...)
				}
				sort.Strings(out)
				return strings.Join(out, ",")
			}
			path := filepath.Join(t.TempDir(), "cfm.ignore")
			for _, step := range []struct{ body, want string }{
				{"192.0.2.10\n198.51.100.0/24\n198.51.101.0/24 ttl=1h\n203.0.113.4/32\n2001:db8:1::5\n2001:db8:2::/48\n",
					"192.0.2.10,198.51.100.0/24,198.51.101.0/24,2001:db8:1::5,2001:db8:2::/48,203.0.113.4"},
				{"198.51.101.0/24 ttl=1h\n2001:db8:2::/48\n", "198.51.101.0/24,2001:db8:2::/48"},
				{"198.51.0.0/16\n198.51.101.0/24 ttl=1h\n", "198.51.0.0/16"},    // widened, and a nested line
				{"198.51.101.0/24\n192.0.2.10\n", "192.0.2.10,198.51.101.0/24"}, // narrowed
				{"", ""},
			} {
				if err := os.WriteFile(path, []byte(step.body), 0o600); err != nil {
					t.Fatal(err)
				}
				// A new ignoreFile each time: a restarted daemon, which knows
				// only what the sets hold.
				newIgnoreFile(be, t.Logf).apply(path)
				if got := held(); got != step.want {
					t.Fatalf("file %q: the sets hold %s, want %s", step.body, got, step.want)
				}
			}
		})
	}
}
