//go:build linux

package bantest

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"cfm/internal/config"
	"cfm/internal/firewall"
)

// RunSMTPBlockAndSelfSync drives an engine's SMTP_BLOCK and self-set sync
// against a live nft:
//   - SMTP_BLOCK = 1 installs the shared transaction (firewall.SMTPBlockScript):
//     the SMTP_ALLOWLOCAL self accepts, the uid/gid allows and a reject that
//     matches only the SMTP ports, never a bare drop (the nftlib engine's old
//     `add rule inet cfm smtpblock drop` cut every outgoing packet);
//   - redirect mode installs smtp_redir (its `@cfm:` set names never parsed)
//     and removes smtpblock in the same transaction;
//   - SMTP_BLOCK = 0 removes every chain, set and counter it owns (it used to
//     remove nothing), and a second run has nothing to do;
//   - an address that comes up after EnsureBase reaches self_v4 on the next
//     SyncSelfSets (the 2026-12-08 power cut: titan's own address stayed out
//     of self_v4 and its users' SMTP to the server itself was rejected).
//
// Gated like RunTTLBansSurviveRestart; it refuses to run outside an empty
// network namespace.
func RunSMTPBlockAndSelfSync(t *testing.T, newBackend func() firewall.Backend) {
	t.Helper()
	if os.Getenv("CFM_NFT_INTEGRATION") != "1" {
		t.Skip("set CFM_NFT_INTEGRATION=1 (root + nft, isolated netns) to run")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("nft not installed")
	}
	if out, err := exec.Command("nft", "list", "tables").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Fatalf("refusing to run: this namespace already has tables (not an isolated netns?):\n%s", out)
	}
	t.Cleanup(func() { _ = exec.Command("nft", "delete", "table", "inet", "cfm").Run() })
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Skipf("ip link set lo up: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "addr", "del", "192.0.2.20/32", "dev", "lo").Run() })

	nft := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("nft", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("nft %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	chains := func() string { return nft("list", "chains", "inet") }
	sets := func() map[string]bool {
		return firewall.SetNamesInTable(nft("-t", "list", "sets", "inet"), "inet", "cfm")
	}

	be := newBackend()
	if err := be.EnsureBase(); err != nil {
		t.Fatalf("EnsureBase: %v", err)
	}

	// The self-set sync: an address added after EnsureBase.
	syncer, ok := be.(firewall.SelfSetSyncer)
	if !ok {
		t.Fatalf("%T does not implement firewall.SelfSetSyncer", be)
	}
	if wrote, _, err := syncer.SyncSelfSets(); err != nil || wrote {
		t.Errorf("SyncSelfSets right after EnsureBase: wrote=%v err=%v; want nothing to do", wrote, err)
	}
	if out, err := exec.Command("ip", "addr", "add", "192.0.2.20/32", "dev", "lo").CombinedOutput(); err != nil {
		t.Fatalf("ip addr add: %v %s", err, out)
	}
	if wrote, local, err := syncer.SyncSelfSets(); err != nil || !wrote {
		t.Fatalf("SyncSelfSets after a new address wrote nothing (local=%v err=%v)", local, err)
	}
	if v4 := nft("list", "set", "inet", "cfm", "self_v4"); !strings.Contains(v4, "192.0.2.20") {
		t.Fatalf("self_v4 after the sync lacks the new address:\n%s", v4)
	}
	// The edge's copy follows on both engines (nftlib never wrote it before
	// 2026-12). The engine's TestMain points SelfIPsLuaPath at a temp dir.
	if lua, err := os.ReadFile(firewall.SelfIPsLuaPath); err != nil || !strings.Contains(string(lua), `["192.0.2.20"] = true`) {
		t.Fatalf("%s after the sync lacks the new address (err=%v):\n%s", firewall.SelfIPsLuaPath, err, lua)
	}
	if wrote, _, _ := syncer.SyncSelfSets(); wrote {
		t.Error("a second SyncSelfSets with no change wrote again")
	}

	cfg := &config.SMTPBlockConfig{
		Enabled: true, Ports: []uint16{25, 465, 587}, AllowLocal: true,
		AllowUIDs: []uint32{1001, 47}, AllowGIDs: []uint32{12},
		LogEnabled: true, LogLimit: "5/second", LogBurst: 20, LogNFLOG: 32,
	}
	if err := be.ApplySMTPBlock(cfg); err != nil {
		t.Fatalf("ApplySMTPBlock(on): %v", err)
	}
	// Twice: the second run rebuilds the same chain from a flush.
	if err := be.ApplySMTPBlock(cfg); err != nil {
		t.Fatalf("ApplySMTPBlock(on, again): %v", err)
	}
	rules := nft("list", "chain", "inet", "cfm", firewall.SMTPBlockChain)
	for _, want := range []string{
		"type filter hook output priority", // nft prints -100 as dstnat
		"ip daddr @self_v4 tcp dport @smtp_ports accept",
		"meta skuid @smtp_allow_uids tcp dport @smtp_ports accept",
		"reject with tcp reset",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("smtpblock chain lacks %q:\n%s", want, rules)
		}
	}
	for _, ln := range strings.Split(rules, "\n") {
		if strings.TrimSpace(ln) == "drop" {
			t.Errorf("smtpblock chain holds a bare drop (every outgoing packet):\n%s", rules)
		}
	}
	if n := strings.Count(rules, "reject with tcp reset"); n != 1 {
		t.Errorf("smtpblock chain holds %d rejects after two applies, want 1:\n%s", n, rules)
	}

	// Redirect mode replaces the block chain.
	red := *cfg
	red.Redirect, red.RedirectPort = true, 2525
	if err := be.ApplySMTPBlock(&red); err != nil {
		t.Fatalf("ApplySMTPBlock(redirect): %v", err)
	}
	if c := chains(); !strings.Contains(c, "chain "+firewall.SMTPRedirectChain) || strings.Contains(c, "chain "+firewall.SMTPBlockChain+" ") {
		t.Errorf("after redirect mode: want smtp_redir only:\n%s", c)
	}
	if r := nft("list", "chain", "inet", "cfm", firewall.SMTPRedirectChain); !strings.Contains(r, "redirect to :2525") {
		t.Errorf("smtp_redir lacks the redirect:\n%s", r)
	}

	// Off removes everything it owns.
	off := &config.SMTPBlockConfig{}
	if err := be.ApplySMTPBlock(off); err != nil {
		t.Fatalf("ApplySMTPBlock(off): %v", err)
	}
	c := chains()
	if strings.Contains(c, "chain "+firewall.SMTPRedirectChain) || strings.Contains(c, "chain "+firewall.SMTPBlockChain+" ") {
		t.Errorf("chains left after SMTP_BLOCK = 0:\n%s", c)
	}
	s := sets()
	for _, n := range []string{"smtp_ports", "smtp_allow_uids", "smtp_allow_gids"} {
		if s[n] {
			t.Errorf("set %s left after SMTP_BLOCK = 0", n)
		}
	}
	if !s["self_v4"] {
		t.Errorf("SMTP_BLOCK = 0 removed self_v4 (not its own)")
	}
	cs, err := firewall.CFMCounterNames()
	if err != nil {
		t.Fatalf("counters: %v", err)
	}
	for _, n := range []string{"smtpblock_hits", "smtpblock_denied"} {
		if cs[n] {
			t.Errorf("counter %s left after SMTP_BLOCK = 0", n)
		}
	}
	if err := be.ApplySMTPBlock(off); err != nil {
		t.Fatalf("ApplySMTPBlock(off, nothing left): %v", err)
	}
}
