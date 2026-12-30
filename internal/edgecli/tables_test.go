package edgecli

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgetables"
)

func TestTables(t *testing.T) {
	old, oldSpare := tablesPath, tablesSpare
	t.Cleanup(func() { tablesPath, tablesSpare = old, oldSpare })
	tablesPath, tablesSpare = filepath.Join(t.TempDir(), "t.bin"), filepath.Join(t.TempDir(), "s.bin")
	edge := tablesState{engine: engineYes, runningEdge: runningEdge{active: true, masterPID: 1, masterEngine: engineYes}}
	var out, errOut bytes.Buffer
	try := func(rc int, want string, args ...string) {
		t.Helper()
		out.Reset()
		errOut.Reset()
		if got := run(append([]string{"tables"}, args...), deps{out: &out, errOut: &errOut, tables: func() tablesState { return edge }}); got != rc || !strings.Contains(out.String()+errOut.String(), want) {
			t.Errorf("%q: rc %d, out %q, err %q", args, got, out.String(), errOut.String())
		}
	}
	write := func(tb edgetables.Tables) {
		b, left := tb.Encode()
		if left != 0 || os.WriteFile(tablesPath, b, 0o600) != nil {
			t.Fatal("cannot write")
		}
	}
	try(1, "none (")
	try(2, "not an address", "find", "nope")
	try(2, "status, or find with", "find")
	try(2, "status, or find with", "status", "x")

	now := time.Now().Unix()
	head := edgetables.Head{Mode: edgetables.Enforce, Confirmed: now}
	tb := edgetables.Tables{Seq: 3, Written: now, Bans: &edgetables.Addrs{Head: head, Until: map[string]int64{"192.0.2.1": 0, "2001:db8:0:1::/64": now + 60, "192.0.2.9": now - 1}}}
	write(tb)
	try(0, "Edge bans:             enforce, 3\n")
	try(0, "Client denies:         not reported")
	try(0, "Edge reads it: it can;")
	edge.engine = engineNo
	try(1, "Edge reads it: NO: this cfm-edge cannot")
	edge.engine = engineYes
	edge.masterEngine = engineNo
	try(1, "Edge reads it: NOT NOW: ")
	edge.active = false
	try(0, "Edge reads it: the edge is not running")
	edge.active, edge.masterEngine = true, engineYes
	try(2, "status, or find with", "native", "on")
	try(0, "Edge bans:")
	if strings.Contains(out.String(), "192.0.2.") {
		t.Error("status names an address")
	}
	try(0, "Edge ban: yes, 192.0.2.1, until it is lifted\nClearance taken back: not reported", "find", "192.0.2.1")
	try(0, "Edge ban: yes, 2001:db8:0:1::/64, until 2", "find", "2001:db8:0:1::5")
	try(0, "Edge ban: no", "find", "192.0.2.9") // expired

	try(0, "Left alone: not reported\nTrusted proxy: not reported", "find", "192.0.2.9")
	tb.Alone = &edgetables.Nets{Head: head, Nets: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fe80::/10")}}
	tb.Proxies = &edgetables.Nets{Head: head, Nets: []netip.Prefix{netip.MustParsePrefix("173.245.48.0/20")}}
	write(tb)
	try(0, "Left alone:            enforce, 2 addresses or networks\n")
	try(0, "Left alone: yes, 10.0.0.0/8\nTrusted proxy: no", "find", "::ffff:10.1.2.3")
	try(0, "Left alone: no\nTrusted proxy: yes, 173.245.48.0/20", "find", "173.245.48.9")
	try(0, "Left alone: yes, always", "find", "127.0.0.1")
	try(0, "Left alone: no, an IPv6 link-local address never is", "find", "fe80::1")

	tb.Written, tb.Bans.Confirmed = now-600, now-900
	write(tb)
	try(1, "OLD:", "status")
	try(1, "kept from", "status")
	fresh := tb
	fresh.Written, fresh.Seq = now, 4
	b, _ := fresh.Encode()
	if err := os.WriteFile(tablesSpare, b, 0o600); err != nil {
		t.Fatal(err)
	}
	try(0, "in memory, which cfm-edge reads too\nEdge tables: content 4,")
	if err := os.Remove(tablesSpare); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(tablesPath, 100); err != nil {
		t.Fatal(err)
	}
	try(1, "NOT USABLE", "find", "192.0.2.1")
}
