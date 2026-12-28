package edgecli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/edgetables"
)

func TestTables(t *testing.T) {
	old := tablesPath
	t.Cleanup(func() { tablesPath = old })
	tablesPath = filepath.Join(t.TempDir(), "t.bin")
	var out, errOut bytes.Buffer
	try := func(rc int, want string, args ...string) {
		t.Helper()
		out.Reset()
		errOut.Reset()
		if got := run(append([]string{"tables"}, args...), deps{out: &out, errOut: &errOut}); got != rc || !strings.Contains(out.String()+errOut.String(), want) {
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
	try(2, "status, or find", "find")
	try(2, "status, or find", "status", "x")

	now := time.Now().Unix()
	head := edgetables.Head{Mode: edgetables.Enforce, Confirmed: now}
	tb := edgetables.Tables{Seq: 3, Written: now, Bans: &edgetables.Addrs{Head: head, Until: map[string]int64{"192.0.2.1": 0, "2001:db8:0:1::/64": now + 60, "192.0.2.9": now - 1}}}
	write(tb)
	try(0, "Edge bans:             enforce, 3\n")
	try(0, "Client denies:         not reported")
	if strings.Contains(out.String(), "192.0.2.") {
		t.Error("status names an address")
	}
	try(0, "Edge ban: yes, 192.0.2.1, until it is lifted\nClearance taken back: not reported", "find", "192.0.2.1")
	try(0, "Edge ban: yes, 2001:db8:0:1::/64, until 2", "find", "2001:db8:0:1::5")
	try(0, "Edge ban: no", "find", "192.0.2.9") // expired

	tb.Written, tb.Bans.Confirmed = now-600, now-900
	write(tb)
	try(1, "OLD:", "status")
	try(1, "kept from", "status")
	if err := os.Truncate(tablesPath, 100); err != nil {
		t.Fatal(err)
	}
	try(1, "NOT USABLE", "find", "192.0.2.1")
}
