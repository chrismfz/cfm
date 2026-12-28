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
		if got := run(append([]string{"tables"}, args...), deps{out: &out, errOut: &errOut, tables: func() tablesState { return tablesState{dropState: dropState{engine: engineYes}} }}); got != rc || !strings.Contains(out.String()+errOut.String(), want) {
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
	try(2, "status, find with", "find")
	try(2, "status, find with", "status", "x")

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

// `on` writes the drop-in, tests and reloads; it is refused where cfm-edge
// cannot, does not run or has no file, and put back when the config leaves it out.
func TestTablesOnOff(t *testing.T) {
	f := &wafFake{engine: true, active: "active", reloadOK: true}
	dir := setupWaf(t, f)
	oDrop, oPath, oRun := tablesDropIn, tablesPath, bodyRun
	t.Cleanup(func() { tablesDropIn, tablesPath = oDrop, oPath })
	tablesDropIn, tablesPath = filepath.Join(dir, "cfm-tables.conf"), filepath.Join(dir, "t.bin")
	conf := "# configuration file " + tablesDropIn + ":\n"
	bodyRun = func(name string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "-T" {
			f.calls = append(f.calls, "cfm-edge -T")
			return []byte(conf), nil
		}
		return oRun(name, args...)
	}
	var out, errOut bytes.Buffer
	d := deps{out: &out, errOut: &errOut, tables: readTablesState}
	try := func(rc int, want string, args ...string) {
		t.Helper()
		out.Reset()
		errOut.Reset()
		if got := run(append([]string{"tables"}, args...), d); got != rc || !strings.Contains(out.String()+errOut.String(), want) {
			t.Errorf("%q: rc %d, out %q, err %q", args, got, out.String(), errOut.String())
		}
	}
	there := func() bool { _, err := os.Stat(tablesDropIn); return err == nil }

	try(1, "upgrade cfm-edge first", "on")
	for _, p := range []string{bodyEdgeBin, filepath.Join(edgeProcRoot, "4242", "exe")} {
		b, _ := os.ReadFile(p)
		if err := os.WriteFile(p, append(b, " "+tablesSymbol...), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	try(1, "there is no file to read", "on")
	b, _ := (&edgetables.Tables{Seq: 1, Written: time.Now().Unix()}).Encode()
	if err := os.WriteFile(tablesPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	try(0, "Edge reads it: no (cfm edge tables on)", "status")
	f.active = "inactive"
	try(1, "is not running", "on")
	f.active = "active"
	conf = "# configuration file /etc/cfm-edge/nginx.conf:\n"
	try(1, "does not include", "on")
	if there() {
		t.Error("left there after a refusal")
	}
	conf = "# configuration file " + tablesDropIn + ":\n"
	f.calls = nil
	try(0, "Edge reads it: yes, shadow", "on")
	got, _ := os.ReadFile(tablesDropIn)
	if !strings.Contains(string(got), "\ncfm_tables "+tablesPath+";\n") {
		t.Errorf("the drop-in:\n%s", got)
	}
	if c := strings.Join(f.calls, "|"); !strings.Contains(c, "cfm-edge -T") || !strings.Contains(c, "systemctl reload cfm-edge.service") {
		t.Errorf("calls %s", c)
	}
	try(0, "Edge reads it: yes, shadow", "status")
	try(0, "its answers DECIDE", "native", "on")
	if got, _ = os.ReadFile(tablesDropIn); !strings.HasSuffix(string(got), "\ncfm_tables "+tablesPath+";\nmap 1 $cfm_tables_native { default on; }\n") {
		t.Errorf("native on:\n%s", got)
	}
	try(0, "its answers DECIDE", "status")
	try(2, "status, find with", "native", "maybe")
	if err := os.WriteFile(tablesPath, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	try(1, "there is no file to read", "native", "on")
	try(0, "Edge reads it: yes, shadow", "native", "off") // a step back, with a bad file
	if err := os.WriteFile(tablesPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, _ = os.ReadFile(tablesDropIn); strings.Contains(string(got), "cfm_tables_native") {
		t.Errorf("native off:\n%s", got)
	}
	try(0, "Edge reads it: no", "off")
	try(0, "not at all", "native", "off")
	if there() {
		t.Error("off left it")
	}
	try(0, "already off", "off")
}
