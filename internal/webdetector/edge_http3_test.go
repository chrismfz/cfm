package webdetector

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var updateEdgeHTTP3 = flag.Bool("update-edge-http3", false, "write scripts/tests/fixtures/edge_http3.{policy,asks} anew")

// The list as cfm-edge reads it: its modules/cfm_cache/tests has the two files too, and answers each question the same.
func TestEdgeHTTP3Fixture(t *testing.T) {
	s := newHTTP3OverrideStore("")
	for _, h := range []string{"shop.gr", "WWW.Shop.gr.", "*.cdn.example.com", "xn--shop-9ta.gr", "a-b.example", "*.gr.example", "10.0.0.1:443"} {
		if !s.Add(h, nil) {
			t.Fatalf("%q was not taken", h)
		}
	}
	for _, h := range []string{"", ".", "*", "*.*.gr", "a.*.gr", "?.gr", "[a].gr", "a*.gr", "https://a.gr", "a.gr/x", "φ.gr", "a b.gr", "a.gr:https", ":443", "[::1]", "::1"} {
		if s.Add(h, nil) {
			t.Errorf("%q was taken", h)
		}
	}
	policy := edgePolicyEncode(edgeHTTP3Magic, 7, 1_700_000_000, edgeHTTP3Rows(s.Hosts()))
	var asks strings.Builder
	for _, h := range []string{"shop.gr", "Shop.GR", "www.shop.gr", "shop.gr.", "a.shop.gr", "myshop.gr", "shop.gr.evil.com", "cdn.example.com", "x.cdn.example.com", "x.y.cdn.example.com",
		"xcdn.example.com", "x.cdn.example.com.evil.com", "xn--shop-9ta.gr", "a-b.example", "ab.example", "gr.example", "shop.gr.example", "10.0.0.1", "10.0.0.10", "example", "localhost"} {
		fmt.Fprintf(&asks, "%t %s\n", s.IsEnabled(h), h)
	}
	for name, want := range map[string]string{"edge_http3.policy": string(policy), "edge_http3.asks": asks.String()} {
		path := filepath.Join("..", "..", "scripts", "tests", "fixtures", name)
		if *updateEdgeHTTP3 {
			if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("%s is not what the daemon says (%v): -update-edge-http3 writes it; cfm-edge has the same file", name, err)
		}
	}
}

func TestEdgeHTTP3RowsAreLinesOfTheirOwn(t *testing.T) {
	got := string(edgeHTTP3Rows([]string{"a.gr", "b.gr\nh c.gr", "", "d e.gr", "φ.gr", "z.gr"}))
	if got != "h a.gr\nh z.gr\nend 2\n" {
		t.Errorf("rows: %q", got)
	}
	many := make([]string, edgeHTTP3Max+5)
	for i := range many {
		many[i] = fmt.Sprintf("s%d.gr", i)
	}
	if got := string(edgeHTTP3Rows(many)); !strings.HasSuffix(got, fmt.Sprintf("\nend %d\n", edgeHTTP3Max)) || len(got) > 1<<20 {
		t.Errorf("%d bytes, end %q", len(got), got[len(got)-12:])
	}
}

// The file follows the store: a change is in it, none does not write it again, and one that is gone comes back.
func TestEdgeHTTP3FileFollowsTheStore(t *testing.T) {
	dir := t.TempDir()
	old := edgeHTTP3Spare
	edgeHTTP3, edgeHTTP3Spare = edgePolicyState{}, filepath.Join(dir, "spare")
	t.Cleanup(func() { edgeHTTP3, edgeHTTP3Spare = edgePolicyState{}, old })
	path := filepath.Join(dir, edgeHTTP3File)
	s, now := newHTTP3OverrideStore(""), time.Unix(1_800_000_000, 0)
	write := func() (uint64, string) {
		t.Helper()
		now = now.Add(time.Second)
		if !edgeHTTP3.write(context.Background(), edgeHTTP3Kind(), path, now, func() []byte { return edgeHTTP3Rows(s.Hosts()) }) {
			t.Fatal("not written")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		seq, _, rows, err := edgePolicyDecode(edgeHTTP3Magic, b)
		if err != nil {
			t.Fatal(err)
		}
		return seq, string(rows)
	}
	expect := func(seq uint64, rows string) {
		t.Helper()
		if n, r := write(); n != seq || r != rows {
			t.Fatalf("got %d %q, want %d %q", n, r, seq, rows)
		}
	}
	expect(1, "end 0\n")
	s.Add("a.gr", nil)
	expect(2, "h a.gr\nend 1\n")
	was, _ := os.Stat(path)
	expect(2, "h a.gr\nend 1\n")
	if is, _ := os.Stat(path); !os.SameFile(was, is) {
		t.Error("written again without a change")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	expect(2, "h a.gr\nend 1\n")
	s.Remove("a.gr", nil)
	expect(3, "end 0\n")
}

// A store that cannot be read is not an empty one: the edge keeps what it has, and nothing is written over the file.
func TestEdgeHTTP3AStoreThatCannotBeRead(t *testing.T) {
	dir := t.TempDir()
	old := edgeHTTP3Spare
	edgeHTTP3, edgeHTTP3Spare = edgePolicyState{}, filepath.Join(dir, "spare")
	t.Cleanup(func() { edgeHTTP3, edgeHTTP3Spare = edgePolicyState{}, old; edgeHTTP3Trouble.Store(nil) })
	store, path := filepath.Join(dir, "store.json"), filepath.Join(dir, edgeHTTP3File)
	bridge := func() (*http3OverrideStore, *NginxBridge) {
		s := newHTTP3OverrideStore(store)
		return s, &NginxBridge{ListHTTP3Hosts: s.Hosts, HTTP3Known: s.Known}
	}
	now := time.Unix(1_800_000_000, 0)
	rows := func(b *NginxBridge) string {
		t.Helper()
		now = now.Add(time.Second)
		if !b.writeEdgeHTTP3(context.Background(), path, now) {
			t.Fatal("not written")
		}
		file, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _, rows, err := edgePolicyDecode(edgeHTTP3Magic, file)
		if err != nil {
			t.Fatal(err)
		}
		return string(rows)
	}
	s, b := bridge()
	if !s.Add("a.gr", nil) || rows(b) != "h a.gr\nend 1\n" || edgeHTTP3Trouble.Load() != nil {
		t.Fatal("the start is wrong")
	}
	good, err := os.ReadFile(store)
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []string{string(good[:len(good)/2]), "", "{}"} {
		if err := os.WriteFile(store, []byte(cut), 0o600); err != nil {
			t.Fatal(err)
		}
		s, b = bridge()
		if s.Known() == nil || rows(b) != "h a.gr\nend 1\n" || edgeHTTP3Trouble.Load() == nil {
			t.Errorf("%q was taken for a list", cut)
		}
		if s.Add("b.gr", nil) || s.Remove("a.gr", nil) {
			t.Errorf("%q: a change was taken", cut)
		}
		if is, _ := os.ReadFile(store); string(is) != cut {
			t.Errorf("%q was written over", cut)
		}
	}
	if err := os.Remove(store); err != nil {
		t.Fatal(err)
	}
	if s, b = bridge(); s.Known() != nil || rows(b) != "end 0\n" || edgeHTTP3Trouble.Load() != nil {
		t.Error("no file is no list, and that is known")
	}
}

// The bridge that serves writes the file by itself, under the name that the edge's config has.
func TestEdgeHTTP3TheBridgeWritesIt(t *testing.T) {
	old, state := edgeHTTP3Spare, defaultStateDir
	edgeHTTP3, defaultStateDir = edgePolicyState{}, t.TempDir()
	edgeHTTP3Spare = filepath.Join(defaultStateDir, "spare")
	wanted := edgeTablesWanted
	edgeTablesWanted = func() bool { return true }
	b := &NginxBridge{ListHTTP3Hosts: func() []string { return []string{"a.gr"} }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); b.runEdgeHTTP3(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		edgeHTTP3, edgeHTTP3Spare, defaultStateDir, edgeTablesWanted = edgePolicyState{}, old, state, wanted
	})
	for range 60 {
		if f, err := EdgeHTTP3Policy(); err == nil && f.Seq == 1 && f.Written > 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("no file")
}

func TestEdgeHTTP3Config(t *testing.T) {
	b, err := os.ReadFile("../../configs/cfm-edge.conf")
	if err != nil {
		t.Fatal(err)
	}
	name := regexp.QuoteMeta(edgeHTTP3File)
	for _, line := range []string{`    cfm_http3 /var/lib/cfm/` + name + ` spare=/run/cfm/` + name + ` max=1m;`, `        cfm_alt_svc on;`} {
		if n := len(regexp.MustCompile(`(?m)^`+line+`$`).FindAll(b, -1)); n != 1 {
			t.Errorf("%d lines %q", n, line)
		}
	}
	src, err := os.ReadFile("nginx_bridge.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "\n\tfiles.Go(func() { b.runEdgeHTTP3(ctx) })\n") {
		t.Error("the bridge does not start it")
	}
}
