package webdetector

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var updateEdgeHTTP3 = flag.Bool("update-edge-http3", false, "write scripts/tests/fixtures/edge_http3.{policy,asks} anew")

// The list as cfm-edge reads it: its modules/cfm_cache/tests has the two files too, and answers each question the same.
func TestEdgeHTTP3Fixture(t *testing.T) {
	s := newHTTP3OverrideStore("")
	for _, h := range []string{"shop.gr", "WWW.Shop.gr.", "*.cdn.example.com", "xn--shop-9ta.gr", "a-b.example", "*.gr.example", "10.0.0.1"} {
		if !s.Add(h, nil) {
			t.Fatalf("%q was not taken", h)
		}
	}
	for _, h := range []string{"", ".", "*", "*.*.gr", "a.*.gr", "?.gr", "[a].gr", "a*.gr"} {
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
