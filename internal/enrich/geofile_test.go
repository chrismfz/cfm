package enrich

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cfm/internal/enrich/mmdbtest"
)

// A tree in which both children of every node are the next one reads as 2^32
// networks from a file of a few hundred bytes.
func TestRangesOfATreeThatGrows(t *testing.T) {
	x := mmdbtest.Tree{Type: "GeoLite2-ASN", RecordSize: 24, V4Only: true,
		Nets: []mmdbtest.Net{{CIDR: "0.0.0.0/32", Record: mmdbtest.ASNRecord(1, "x")}}}
	b := x.Bytes()
	for i := range 32 {
		n := byte(i + 1) // the last one is the node count: no record
		copy(b[6*i:], []byte{0, 0, n, 0, 0, n})
	}
	p := filepath.Join(t.TempDir(), "x.mmdb")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := OpenGeoFile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if _, err := g.Ranges(func(net.IP) (uint32, error) { return 0, nil }); err == nil || !strings.Contains(err.Error(), "does not end") {
		t.Errorf("err = %v", err)
	}
}

func TestFindGeoFile(t *testing.T) {
	bad, good, none := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, ASNFileName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(good, ASNFileName)
	x := mmdbtest.Tree{Type: "GeoLite2-ASN", RecordSize: 24}
	if err := os.WriteFile(want, x.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := FindGeoFile([]string{none, good, bad}, ASNFileName); p != want || err != nil {
		t.Errorf("%q %v", p, err)
	}
	// not the next directory's: it may be far older
	if p, err := FindGeoFile([]string{none, bad, good}, ASNFileName); p != "" || err == nil {
		t.Errorf("behind a file that does not open: %q %v", p, err)
	}
	if p, err := FindGeoFile([]string{none}, ASNFileName); p != "" || err != nil {
		t.Errorf("no file: %q %v", p, err)
	}
}

func TestRangesOfATreeLongerThanTheFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.mmdb")
	x := mmdbtest.Tree{Type: "GeoLite2-ASN", RecordSize: 24}
	if err := os.WriteFile(p, x.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := OpenGeoFile(p)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	for _, n := range []uint{1 << 20, 1 << 63} { // the second overflows a product
		g.r.Metadata.NodeCount = n
		if _, err := g.Ranges(func(net.IP) (uint32, error) { return 0, nil }); err == nil {
			t.Errorf("%d nodes: no error", n)
		}
	}
}
