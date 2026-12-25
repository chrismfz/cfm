package edgegeo

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"math/rand"
	"net"
	"os"
	"testing"

	"cfm/internal/enrich/mmdbtest"
)

var updateFixtures = flag.Bool("update-fixtures", false, "rewrite testdata (then copy it to cfm-edge's modules/cfm_geo/tests/fixtures)")

// The tables cfm-edge's reader is tested with (modules/cfm_geo/tests/fixtures
// there holds the same files), and what Lookup says of the addresses at every
// edge of theirs. If a change to the builder or the layout fails this, the
// edge's reader has to be looked at too. A line is the address in hex, the
// country and the ASN: "." is a field without a database, "--" and 0 one
// without a record.
func TestFixturesForTheEdge(t *testing.T) {
	c, a := cityTree(24), asnTree(24)
	odd := asnTree(24)
	odd.IPv4At = []string{"2003::/19", "3000::/61"}
	odd.Nets = append(odd.Nets, mmdbtest.Net{CIDR: "2a02:587:5:6::1/128", Record: as(7)}) // a divided /64
	for _, x := range []struct {
		name         string
		country, asn *mmdbtest.Tree
	}{{"both", &c, &a}, {"country", &c, nil}, {"asn", nil, &a}, {"odd", &c, &odd}} {
		s := open(t, x.country, x.asn)
		tb, err := Build(s)
		if err != nil {
			t.Fatal(err)
		}
		// a fixed build time: the bytes must not depend on the day
		if tb.Country.Kind != 0 {
			tb.Country.Build = 1766534400
		}
		if tb.ASN.Kind != 0 {
			tb.ASN.Build = 1766620800
		}
		b, err := tb.Encode()
		if err != nil {
			t.Fatal(err)
		}
		var answers bytes.Buffer
		w := bufio.NewWriter(&answers)
		put := func(ip net.IP) {
			g, ok := tb.Lookup(ip)
			if !ok {
				t.Fatal(ip)
			}
			cc, as := g.Country, fmt.Sprint(g.ASN)
			if cc == "" {
				cc = "--"
			}
			if tb.Country.Kind == 0 {
				cc = "."
			}
			if tb.ASN.Kind == 0 {
				as = "."
			}
			fmt.Fprintf(w, "%x %s %s\n", []byte(ip), cc, as)
		}
		around := func(ip net.IP) {
			put(ip)
			for _, by := range []int{-1, 1} {
				if q := step(ip, by); q != nil {
					put(q)
				}
			}
		}
		for _, v := range tb.start4 {
			ip := make(net.IP, 4)
			binary.BigEndian.PutUint32(ip, v)
			around(ip)
		}
		for _, v := range tb.start6 {
			ip := make(net.IP, 16)
			binary.BigEndian.PutUint64(ip, v)
			around(ip)
		}
		rg := rand.New(rand.NewSource(1))
		heads := [][]byte{{}, {0x20, 1, 0, 0}, {0x20, 2}, {0x20, 3}, {0x20, 3, 0x1f, 0xff}, {0x30, 0, 0, 0, 0, 0, 0}, {0x2a, 2, 5, 0x87}, make([]byte, 12), {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}}
		for i := range 400 {
			ip := make(net.IP, 16)
			rg.Read(ip)
			h := heads[i%len(heads)]
			copy(ip, h)
			if i%2 == 0 {
				copy(ip[min(len(h), 12):], []byte{94, byte(64 + rg.Intn(12)), 42})
			}
			put(ip)
		}
		w.Flush()
		for name, got := range map[string][]byte{x.name + ".bin": b, x.name + ".txt": answers.Bytes()} {
			name = "testdata/" + name
			if *updateFixtures {
				if err := os.WriteFile(name, got, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s: not what this code writes", name)
			}
		}
	}
}
