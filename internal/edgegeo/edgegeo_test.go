package edgegeo

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"cfm/internal/enrich"
	"cfm/internal/enrich/mmdbtest"
)

const (
	cityDB = "GeoLite2-City"
	asnDB  = "GeoLite2-ASN"
)

func city(iso string) mmdbtest.Map  { return mmdbtest.CityRecord(iso, "x", "y") }
func as(n uint32) mmdbtest.Map      { return mmdbtest.ASNRecord(n, "x") }
func plain(iso string) mmdbtest.Map { return mmdbtest.IPLocateCountryRecord(iso, "x") }
func locAS(s string) mmdbtest.Map   { return mmdbtest.IPLocateASNRecord(s, "x", "x", "US") }

var maxmindAt = []string{"::ffff:0:0/96", "2001::/32", "2002::/16"}

func cityTree(size int) mmdbtest.Tree {
	return mmdbtest.Tree{Type: cityDB, RecordSize: size, IPv4At: maxmindAt, Nets: []mmdbtest.Net{
		{CIDR: "0.0.0.0/8", Record: city("AA")},
		{CIDR: "94.64.0.0/13", Record: city("GR")},
		{CIDR: "94.68.42.0/24", Record: city("CY")},
		{CIDR: "94.68.42.7/32", Record: city("MT")},
		{CIDR: "255.255.255.255/32", Record: city("ZZ")},
		{CIDR: "2a02:580::/29", Record: city("GR")},
		{CIDR: "2a02:587:1:2::/64", Record: city("IT")},
		{CIDR: "4000::/2", Record: city("US")},
		{CIDR: "ffff::/16", Record: city("FR")},
		{CIDR: "2003::/20", Record: mmdbtest.Map{{"city", mmdbtest.Map{{"names", mmdbtest.Map{{"en", "nowhere"}}}}}}}, // a city, no country
	}}
}

func asnTree(size int) mmdbtest.Tree {
	return mmdbtest.Tree{Type: asnDB, RecordSize: size, IPv4At: maxmindAt, Nets: []mmdbtest.Net{
		{CIDR: "94.68.0.0/16", Record: as(6799)},
		{CIDR: "94.72.0.0/16", Record: as(4294967295)},
		{CIDR: "2a02:587::/32", Record: as(6799)},
		{CIDR: "2a02:600::/23", Record: as(1)},
	}}
}

func open(t *testing.T, country, asn *mmdbtest.Tree) *Sources {
	t.Helper()
	dir := t.TempDir()
	var paths [2]string
	for i, x := range []*mmdbtest.Tree{country, asn} {
		if x == nil {
			continue
		}
		paths[i] = filepath.Join(dir, fmt.Sprint(i, ".mmdb"))
		if err := os.WriteFile(paths[i], x.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := OpenSources(paths[0], paths[1])
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// same builds, passes the bytes through the reader, and compares with the
// databases: every network's edges, and random addresses, many of them in the
// prefixes that stand for IPv4.
func same(t *testing.T, s *Sources) *Table {
	t.Helper()
	tb, size, err := InMemory(s)
	if err != nil {
		t.Fatal(err)
	}
	if size == 0 {
		t.Fatal("empty")
	}
	for _, r := range []func() (*CheckResult, error){
		func() (*CheckResult, error) { return Check(tb, s) },
		func() (*CheckResult, error) { return tb.sample(s, 1000), nil },
	} {
		c, err := r()
		if err != nil || c.Wrong != 0 || c.IPv4+c.IPv6 == 0 {
			t.Fatalf("%v, %+v", err, c)
		}
	}
	rg := rand.New(rand.NewSource(1))
	heads := [][]byte{{}, {0x20, 2}, {0x20, 1, 0, 0}, {0x20, 1}, {0x2a, 2, 5, 0x87}, make([]byte, 12), {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}, {0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0}}
	for i := range 40000 {
		ip := make(net.IP, 16)
		rg.Read(ip)
		h := heads[i%len(heads)]
		copy(ip, h)
		if i%3 == 0 { // near the IPv4 networks that are there
			copy(ip[min(len(h), 12):], []byte{94, 68, 42})
		}
		got, _ := tb.Lookup(ip)
		if want := s.answer(ip); got != want {
			t.Fatalf("%s: table %+v, databases %+v", ip, got, want)
		}
	}
	return tb
}

func TestTheTableAnswersAsTheDatabases(t *testing.T) {
	locCountry := mmdbtest.Tree{Type: "iplocate ip-to-country-20261224.mmdb", RecordSize: 24, Nets: []mmdbtest.Net{
		{CIDR: "94.64.0.0/13", Record: plain("gr")}, {CIDR: "2a02:580::/29", Record: plain("GR")}, {CIDR: "2002::/16", Record: plain("DE")},
	}}
	locASN := mmdbtest.Tree{Type: "iplocate ip-to-asn-20261224.mmdb", RecordSize: 28, Nets: []mmdbtest.Net{
		{CIDR: "94.68.0.0/16", Record: locAS("6799")}, {CIDR: "2a02:587::/32", Record: locAS("AS6799")}, {CIDR: "2001::/20", Record: locAS("64512")},
	}}
	v4only := asnTree(24)
	v4only.V4Only, v4only.IPv4At, v4only.Nets = true, nil, v4only.Nets[:2]
	no64 := cityTree(24)
	no64.IPv4At = append([]string{"64:ff9b::/96"}, maxmindAt...)
	odd := asnTree(24)
	odd.IPv4At = []string{"2003::/19", "3000::/61"}

	c24, c28, c32, a24, a28, a32 := cityTree(24), cityTree(28), cityTree(32), asnTree(24), asnTree(28), asnTree(32)
	for _, x := range []struct {
		name         string
		country, asn *mmdbtest.Tree
		prefixes     string
	}{
		{"MaxMind, 24", &c24, &a24, "::/96:3 2001::/32:3 2002::/16:3"},
		{"MaxMind, 28 and 32", &c28, &a32, "::/96:3 2001::/32:3 2002::/16:3"},
		{"MaxMind, 32 and 28", &c32, &a28, "::/96:3 2001::/32:3 2002::/16:3"},
		{"IPLocate", &locCountry, &locASN, "::/96:3"},
		// the updater can leave one of each
		{"MaxMind and IPLocate", &c24, &locASN, "::/96:3 2001::/32:1 2002::/16:1"},
		{"IPLocate and MaxMind", &locCountry, &a24, "::/96:3 2001::/32:2 2002::/16:2"},
		{"no ASN", &c24, nil, "::/96:1 2001::/32:1 2002::/16:1"},
		{"no country", nil, &a24, "::/96:2 2001::/32:2 2002::/16:2"},
		{"an IPv4 database", &c24, &v4only, "::/96:1 2001::/32:1 2002::/16:1"},
		{"64:ff9b::/96", &no64, &a24, "::/96:3 64:ff9b::/96:1 2001::/32:3 2002::/16:3"},
		{"prefixes not at a byte", &c24, &odd, "::/96:3 2001::/32:1 2002::/16:1 2003::/19:2 3000::/61:2"},
	} {
		t.Run(x.name, func(t *testing.T) {
			s := open(t, x.country, x.asn)
			tb := same(t, s)
			var got []string
			for _, p := range tb.Prefixes {
				got = append(got, fmt.Sprintf("%s:%d", p.P, p.Fields))
			}
			if g := strings.Join(got, " "); g != x.prefixes {
				t.Errorf("prefixes %s, want %s", g, x.prefixes)
			}
			if !tb.MadeFrom(s) {
				t.Error("a table does not know its own databases")
			}
		})
	}
}

// The comparison has to be able to fail: one wrong value anywhere is seen.
func TestCheckSeesAWrongAnswer(t *testing.T) {
	c, a := cityTree(24), asnTree(24)
	c.IPv4At = append([]string{"64:ff9b::/96"}, maxmindAt...)
	c.Nets = append(c.Nets, mmdbtest.Net{CIDR: "2003::/16", Record: city("SE")})
	s := open(t, &c, &a)
	for name, spoil := range map[string]func(*Table){
		"IPv4 value":   func(x *Table) { x.val4[2]++ },
		"IPv4 start":   func(x *Table) { x.start4[2]++ },
		"IPv6 value":   func(x *Table) { x.val6[len(x.val6)-2]++ },
		"IPv6 start":   func(x *Table) { x.start6[2]++ },
		"no ::/96":     func(x *Table) { x.Prefixes = x.Prefixes[1:] },
		"no 64:ff9b::": func(x *Table) { x.Prefixes = slices.Delete(x.Prefixes, 1, 2) },
		"no 2002::":    func(x *Table) { x.Prefixes = x.Prefixes[:3] },
		"past 2002::/16": func(x *Table) { // where the table's own prefix hides its start
			i, _ := slices.BinarySearch(x.start6, 0x2003<<48)
			x.start6 = slices.Insert(x.start6, i, 0x20028<<44)
			x.val6 = slices.Insert(x.val6, i, x.val4[0])
			x.start6, x.val6 = slices.Delete(x.start6, i+1, i+2), slices.Delete(x.val6, i+1, i+2)
		},
		"a field off": func(x *Table) { x.Prefixes[0].Fields = FieldASN },
	} {
		x, err := Build(s)
		if err != nil {
			t.Fatal(err)
		}
		spoil(x)
		if r, err := Check(x, s); err != nil || r.Wrong == 0 {
			t.Errorf("%s: not seen (%v)", name, err)
		}
		if r := x.sample(s, 1000); r.Wrong == 0 {
			t.Errorf("%s: not seen before a write", name)
		}
	}
}

// A /64 the database divides has one answer, its largest part's, and is
// counted; MaxMind's file of July 2018 had 551 such records.
func TestRecordsLongerThanA64(t *testing.T) {
	c := cityTree(24)
	c.Nets = append(c.Nets,
		mmdbtest.Net{CIDR: "2a02:587:5:6::1/128", Record: city("NO")},
		mmdbtest.Net{CIDR: "2a02:587:5:7::/65", Record: city("SE")},
		mmdbtest.Net{CIDR: "2a02:587:5:8::1/128", Record: city("GR")}, // as around it
		mmdbtest.Net{CIDR: "2a02:587:5:6::5/128", Record: city("NO")}, // the first /64 again
		mmdbtest.Net{CIDR: "2a02:587:5:6::9/128", Record: city("FI")},
		mmdbtest.Net{CIDR: "3fff:0:0:1::/65", Record: city("GR")}) // the other half has no record
	s := open(t, &c, nil)
	tb, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := tb.Lookup(net.ParseIP("2a02:587:5:6::1")); a.Country != "GR" {
		t.Errorf("the /64 of one /128 answers %q", a.Country)
	}
	r, err := Check(tb, s)
	if err != nil || r.Wrong != 0 || r.Below64 == 0 {
		t.Errorf("%v %+v", err, r)
	}
	if tb.Divided64 != 3 { // /64s, not records: 5:6 has three, 5:8 none that differs
		t.Errorf("Divided64 = %d", tb.Divided64)
	}
	if err := tb.refuse(nil, Limits{}); err == nil {
		t.Error("a database that divides a tenth of its /64s passed")
	}
}

func TestBuildRefusesWhatItCannotRead(t *testing.T) {
	// A tree whose node points at itself ends with an error.
	c := cityTree(24)
	b := c.Bytes()
	copy(b, []byte{0, 0, 0, 0, 0, 0})
	p := filepath.Join(t.TempDir(), "loop.mmdb")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := OpenSources(p, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := Build(s); err == nil {
		t.Error("a tree that does not end was built")
	}
}

// A record that is no country is not known for its own addresses, and keeps
// nothing else out; the comparison before a write reads it the same way.
func TestAnOddRecordIsNotKnown(t *testing.T) {
	for in, want := range map[string]string{"Greece": "", "A1": "", "-": "", "EUR": "", "gr": "GR"} {
		dir, put := setup(t)
		c, a := many(90)
		c.Nets = append(c.Nets, mmdbtest.Net{CIDR: "5.0.0.0/8", Record: city(in)})
		put(enrich.CountryFileName, c)
		put(enrich.ASNFileName, a)
		wrote, st, err := Update([]string{dir}, Limits{Countries: 10, ASNs: 10})
		if !wrote || err != nil || (st.Odd > 0) != (want == "") {
			t.Fatalf("%q: wrote=%v odd=%d err=%v", in, wrote, st.Odd, err)
		}
		tb, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := tb.Lookup(net.ParseIP("5.1.2.3")); got.Country != want {
			t.Errorf("%q: %+v, want %q", in, got, want)
		}
		src, err := OpenSources(st.Country, st.ASN)
		if err != nil {
			t.Fatal(err)
		}
		if r, err := Check(tb, src); err != nil || r.Wrong != 0 {
			t.Errorf("%q: the check: %+v %v", in, r, err)
		}
		src.Close()
	}
}

// The last good table is measured against also when it is damaged or gone, and
// a table the edge cannot open is written again.
func TestTheLastGoodTableIsRemembered(t *testing.T) {
	lim := Limits{Countries: 10, ASNs: 10}
	for name, harm := range map[string]func() error{
		"damaged": func() error { return os.Truncate(Path, 100) },
		"gone":    func() error { return os.Remove(Path) },
	} {
		dir, put := setup(t)
		c, a := many(90)
		small, _ := many(50)
		put(enrich.CountryFileName, c)
		put(enrich.ASNFileName, a)
		if wrote, _, err := Update([]string{dir}, lim); !wrote || err != nil {
			t.Fatal(wrote, err)
		}
		put(enrich.CountryFileName, small)
		if err := harm(); err != nil {
			t.Fatal(err)
		}
		for range 2 { // a refusal keeps the memory for the next try
			if wrote, _, err := Update([]string{dir}, lim); wrote || err == nil || !strings.Contains(err.Error(), "the last table had 90") || !strings.Contains(err.Error(), "no usable table") {
				t.Fatalf("%s: wrote=%v err=%v", name, wrote, err)
			}
		}
		put(enrich.CountryFileName, c)
		if wrote, _, err := Update([]string{dir}, lim); !wrote || err != nil {
			t.Fatalf("%s, the good database is back: wrote=%v err=%v", name, wrote, err)
		}
		// a status from before this was kept gets it from the table
		if err := os.Remove(StatusPath()); err != nil {
			t.Fatal(err)
		}
		if wrote, _, err := Update([]string{dir}, lim); wrote || err != nil {
			t.Fatal(wrote, err)
		}
		if st, err := LoadStatus(); err != nil || st.Kept == nil || st.Kept.Counts.Countries != 90 || st.Bytes == 0 {
			t.Errorf("%s: %+v %v", name, st, err)
		}
		if os.Geteuid() == 0 {
			was := stamp(Path)
			if err := os.Chown(Path, 65534, -1); err != nil {
				t.Fatal(err)
			}
			if stamp(Path) == was {
				t.Error("another owner is not seen")
			}
			if wrote, _, err := Update([]string{dir}, lim); !wrote || err != nil || !readable(Path) {
				t.Errorf("%s: another owner's table: wrote=%v err=%v", name, wrote, err)
			}
		}
		if err := os.Chmod(Path, 0o600); err != nil {
			t.Fatal(err)
		}
		if wrote, _, err := Update([]string{dir}, lim); !wrote || err != nil || !readable(Path) {
			t.Errorf("%s: an unreadable table: wrote=%v err=%v", name, wrote, err)
		}
	}
}

func TestBehind(t *testing.T) {
	dir, put := setup(t)
	c, a := many(90)
	put(enrich.CountryFileName, c)
	put(enrich.ASNFileName, a)
	if _, _, err := Update([]string{dir}, Limits{}); err != nil {
		t.Fatal(err)
	}
	tb, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	is := func(why string, at time.Time, want string) {
		t.Helper()
		if got := Behind(tb, []string{dir}, at); (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, want %q", why, got, want)
		}
	}
	is("current", now.Add(time.Hour), "")
	small, _ := many(50)
	put(enrich.CountryFileName, small)
	// a copy that keeps its old time
	if err := os.Chtimes(filepath.Join(dir, enrich.CountryFileName), now.Add(-48*time.Hour), now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	is("a new one, just now", now, "")
	is("a new one, an hour ago", now.Add(time.Hour), "not made from")
	for _, f := range []string{enrich.CountryFileName, enrich.ASNFileName} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	is("none", now, "no geo database")
}

func TestDecodeRefusesADamagedFile(t *testing.T) {
	c, a := cityTree(24), asnTree(24)
	s := open(t, &c, &a)
	tb, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	good, err := tb.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := tb.Encode(); !bytes.Equal(good, again) {
		t.Error("the same table gives other bytes")
	}
	for i := range good {
		b := bytes.Clone(good)
		b[i] ^= 1
		if _, err := Decode(b); err == nil {
			t.Fatalf("a flipped bit in byte %d was not seen", i)
		}
	}
	for n := range good {
		if _, err := Decode(good[:n]); err == nil {
			t.Fatalf("cut at %d: not seen", n)
		}
	}
	// Well summed, but wrong: the rules of the layout, one by one.
	le := binary.LittleEndian
	n6, n4 := len(tb.start6), len(tb.start4)
	at4 := headerLen + 8*n6
	val6 := at4 + 4*n4
	pairs := val6 + 4*n6 + 4*n4
	for name, edit := range map[string]func([]byte){
		"magic":           func(b []byte) { b[7] = '2' },
		"header length":   func(b []byte) { le.PutUint32(b[8:], 256) },
		"kind":            func(b []byte) { b[offDB] = 3 },
		"absent, used":    func(b []byte) { clear(b[offDB+dbLen:][:dbLen]) },
		"absent, dated":   func(b []byte) { b[offDB+dbLen] = KindAbsent },
		"database pad":    func(b []byte) { b[offDB+1] = 1 },
		"no database":     func(b []byte) { clear(b[offDB:][:2*dbLen]) },
		"no prefix len":   func(b []byte) { b[offPrefix+16] = 0 },
		"prefix pad":      func(b []byte) { b[offPrefix+18] = 1 },
		"prefix twice":    func(b []byte) { copy(b[offPrefix+prefixLen:][:prefixLen], b[offPrefix:]) },
		"unused prefix":   func(b []byte) { b[offPrefix+7*prefixLen] = 1 },
		"header's end":    func(b []byte) { b[headerLen-1] = 1 },
		"after the count": func(b []byte) { b[offDiv+4] = 1 },
		"prefix length":   func(b []byte) { b[offPrefix+16] = 97 },
		"prefix bits":     func(b []byte) { b[offPrefix+15] = 1 },
		"prefix fields":   func(b []byte) { b[offPrefix+17] = 0 },
		"first IPv6":      func(b []byte) { b[headerLen] = 1 },
		"IPv6 order":      func(b []byte) { copy(b[headerLen+16:headerLen+24], b[headerLen+8:]) },
		"first IPv4":      func(b []byte) { b[at4] = 1 },
		"IPv4 order":      func(b []byte) { copy(b[at4+8:at4+12], b[at4+4:]) },
		"IPv6 pair index": func(b []byte) { le.PutUint32(b[val6:], uint32(len(tb.pairs))) },
		"IPv4 pair index": func(b []byte) { le.PutUint32(b[val6+4*n6:], uint32(len(tb.pairs))) },
		"country letters": func(b []byte) { copy(b[pairs:], "g1") },
		"pair flags":      func(b []byte) { b[pairs+2] = 1 },
	} {
		b := bytes.Clone(good)
		edit(b)
		sum := fileSum(b)
		copy(b[offSum:], sum[:])
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(Magic))
	c, a := cityTree(24), asnTree(24)
	good, _ := fuzzSeed(f, &c, &a)
	f.Add(good)
	f.Fuzz(func(t *testing.T, in []byte) {
		b := bytes.Clone(in)
		if len(b) >= headerLen { // past the checksum, where the rules are
			sum := fileSum(b)
			copy(b[offSum:], sum[:])
		}
		if x, err := Decode(b); err == nil {
			x.Lookup(net.ParseIP("1.2.3.4"))
			x.Lookup(net.ParseIP("2002:102:304::1"))
		}
	})
}

func fuzzSeed(f *testing.F, country, asn *mmdbtest.Tree) ([]byte, error) {
	dir := f.TempDir()
	c, a := filepath.Join(dir, "c.mmdb"), filepath.Join(dir, "a.mmdb")
	if err := errors.Join(os.WriteFile(c, country.Bytes(), 0o600), os.WriteFile(a, asn.Bytes(), 0o600)); err != nil {
		f.Fatal(err)
	}
	s, err := OpenSources(c, a)
	if err != nil {
		f.Fatal(err)
	}
	defer s.Close()
	t, err := Build(s)
	if err != nil {
		f.Fatal(err)
	}
	return t.Encode()
}

// many is a database with n countries and ASNs, for the limits.
func many(n int) (mmdbtest.Tree, mmdbtest.Tree) {
	c := mmdbtest.Tree{Type: cityDB, RecordSize: 24, IPv4At: maxmindAt}
	a := mmdbtest.Tree{Type: asnDB, RecordSize: 24, IPv4At: maxmindAt}
	for i := range n {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16).String()
		c.Nets = append(c.Nets, mmdbtest.Net{CIDR: p, Record: city(string([]byte{'A' + byte(i/26), 'A' + byte(i%26)}))})
		a.Nets = append(a.Nets, mmdbtest.Net{CIDR: p, Record: as(uint32(i + 1))})
	}
	return c, a
}

func setup(t *testing.T) (dir string, put func(name string, x mmdbtest.Tree)) {
	t.Helper()
	dir = t.TempDir()
	was, bin := Path, EdgeBin
	Path, EdgeBin = filepath.Join(t.TempDir(), "edge-geo.bin"), os.Args[0]
	t.Cleanup(func() { Path, EdgeBin = was, bin })
	at := time.Now().Add(-time.Hour)
	return dir, func(name string, x mmdbtest.Tree) {
		at = at.Add(time.Minute)
		mmdbtest.Write(t, dir, name, x.Bytes(), at)
	}
}

func TestUpdate(t *testing.T) {
	dir, put := setup(t)
	lim := Limits{Countries: 10, ASNs: 10}
	update := func(lim Limits) (bool, Status, error) { return Update([]string{dir}, lim) }

	if wrote, _, err := update(lim); wrote || err == nil {
		t.Fatalf("no database: wrote=%v err=%v", wrote, err)
	}
	c, a := many(90)
	put(enrich.CountryFileName, c)
	put(enrich.ASNFileName, a)
	wrote, st, err := update(lim)
	if !wrote || err != nil || st.Counts.Countries != 90 || st.Counts.ASNs != 90 {
		t.Fatalf("wrote=%v err=%v %+v", wrote, err, st)
	}
	if fi, err := os.Stat(Path); err != nil || fi.Mode().Perm() != 0o644 || fi.Size() != int64(st.Bytes) {
		t.Fatalf("%v %v", fi, err)
	}
	if wrote, _, err := update(lim); wrote || err != nil {
		t.Fatalf("the same databases: wrote=%v err=%v", wrote, err)
	}
	good, _ := os.ReadFile(Path)
	keeps := func(why string) {
		t.Helper()
		wrote, _, err := update(lim)
		now, _ := os.ReadFile(Path)
		if wrote || err == nil || !bytes.Equal(good, now) {
			t.Fatalf("%s: wrote=%v err=%v, same table=%v", why, wrote, err, bytes.Equal(good, now))
		}
		if st, serr := LoadStatus(); serr != nil || st.Error != err.Error() {
			t.Fatalf("%s: the status says %q (%v)", why, st.Error, serr)
		}
	}
	small, _ := many(50)
	put(enrich.CountryFileName, small)
	keeps("half the countries")
	put(enrich.CountryFileName, c)
	if err := os.Remove(filepath.Join(dir, enrich.ASNFileName)); err != nil {
		t.Fatal(err)
	}
	keeps("the ASN database is gone")
	put(enrich.ASNFileName, a)
	if wrote, _, err := update(lim); wrote || err != nil {
		t.Fatalf("the first databases are back: wrote=%v err=%v", wrote, err)
	}
	if st, err := LoadStatus(); err == nil && st.Error != "" {
		t.Fatalf("the status still says %q", st.Error)
	}
	put(enrich.CountryFileName, small)
	lim.AcceptShrink = true
	if wrote, st, err := update(lim); !wrote || err != nil || st.Counts.Countries != 50 {
		t.Fatalf("accepted: wrote=%v err=%v", wrote, err)
	}
	lim.AcceptShrink = false

	// A damaged table is built again.
	if err := os.WriteFile(Path, good[:len(good)-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if wrote, _, err := update(lim); !wrote || err != nil {
		t.Fatalf("damaged table: wrote=%v err=%v", wrote, err)
	}
	if left, _ := filepath.Glob(Path + ".tmp-*"); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// The first table has nothing to be compared with: an emptied database is
// told by its size alone.
func TestAFirstTableNeedsAMinimum(t *testing.T) {
	dir, put := setup(t)
	c, a := many(90)
	put(enrich.CountryFileName, c)
	put(enrich.ASNFileName, a)
	if wrote, _, err := Update([]string{dir}, DefaultLimits); wrote || err == nil {
		t.Fatalf("wrote=%v err=%v", wrote, err)
	}
	if _, err := os.Stat(Path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

// The daemon's look builds once per change, a refused database too, and not
// at all where there is no cfm-edge.
func TestLook(t *testing.T) {
	dir, put := setup(t)
	limits := DefaultLimits
	DefaultLimits = Limits{Countries: 10, ASNs: 10}
	t.Cleanup(func() { DefaultLimits = limits })
	dirs := []string{dir}
	c, a := many(90)
	put(enrich.CountryFileName, c)
	put(enrich.ASNFileName, a)
	var seen looked
	bin := EdgeBin
	EdgeBin = filepath.Join(dir, "absent")
	look(dirs, &seen)
	if _, err := os.Stat(Path); !os.IsNotExist(err) {
		t.Fatalf("a table on a node without cfm-edge: %v", err)
	}
	EdgeBin = bin
	look(dirs, &seen)
	first, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	// built says whether a look touched the status (each build writes it).
	built := func() bool {
		_ = os.Remove(StatusPath())
		look(dirs, &seen)
		_, err := os.Stat(StatusPath())
		return err == nil
	}
	if built() {
		t.Error("built again with nothing changed")
	}
	small, _ := many(20)
	put(enrich.CountryFileName, small)
	if !built() {
		t.Error("a new database was not looked at")
	}
	if built() {
		t.Error("a refused database is built at every look")
	}
	seen.retry = time.Now().Add(-time.Second)
	if !built() {
		t.Error("a failed build is never tried again")
	}
	if now, err := Load(); err != nil || now.Country != first.Country {
		t.Errorf("a refused database replaced the table: %v", err)
	}
	put(enrich.CountryFileName, c)
	if err := os.Remove(Path); err != nil {
		t.Fatal(err)
	}
	if !built() {
		t.Error("a table that is gone was not made again")
	}
}

func reread(t *testing.T, x *Table) *Table {
	t.Helper()
	b, err := x.Encode()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A wrong range that begins and ends inside one network of the database
// touches none of its edges; a value that runs on past a network's end only
// shows after it.
func TestCheckSeesARangeInsideANetwork(t *testing.T) {
	c, a := cityTree(24), asnTree(24)
	s := open(t, &c, &a)
	at4 := func(x *Table, ip string) int {
		v := binary.BigEndian.Uint32(net.ParseIP(ip).To4())
		for i := len(x.start4) - 1; ; i-- {
			if x.start4[i] <= v {
				return i
			}
		}
	}
	for name, spoil := range map[string]func(*Table){
		"IPv4": func(x *Table) {
			i := at4(x, "0.1.0.0")
			x.start4 = slices.Insert(x.start4, i+1, 0x00050000, 0x00060000)
			x.val4 = slices.Insert(x.val4, i+1, x.val4[i+1], x.val4[i])
		},
		"IPv6": func(x *Table) {
			i := slices.Index(x.start6, 0x4000<<48)
			x.start6 = slices.Insert(x.start6, i+1, 0x5000<<48, 0x6000<<48)
			x.val6 = slices.Insert(x.val6, i+1, x.val6[i+1], x.val6[i])
		},
		"past the end": func(x *Table) { // AA's 0.0.0.0/8 goes on to 94.64.0.0
			i := at4(x, "1.0.0.0")
			x.start4, x.val4 = slices.Delete(x.start4, i, i+1), slices.Delete(x.val4, i, i+1)
		},
	} {
		x, err := Build(s)
		if err != nil {
			t.Fatal(err)
		}
		spoil(x)
		if r, err := Check(reread(t, x), s); err != nil || r.Wrong == 0 {
			t.Errorf("%s: not seen (%v)", name, err)
		}
	}
}

// IPv4 is asked for as IPv4 whether or not the file points ::ffff:0:0/96 at
// it (IPLocate's may not).
func TestCheckAsksForIPv4(t *testing.T) {
	c := mmdbtest.Tree{Type: "iplocate ip-to-country-20261224.mmdb", RecordSize: 24,
		Nets: []mmdbtest.Net{{CIDR: "94.64.0.0/13", Record: plain("GR")}}}
	s := open(t, &c, nil)
	tb, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Check(tb, s)
	if err != nil || r.Wrong != 0 || r.IPv4 < 8 {
		t.Errorf("%v %+v", err, r)
	}
}

// Only the design's own difference goes under Below64: this field's database
// divides the /64 and the table has its largest part's value.
func TestBelow64HidesNothingElse(t *testing.T) {
	c := cityTree(24)
	// the largest part is not the first one
	c.Nets = append(c.Nets, mmdbtest.Net{CIDR: "2a02:587:5:6::/128", Record: city("NO")})
	a := asnTree(24)
	a.Nets = append(a.Nets, mmdbtest.Net{CIDR: "2a02:587:5:9::1/128", Record: as(7)})
	s := open(t, &c, &a)
	set := func(ip, cc string, asn uint32) *Table {
		x, err := Build(s)
		if err != nil {
			t.Fatal(err)
		}
		hi := binary.BigEndian.Uint64(net.ParseIP(ip))
		i, ok := slices.BinarySearch(x.start6, hi)
		old := x.val6[i-1]
		if ok {
			old = x.val6[i]
		} else {
			x.start6, x.val6 = slices.Insert(x.start6, i, hi), slices.Insert(x.val6, i, old)
		}
		x.pairs = append(x.pairs, pair{[2]byte([]byte(cc)), asn})
		x.val6[i] = uint32(len(x.pairs) - 1)
		if i+1 == len(x.start6) || x.start6[i+1] != hi+1 {
			x.start6, x.val6 = slices.Insert(x.start6, i+1, hi+1), slices.Insert(x.val6, i+1, old)
		}
		return reread(t, x)
	}
	for _, x := range []struct {
		name  string
		tb    *Table
		wrong bool
	}{
		{"right", set("2a02:587:5:6::", "GR", 6799), false},
		{"the smallest part's value", set("2a02:587:5:6::", "NO", 6799), true},
		{"a value of no part", set("2a02:587:5:6::", "QQ", 6799), true},
		{"the other field, not divided", set("2a02:587:5:6::", "GR", 1), true},
		{"the country, where the ASNs divide", set("2a02:587:5:9::", "QQ", 6799), true},
	} {
		r, err := Check(x.tb, s)
		if err != nil || (r.Wrong > 0) != x.wrong || r.Below64 == 0 {
			t.Errorf("%s: %v %+v", x.name, err, r)
		}
	}

	// One database's IPv4 prefix is ordinary IPv6 to the other, which may
	// divide a /64 there: no reason to refuse the table.
	c = cityTree(24)
	loc := mmdbtest.Tree{Type: "iplocate ip-to-asn-20261224.mmdb", RecordSize: 24, Nets: []mmdbtest.Net{
		{CIDR: "94.68.0.0/16", Record: locAS("6799")}, {CIDR: "2002::/16", Record: locAS("5")},
		{CIDR: "2002:5e44:2a00::/127", Record: locAS("6")}}}
	s = open(t, &c, &loc)
	tb, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := Check(tb, s); err != nil || r.Wrong != 0 || r.Below64 == 0 {
		t.Errorf("a /64 divided inside the other database's prefix: %v %+v", err, r)
	}
}

func TestTheSameDatabasesGiveTheSameBytes(t *testing.T) {
	c, a := cityTree(24), asnTree(24)
	c.IPv4At, a.IPv4At = []string{"2002::/16"}, []string{"2002::/24"}
	s := open(t, &c, &a)
	var first []byte
	for range 40 {
		x, err := Build(s)
		if err != nil {
			t.Fatal(err)
		}
		b, err := x.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if first == nil {
			first = b
		}
		if !bytes.Equal(first, b) {
			t.Fatal("other bytes")
		}
	}
}

func TestRefuse(t *testing.T) {
	// n ranges, the first `none` of ten equal parts of IPv4 without a country
	tab := func(kind uint8, n, none int) *Table {
		x := &Table{Country: DB{Kind: kind}, ASN: DB{Kind: kind}, start6: []uint64{0, 1 << 60, 2 << 60}, val6: []uint32{1, 2, 0}, pairs: []pair{{}}}
		for i := range 30 {
			x.pairs = append(x.pairs, pair{cc: [2]byte{'A', 'A' + byte(i%26)}, asn: uint32(i + 1)})
		}
		for i := range n {
			v := uint32(i%30 + 1)
			if i*10 < none*n {
				v = 0
			}
			x.start4, x.val4 = append(x.start4, uint32(i*(1<<32/n))), append(x.val4, v)
		}
		return x
	}
	last := tab(KindMaxMind, 3000, 0)
	for _, x := range []struct {
		name string
		now  *Table
		lim  Limits
		last *Table
		ok   bool
	}{
		{"the same", tab(KindMaxMind, 3000, 0), DefaultLimits, last, true}, // under the first table's minimum
		{"no table before it", tab(KindMaxMind, 3000, 0), DefaultLimits, nil, false},
		{"half the ranges", tab(KindMaxMind, 1500, 0), DefaultLimits, last, false},
		{"half the ranges, another source", tab(KindIPLocate, 1500, 0), DefaultLimits, last, true},
		{"a fifth of the addresses lost", tab(KindMaxMind, 3000, 2), DefaultLimits, last, true},
		{"half the addresses lost", tab(KindMaxMind, 3000, 5), DefaultLimits, last, false},
		{"half the addresses lost, another source", tab(KindIPLocate, 3000, 5), DefaultLimits, last, false},
		{"accepted", tab(KindMaxMind, 1500, 5), Limits{AcceptShrink: true}, last, true},
	} {
		var last *Kept
		if x.last != nil {
			last = x.last.kept()
		}
		if err := x.now.refuse(last, x.lim); (err == nil) != x.ok {
			t.Errorf("%s: %v", x.name, err)
		}
	}
	// One field alone loses its values; the ranges and the distinct values
	// stay.
	for name, edit := range map[string]func(p, q *pair){
		"country": func(p, q *pair) { p.cc, q.cc = [2]byte{}, [2]byte{'A', 'A'} },
		"ASN":     func(p, q *pair) { p.asn, q.asn = 0, 1 },
	} {
		for family, vals := range map[string]func(*Table) []uint32{
			"IPv4": func(x *Table) []uint32 { return x.val4 }, "IPv6": func(x *Table) []uint32 { return x.val6 },
		} {
			x := tab(KindMaxMind, 3000, 0)
			p, q := x.pairs[1], pair{}
			edit(&p, &q)
			x.pairs = append(x.pairs, p, q) // q keeps the value in the counts
			v := vals(x)
			for i := range v[:len(v)*2/3] {
				v[i] = uint32(len(x.pairs) - 2)
			}
			err := x.refuse(last.kept(), Limits{})
			if err == nil || !strings.Contains(err.Error(), family) || !strings.Contains(err.Error(), name) {
				t.Errorf("two thirds of %s lost the %s: %v", family, name, err)
			}
		}
	}
	day := uint64(86400)
	now := uint64(time.Now().Unix())
	for _, x := range []struct {
		name      string
		kind      uint8
		last, now uint64
		ok        bool
	}{
		{"newer", KindMaxMind, now - 9*day, now - 2*day, true},
		{"older", KindMaxMind, now - 2*day, now - 9*day, false},
		{"a little older, another source", KindIPLocate, now - 2*day, now - 32*day, true},
		{"much older, another source", KindIPLocate, now - 2*day, now - 90*day, false},
		{"after one of the future", KindMaxMind, now + 900*day, now, true},
	} {
		l, n := tab(KindMaxMind, 3000, 0), tab(x.kind, 3000, 0)
		l.Country.Build, l.ASN.Build, n.Country.Build, n.ASN.Build = x.last, x.last, x.now, x.now
		if err := n.refuse(l.kept(), Limits{}); (err == nil) != x.ok {
			t.Errorf("%s: %v", x.name, err)
		}
	}
	// 400 IPv6 ranges, n /64s divided
	div := func(n int) *Table {
		x := tab(KindMaxMind, 3000, 0)
		x.start6, x.val6 = nil, nil
		for i := range 400 {
			x.start6, x.val6 = append(x.start6, uint64(i)<<48), append(x.val6, uint32(i%30+1))
		}
		x.Divided64 = n
		return x
	}
	for _, x := range []struct {
		last, now int
		lim       Limits
		ok        bool
	}{
		{0, 0, Limits{}, true},
		{0, 20, Limits{}, true}, // one in twenty
		{0, 21, Limits{}, false},
		{0, 21, Limits{AcceptShrink: true}, true},
		{20, 31, Limits{}, false},  // nobody accepted 20: it is under the limit
		{100, 100, Limits{}, true}, // accepted before
		{100, 150, Limits{}, true},
		{100, 151, Limits{}, false},
	} {
		if err := div(x.now).refuse(div(x.last).kept(), x.lim); (err == nil) != x.ok || err != nil && !strings.Contains(err.Error(), "--accept-shrink") {
			t.Errorf("%+v: %v", x, err)
		}
	}
	if err := div(21).refuse(nil, Limits{}); err == nil {
		t.Error("the first table: 21 of 400 passed")
	}
}

// What the operator accepted stays accepted: the daemon's own next build of
// the same database neither fails nor asks again.
func TestAnAcceptedDividedDatabase(t *testing.T) {
	dir, put := setup(t)
	was := DefaultLimits
	DefaultLimits = Limits{Countries: 10, ASNs: 10}
	defer func() { DefaultLimits = was }()
	c, a := many(90)
	put(enrich.CountryFileName, c)
	put(enrich.ASNFileName, a)
	var seen looked
	look([]string{dir}, &seen)
	divide := func(n int) {
		for i := range n {
			// a half without a record divides a /64 too
			c.Nets = append(c.Nets, mmdbtest.Net{CIDR: fmt.Sprintf("2a10:%x::/65", i), Record: city("GR")})
			a.Nets = append(a.Nets, mmdbtest.Net{CIDR: fmt.Sprintf("2a10:%x::1/128", i), Record: as(1)})
		}
		put(enrich.CountryFileName, c)
		put(enrich.ASNFileName, a)
	}
	divide(100)
	look([]string{dir}, &seen)
	if st, err := LoadStatus(); err != nil || !strings.Contains(st.Error, "200 /64s are divided") || st.Divided64 != 200 {
		t.Fatalf("%v %+v", err, st)
	}
	lim := DefaultLimits
	lim.AcceptShrink, lim.Rebuild = true, true
	if wrote, _, err := Update([]string{dir}, lim); !wrote || err != nil {
		t.Fatalf("accepted: wrote=%v err=%v", wrote, err)
	}
	look([]string{dir}, &seen) // sees the operator's table, and has a build due
	st, err := LoadStatus()
	if err != nil || st.Error != "" || st.Divided64 != 200 || !seen.retry.IsZero() {
		t.Fatalf("the daemon's next look: %v %+v, retry %v", err, st, seen.retry)
	}
	if tb, err := Load(); err != nil || tb.Divided64 != 200 {
		t.Fatalf("the table does not remember: %v %+v", err, tb)
	}
	if tb, _, err := InMemory(openAt(t, dir)); err != nil || tb.Refused() == nil {
		t.Fatalf("a check does not say that a new node would refuse it: %v", err)
	}
}

func openAt(t *testing.T, dir string) *Sources {
	t.Helper()
	s, err := OpenSources(filepath.Join(dir, enrich.CountryFileName), filepath.Join(dir, enrich.ASNFileName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestUpdateFailures(t *testing.T) {
	dir, put := setup(t)
	lim := Limits{Countries: 10, ASNs: 10}
	c, a := many(90)
	put(enrich.CountryFileName, c)
	if err := os.WriteFile(filepath.Join(dir, enrich.ASNFileName), []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	fails := func(why, text string) {
		t.Helper()
		wrote, _, err := Update([]string{dir}, lim)
		if wrote || err == nil || !strings.Contains(err.Error(), text) {
			t.Fatalf("%s: wrote=%v err=%v", why, wrote, err)
		}
		if st, serr := LoadStatus(); serr != nil || st.Error != err.Error() {
			t.Fatalf("%s: the status says %q (%v)", why, st.Error, serr)
		}
	}
	fails("a file that is no database is not an absent one", enrich.ASNFileName)
	put(enrich.ASNFileName, a)
	t.Cleanup(func() { buildTable = Build })
	buildTable = func(*Sources) (*Table, error) { panic("boom") }
	fails("a panic", "boom")
	buildTable = func(s *Sources) (*Table, error) {
		x, err := Build(s)
		if err == nil {
			x.val4[1], x.val4[2] = x.val4[2], x.val4[1]
		}
		return x, err
	}
	fails("a table that answers wrong", "disagrees")
	buildTable = func(s *Sources) (*Table, error) { // cp over a database in use
		if err := os.Truncate(s.Country.Path, 0); err != nil {
			t.Error(err)
		}
		return Build(s)
	}
	fails("a database cut short in place", "fault")
	buildTable = Build
	put(enrich.CountryFileName, c)

	if err := os.WriteFile(Path+".tmp-old", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(Path+".tmp-old", old, old); err != nil {
		t.Fatal(err)
	}
	if wrote, _, err := Update([]string{dir}, lim); !wrote || err != nil {
		t.Fatalf("wrote=%v err=%v", wrote, err)
	}
	if left, _ := filepath.Glob(Path + ".tmp-*"); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}

	// A reader that has the file open keeps the old one: it is replaced, not
	// written over. An older builder's table is made again.
	f, err := os.Open(Path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	before, _ := os.ReadFile(Path)
	x, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	x.rev--
	b, _ := x.Encode()
	if err := writeAtomic(Path, b); err != nil {
		t.Fatal(err)
	}
	if wrote, _, err := Update([]string{dir}, lim); !wrote || err != nil {
		t.Fatalf("an older builder's table: wrote=%v err=%v", wrote, err)
	}
	held := make([]byte, len(before)+1)
	if n, _ := f.ReadAt(held, 0); !bytes.Equal(held[:n], before) {
		t.Error("the open file changed")
	}
	if a, b := stat(t, f), stat(t, nil); os.SameFile(a, b) {
		t.Error("the table was written in place")
	}
}

func stat(t *testing.T, f *os.File) os.FileInfo {
	t.Helper()
	var fi os.FileInfo
	var err error
	if f != nil {
		fi, err = f.Stat()
	} else {
		fi, err = os.Stat(Path)
	}
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// A fault in the middle of a comparison ends it with an error; it neither
// hangs nor passes.
func TestCheckOfAFileCutShort(t *testing.T) {
	c, a := cityTree(24), asnTree(24)
	s := open(t, &c, &a)
	tb, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(s.ASN.Path, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(tb, s); err == nil {
		t.Error("no error")
	}
}

// A walk that stops early is not a comparison.
func TestCheckOfATreeThatBreaks(t *testing.T) {
	c := cityTree(24)
	s := open(t, &c, nil)
	tb, err := Build(s)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(s.Country.Path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt([]byte{0, 0, 1, 0, 0, 0}, 0); err != nil { // the right child is the root
		t.Fatal(err)
	}
	if _, err := Check(tb, s); err == nil {
		t.Error("no error")
	}
}

// What must not take a good table's place although it is well formed.
func TestAGoodTableStays(t *testing.T) {
	lim := Limits{Countries: 10, ASNs: 10}
	c, a := many(90)
	older := func(x mmdbtest.Tree) []byte { // the same, built an hour before
		b := x.Bytes()
		i := bytes.Index(b, []byte("build_epoch")) + len("build_epoch")
		n := 2 // the two control bytes of a uint64 of 4 to 8 bytes
		for ; b[i+n] == 0; n++ {
		}
		binary.BigEndian.PutUint32(b[i+n:], uint32(time.Now().Add(-time.Hour).Unix()))
		return b
	}
	t.Run("the old copy of /etc/cfm", func(t *testing.T) {
		dir, put := setup(t)
		etc := t.TempDir()
		put(enrich.CountryFileName, c)
		put(enrich.ASNFileName, a)
		dirs := []string{dir, etc}
		if wrote, _, err := Update(dirs, lim); !wrote || err != nil {
			t.Fatal(wrote, err)
		}
		if err := os.WriteFile(filepath.Join(etc, enrich.CountryFileName), older(c), 0o600); err != nil {
			t.Fatal(err)
		}
		cur := filepath.Join(dir, enrich.CountryFileName)
		if err := os.WriteFile(cur, []byte("<html>"), 0o600); err != nil {
			t.Fatal(err)
		}
		if wrote, _, err := Update(dirs, lim); wrote || err == nil || !strings.Contains(err.Error(), cur) {
			t.Errorf("behind a damaged file: %v %v", wrote, err)
		}
		if err := os.Remove(cur); err != nil {
			t.Fatal(err)
		}
		if wrote, _, err := Update(dirs, lim); wrote || err == nil || !strings.Contains(err.Error(), "the last table's of") {
			t.Errorf("behind a missing file: %v %v", wrote, err)
		}
		accept := lim
		accept.AcceptShrink = true
		if wrote, _, err := Update(dirs, accept); !wrote || err != nil {
			t.Errorf("accepted: %v %v", wrote, err)
		}
	})
	t.Run("an empty database that comes second", func(t *testing.T) {
		one, _ := many(1)
		_, oneAS := many(1)
		for _, x := range []struct {
			first, second string
			good, empty   mmdbtest.Tree
		}{{enrich.CountryFileName, enrich.ASNFileName, c, oneAS}, {enrich.ASNFileName, enrich.CountryFileName, a, one}} {
			dir, put := setup(t)
			put(x.first, x.good)
			if wrote, _, err := Update([]string{dir}, lim); !wrote || err != nil {
				t.Fatal(wrote, err)
			}
			put(x.second, x.empty)
			if wrote, _, err := Update([]string{dir}, lim); wrote || err == nil || !strings.Contains(err.Error(), "only 1 ") {
				t.Errorf("%s: %v %v", x.second, wrote, err)
			}
		}
	})
	t.Run("a table that cannot be read", func(t *testing.T) {
		dir, put := setup(t)
		put(enrich.CountryFileName, c)
		if err := os.Symlink(Path, Path); err != nil { // ELOOP
			t.Fatal(err)
		}
		if wrote, _, err := Update([]string{dir}, lim); wrote || err == nil {
			t.Errorf("%v %v", wrote, err)
		}
	})
	t.Run("a refusal next to somebody else's table", func(t *testing.T) {
		dir, put := setup(t)
		put(enrich.CountryFileName, c)
		if wrote, _, err := Update([]string{dir}, lim); !wrote || err != nil {
			t.Fatal(wrote, err)
		}
		small, _ := many(20)
		put(enrich.CountryFileName, small)
		t.Cleanup(func() { buildTable = Build })
		buildTable = func(s *Sources) (*Table, error) {
			buildTable = Build
			accept := lim
			accept.AcceptShrink = true
			if wrote, _, err := Update([]string{dir}, accept); !wrote || err != nil {
				t.Error(wrote, err)
			}
			return Build(s)
		}
		if wrote, _, err := Update([]string{dir}, lim); wrote || err == nil {
			t.Fatal(wrote, err)
		}
		if st, err := LoadStatus(); err != nil || st.Error != "" {
			t.Errorf("the status says %q (%v)", st.Error, err)
		}
	})
}

// The good copy of a damaged database can have its version and size: a
// changed file is built from again.
func TestLookRebuildsFromAChangedFile(t *testing.T) {
	dir, put := setup(t)
	limits := DefaultLimits
	DefaultLimits = Limits{Countries: 10, ASNs: 10}
	t.Cleanup(func() { DefaultLimits = limits })
	c, _ := many(90)
	put(enrich.CountryFileName, c)
	var seen looked
	look([]string{dir}, &seen)
	x, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	good := slices.Clone(x.val4)
	x.val4[3] = x.val4[4]
	x.start4, x.val4 = slices.Delete(x.start4, 4, 5), slices.Delete(x.val4, 4, 5)
	b, _ := x.Encode()
	if err := writeAtomic(Path, b); err != nil {
		t.Fatal(err)
	}
	seen.table = stamp(Path) // as if the damaged copy had been built from
	look([]string{dir}, &seen)
	if x, _ = Load(); slices.Equal(x.val4, good) {
		t.Fatal("built with nothing changed")
	}
	now := time.Now()
	if err := os.Chtimes(filepath.Join(dir, enrich.CountryFileName), now, now); err != nil {
		t.Fatal(err)
	}
	// a first try that fails does not lose it
	t.Cleanup(func() { buildTable = Build })
	buildTable = func(*Sources) (*Table, error) { return nil, errors.New("disk full") }
	look([]string{dir}, &seen)
	buildTable = Build
	seen.retry = time.Now().Add(-time.Second)
	look([]string{dir}, &seen)
	if x, _ = Load(); !slices.Equal(x.val4, good) {
		t.Error("not built from the good copy")
	}
}
