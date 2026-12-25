package edgegeo

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"cfm/internal/enrich"
)

// Sources are the two open databases; either may be nil (absent: its field is
// "not reported" at the edge).
type Sources struct {
	Country, ASN *enrich.GeoFile
}

// OpenSources opens the databases at these paths ("" = absent).
func OpenSources(country, asn string) (*Sources, error) {
	s := &Sources{}
	for _, x := range []struct {
		path string
		to   **enrich.GeoFile
	}{{country, &s.Country}, {asn, &s.ASN}} {
		if x.path == "" {
			continue
		}
		g, err := enrich.OpenGeoFile(x.path)
		if err != nil {
			s.Close()
			return nil, err
		}
		*x.to = g
	}
	if s.Country == nil && s.ASN == nil {
		return nil, errors.New("no geo database")
	}
	return s, nil
}

func (s *Sources) Close() {
	for _, g := range []*enrich.GeoFile{s.Country, s.ASN} {
		if g != nil {
			g.Close()
		}
	}
}

func dbOf(g *enrich.GeoFile) DB {
	if g == nil {
		return DB{}
	}
	d := DB{KindMaxMind, g.Build, uint64(g.Size), g.Type}
	if g.IPLocate {
		d.Kind = KindIPLocate
	}
	if len(d.Type) > dbLen-24 {
		d.Type = d.Type[:dbLen-24]
	}
	return d
}

// MadeFrom says that t was built from these databases, by this builder.
func (t *Table) MadeFrom(s *Sources) bool {
	return t.rev == builderRev && t.Country == dbOf(s.Country) && t.ASN == dbOf(s.ASN)
}

// InMemory builds a table from the open databases as the edge would read it,
// for a check; no limit applies and nothing is written.
func InMemory(s *Sources) (t *Table, size int, err error) {
	err = guarded(func() error {
		x, err := Build(s)
		if err != nil {
			return err
		}
		b, err := x.Encode()
		if err != nil {
			return err
		}
		t, err = Decode(b)
		size = len(b)
		return err
	})
	return t, size, err
}

// answer is what the daemon knows of ip.
func (s *Sources) answer(ip net.IP) Answer {
	var a Answer
	if s.Country != nil {
		a.Country, _ = countryOf(s.Country, ip)
	}
	if s.ASN != nil {
		a.ASN, _ = asnOf(s.ASN, ip)
	}
	return a
}

// countryOf is the country the database has for ip as the table can hold it.
// ok = false: a value that is no country code (not two letters). It is "not
// known" then, for its own addresses: one odd record must not keep the whole
// table, and the ASNs with it, from being renewed.
func countryOf(g *enrich.GeoFile, ip net.IP) (iso string, ok bool) {
	iso = strings.ToUpper(g.Country(ip))
	if iso == "" || len(iso) == 2 && isCountry([2]byte{iso[0], iso[1]}) {
		return iso, true
	}
	return "", false
}

// asnOf is the same for the ASN: one over 32 bits is not known.
func asnOf(g *enrich.GeoFile, ip net.IP) (asn uint32, ok bool) {
	n := g.ASN(ip)
	if uint64(n) > 1<<32-1 {
		return 0, false
	}
	return uint32(n), true
}

// Build makes the table from the open databases.
func Build(s *Sources) (*Table, error) {
	t := &Table{rev: builderRev, Country: dbOf(s.Country), ASN: dbOf(s.ASN)}
	all := &enrich.GeoRanges{V4: []enrich.Range4{{}}, V6: []enrich.Range6{{}}}
	cc, as := all, all // an absent database: nothing known, anywhere
	var err error
	if s.Country != nil {
		cc, err = s.Country.Ranges(func(ip net.IP) (uint32, error) {
			iso, ok := countryOf(s.Country, ip)
			if !ok {
				t.Odd++
			}
			if iso == "" {
				return 0, nil
			}
			return uint32(iso[0])<<8 | uint32(iso[1]), nil
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Country.Path, err)
		}
	}
	if s.ASN != nil {
		as, err = s.ASN.Ranges(func(ip net.IP) (uint32, error) {
			n, ok := asnOf(s.ASN, ip)
			if !ok {
				t.Odd++
			}
			return n, nil
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.ASN.Path, err)
		}
	}

	t.Divided64 = cc.Divided64 + as.Divided64
	at := map[netip.Prefix]uint8{}
	for _, p := range cc.IPv4At {
		at[p] |= FieldCountry
	}
	for _, p := range as.IPv4At {
		at[p] |= FieldASN
	}
	for p, f := range at {
		t.Prefixes = append(t.Prefixes, Prefix{p, f})
	}
	sort.Slice(t.Prefixes, func(i, j int) bool {
		return before(t.Prefixes[i].P, t.Prefixes[j].P)
	})

	index := map[pair]uint32{}
	pairOf := func(c, a uint32) uint32 {
		p := pair{[2]byte{byte(c >> 8), byte(c)}, a}
		i, ok := index[p]
		if !ok {
			i = uint32(len(t.pairs))
			index[p] = i
			t.pairs = append(t.pairs, p)
		}
		return i
	}
	// Both lists start at 0. At each step the one or two ranges that start
	// next take over.
	for i, j := 0, 0; ; {
		start := max(cc.V4[i].Start, as.V4[j].Start)
		if v := pairOf(cc.V4[i].Value, as.V4[j].Value); len(t.val4) == 0 || t.val4[len(t.val4)-1] != v {
			t.start4, t.val4 = append(t.start4, start), append(t.val4, v)
		}
		ni, nj := i+1 < len(cc.V4), j+1 < len(as.V4)
		if !ni && !nj {
			break
		}
		c := ni && (!nj || cc.V4[i+1].Start <= as.V4[j+1].Start)
		a := nj && (!ni || as.V4[j+1].Start <= cc.V4[i+1].Start)
		if c {
			i++
		}
		if a {
			j++
		}
	}
	for i, j := 0, 0; ; {
		start := max(cc.V6[i].Start, as.V6[j].Start)
		if v := pairOf(cc.V6[i].Value, as.V6[j].Value); len(t.val6) == 0 || t.val6[len(t.val6)-1] != v {
			t.start6, t.val6 = append(t.start6, start), append(t.val6, v)
		}
		ni, nj := i+1 < len(cc.V6), j+1 < len(as.V6)
		if !ni && !nj {
			break
		}
		c := ni && (!nj || cc.V6[i+1].Start <= as.V6[j+1].Start)
		a := nj && (!ni || as.V6[j+1].Start <= cc.V6[i+1].Start)
		if c {
			i++
		}
		if a {
			j++
		}
	}
	return t, nil
}

// Limits are what a table must have to be written.
type Limits struct {
	// Countries and ASNs at least, for a database the last table did not
	// have: nothing else tells an emptied one.
	Countries, ASNs int
	// AcceptShrink writes one that refuse would not take (smaller, older,
	// too many divided /64s): the operator's word.
	AcceptShrink bool
	// Rebuild makes the table again from the databases it was made from.
	Rebuild bool
}

// DefaultLimits are far under any real database (about 250 and 80,000).
var DefaultLimits = Limits{Countries: 100, ASNs: 10_000}

// otherSource is how much older, in seconds, a database may be than the last
// table's from the other source: the two are not published on the same day.
const otherSource = 60 * 86400

const wayOut = " (if that is right: cfm edge geo build --accept-shrink)"

// Refused says why the daemon would not write t as a node's first table, nil
// when it would.
func (t *Table) Refused() error { return t.refuse(nil, DefaultLimits) }

// Kept is what refuse compares a new table with: the last good table's own
// account. It stands in the status file too, for when the table itself is gone
// or damaged: without it any small or old database would be a "first" one.
type Kept struct {
	Country   DB     `json:"country"`
	ASN       DB     `json:"asn"`
	Counts    Counts `json:"counts"`
	Divided64 int    `json:"divided_64s"`
}

func (t *Table) kept() *Kept { return &Kept{t.Country, t.ASN, t.Counts(), t.Divided64} }

// maxBytes is what the edge takes: cfm_geo_table's default max=. A larger file
// in the good one's place would leave the edge's next start with nothing.
const maxBytes = 32 << 20

// refuse says why t must not replace last (nil = there is none). A database
// that lost its content still gives a well-formed table, which would put
// "no country" on most of the internet.
func (t *Table) refuse(last *Kept, lim Limits) error {
	n := t.Counts()
	if lim.AcceptShrink {
		return nil
	}
	accepted := 0
	if last != nil {
		accepted = last.Divided64
	}
	// A few /64s have their largest part's answer (IPLocate's file of
	// 2026-12-24: at most 1.7 %); this many would mean a file that divides
	// them as a rule. Where the last table had many too, the operator took
	// it: only half as many again are refused then.
	if 20*t.Divided64 > n.IPv6 && 2*t.Divided64 > 3*accepted {
		return fmt.Errorf("%d /64s are divided%s", t.Divided64, wayOut)
	}
	for _, f := range []struct {
		what   string
		db     DB
		n, min int
	}{{"countries", t.Country, n.Countries, lim.Countries}, {"ASNs", t.ASN, n.ASNs, lim.ASNs}} {
		var had DB
		if last != nil {
			if had = last.Country; f.what == "ASNs" {
				had = last.ASN
			}
		}
		switch {
		case f.db.Kind == KindAbsent:
		case had.Kind == KindAbsent && f.n < f.min:
			return fmt.Errorf("only %d %s%s", f.n, f.what, wayOut)
		case had.Build > uint64(time.Now().Unix()): // a wrong date, no reason
		case had.Kind == f.db.Kind && f.db.Build < had.Build, f.db.Build+otherSource < had.Build:
			// the current file is gone and an old copy in the next directory
			// took its place
			return fmt.Errorf("the database with the %s is of %s, the last table's of %s"+wayOut, f.what,
				time.Unix(int64(f.db.Build), 0).UTC().Format(time.DateOnly), time.Unix(int64(had.Build), 0).UTC().Format(time.DateOnly))
		}
	}
	if last == nil {
		return nil
	}
	was := last.Counts
	type cmp struct {
		what     string
		now, was int
	}
	list := []cmp{
		{"countries", n.Countries, was.Countries},
		{"ASNs", n.ASNs, was.ASNs},
		{"IPv4 addresses with a country", n.CountryV4, was.CountryV4},
		{"IPv4 addresses with an ASN", n.ASNV4, was.ASNV4},
	}
	if t.Country.Kind == last.Country.Kind && t.ASN.Kind == last.ASN.Kind {
		// another source cuts the address space another way, and covers
		// more or less of IPv6
		list = append(list,
			cmp{"IPv4 ranges", n.IPv4, was.IPv4},
			cmp{"IPv6 ranges", n.IPv6, was.IPv6},
			cmp{"IPv6 /48s with a country", n.CountryV6, was.CountryV6},
			cmp{"IPv6 /48s with an ASN", n.ASNV6, was.ASNV6})
	}
	for _, c := range list {
		if 3*c.now < 2*c.was {
			return fmt.Errorf("%d %s, the last table had %d%s", c.now, c.what, c.was, wayOut)
		}
	}
	return nil
}
