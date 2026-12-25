// Package edgegeo builds the country and ASN table for the edge: one flat
// file, made by the daemon from the geo databases it reads itself, that
// cfm-edge will load into shared memory (cfm-edge NATIVE-GEO.md). Phase G1:
// the file is written and nothing reads it but `cfm edge geo`.
//
// The table's answer for an address is the daemon's (internal/enrich), never
// a better one: Check compares the two wherever either changes its answer.
package edgegeo

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
)

// The layout, little endian, sections one after the other:
//
//	0    magic "CFMGEO01"
//	8    u32 header length (512)
//	12   u32 the builder's revision; a reader ignores it
//	16   u64 file length
//	24   u32 IPv6 ranges, u32 IPv4 ranges, u32 pairs, u32 IPv4 prefixes
//	40   SHA-256 of the file with these 32 bytes zero
//	72   the country database: u8 kind (0 absent, 1 MaxMind, 2 IPLocate),
//	     7 bytes 0, u64 build time, u64 file size, 56 bytes type
//	152  the ASN database, the same
//	232  8 IPv4 prefixes: 16 bytes address, u8 length (1-96), u8 fields,
//	     6 bytes 0; ascending by address, then length; an unused one is 0
//	424  u32 the divided /64s (Table.Divided64); a reader ignores it
//	428  0 up to 512
//	512  IPv6 range starts (u64, the upper half of the address)
//	     IPv4 range starts (u32)
//	     IPv6 pair indexes (u32), IPv4 pair indexes (u32)
//	     pairs: country (2 bytes, 0 0 for none), u16 flags (0), u32 ASN
//
// Everything not named is 0, an absent database's 80 bytes too, and at least
// one database is there. The first three counts are above 0. A country is two
// letters A-Z. A prefix's fields and a pair's values are only of databases that
// are there. The field of an absent database is "not reported" for every
// address, which is not the same as "no record". Both range lists start at 0 and ascend strictly; a range ends where the next
// one starts.
//
// A lookup: an IPv4 address, or one in ::ffff:0:0/96, is found in the IPv4
// list. Any other is found in the IPv6 list by its upper half; then, for every
// IPv4 prefix it is in, the fields named there (1 country, 2 ASN) are taken
// from the IPv4 list instead, with the 32 bits after the prefix (which need not begin at a byte). The two
// databases need not have the same prefixes, hence the fields.
const (
	Magic     = "CFMGEO01"
	headerLen = 512
	offSum    = 40
	offDB     = 72
	dbLen     = 80
	offPrefix = 232
	offDiv    = 424
	prefixLen = 24
	maxPrefix = 8

	// builderRev goes up when Build would make another table of the same
	// databases (a fix): the daemon then builds again by itself.
	builderRev = 1
)

// The databases, as kinds in the header and as bits of a prefix' fields.
const (
	KindAbsent   = 0
	KindMaxMind  = 1
	KindIPLocate = 2

	FieldCountry = 1
	FieldASN     = 2
)

// DB identifies the database a field came from.
type DB struct {
	Kind  uint8
	Build uint64 // its own build time, Unix seconds
	Size  uint64
	Type  string // the first 56 bytes
}

// Prefix is an IPv6 prefix that stands for IPv4 in one or both databases.
type Prefix struct {
	P      netip.Prefix
	Fields uint8
}

// Answer is what is known of an address: "" and 0 for no record. Whether the
// field has a database at all is Table.Country.Kind / Table.ASN.Kind.
type Answer struct {
	Country string
	ASN     uint32
}

type pair struct {
	cc  [2]byte
	asn uint32
}

// Table is a whole table in memory.
type Table struct {
	Country, ASN DB
	Prefixes     []Prefix
	// Divided64 is enrich.GeoRanges' count, the two databases' added (one
	// both divide counts twice). The file has it so that the next table is
	// measured against what the operator accepted.
	Divided64 int
	// Odd is how many records Build could not read as a country or an ASN and
	// left out. The file does not have it.
	Odd        int
	rev        uint32
	start6     []uint64
	start4     []uint32
	val6, val4 []uint32
	pairs      []pair
}

// Counts are a table's sizes; Countries and ASNs are distinct ones. The last
// four are the addresses that have a value: a database that lost a few common
// records keeps almost all its ranges and countries, and loses these.
type Counts struct {
	IPv4      int `json:"ipv4_ranges"`
	IPv6      int `json:"ipv6_ranges"`
	Pairs     int `json:"pairs"`
	Countries int `json:"countries"`
	ASNs      int `json:"asns"`

	CountryV4 int `json:"country_ipv4_addresses"`
	ASNV4     int `json:"asn_ipv4_addresses"`
	CountryV6 int `json:"country_ipv6_48s"`
	ASNV6     int `json:"asn_ipv6_48s"`
}

func (t *Table) Counts() Counts {
	cc, as := map[[2]byte]bool{}, map[uint32]bool{}
	for _, p := range t.pairs {
		if p.cc != [2]byte{} {
			cc[p.cc] = true
		}
		if p.asn != 0 {
			as[p.asn] = true
		}
	}
	n := Counts{IPv4: len(t.start4), IPv6: len(t.start6), Pairs: len(t.pairs), Countries: len(cc), ASNs: len(as)}
	for i, v := range t.val4 {
		size := 1<<32 - int(t.start4[i])
		if i+1 < len(t.start4) {
			size = int(t.start4[i+1] - t.start4[i])
		}
		if t.pairs[v].cc != [2]byte{} {
			n.CountryV4 += size
		}
		if t.pairs[v].asn != 0 {
			n.ASNV4 += size
		}
	}
	var c6, a6 float64 // /64s: up to 2^64 of them
	for i, v := range t.val6 {
		size := math.Ldexp(1, 64) - float64(t.start6[i])
		if i+1 < len(t.start6) {
			size = float64(t.start6[i+1] - t.start6[i])
		}
		if t.pairs[v].cc != [2]byte{} {
			c6 += size
		}
		if t.pairs[v].asn != 0 {
			a6 += size
		}
	}
	n.CountryV6, n.ASNV6 = int(c6/65536), int(a6/65536)
	return n
}

func (t *Table) at4(a uint32) pair {
	i := sort.Search(len(t.start4), func(i int) bool { return t.start4[i] > a })
	return t.pairs[t.val4[i-1]]
}

func (t *Table) at6(hi uint64) pair {
	i := sort.Search(len(t.start6), func(i int) bool { return t.start6[i] > hi })
	return t.pairs[t.val6[i-1]]
}

// Lookup is the layout's lookup, as the edge will do it.
func (t *Table) Lookup(ip net.IP) (Answer, bool) {
	if v4 := ip.To4(); v4 != nil { // ::ffff:0:0/96 too
		return t.at4(binary.BigEndian.Uint32(v4)).answer(), true
	}
	if len(ip) != net.IPv6len {
		return Answer{}, false
	}
	p := t.at6(binary.BigEndian.Uint64(ip))
	addr := netip.AddrFrom16([16]byte(ip))
	for _, x := range t.Prefixes {
		if !x.P.Contains(addr) {
			continue
		}
		q := t.at4(v4After(ip, x.P.Bits()))
		if x.Fields&FieldCountry != 0 {
			p.cc = q.cc
		}
		if x.Fields&FieldASN != 0 {
			p.asn = q.asn
		}
	}
	return p.answer(), true
}

// v4After is the 32 bits of a 16 byte address after its first n (at most 96).
func v4After(ip net.IP, n int) uint32 {
	var v uint64
	for i := range 5 { // 40 bits cover 32 at any offset in the first byte
		v <<= 8
		if j := n/8 + i; j < len(ip) {
			v |= uint64(ip[j])
		}
	}
	return uint32(v >> (8 - n%8))
}

func (p pair) answer() Answer {
	a := Answer{ASN: p.asn}
	if p.cc != [2]byte{} {
		a.Country = string(p.cc[:])
	}
	return a
}

// Encode writes the file. The same databases give the same bytes.
func (t *Table) Encode() ([]byte, error) {
	if len(t.Prefixes) > maxPrefix {
		return nil, fmt.Errorf("%d prefixes stand for IPv4, the header has room for %d", len(t.Prefixes), maxPrefix)
	}
	n6, n4 := len(t.start6), len(t.start4)
	size := headerLen + 12*n6 + 8*n4 + 8*len(t.pairs)
	if size > math.MaxUint32 {
		return nil, fmt.Errorf("%d bytes", size)
	}
	le := binary.LittleEndian
	b := make([]byte, headerLen, size)
	copy(b, Magic)
	le.PutUint32(b[8:], headerLen)
	le.PutUint32(b[12:], t.rev)
	le.PutUint64(b[16:], uint64(size))
	for i, n := range []int{n6, n4, len(t.pairs), len(t.Prefixes)} {
		le.PutUint32(b[24+4*i:], uint32(n))
	}
	for i, d := range []DB{t.Country, t.ASN} {
		h := b[offDB+i*dbLen:]
		h[0] = d.Kind
		le.PutUint64(h[8:], d.Build)
		le.PutUint64(h[16:], d.Size)
		copy(h[24:dbLen], d.Type)
	}
	for i, x := range t.Prefixes {
		h := b[offPrefix+i*prefixLen:]
		a := x.P.Addr().As16()
		copy(h, a[:])
		h[16], h[17] = uint8(x.P.Bits()), x.Fields
	}
	le.PutUint32(b[offDiv:], uint32(t.Divided64))
	for _, v := range t.start6 {
		b = le.AppendUint64(b, v)
	}
	for _, s := range [][]uint32{t.start4, t.val6, t.val4} {
		for _, v := range s {
			b = le.AppendUint32(b, v)
		}
	}
	for _, p := range t.pairs {
		b = append(b, p.cc[0], p.cc[1], 0, 0)
		b = le.AppendUint32(b, p.asn)
	}
	sum := fileSum(b)
	copy(b[offSum:], sum[:])
	return b, nil
}

func fileSum(b []byte) [32]byte {
	h := sha256.New()
	h.Write(b[:offSum])
	h.Write(make([]byte, sha256.Size))
	h.Write(b[offSum+sha256.Size:])
	return [32]byte(h.Sum(nil))
}

// Decode reads and checks a file: every rule of the layout, as the edge must.
func Decode(b []byte) (*Table, error) {
	le := binary.LittleEndian
	if len(b) < headerLen || string(b[:8]) != Magic {
		return nil, errors.New("not a " + Magic + " table")
	}
	if le.Uint32(b[8:]) != headerLen {
		return nil, errors.New("unknown header")
	}
	n6, n4, np, nx := uint64(le.Uint32(b[24:])), uint64(le.Uint32(b[28:])), uint64(le.Uint32(b[32:])), int(le.Uint32(b[36:]))
	if want := headerLen + 12*n6 + 8*n4 + 8*np; le.Uint64(b[16:]) != want || uint64(len(b)) != want {
		return nil, fmt.Errorf("%d bytes, the header's counts need %d", len(b), want)
	}
	if fileSum(b) != [32]byte(b[offSum:]) {
		return nil, errors.New("damaged: the checksum does not match")
	}
	if n6 == 0 || n4 == 0 || np == 0 || nx > maxPrefix {
		return nil, errors.New("impossible counts")
	}
	t := &Table{rev: le.Uint32(b[12:])}
	for i, d := range []*DB{&t.Country, &t.ASN} {
		h := b[offDB+i*dbLen:][:dbLen]
		if h[0] > KindIPLocate || !zero(h[1:8]) || h[0] == KindAbsent && !zero(h) {
			return nil, fmt.Errorf("database %d", i)
		}
		*d = DB{h[0], le.Uint64(h[8:]), le.Uint64(h[16:]), string(bytes.TrimRight(h[24:], "\x00"))}
	}
	var there uint8
	if t.Country.Kind != KindAbsent {
		there |= FieldCountry
	}
	if t.ASN.Kind != KindAbsent {
		there |= FieldASN
	}
	if there == 0 {
		return nil, errors.New("no database")
	}
	t.Divided64 = int(le.Uint32(b[offDiv:]))
	if !zero(b[offPrefix+nx*prefixLen:offDiv]) || !zero(b[offDiv+4:headerLen]) {
		return nil, errors.New("unknown data in the header")
	}
	for i := range nx {
		h := b[offPrefix+i*prefixLen:][:prefixLen]
		p := netip.PrefixFrom(netip.AddrFrom16([16]byte(h)), int(h[16]))
		if h[16] == 0 || h[16] > 96 || p != p.Masked() || h[17] == 0 || h[17]&^there != 0 || !zero(h[18:]) ||
			i > 0 && !before(t.Prefixes[i-1].P, p) {
			return nil, fmt.Errorf("prefix %d", i)
		}
		t.Prefixes = append(t.Prefixes, Prefix{p, h[17]})
	}
	b = b[headerLen:]
	t.start6 = make([]uint64, n6)
	for i := range t.start6 {
		t.start6[i] = le.Uint64(b[8*i:])
		if (i == 0) != (t.start6[i] == 0) || i > 0 && t.start6[i] <= t.start6[i-1] {
			return nil, fmt.Errorf("IPv6 range %d is out of order", i)
		}
	}
	b = b[8*n6:]
	u32s := func(n uint64) []uint32 {
		s := make([]uint32, n)
		for i := range s {
			s[i] = le.Uint32(b[4*i:])
		}
		b = b[4*n:]
		return s
	}
	t.start4, t.val6, t.val4 = u32s(n4), u32s(n6), u32s(n4)
	for i, s := range t.start4 {
		if (i == 0) != (s == 0) || i > 0 && s <= t.start4[i-1] {
			return nil, fmt.Errorf("IPv4 range %d is out of order", i)
		}
	}
	for _, s := range [][]uint32{t.val6, t.val4} {
		for i, v := range s {
			if uint64(v) >= np {
				return nil, fmt.Errorf("range %d names pair %d of %d", i, v, np)
			}
		}
	}
	t.pairs = make([]pair, np)
	for i := range t.pairs {
		h := b[8*i:]
		p := pair{[2]byte(h), le.Uint32(h[4:])}
		if p.cc != [2]byte{} && !isCountry(p.cc) || h[2] != 0 || h[3] != 0 ||
			p.cc != [2]byte{} && t.Country.Kind == KindAbsent || p.asn != 0 && t.ASN.Kind == KindAbsent {
			return nil, fmt.Errorf("pair %d", i)
		}
		t.pairs[i] = p
	}
	return t, nil
}

// before is the order of the prefixes: by address, then by length.
func before(a, b netip.Prefix) bool {
	if a.Addr() != b.Addr() {
		return a.Addr().Less(b.Addr())
	}
	return a.Bits() < b.Bits()
}

func zero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func isCountry(cc [2]byte) bool {
	return cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z'
}
