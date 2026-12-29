// Package edgetables is the one file with every list the edge asks the daemon
// for: edge bans, client denies, fingerprint policies, vhost lockdowns,
// clearances taken back, user-agent rules, the clients CFM leaves alone and the
// trusted proxies (cfm-edge NATIVE-TABLES.md).
// Phase T0: the daemon writes it (internal/webdetector, edge_tables.go) and
// nothing reads it but `cfm edge tables`.
//
// A list the file does not have is "not reported", which is not an empty one.
package edgetables

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"

	"cfm/internal/ipkey"
)

// FileName is the file's name in the daemon's state directory; Path is where
// the production daemon has it.
const (
	FileName = "edge-tables.bin"
	Path     = "/var/lib/cfm/" + FileName
	// SparePath, in memory, has the file while the daemon cannot write Path (a
	// full disk). It goes with the daemon (its RuntimeDirectory).
	SparePath = "/run/cfm/" + FileName
)

// Newest loads the newer of path and spare, as cfm-edge does, and says whether it
// is the spare. An unusable spare counts for nothing.
func Newest(path, spare string) (t *Tables, isSpare bool, err error) {
	t, err = Load(path)
	if s, serr := Load(spare); serr == nil && (err != nil || s.Written > t.Written) {
		return s, true, nil
	}
	return t, false, err
}

// The layout, little endian unless said, everything not named 0:
//
//	0    magic "CFMTAB01"
//	8    u32 header length (512)
//	12   u32 0
//	16   u64 file length
//	24   u64 content number: goes up when a list changes, not when the file is
//	     only renewed
//	32   u64 written, Unix seconds
//	40   SHA-256 of the file with these 32 bytes zero
//	72   the first 6 lists, 32 bytes each: u8 there (1) or not (0, and then all 0),
//	     u8 mode (0 off, 1 log, 2 enforce), 6 bytes 0, u64 confirmed (Unix
//	     seconds: when the daemon last had the list itself; older than
//	     "written" when it is one kept from before its restart), 4 x u32
//	     record counts
//	264  u32 length of the strings, u32 0
//	272  2 more lists, as the first (a cfm-edge from before them refuses a
//	     file that has one: the daemon leaves them out for it)
//	336  0 up to 512
//	512  the records, list after list, section after section:
//	     bans          IPv4 addresses, IPv6 prefixes (/64 or /128)
//	     denies        countries, ASNs, IPv4 prefixes, IPv6 prefixes
//	     fingerprints  policies
//	     lockdown      hosts
//	     clearances    IPv4 addresses, IPv6 prefixes (/64 or /128)
//	     user agents   rules
//	     left alone    IPv4 prefixes, IPv6 prefixes
//	     proxies       IPv4 prefixes, IPv6 prefixes
//	     then the strings, one after the other in the order of their records
//
// "Confirmed" is the daemon's word for its own list. It says nothing of when
// the policies were last pulled from cfm-web.
//
// The records, each with its expiry (u32 Unix seconds, 0 = until it is taken
// out; the entry holds while the expiry is later than now, not at it):
//
//	IPv4 address   u32 address, expiry
//	IPv4 prefix    u32 address, expiry, u8 length, 3 bytes 0
//	IPv6 prefix    16 bytes address in network byte order, expiry, u8 length, 3 bytes 0
//	country        2 letters A-Z, 2 bytes 0, expiry
//	ASN            u32, expiry
//	fingerprint    u32 id (its 8 hex digits as a number), expiry, u8 action
//	               (1 challenge, 2 challenge_v2, 3 deny), u8 confirm, 2 bytes 0
//	host           u32 offset, u32 length, expiry
//	user agent     u32 offset, u32 length, expiry, u8 action (1 throttle,
//	               2 block), 3 bytes 0
//
// Each section ascends strictly by its key (a prefix: address, then length; a
// string: its bytes), so a reader searches it. A prefix has no bit set after
// its length. An expired record may be there: a reader compares.
//
// The prefixes of the last two lists have no expiry and lie apart from each other: one
// inside another is left out, so a reader needs one search.
//
// What a client is looked up by: in the bans, its address and an IPv6 one's
// /64; in the clearances, its address only, as listed.
const (
	Magic     = "CFMTAB01"
	headerLen = 512
	offSum    = 40
	offLists  = 72
	listLen   = 32
	nFirst    = 6
	offStr    = offLists + nFirst*listLen
	offLater  = offStr + 8

	// MaxString bounds a host or a user agent.
	MaxString = 1024
)

const (
	lBan = iota
	lDeny
	lFP
	lLock
	lRevoked
	lUA
	lAlone
	lProxies
	nLists
)

const (
	recV4      = 8
	recNet4    = 12
	recV6      = 24
	recCountry = 8
	recASN     = 8
	recFP      = 12
	recHost    = 12
	recUA      = 16
)

// recs is each list's sections, as record sizes.
var recs = [nLists][]int{
	lBan:     {recV4, recV6},
	lDeny:    {recCountry, recASN, recNet4, recV6},
	lFP:      {recFP},
	lLock:    {recHost},
	lRevoked: {recV4, recV6},
	lUA:      {recUA},
	lAlone:   {recNet4, recV6},
	lProxies: {recNet4, recV6},
}

// entry is where a list's part of the header is.
func entry(l int) int {
	if l < nFirst {
		return offLists + l*listLen
	}
	return offLater + (l-nFirst)*listLen
}

// Mode is what the edge does with a match.
type Mode uint8

const (
	Off     Mode = 0
	Log     Mode = 1
	Enforce Mode = 2
)

func (m Mode) String() string {
	switch m {
	case Off:
		return "off"
	case Log:
		return "log"
	}
	return "enforce"
}

// ModeOf reads a mode's name; one it does not know only logs.
func ModeOf(s string) Mode {
	switch s {
	case "enforce":
		return Enforce
	case "off":
		return Off
	}
	return Log
}

// Head is what every list has. Expiries below are Unix seconds, 0 = none.
type Head struct {
	Mode      Mode
	Confirmed int64
}

// Addrs is a list of addresses and IPv6 /64s, as ipkey prints them.
type Addrs struct {
	Head
	Until map[string]int64
}

// Denies are the operator's client denies.
type Denies struct {
	Head
	Country map[string]int64
	ASN     map[string]int64
	Net     map[string]int64
}

// Policy is a fingerprint's: Action is challenge, challenge_v2 or deny.
type Policy struct {
	Action  string
	Confirm bool
	Until   int64
}

// Policies are the armed fingerprint policies, by the 8 hex digit id.
type Policies struct {
	Head
	ByID map[string]Policy
}

// Hosts are the vhosts in lockdown.
type Hosts struct {
	Head
	Until map[string]int64
}

// UARule is a user agent's emergency rule: Action is throttle or block.
type UARule struct {
	Action string
	Until  int64
}

// UARules are the emergency rules, by the normalized user agent.
type UARules struct {
	Head
	Rules map[string]UARule
}

// Nets is a list of networks, sorted and apart from each other (Apart).
type Nets struct {
	Head
	Nets []netip.Prefix
}

// Tables is a whole file. A nil list is not reported.
type Tables struct {
	Seq     uint64
	Written int64

	Bans     *Addrs
	Denies   *Denies
	Policies *Policies
	Lockdown *Hosts
	Revoked  *Addrs
	UA       *UARules
	Alone    *Nets // the clients CFM leaves alone: this server's addresses, IGNORE_IPS, IGNORE_NETS
	Proxies  *Nets // the trusted proxies' ranges
}

var (
	fpActions = []string{1: "challenge", 2: "challenge_v2", 3: "deny"}
	uaActions = []string{1: "throttle", 2: "block"}
)

func actionCode(names []string, s string) (uint8, bool) {
	if s == "" {
		return 0, false
	}
	i := slices.Index(names, s)
	return uint8(max(i, 0)), i > 0
}

// expiry is an expiry on the wire. One that has a value never becomes 0.
func expiry(t int64) uint32 {
	if t == 0 {
		return 0
	}
	return uint32(min(max(t, 1), math.MaxUint32))
}

var le = binary.LittleEndian

// v4rec and v6rec are the sortable forms of an address list.
type v4rec struct{ addr, exp uint32 }
type v6rec struct {
	p   netip.Prefix
	exp uint32
}

func cmpPrefix(a, b netip.Prefix) int {
	return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
}

// Encode writes the file. left counts the entries that have no form in it (no
// address, an unknown action): they are left out, never guessed.
func (t *Tables) Encode() (file []byte, left int) {
	b := make([]byte, headerLen, headerLen+recV4*1024)
	copy(b, Magic)
	le.PutUint32(b[8:], headerLen)
	le.PutUint64(b[24:], t.Seq)
	le.PutUint64(b[32:], uint64(max(t.Written, 0)))
	var str []byte

	list := func(l int, h Head, counts ...int) {
		e := b[entry(l):]
		e[0], e[1] = 1, uint8(h.Mode)
		le.PutUint64(e[8:], uint64(max(h.Confirmed, 0)))
		for i, n := range counts {
			le.PutUint32(e[16+4*i:], uint32(n))
		}
	}
	u32 := func(v uint32) { b = le.AppendUint32(b, v) }
	put6 := func(v []v6rec) {
		for _, r := range v {
			a := r.p.Addr().As16()
			b = append(b, a[:]...)
			u32(r.exp)
			b = append(b, uint8(r.p.Bits()), 0, 0, 0)
		}
	}
	addrs := func(l int, a *Addrs) {
		if a == nil {
			return
		}
		v4 := make([]v4rec, 0, len(a.Until))
		var v6 []v6rec
		for k, until := range a.Until {
			p, ok := parsePrefix(k)
			switch {
			case !ok, p.Addr().Is4() && p.Bits() != 32, p.Addr().Is6() && p.Bits() != 64 && p.Bits() != 128:
				left++
			case p.Addr().Is4():
				v4 = append(v4, v4rec{be4(p), expiry(until)})
			default:
				v6 = append(v6, v6rec{p, expiry(until)})
			}
		}
		v4, v6 = uniq4(v4), uniq6(v6)
		list(l, a.Head, len(v4), len(v6))
		for _, r := range v4 {
			u32(r.addr)
			u32(r.exp)
		}
		put6(v6)
	}

	addrs(lBan, t.Bans)
	if d := t.Denies; d != nil {
		var cc []string
		for _, k := range sortedKeys(d.Country) {
			if len(k) == 2 && upper(k[0]) && upper(k[1]) {
				cc = append(cc, k)
			} else {
				left++
			}
		}
		var asn []v4rec
		for k, until := range d.ASN {
			if n, err := strconv.ParseUint(k, 10, 32); err == nil && n != 0 {
				asn = append(asn, v4rec{uint32(n), expiry(until)})
			} else {
				left++
			}
		}
		asn = uniq4(asn)
		var n4, n6 []v6rec
		for k, until := range d.Net {
			p, ok := parsePrefix(k)
			switch {
			case !ok:
				left++
			case p.Addr().Is4():
				n4 = append(n4, v6rec{p, expiry(until)})
			default:
				n6 = append(n6, v6rec{p, expiry(until)})
			}
		}
		n4, n6 = uniq6(n4), uniq6(n6)
		list(lDeny, d.Head, len(cc), len(asn), len(n4), len(n6))
		for _, k := range cc {
			b = append(b, k[0], k[1], 0, 0)
			u32(expiry(d.Country[k]))
		}
		for _, r := range asn {
			u32(r.addr)
			u32(r.exp)
		}
		for _, r := range n4 {
			u32(be4(r.p))
			u32(r.exp)
			b = append(b, uint8(r.p.Bits()), 0, 0, 0)
		}
		put6(n6)
	}
	if p := t.Policies; p != nil {
		at, n := len(b), 0
		for _, id := range sortedKeys(p.ByID) { // lower-case hex of one length: the order of the numbers
			v := p.ByID[id]
			num, err := strconv.ParseUint(id, 16, 32)
			act, ok := actionCode(fpActions, v.Action)
			if err != nil || fmt.Sprintf("%08x", num) != id || !ok {
				left++
				continue
			}
			u32(uint32(num))
			u32(expiry(v.Until))
			b = append(b, act, bit(v.Confirm), 0, 0)
		}
		n = (len(b) - at) / recFP
		list(lFP, p.Head, n)
	}
	text := func(s string, until int64) bool {
		if s == "" || len(s) > MaxString {
			left++
			return false
		}
		u32(uint32(len(str)))
		u32(uint32(len(s)))
		u32(expiry(until))
		str = append(str, s...)
		return true
	}
	if h := t.Lockdown; h != nil {
		n := 0
		for _, k := range sortedKeys(h.Until) {
			if text(k, h.Until[k]) {
				n++
			}
		}
		list(lLock, h.Head, n)
	}
	addrs(lRevoked, t.Revoked)
	if u := t.UA; u != nil {
		n := 0
		for _, k := range sortedKeys(u.Rules) {
			act, ok := actionCode(uaActions, u.Rules[k].Action)
			if !ok {
				left++
				continue
			}
			if text(k, u.Rules[k].Until) {
				b = append(b, act, 0, 0, 0)
				n++
			}
		}
		list(lUA, u.Head, n)
	}
	nets := func(l int, n *Nets) {
		if n == nil {
			return
		}
		v, no := Apart(n.Nets)
		left += no
		six := slices.IndexFunc(v, func(p netip.Prefix) bool { return p.Addr().Is6() })
		if six < 0 {
			six = len(v)
		}
		list(l, n.Head, six, len(v)-six)
		for _, p := range v[:six] {
			u32(be4(p))
			u32(0)
			b = append(b, uint8(p.Bits()), 0, 0, 0)
		}
		for _, p := range v[six:] {
			put6([]v6rec{{p, 0}})
		}
	}
	nets(lAlone, t.Alone)
	nets(lProxies, t.Proxies)
	le.PutUint32(b[offStr:], uint32(len(str)))
	b = append(b, str...)
	le.PutUint64(b[16:], uint64(len(b)))
	sum := sha256.Sum256(b)
	copy(b[offSum:], sum[:])
	return b, left
}

// SameLists reports whether two files hold the same lists: all but the content
// number, the time written and each list's confirmed time.
func SameLists(a, b []byte) bool {
	if len(a) != len(b) || len(a) < headerLen {
		return false
	}
	ha, hb := bytes.Clone(a[:headerLen]), bytes.Clone(b[:headerLen])
	for _, h := range [][]byte{ha, hb} {
		clear(h[24:offLists])
		for l := range nLists {
			clear(h[entry(l)+8:][:8])
		}
	}
	return bytes.Equal(ha, hb) && bytes.Equal(a[headerLen:], b[headerLen:])
}

// Decode reads a file and checks every rule of the layout: what it accepts,
// Encode writes again byte for byte.
func Decode(file []byte) (*Tables, error) {
	if len(file) < headerLen || string(file[:8]) != Magic {
		return nil, errors.New("not an edge tables file")
	}
	if le.Uint32(file[8:]) != headerLen || le.Uint64(file[16:]) != uint64(len(file)) {
		return nil, fmt.Errorf("a header of %d bytes and a length of %d in a file of %d",
			le.Uint32(file[8:]), le.Uint64(file[16:]), len(file))
	}
	h := sha256.New()
	h.Write(file[:offSum])
	h.Write(make([]byte, 32))
	h.Write(file[offSum+32:])
	if !bytes.Equal(h.Sum(nil), file[offSum:offSum+32]) {
		return nil, errors.New("the checksum does not match")
	}

	// The sections' places first: nothing is read past the end.
	var sec [nLists][4][]byte
	at := uint64(headerLen)
	for l, sizes := range recs {
		e := file[entry(l):]
		for i := range 4 {
			n := uint64(le.Uint32(e[16+4*i:]))
			if i >= len(sizes) {
				if n != 0 {
					return nil, fmt.Errorf("list %d counts a section it does not have", l)
				}
				continue
			}
			end := at + n*uint64(sizes[i])
			if end > uint64(len(file)) {
				return nil, fmt.Errorf("list %d ends after the file", l)
			}
			sec[l][i], at = file[at:end], end
		}
	}
	str := file[at:]
	if uint64(le.Uint32(file[offStr:])) != uint64(len(str)) {
		return nil, errors.New("the strings' length is not what is left")
	}

	t := &Tables{Seq: le.Uint64(file[24:]), Written: int64(le.Uint64(file[32:]))}
	var used uint32
	text := func(r []byte) string {
		off, n := le.Uint32(r), le.Uint32(r[4:])
		if off != used || uint64(off)+uint64(n) > uint64(len(str)) {
			used = math.MaxUint32
			return ""
		}
		used += n
		return string(str[off : off+n])
	}
	addrs := func(h Head, l int) *Addrs {
		a := &Addrs{h, map[string]int64{}}
		for r := range slices.Chunk(sec[l][0], recV4) {
			a.Until[from4(r).String()] = int64(le.Uint32(r[4:]))
		}
		for r := range slices.Chunk(sec[l][1], recV6) {
			a.Until[key6(r)] = int64(le.Uint32(r[16:]))
		}
		return a
	}
	name := func(names []string, c uint8) string {
		if int(c) < len(names) {
			return names[c]
		}
		return ""
	}
	for l := range nLists {
		e := file[entry(l):]
		if e[0] == 0 {
			continue
		}
		h := Head{Mode(e[1]), int64(le.Uint64(e[8:]))}
		if h.Mode > Enforce {
			return nil, fmt.Errorf("list %d has mode %d", l, h.Mode)
		}
		switch l {
		case lBan:
			t.Bans = addrs(h, l)
		case lRevoked:
			t.Revoked = addrs(h, l)
		case lDeny:
			d := &Denies{h, map[string]int64{}, map[string]int64{}, map[string]int64{}}
			for r := range slices.Chunk(sec[l][0], recCountry) {
				d.Country[string(r[:2])] = int64(le.Uint32(r[4:]))
			}
			for r := range slices.Chunk(sec[l][1], recASN) {
				d.ASN[strconv.FormatUint(uint64(le.Uint32(r)), 10)] = int64(le.Uint32(r[4:]))
			}
			for r := range slices.Chunk(sec[l][2], recNet4) {
				d.Net[netip.PrefixFrom(from4(r), int(r[8])).String()] = int64(le.Uint32(r[4:]))
			}
			for r := range slices.Chunk(sec[l][3], recV6) {
				d.Net[netip.PrefixFrom(netip.AddrFrom16([16]byte(r)), int(r[20])).String()] = int64(le.Uint32(r[16:]))
			}
			t.Denies = d
		case lFP:
			p := &Policies{h, map[string]Policy{}}
			for r := range slices.Chunk(sec[l][0], recFP) {
				p.ByID[fmt.Sprintf("%08x", le.Uint32(r))] = Policy{name(fpActions, r[8]), r[9] == 1, int64(le.Uint32(r[4:]))}
			}
			t.Policies = p
		case lLock:
			v := &Hosts{h, map[string]int64{}}
			for r := range slices.Chunk(sec[l][0], recHost) {
				v.Until[text(r)] = int64(le.Uint32(r[8:]))
			}
			t.Lockdown = v
		case lUA:
			u := &UARules{h, map[string]UARule{}}
			for r := range slices.Chunk(sec[l][0], recUA) {
				u.Rules[text(r)] = UARule{name(uaActions, r[12]), int64(le.Uint32(r[8:]))}
			}
			t.UA = u
		case lAlone, lProxies:
			n := &Nets{h, []netip.Prefix{}}
			for r := range slices.Chunk(sec[l][0], recNet4) {
				n.Nets = append(n.Nets, netip.PrefixFrom(from4(r), int(r[8])))
			}
			for r := range slices.Chunk(sec[l][1], recV6) {
				n.Nets = append(n.Nets, netip.PrefixFrom(netip.AddrFrom16([16]byte(r)), int(r[20])))
			}
			if l == lAlone {
				t.Alone = n
			} else {
				t.Proxies = n
			}
		}
	}
	// Order, padding, host bits, action codes and the rest in one: only a file
	// Encode would write is a good one.
	if again, left := t.Encode(); left != 0 || !bytes.Equal(again, file) {
		return nil, errors.New("not as the daemon writes it (order, padding or a value)")
	}
	return t, nil
}

// Load reads the file at path.
func Load(path string) (*Tables, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	t, err := Decode(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return t, nil
}

// At is the entry of exactly this address: the lookup of a clearance taken back.
func (a *Addrs) At(ip netip.Addr, now int64) (key string, until int64) {
	if a == nil {
		return "", 0
	}
	k := ip.Unmap().WithZone("").String()
	if until, ok := a.Until[k]; ok && (until == 0 || until > now) {
		return k, until
	}
	return "", 0
}

// Find is the entry of an address in the list, under its address or its
// client's /64, the lookup of a ban; "" when there is none live at now.
func (a *Addrs) Find(ip netip.Addr, now int64) (key string, until int64) {
	if k, until := a.At(ip, now); k != "" || a == nil {
		return k, until
	}
	k := ipkey.Client(ip.Unmap().WithZone("").String())
	if until, ok := a.Until[k]; ok && (until == 0 || until > now) {
		return k, until
	}
	return "", 0
}

// Apart sorts networks and leaves out each that lies in another. no counts the ones that
// are none.
func Apart(nets []netip.Prefix) (out []netip.Prefix, no int) {
	v := make([]netip.Prefix, 0, len(nets))
	for _, p := range nets {
		if p.IsValid() && !p.Addr().Is4In6() {
			v = append(v, p.Masked())
		} else {
			no++
		}
	}
	slices.SortFunc(v, cmpPrefix)
	out = v[:0]
	for _, p := range v {
		if n := len(out); n == 0 || !out[n-1].Overlaps(p) {
			out = append(out, p)
		}
	}
	return out, no
}

// Of is the network of the list that holds ip.
func (n *Nets) Of(ip netip.Addr) (netip.Prefix, bool) {
	if n != nil {
		ip = ip.Unmap().WithZone("")
		for _, p := range n.Nets {
			if p.Contains(ip) {
				return p, true
			}
		}
	}
	return netip.Prefix{}, false
}

func upper(c byte) bool { return c >= 'A' && c <= 'Z' }

func bit(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	slices.Sort(k)
	return k
}

// parsePrefix reads an address or a prefix; an IPv4-mapped one as IPv4.
func parsePrefix(s string) (netip.Prefix, bool) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap().WithZone("")
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, false
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), true
}

func be4(p netip.Prefix) uint32 {
	a := p.Addr().As4()
	return binary.BigEndian.Uint32(a[:])
}

func from4(r []byte) netip.Addr {
	var a [4]byte
	binary.BigEndian.PutUint32(a[:], le.Uint32(r))
	return netip.AddrFrom4(a)
}

func key6(r []byte) string {
	a := netip.AddrFrom16([16]byte(r))
	if r[20] == 128 {
		return a.String()
	}
	return netip.PrefixFrom(a, int(r[20])).String()
}

// longer is the later of two expiries, 0 (none) the latest.
func longer(a, b uint32) uint32 {
	if a == 0 || b == 0 {
		return 0
	}
	return max(a, b)
}

// uniq4 and uniq6 sort by key; two spellings of one key keep the longer expiry.
func uniq4(v []v4rec) []v4rec {
	slices.SortFunc(v, func(a, b v4rec) int { return cmp.Compare(a.addr, b.addr) })
	out := v[:0]
	for _, r := range v {
		if n := len(out); n > 0 && out[n-1].addr == r.addr {
			out[n-1].exp = longer(out[n-1].exp, r.exp)
			continue
		}
		out = append(out, r)
	}
	return out
}

func uniq6(v []v6rec) []v6rec {
	slices.SortFunc(v, func(a, b v6rec) int { return cmpPrefix(a.p, b.p) })
	out := v[:0]
	for _, r := range v {
		if n := len(out); n > 0 && out[n-1].p == r.p {
			out[n-1].exp = longer(out[n-1].exp, r.exp)
			continue
		}
		out = append(out, r)
	}
	return out
}
