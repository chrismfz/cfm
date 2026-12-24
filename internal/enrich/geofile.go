package enrich

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"github.com/oschwald/maxminddb-golang"
	"golang.org/x/sys/unix"
)

// GeoFile is one geo database opened to be read whole, for the table the
// edge looks addresses up in (internal/edgegeo). A record is read by the same
// code as a lookup's (geoDB), so the table answers what the daemon answers.
type GeoFile struct {
	Path string
	// Type and Build are the database's own metadata; Size is the file's.
	Type  string
	Build uint64
	Size  int64
	// IPLocate says which of the two schemas it has.
	IPLocate bool

	db   geoDB
	r    *maxminddb.Reader
	tree []byte // the file, mapped: maxminddb does not hand out its own
}

// GeoFileNames are the files a reader looks for in each directory.
const (
	ASNFileName     = asnFile
	CountryFileName = cityFile
)

// FindGeoFile returns the first file of that name in dirs, "" when there is
// none. One that does not open is an error, and the next directory is not
// tried: a reader that starts now would go on to it, but one that runs keeps
// what it has loaded, and the next directory's copy can be a year old
// (/etc/cfm on titan).
func FindGeoFile(dirs []string, name string) (string, error) {
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if _, err := os.Stat(p); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return "", err
		}
		db, err := openGeoDBQuiet(p)
		if err != nil {
			return "", fmt.Errorf("%s: %w", p, err)
		}
		_ = db.Close()
		return p, nil
	}
	return "", nil
}

// OpenGeoFile opens a database of either schema.
func OpenGeoFile(path string) (*GeoFile, error) {
	f, err := os.Open(path) // #nosec G304 -- the updater's file, or the operator's argument
	if err != nil {
		return nil, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Size() == 0 {
		return nil, fmt.Errorf("%s: not a database", path)
	}
	db, err := openGeoDBQuiet(path)
	if err != nil {
		return nil, err
	}
	g := &GeoFile{Path: path, Size: before.Size(), db: db}
	switch x := db.(type) {
	case maxmindDB:
		g.r = x.r
	case iplocateDB:
		g.r, g.IPLocate = x.r, true
	default:
		_ = db.Close()
		return nil, fmt.Errorf("%s: unknown reader", path)
	}
	// db opened the path by itself: the mapping below must be the same file.
	if after, err := os.Stat(path); err != nil || !os.SameFile(before, after) {
		_ = db.Close()
		return nil, fmt.Errorf("%s was replaced while it was opened", path)
	}
	g.Type, g.Build = g.r.Metadata.DatabaseType, uint64(g.r.Metadata.BuildEpoch)
	g.tree, err = unix.Mmap(int(f.Fd()), 0, int(before.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return g, nil
}

// Close unmaps the file; nothing of g may be used after it.
func (g *GeoFile) Close() {
	_ = unix.Munmap(g.tree)
	_ = g.db.Close()
	g.tree = nil
}

// Country is the ISO code the daemon has for ip, "" for none.
func (g *GeoFile) Country(ip net.IP) string {
	iso, _, _, ok := g.db.country(ip)
	if !ok {
		return ""
	}
	return iso
}

// ASN is the AS number the daemon has for ip, 0 for none.
func (g *GeoFile) ASN(ip net.IP) uint {
	n, _, _ := g.db.asn(ip)
	return n
}

// Largest64 returns an address in the largest part of ip's /64 (the first one
// of that size), nil when the database does not divide that /64. It asks the
// database's own lookup, not Ranges' code, because it is what a table built
// from Ranges is checked with.
func (g *GeoFile) Largest64(ip net.IP) net.IP {
	if ip.To4() != nil || len(ip) != net.IPv6len {
		return nil
	}
	var none struct{}
	best, size := net.IP(nil), 129
	at := append(append(net.IP(nil), ip[:8]...), make(net.IP, 8)...)
	for {
		n, _, err := g.r.LookupNetwork(at, &none)
		if err != nil || n == nil {
			return nil
		}
		ones, bits := n.Mask.Size()
		if bits == 32 { // ::ffff:0:0/96 is looked up as IPv4
			ones += 96
		}
		if ones <= 64 {
			return nil
		}
		if ones < size {
			best, size = append(net.IP(nil), at...), ones
		}
		// the first address after this part
		i := (ones - 1) / 8
		for k := i + 1; k < 16; k++ {
			at[k] = 0
		}
		step := byte(1) << (7 - (ones-1)%8)
		at[i] &^= step - 1
		at[i] += step
		for carry := at[i] < step; carry; {
			if i--; i < 8 {
				return best
			}
			at[i]++
			carry = at[i] == 0
		}
	}
}

// Networks calls fn for every network that has a record, wherever the file
// has it: IPv4 comes once for every prefix that stands for it. It walks with
// maxminddb's own iterator, not with Ranges' code, because it is what a table
// built from Ranges is checked with.
func (g *GeoFile) Networks(fn func(*net.IPNet) error) error {
	n := g.r.Networks()
	for n.Next() {
		var none struct{}
		ipn, err := n.Network(&none)
		if err != nil {
			return err
		}
		if err := fn(ipn); err != nil {
			return err
		}
	}
	return n.Err()
}

// Range4 and Range6 start a run of addresses with one value; the run ends
// where the next one starts. An IPv6 start is the address' upper 64 bits.
type (
	Range4 struct{ Start, Value uint32 }
	Range6 struct {
		Start uint64
		Value uint32
	}
)

// GeoRanges is a whole database: every IPv4 and every IPv6 address has a run,
// 0 is "no record".
type GeoRanges struct {
	V4 []Range4
	V6 []Range6
	// IPv4At are the IPv6 prefixes the file points at its IPv4 part (::/96,
	// and what its writer chose: MaxMind's 2002::/16 and 2001::/32). The four
	// bytes after the prefix are the IPv4 address. V6 has 0 there.
	// ::ffff:0:0/96 is never among them: a lookup takes such an address for
	// IPv4 before it opens the tree.
	IPv4At []netip.Prefix
	// Divided64 counts the /64s (IPv4's prefixes apart) that do not have one
	// answer: V6 has their largest part's for all of it. A part without a
	// record counts as any other. Not the records: one /64 of IPLocate's can
	// hold a hundred of them.
	Divided64 int
}

// Ranges reads the whole database. value is called once for each distinct
// record, with an address that has it.
func (g *GeoFile) Ranges(value func(net.IP) (uint32, error)) (*GeoRanges, error) {
	w, err := g.walk()
	if err != nil {
		return nil, err
	}
	w.value, w.seen, w.out = value, map[uint]uint32{}, &GeoRanges{}
	// IPv4 may be there several times, and each time is walked once at most.
	// A damaged tree whose nodes point back would never end.
	w.budget = 4 * uint64(w.count)
	if err := w.walk4(w.v4, 0, 0); err != nil {
		return nil, err
	}
	if g.r.Metadata.IPVersion == 4 {
		w.out.V6 = []Range6{{}}
		return w.out, nil
	}
	return w.out, w.walk6(0, 0, 0)
}

// walk is a walk of the tree, ready at IPv4's start.
func (g *GeoFile) walk() (*geoWalk, error) {
	m := g.r.Metadata
	w := &geoWalk{tree: g.tree, count: m.NodeCount, size: m.RecordSize}
	if w.size != 24 && w.size != 28 && w.size != 32 {
		return nil, fmt.Errorf("record size %d", w.size)
	}
	if w.count == 0 || w.count > uint(len(g.tree))/(w.size/4) {
		return nil, errors.New("the search tree is longer than the file")
	}
	switch m.IPVersion {
	case 4:
	case 6:
		for i := 0; i < 96 && w.v4 < w.count; i++ {
			w.v4 = w.child(w.v4, 0)
		}
	default:
		return nil, fmt.Errorf("IP version %d", m.IPVersion)
	}
	return w, nil
}

// InIPv4 says that the database answers this 16 byte address from its IPv4
// part.
func (g *GeoFile) InIPv4(ip net.IP) bool {
	if ip.To4() != nil {
		return true
	}
	w, err := g.walk()
	if err != nil || g.r.Metadata.IPVersion == 4 || w.v4 >= w.count {
		return false
	}
	for node, i := uint(0), 0; i <= 96 && node < w.count; i++ {
		if node == w.v4 {
			return true
		}
		node = w.child(node, int(ip[i/8]>>(7-i%8))&1)
	}
	return false
}

type geoWalk struct {
	tree   []byte
	count  uint // a node below it, "no record" at it, a record above it
	size   uint
	v4     uint // where IPv4 starts
	budget uint64
	value  func(net.IP) (uint32, error)
	seen   map[uint]uint32
	out    *GeoRanges
}

func (w *geoWalk) child(node uint, bit int) uint {
	b := w.tree[node*w.size/4:]
	switch w.size {
	case 24:
		b = b[3*bit:]
		return uint(b[0])<<16 | uint(b[1])<<8 | uint(b[2])
	case 28:
		if bit == 0 {
			return uint(b[3]&0xf0)<<20 | uint(b[0])<<16 | uint(b[1])<<8 | uint(b[2])
		}
		return uint(b[3]&0x0f)<<24 | uint(b[4])<<16 | uint(b[5])<<8 | uint(b[6])
	default:
		b = b[4*bit:]
		return uint(b[0])<<24 | uint(b[1])<<16 | uint(b[2])<<8 | uint(b[3])
	}
}

func (w *geoWalk) spend() error {
	if w.budget == 0 {
		return errors.New("the search tree does not end")
	}
	w.budget--
	return nil
}

// record is the value of a leaf.
func (w *geoWalk) record(leaf uint, ip net.IP) (uint32, error) {
	if leaf == w.count {
		return 0, nil
	}
	v, ok := w.seen[leaf]
	if !ok {
		var err error
		if v, err = w.value(ip); err != nil {
			return 0, fmt.Errorf("%s: %w", ip, err)
		}
		w.seen[leaf] = v
	}
	return v, nil
}

func (w *geoWalk) walk4(node uint, addr uint32, depth int) error {
	if err := w.spend(); err != nil {
		return err
	}
	if node >= w.count {
		v, err := w.record(node, net.IPv4(byte(addr>>24), byte(addr>>16), byte(addr>>8), byte(addr)))
		if err != nil {
			return err
		}
		if n := len(w.out.V4); n == 0 || w.out.V4[n-1].Value != v {
			w.out.V4 = append(w.out.V4, Range4{addr, v})
		}
		return nil
	}
	if depth == 32 {
		return errors.New("the search tree is deeper than an IPv4 address")
	}
	if err := w.walk4(w.child(node, 0), addr, depth+1); err != nil {
		return err
	}
	return w.walk4(w.child(node, 1), addr|1<<(31-depth), depth+1)
}

func (w *geoWalk) put6(hi uint64, v uint32) {
	if n := len(w.out.V6); n == 0 || w.out.V6[n-1].Value != v {
		w.out.V6 = append(w.out.V6, Range6{hi, v})
	}
}

// ipv4At notes that node, at this prefix, is where IPv4 starts.
func (w *geoWalk) ipv4At(node uint, hi, lo uint64, depth int) bool {
	if node != w.v4 || w.v4 >= w.count || depth > 96 {
		return false
	}
	w.out.IPv4At = append(w.out.IPv4At, netip.PrefixFrom(addr6(hi, lo), depth))
	return true
}

func (w *geoWalk) walk6(node uint, hi uint64, depth int) error {
	if err := w.spend(); err != nil {
		return err
	}
	switch {
	case w.ipv4At(node, hi, 0, depth):
		w.put6(hi, 0)
		return nil
	case node >= w.count:
		v, err := w.record(node, addr6(hi, 0).AsSlice())
		if err != nil {
			return err
		}
		w.put6(hi, v)
		return nil
	case depth == 64:
		var b block64
		if err := w.below64(node, hi, 0, depth, &b); err != nil {
			return err
		}
		w.put6(hi, b.value)
		for v := range b.values {
			if v != b.value {
				w.out.Divided64++
				break
			}
		}
		return nil
	}
	if err := w.walk6(w.child(node, 0), hi, depth+1); err != nil {
		return err
	}
	return w.walk6(w.child(node, 1), hi|1<<(63-depth), depth+1)
}

// block64 is what one /64 holds when it is divided further.
type block64 struct {
	depth  int             // of its largest part, 0 = none yet
	value  uint32          // that part's
	values map[uint32]bool // of all its parts, one without a record included
}

// below64 reads a divided /64: it looks for IPv4's prefixes (::/96 is one)
// and for the value of the largest part.
func (w *geoWalk) below64(node uint, hi, lo uint64, depth int, b *block64) error {
	if err := w.spend(); err != nil {
		return err
	}
	switch {
	case hi == 0 && depth == 96 && lo == 0xffff<<32: // see IPv4At
		return nil
	case w.ipv4At(node, hi, lo, depth):
		return nil
	case node >= w.count:
		v, err := w.record(node, addr6(hi, lo).AsSlice())
		if err != nil {
			return err
		}
		if b.depth == 0 || depth < b.depth {
			b.depth, b.value = depth, v
		}
		if b.values == nil {
			b.values = map[uint32]bool{}
		}
		b.values[v] = true
		return nil
	case depth == 128:
		return errors.New("the search tree is deeper than an IPv6 address")
	}
	if err := w.below64(w.child(node, 0), hi, lo, depth+1, b); err != nil {
		return err
	}
	return w.below64(w.child(node, 1), hi, lo|1<<(127-depth), depth+1, b)
}

func addr6(hi, lo uint64) netip.Addr {
	var b [16]byte
	for i := range 8 {
		b[i], b[8+i] = byte(hi>>(56-8*i)), byte(lo>>(56-8*i))
	}
	return netip.AddrFrom16(b)
}
