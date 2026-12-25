package edgegeo

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"

	"cfm/internal/enrich"
)

// Mismatch is an address the table and the databases answer differently.
type Mismatch struct {
	IP              string
	Table, Database Answer
}

func (m Mismatch) String() string {
	return fmt.Sprintf("%s: table %q AS%d, databases %q AS%d", m.IP, m.Table.Country, m.Table.ASN, m.Database.Country, m.Database.ASN)
}

// CheckResult is what a comparison saw.
type CheckResult struct {
	Networks   int // networks walked, over both databases
	IPv4, IPv6 int // addresses compared
	Wrong      int
	First      []Mismatch // ten of them
	// Below64 are the differences the format has by design: the database
	// divides a /64, and the table has the answer of its largest part.
	Below64 int

	divided [2]lastDivided // the country database's, the ASN database's
}

// lastDivided keeps Largest64's last answer: the addresses come in order, and
// a /64 in many parts takes it long.
type lastDivided struct {
	net [8]byte
	is  bool
	at  net.IP
}

func (r *CheckResult) one(t *Table, s *Sources, ip net.IP) {
	if ip.To4() != nil {
		r.IPv4++
	} else {
		r.IPv6++
	}
	got, _ := t.Lookup(ip)
	want := s.answer(ip)
	switch {
	case got == want:
	case (got.Country == want.Country || r.divided[0].largest(s.Country, ip, func(at net.IP) bool { c, _ := countryOf(s.Country, at); return c == got.Country })) &&
		(got.ASN == want.ASN || r.divided[1].largest(s.ASN, ip, func(at net.IP) bool { n, _ := asnOf(s.ASN, at); return n == got.ASN })):
		r.Below64++
	default:
		r.Wrong++
		if len(r.First) < 10 {
			r.First = append(r.First, Mismatch{ip.String(), got, want})
		}
	}
}

// largest says that this field's own database divides ip's /64, and that the
// table's value is the one of its largest part. An address the database
// answers from its IPv4 part has no such excuse; the database is asked, for the
// table under test may be what is wrong about it.
func (l *lastDivided) largest(g *enrich.GeoFile, ip net.IP, has func(net.IP) bool) bool {
	if g == nil || g.InIPv4(ip) {
		return false
	}
	if n := [8]byte(ip); !l.is || n != l.net {
		*l = lastDivided{n, true, g.Largest64(ip)}
	}
	return l.at != nil && has(l.at)
}

// Check compares t with the databases at every address where either can
// change its answer: for every network of both databases its first and last
// address and the ones next to them, and for the table every start of a range
// (an IPv4 one also under each prefix that stands for IPv4) and both ends of
// each of those prefixes. Between two such
// addresses neither side changes, so no difference anywhere means the same
// answer everywhere. The networks come from the database reader's own walk.
//
// It uses up to half the machine's cores, eight at most.
func Check(t *Table, s *Sources) (*CheckResult, error) {
	const batch = 4096
	type job struct {
		networks int
		ips      []net.IP
	}
	work := make(chan job, 8)
	res := make([]CheckResult, min(max(runtime.NumCPU()/2, 1), 8))
	errs := make([]error, len(res)+1)
	var wg sync.WaitGroup
	for i := range res {
		wg.Go(func() {
			for j := range work { // to the end, or the walk below would wait
				if errs[i] != nil {
					continue
				}
				errs[i] = guarded(func() error {
					res[i].Networks += j.networks
					for _, ip := range j.ips {
						res[i].one(t, s, ip)
					}
					return nil
				})
			}
		})
	}
	var j job
	put := func(ip net.IP) {
		if ip != nil {
			j.ips = append(j.ips, ip)
		}
		if len(j.ips) >= batch {
			work <- j
			j = job{}
		}
	}
	errs[len(res)] = guarded(func() error {
		for _, g := range []*enrich.GeoFile{s.Country, s.ASN} {
			if g == nil {
				continue
			}
			if err := g.Networks(func(n *net.IPNet) error {
				j.networks++
				first := n.IP.Mask(n.Mask)
				last := make(net.IP, len(first))
				for i := range first {
					last[i] = first[i] | ^n.Mask[i]
				}
				before, after := step(first, -1), step(last, 1)
				// The walk gives IPv4's own networks as ::a.b.c.d, which a
				// lookup takes for IPv6: ask for a.b.c.d too.
				v4 := len(first) == net.IPv6len && zero(first[:12]) && zero(last[:12])
				for _, ip := range []net.IP{first, last, before, after} {
					put(ip)
					if v4 && ip != nil && zero(ip[:12]) {
						put(net.IPv4(ip[12], ip[13], ip[14], ip[15]))
					}
				}
				return nil
			}); err != nil {
				return fmt.Errorf("%s: %w", g.Path, err)
			}
		}
		t.starts(1, 1, put)
		return nil
	})
	work <- j
	close(work)
	wg.Wait()
	r := &res[0]
	for _, o := range res[1:] {
		r.Networks += o.Networks
		r.IPv4 += o.IPv4
		r.IPv6 += o.IPv6
		r.Wrong += o.Wrong
		r.Below64 += o.Below64
		r.First = append(r.First, o.First...)
	}
	r.First = r.First[:min(len(r.First), 10)]
	return r, errors.Join(errs...)
}

// usualIPv4 are the prefixes a database's writer may point at IPv4 (MaxMind
// does the first three). They are asked about whether or not the table has
// them: a table that lost one would not say so itself.
var usualIPv4 = []netip.Prefix{
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("64:ff9b::/96"),
}

// starts calls fn for the start of every nth IPv4 and every mth IPv6 range and
// the address before it, the IPv4 ones also under each prefix that stands for
// IPv4 or usually does, and for both ends of those prefixes with their
// neighbours.
func (t *Table) starts(n, m int, fn func(net.IP)) {
	prefixes := slices.Clone(usualIPv4)
	for _, x := range t.Prefixes {
		if !slices.Contains(prefixes, x.P) {
			prefixes = append(prefixes, x.P)
		}
	}
	both := func(ip net.IP, by int) {
		fn(ip)
		if ip = step(ip, by); ip != nil {
			fn(ip)
		}
	}
	for _, p := range prefixes {
		a := p.Addr().As16()
		both(a[:], -1)
		for k := p.Bits(); k < 128; k++ {
			a[k/8] |= 0x80 >> (k % 8)
		}
		both(a[:], 1)
	}
	for i := 0; i < len(t.start4); i += n {
		v4 := make(net.IP, 4)
		binary.BigEndian.PutUint32(v4, t.start4[i])
		both(v4, -1)
		for _, a := range []net.IP{v4, step(v4, -1)} {
			if a == nil {
				continue
			}
			for _, x := range prefixes {
				p := x.Addr().As16()
				for k := range 32 {
					if a[k/8]&(0x80>>(k%8)) != 0 {
						p[(x.Bits()+k)/8] |= 0x80 >> ((x.Bits() + k) % 8)
					}
				}
				fn(p[:])
			}
		}
	}
	for i := 0; i < len(t.start6); i += m {
		ip := make(net.IP, 16)
		binary.BigEndian.PutUint64(ip, t.start6[i])
		both(ip, -1)
	}
}

// sample compares about n range starts of each family: the check before a
// write, where the full one would take too long.
func (t *Table) sample(s *Sources, n int) *CheckResult {
	r := &CheckResult{}
	t.starts(len(t.start4)/n+1, len(t.start6)/n+1, func(ip net.IP) { r.one(t, s, ip) })
	return r
}

// step is the address after (by = 1) or before (-1) ip, nil past the end.
func step(ip net.IP, by int) net.IP {
	out := append(net.IP(nil), ip...)
	for i := len(out) - 1; i >= 0; i-- {
		out[i] += byte(by)
		if by > 0 && out[i] != 0 || by < 0 && out[i] != 0xff {
			return out
		}
	}
	return nil
}

// panicked is a panic as an error.
type panicked struct {
	what  any
	stack []byte
}

func (p panicked) Error() string {
	if _, ok := p.what.(interface{ Addr() uintptr }); ok {
		return fmt.Sprintf("memory fault, a database cut short while it was read? (%v)", p.what)
	}
	return fmt.Sprintf("panic: %v", p.what)
}

// guarded runs fn on databases that are mapped files: a damaged one can make
// the reader panic, and one cut short in place (a cp over it, not the
// updater's rename) faults, which would otherwise end the daemon.
func guarded(fn func() error) (err error) {
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if p := recover(); p != nil {
			err = panicked{p, debug.Stack()}
		}
	}()
	return fn()
}
