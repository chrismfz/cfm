package webdetector

import (
	"sort"
	"strconv"
	"strings"
)

// Step 5 of the per-request edge readings (2026-12-13, SHADOW, log only):
// the connection's TCP RTT ($tcpinfo_rtt, the ingest extension's "trt",
// sent on a connection's first request) against the client's GeoIP
// country. The TCP RTT is the distance to whatever holds the client's TCP
// connection: an address the GeoIP database puts in a country whose other
// clients answer in 15 ms but that answers in 200 ms is not where the
// database says (a mislocated VPN or proxy range, a satellite or a far
// mobile network), whatever its residential label.
//
// No distance table: each country's expected RTT is the window's own
// median over the vhost's clients from that country (a table written from
// memory is exactly what CLAUDE.md forbids). Readings (vhost_features and
// auto_on_ctx, after ck_none):
//
//	rtt_cc=<CC>:<median ms>/<clients>,…  the three countries with the most
//	                    clients (rttCCMin or more), each client's lowest RTT
//	                    over its connections; "-" none.
//	rtt_odd=<pct>/<n>   of the n clients in countries with rttOddMin or more
//	                    clients, the share whose lowest RTT is over
//	                    rttOddFactor × their country's median AND more than
//	                    rttOddMarginUS above it; "-" none.
//
// Per client (firewall.CountKey: an IPv6 client is its /64), its lowest RTT
// over its addresses and connections (the smoothed RTT of a connection's
// first request; the lowest is the closest to the path's base latency).
// Left out: bypass-list clients, bot UAs, HTTP/3 (no TCP) and requests a
// trusted proxy relayed (its "trt" is the proxy's hop; parseIngestExt
// drops it). At most rttClientsMax
// clients per render are looked up, a sample by a seeded hash of the
// client key (every client weighs the same).
// Limits: a vhost whose audience is one country reads only that country's
// spread; a first RTT can be inflated by radio wake-up on a mobile network
// or by queueing behind a large first response on a slow link (the lowest
// over a client's connections helps only a client with more than one);
// a country with few clients has no median worth reading (rttOddMin); a
// farm that is most of a country's clients on the vhost sets that
// country's median itself (its far RTT reads as the expected one, and then
// nothing, or only the real local visitors, read odd). A
// single reading convicts nothing; read it against the arm labels first
// (docs/challenge-arming.md §5.3).

const (
	rttCCMin       = 3
	rttCCTop       = 3
	rttOddMin      = 5
	rttOddFactor   = 3
	rttOddMarginUS = 50_000
	rttClientsMax  = 400
)

// rttMin keeps the lower of two RTTs, 0 being "none".
func rttMin(a, b uint32) uint32 {
	if a == 0 || (b != 0 && b < a) {
		return b
	}
	return a
}

// noteRTT books a connection's first-request TCP RTT into its address's
// tally (noteConn calls it on cr = 1).
func (b *bucketSW) noteRTT(rec LogRec) {
	if rec.TCPRTT == 0 || rec.Bypass || rec.UA == "" || isBotUA(rec.UA) {
		return
	}
	if b.ipRTT == nil {
		b.ipRTT = make(map[string]uint32)
	}
	key := rec.IP
	t, seen := b.ipRTT[key]
	if !seen {
		key = strings.Clone(key) // a key must not pin the log line
	}
	b.ipRTT[key] = rttMin(t, rec.TCPRTT)
}

const rttNone = " rtt_cc=- rtt_odd=-"

// rttFields renders rtt_cc= / rtt_odd= for the window, the countries from
// the render's live mmdb read (vhostShort.geo).
func (e *Engine) rttFields(v *vhostShort) string {
	if v == nil || len(v.ipRTT) == 0 || e.enr == nil {
		return rttNone
	}
	return v.rttRead(func(ip string) string { return v.geo(e, ip).CountryISO })
}

// rttRead is rttFields with the country lookup passed in.
func (v *vhostShort) rttRead(ccOf func(ip string) string) string {
	type client struct {
		key, ip string // ip: the client's lowest address, for its country
		minUS   uint32
		h       uint64 // the sample order (segSampleHash)
	}
	byKey := map[string]*client{}
	for ip, us := range v.ipRTT {
		if us == 0 {
			continue
		}
		k := v.countKey(ip)
		c := byKey[k]
		if c == nil {
			byKey[k] = &client{key: k, ip: ip, minUS: us}
			continue
		}
		c.minUS = rttMin(c.minUS, us)
		if ip < c.ip {
			c.ip = ip
		}
	}
	cl := make([]*client, 0, len(byKey))
	for _, c := range byKey {
		cl = append(cl, c)
	}
	// The sample, when the window holds more than rttClientsMax clients, is
	// by a seeded hash of the client key (segSampleHash, the would_target
	// table's), every client weighing the same: by connection count a farm
	// opening a connection per request would fill it and move its own
	// country's median; by address order one prefix's countries would.
	if len(cl) > rttClientsMax {
		for _, c := range cl {
			c.h = segSampleHash(c.key)
		}
		sort.Slice(cl, func(i, j int) bool {
			if cl[i].h != cl[j].h {
				return cl[i].h < cl[j].h
			}
			return cl[i].key < cl[j].key
		})
		cl = cl[:rttClientsMax]
	}
	per := map[string][]uint32{}
	for _, c := range cl {
		cc := strings.ToUpper(ccOf(c.ip))
		if !armCCOK(cc) {
			continue
		}
		per[cc] = append(per[cc], c.minUS)
	}
	ccs := make([]string, 0, len(per))
	med := make(map[string]uint32, len(per))
	for cc, xs := range per {
		sort.Slice(xs, func(i, j int) bool { return xs[i] < xs[j] })
		med[cc] = xs[(len(xs)-1)/2]
		if len(xs) >= rttCCMin {
			ccs = append(ccs, cc)
		}
	}
	sort.Slice(ccs, func(i, j int) bool {
		if len(per[ccs[i]]) != len(per[ccs[j]]) {
			return len(per[ccs[i]]) > len(per[ccs[j]])
		}
		return ccs[i] < ccs[j]
	})
	if len(ccs) > rttCCTop {
		ccs = ccs[:rttCCTop]
	}
	out := " rtt_cc="
	if len(ccs) == 0 {
		out += "-"
	}
	for i, cc := range ccs {
		if i > 0 {
			out += ","
		}
		out += cc + ":" + strconv.FormatUint(uint64((med[cc]+500)/1000), 10) + "/" + strconv.Itoa(len(per[cc]))
	}
	odd, n := 0, 0
	for cc, xs := range per {
		if len(xs) < rttOddMin {
			continue
		}
		m := med[cc]
		for _, x := range xs {
			n++
			if uint64(x) > rttOddFactor*uint64(m) && x-m > rttOddMarginUS {
				odd++
			}
		}
	}
	return out + " rtt_odd=" + pctN(odd, n)
}
