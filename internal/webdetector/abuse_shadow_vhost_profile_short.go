package webdetector

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

// The short-window readings on the vhost_profile line (2026-12-04, SHADOW):
// who the vhost's traffic is and what it costs, from what the engine already
// counts per vhost over its short window (WINDOW, 2 minutes by default) and
// from the traffic mix's last 10 minutes. Log only. Fields, after ask_clk:
//
//	ua_top      the busiest UA string's share of the requests, percent
//	net_top     the busiest /24 (IPv6 /48) network's share of the requests
//	asn_top     the busiest ASN's share as AS<n>:<pct>, over the
//	            vhostProfileASNLookups busiest addresses (a lower bound)
//	dcr         the datacenter-ASN share of the requests over those same
//	            addresses, verified crawlers INCLUDED (compare bot=)
//	noev        <pct>/<n>: of the n clients with 3+ dynamic requests, the share
//	            that fetched no static asset ("-" without Signal C's per-IP
//	            maps, or on a vhost whose static share is under 10 %, where
//	            the assets live elsewhere and everyone reads 0)
//	direct      the share of dynamic requests with no Referer
//	head        the share of HEAD requests
//	h1          the share of dynamic requests over HTTP/1.x (h2 is what a
//	            browser speaks to the edge; behind a CDN every request is
//	            HTTP/1.1, so read it against the vhost's own baseline), of
//	            those whose log line carried the protocol ("-" with none)
//	h10         HTTP/1.0 requests whose UA claims a browser (mozilla/, not a
//	            bot UA), a count: no browser speaks HTTP/1.0 ("-" when no
//	            line carried the protocol)
//	origin_s    origin seconds per minute over the window ("-" when the log
//	            reports no upstream, or without Signal C's maps)
//	origin_nh   the share of the vhost's origin time in the last 10 minutes
//	            (10 to 15: the traffic mix counts in 5-minute buckets)
//	            spent on clients the traffic mix does not label human
//	            (crawler, bot, automation; "-" with no origin time)
//
// Each is a share of what the vhost sent in the window (the WAF 403s the
// edge reports outside its access log count in req and the address maps,
// not in the dynamic, Referer, protocol or UA counts); "-" is "not
// measured", never a zero. A single reading convicts nothing: a news site's
// readers come from a few mobile ASNs, an app sends no Referer, a returning
// visitor has the assets cached. They are read side by side to find what
// separates readers, crawlers and farms (master plan V1).
const (
	vhostProfileASNLookups = 200
	vhostProfileNoevMinDyn = 3
	// maxRefsPerBucket caps a short-window bucket's distinct Referers.
	maxRefsPerBucket = 256
	refsOtherKey     = "(other)"
)

// vhostShort is one vhost's short window, summed over its buckets.
type vhostShort struct {
	req, dyn, dynDirect, dynProto, dynH1 int
	head, proto, h10                     int
	static                               int
	uaTop                                int
	ips                                  map[string]int
	ipsDyn, ipsStatic                    map[string]int
	shapeOn                              bool
	originSec                            float64
	upstream                             bool
	spanSec                              float64
}

// vhostProfileShorts sums the short window of each host.
func (e *Engine) vhostProfileShorts(hosts []string) map[string]*vhostShort {
	out := make(map[string]*vhostShort, len(hosts))
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, host := range hosts {
		hs := e.hosts[host]
		if hs == nil || len(hs.buckets) == 0 {
			continue
		}
		v := &vhostShort{ips: map[string]int{}}
		uas := map[string]int{}
		// Per minute over the whole window (buckets older than it are
		// pruned): a vhost quiet for part of it is not read as busy. The
		// buckets kept can reach one bucket past it (Window + Every), so
		// origin_s can read up to that share high.
		v.spanSec = e.cfg.Window.Seconds()
		for i := range hs.buckets {
			b := &hs.buckets[i]
			v.req += b.total
			v.dyn += b.cDyn
			v.dynDirect += b.cDynDirect
			v.dynProto += b.cDynProto
			v.dynH1 += b.cDynH1
			v.proto += b.cProto
			v.head += b.cHEAD
			v.h10 += b.cH10Browser
			v.static += b.staticTotal
			v.originSec += b.originSec
			v.upstream = v.upstream || b.upstreamSeen
			for k, n := range b.uas {
				uas[k] += n
			}
			for ip, n := range b.ips {
				v.ips[ip] += n
			}
			if b.ipsDyn != nil || b.ipsStatic != nil {
				if v.ipsDyn == nil {
					v.ipsDyn, v.ipsStatic = map[string]int{}, map[string]int{}
				}
				v.shapeOn = true
				for ip, n := range b.ipsDyn {
					v.ipsDyn[ip] += n
				}
				for ip, n := range b.ipsStatic {
					v.ipsStatic[ip] += n
				}
			}
		}
		for _, n := range uas {
			if n > v.uaTop {
				v.uaTop = n
			}
		}
		out[host] = v
	}
	return out
}

// vpPct renders n of d as a whole percent, "-" when d is 0.
func vpPct(n, d int) string {
	if d <= 0 {
		return "-"
	}
	return strconv.Itoa(int(float64(n)*100/float64(d) + 0.5))
}

// vhostProfileShortFields renders the short-window fields for one vhost
// (" ua_top=… origin_nh=…"); every field "-" when the vhost has no window.
// originNH is the traffic-mix reading for the vhost, "-" if none.
func (e *Engine) vhostProfileShortFields(v *vhostShort, originNH string) string {
	if v == nil || v.req == 0 {
		return " ua_top=- net_top=- asn_top=- dcr=- noev=- direct=- head=- h1=- h10=- origin_s=- origin_nh=" + originNH
	}
	// Networks, and the busiest addresses for the ASN reading.
	nets := map[string]int{}
	type ipn struct {
		ip string
		n  int
	}
	list := make([]ipn, 0, len(v.ips))
	for ip, n := range v.ips {
		if k := refJoinNet(ip); k != "" {
			nets[k] += n
		}
		list = append(list, ipn{ip, n})
	}
	netTop := 0
	for _, n := range nets {
		if n > netTop {
			netTop = n
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].n != list[j].n {
			return list[i].n > list[j].n
		}
		return list[i].ip < list[j].ip
	})
	if len(list) > vhostProfileASNLookups {
		list = list[:vhostProfileASNLookups]
	}
	asnTop, dcr := "-", "-"
	if e.enr != nil && len(list) > 0 {
		asns := map[uint]int{}
		dc, known := 0, 0
		for _, x := range list {
			r := e.enr.LookupCachedOrGeo(x.ip) // mmdb only, no DNS
			if r.ASN == 0 {
				continue
			}
			known += x.n
			asns[r.ASN] += x.n
			if IsDatacenter(r.ASN, r.ASNName) {
				dc += x.n
			}
		}
		var topASN uint
		topN := 0
		for a, n := range asns {
			if n > topN || (n == topN && a < topASN) {
				topASN, topN = a, n
			}
		}
		if known > 0 {
			asnTop = "AS" + strconv.FormatUint(uint64(topASN), 10) + ":" + vpPct(topN, v.req)
			dcr = vpPct(dc, v.req)
		}
	}
	noev := "-"
	if v.shapeOn && v.req > 0 && float64(v.static) >= 0.1*float64(v.req) {
		n, none := 0, 0
		for ip, d := range v.ipsDyn {
			if d < vhostProfileNoevMinDyn {
				continue
			}
			n++
			if v.ipsStatic[ip] == 0 {
				none++
			}
		}
		if n > 0 {
			noev = vpPct(none, n) + "/" + strconv.Itoa(n)
		}
	}
	h10 := "-"
	if v.proto > 0 {
		h10 = strconv.Itoa(v.h10)
	}
	originS := "-"
	if v.shapeOn && v.upstream && v.spanSec > 0 {
		originS = strconv.FormatFloat(v.originSec*60/v.spanSec, 'f', 1, 64)
	}
	return " ua_top=" + vpPct(v.uaTop, v.req) +
		" net_top=" + vpPct(netTop, v.req) +
		" asn_top=" + asnTop +
		" dcr=" + dcr +
		" noev=" + noev +
		" direct=" + vpPct(v.dynDirect, v.dyn) +
		" head=" + vpPct(v.head, v.req) +
		" h1=" + vpPct(v.dynH1, v.dynProto) +
		" h10=" + h10 +
		" origin_s=" + originS +
		" origin_nh=" + originNH
}

// vhostProfileOriginNH reads the traffic mix's last 10 minutes: per vhost,
// the share of origin time spent on non-human classes.
func vhostProfileOriginNH(now time.Time) map[string]string {
	mix := trafficMix.Snapshot(now, 10*time.Minute, "", false, 100000, 1)
	out := make(map[string]string, len(mix.Hosts))
	for _, h := range mix.Hosts {
		if h.Total.OriginSec <= 0 {
			continue
		}
		nh := 0.0
		for k, sp := range h.Classes {
			if k != "human" {
				nh += sp.OriginSec
			}
		}
		out[strings.ToLower(h.Host)] = strconv.Itoa(int(nh*100/h.Total.OriginSec + 0.5))
	}
	return out
}
