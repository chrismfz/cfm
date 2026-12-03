package webdetector

import (
	"sort"
	"strconv"
	"time"

	"cfm/internal/firewall"
)

// The short-window readings on the vhost_profile line (2026-12-04, SHADOW):
// who the vhost's traffic is and what it costs, from the vhost's short window
// (WINDOW, 2 minutes by default: the engine's counters, some added for this)
// and, for origin_nh, from the traffic mix. Log only. Fields, after ask_clk:
//
//	ua_top      the busiest UA string's share of the logged requests (those
//	            the access log carried, not the injected WAF 403s), percent
//	net_top     the busiest /24 (IPv6 /48) network's share of all requests
//	asn_top     AS<n>:<pct>, the busiest ASN among the vhostProfileASNLookups
//	            busiest addresses, and its requests' share of ALL requests (a
//	            lower bound: a wide pool at 1-2 requests an address can fall
//	            outside those addresses)
//	dc_all      the datacenter-ASN requests' share of ALL requests, counting
//	            the same busiest addresses only (a lower bound), verified
//	            crawlers INCLUDED, unlike Signal H's dc (compare bot=);
//	            asn_top and dc_all read "-" with no enricher or no known ASN
//	noasset     <pct>/<n>/<static>: of the n clients (firewall.CountKey: an IPv6 client
//	            is its /64 unless a guard keeps it per address) with 3+ dynamic requests in Signal C's per-IP maps
//	            (server-to-server endpoints left out), the share that fetched
//	            no static asset, and the vhost's static share of the logged
//	            requests (near 0 behind a CDN or with the assets on another
//	            host, where everyone reads no asset: read pct against it, no
//	            gate, so a farm's own pages cannot switch the reading off);
//	            "-" without those maps or with no such client
//	direct      the share of DYNAMIC requests with no Referer ("-" with none)
//	head        the share of HEAD requests in the logged requests
//	h1          the share of dynamic requests over HTTP/1.x, of those whose
//	            log line carried the protocol (h2 is what a browser speaks to
//	            the edge; behind a CDN every request is HTTP/1.1, so read it
//	            against the vhost's own baseline)
//	h10         <browser>/<all>/<addresses>: HTTP/1.0 requests whose UA claims
//	            a browser (mozilla/, not a bot UA; no browser speaks HTTP/1.0),
//	            all HTTP/1.0 requests (monitors, ab, old proxies), and the
//	            addresses that sent them (at most maxH10IPsPerBucket a bucket;
//	            the rule would count an IPv6 /64 as one client): roughly what
//	            CHALLENGE_HTTP10 would reach
//	origin_s    origin seconds per minute (a rate, over the window: up to one
//	            bucket high, the window keeps Window + Every; "-" when the log
//	            reports no upstream, or without Signal C's maps)
//	origin_nh   the share of the vhost's origin time over the last 10 to 15
//	            minutes (the traffic mix counts in 5-minute buckets) spent on
//	            clients it does not label human (crawler, bot, automation;
//	            "-" with no origin time)
//
// h1 and h10 read "-" when no log line carried the protocol. The WAF 403s the
// edge reports outside its access log count in the request total and the
// address maps (so in net_top, asn_top and dc_all), not in the logged
// requests ua_top, head and noasset's static share are taken over (the
// method mix), nor in the dynamic, Referer or protocol counts; those read
// "-" with no logged request. A share rounds to 100 only when it is all of
// them. Every short-window field reads "-" when the vhost has no request in
// the window. "-" is
// "not measured", never a zero. A single reading convicts nothing: a news
// site's readers come from a few mobile ASNs, an app sends no Referer, a
// returning visitor has the assets cached. They are read side by side to find
// what separates readers, crawlers and farms (master plan V1).
const (
	vhostProfileASNLookups    = 200
	vhostProfileNoassetMinDyn = 3
)

// vhostShort is one vhost's short window, summed over its buckets.
type vhostShort struct {
	req, dyn, dynDirect, dynProto, dynH1 int
	head, proto, h10Browser, h10All      int
	logged                               int // the method mix: requests the access log carried
	h10IPs                               map[string]struct{}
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
	for _, host := range hosts {
		if v := e.vhostProfileShort(host); v != nil {
			out[host] = v
		}
	}
	return out
}

// vhostProfileShort sums one host's short window (nil with none), under the
// engine's read lock for that host only: ingest waits on it.
func (e *Engine) vhostProfileShort(host string) *vhostShort {
	e.mu.RLock()
	defer e.mu.RUnlock()
	hs := e.hosts[host]
	if hs == nil || len(hs.buckets) == 0 {
		return nil
	}
	v := &vhostShort{ips: map[string]int{}}
	uas := map[string]int{}
	// Per minute over the whole window (buckets older than it are
	// pruned): a vhost quiet for part of it is not read as busy.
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
		v.logged += b.cGET + b.cPOST + b.cHEAD + b.cOTHER
		v.h10Browser += b.cH10Browser
		v.h10All += b.cH10
		for ip := range b.ipsH10 {
			if v.h10IPs == nil {
				v.h10IPs = map[string]struct{}{}
			}
			v.h10IPs[ip] = struct{}{}
		}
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
	return v
}

// vpPct renders n of d as a whole percent, "-" when d is 0; 100 only when n
// is all of d (199 of 200 reads 99, not "all of them").
func vpPct(n, d int) string {
	if d <= 0 {
		return "-"
	}
	p := int(float64(n)*100/float64(d) + 0.5)
	if p >= 100 && n < d {
		p = 99
	}
	return strconv.Itoa(p)
}

// vpIPN is one address and its requests.
type vpIPN struct {
	ip string
	n  int
}

// vhostProfileASN reads asn_top and dc_all from the busiest addresses (list,
// sorted, already cut to vhostProfileASNLookups) over all of the vhost's
// requests (total). lookup returns an address's ASN (0 = unknown) and name.
func vhostProfileASN(list []vpIPN, total int, lookup func(ip string) (uint, string)) (asnTop, dcAll string) {
	if lookup == nil || len(list) == 0 || total <= 0 {
		return "-", "-"
	}
	asns := map[uint]int{}
	dc, known := 0, 0
	for _, x := range list {
		asn, name := lookup(x.ip)
		if asn == 0 {
			continue
		}
		known += x.n
		asns[asn] += x.n
		if IsDatacenter(asn, name) {
			dc += x.n
		}
	}
	if known == 0 {
		return "-", "-"
	}
	var topASN uint
	topN := 0
	for a, n := range asns {
		if n > topN || (n == topN && a < topASN) {
			topASN, topN = a, n
		}
	}
	return "AS" + strconv.FormatUint(uint64(topASN), 10) + ":" + vpPct(topN, total), vpPct(dc, total)
}

// vhostProfileShortFields renders the short-window fields for one vhost
// (" ua_top=… origin_nh=…"); every short-window field "-" when the vhost has
// no window.
// originNH is the traffic-mix reading for the vhost, "-" if none.
func (e *Engine) vhostProfileShortFields(v *vhostShort, originNH string) string {
	if v == nil || v.req == 0 {
		return " ua_top=- net_top=- asn_top=- dc_all=- noasset=- direct=- head=- h1=- h10=- origin_s=- origin_nh=" + originNH
	}
	// Networks, and the busiest addresses for the ASN reading.
	nets := map[string]int{}
	list := make([]vpIPN, 0, len(v.ips))
	for ip, n := range v.ips {
		if k := refJoinNet(ip); k != "" { // the /24 (/48) grouping
			nets[k] += n
		}
		list = append(list, vpIPN{ip, n})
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
	var lookup func(string) (uint, string)
	if e.enr != nil {
		lookup = func(ip string) (uint, string) {
			r := e.enr.LookupCachedOrGeo(ip) // mmdb only, no DNS
			return r.ASN, r.ASNName
		}
	}
	asnTop, dcAll := vhostProfileASN(list, v.req, lookup)
	return " ua_top=" + vpPct(v.uaTop, v.logged) +
		" net_top=" + vpPct(netTop, v.req) +
		" asn_top=" + asnTop +
		" dc_all=" + dcAll +
		" noasset=" + v.noasset() +
		" direct=" + vpPct(v.dynDirect, v.dyn) +
		" head=" + vpPct(v.head, v.logged) +
		" h1=" + vpPct(v.dynH1, v.dynProto) +
		" h10=" + v.h10Field() +
		" origin_s=" + v.originS() +
		" origin_nh=" + originNH
}

func (v *vhostShort) noasset() string {
	if !v.shapeOn {
		return "-"
	}
	dyn, st := map[string]int{}, map[string]int{}
	for ip, d := range v.ipsDyn {
		dyn[firewall.CountKey(ip)] += d
	}
	for ip, n := range v.ipsStatic {
		st[firewall.CountKey(ip)] += n
	}
	n, none := 0, 0
	for k, d := range dyn {
		if d < vhostProfileNoassetMinDyn {
			continue
		}
		n++
		if st[k] == 0 {
			none++
		}
	}
	if n == 0 {
		return "-"
	}
	return vpPct(none, n) + "/" + strconv.Itoa(n) + "/" + vpPct(v.static, v.logged)
}

func (v *vhostShort) h10Field() string {
	if v.proto <= 0 {
		return "-"
	}
	return strconv.Itoa(v.h10Browser) + "/" + strconv.Itoa(v.h10All) + "/" + strconv.Itoa(len(v.h10IPs))
}

func (v *vhostShort) originS() string {
	if !v.shapeOn || !v.upstream || v.spanSec <= 0 {
		return "-"
	}
	return strconv.FormatFloat(v.originSec*60/v.spanSec, 'f', 1, 64)
}

// vhostProfileOriginNH reads the traffic mix's last 10 to 15 minutes for one
// vhost: the share of its origin time spent on non-human classes, "-" with
// none. Per vhost, the snapshot skips the node-wide client walk.
func vhostProfileOriginNH(now time.Time, host string) string {
	mix := trafficMix.Snapshot(now, 10*time.Minute, host, false, 1, 1)
	total, nh := 0.0, 0.0
	for _, c := range mix.Classes {
		total += c.OriginSec
		if c.Key != "human" {
			nh += c.OriginSec
		}
	}
	if total <= 0 {
		return "-"
	}
	return strconv.Itoa(int(nh*100/total + 0.5))
}
