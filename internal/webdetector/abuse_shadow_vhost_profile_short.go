package webdetector

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"cfm/internal/enrich"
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
//	            addresses that sent them (at most maxH10IPsPerBucket a
//	            bucket, counted per address): the population the per-IP
//	            CHALLENGE_HTTP10 rule would have reached (dropped 2026-12-07
//	            without ever firing)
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
// what separates readers, crawlers and farms (docs/challenge-arming.md, V1).
const (
	vhostProfileASNLookups    = 200
	vhostProfileNoassetMinDyn = 3
)

// vhostShort is one vhost's short window, summed over its buckets.
type vhostShort struct {
	req, dyn, dynDirect, dynProto, dynH1 int
	dynRefInt                            int // dynamic requests referred by the site itself
	head, proto, h10Browser, h10All      int
	logged                               int // the method mix: requests the access log carried, the edge's own endpoints (isEdgeOwnEndpoint) left out
	h10IPs                               map[string]struct{}
	botIPs                               map[string]struct{} // ipsBotUA over the window
	botIPsCapped                         bool                // a bucket's set hit maxBotUAIPsPerBucket
	static                               int
	uaTop                                int
	// uaTopBrowser / uaBrowser: ua_top over the requests whose UA is not a
	// bot UA (the anomaly badge's browser reading).
	uaTopBrowser, uaBrowser int
	ips                     map[string]int
	ipsDyn, ipsStatic       map[string]int
	shapeOn                 bool
	originSec               float64
	upstream                bool
	spanSec                 float64
	// keys memoises firewall.CountKey per address for one render: noasset,
	// oneshot and clients read the same addresses, and CountKey on a cold
	// IPv6 guard cache can read nft.
	keys map[string]string
	geos map[string]enrich.Result
	// The would_target segment table's inputs (abuse_shadow_vhost_target.go),
	// filled by vhostProfileShortTarget only: vhostProfileShort leaves them
	// nil, so vhost_profile pays nothing for them. ipUA is each address's
	// one UA over the window (hash64 of the lowercased UA, as the ingest's
	// shadow's own per-bucket ipsUA keeps it; 0 when it sent several); uaOn
	// whether that map is kept (ABUSE_SHADOW); uaCounts the logged
	// requests per UA string, which resolves a hash to its UA for the line.
	ipUA     map[string]uint64
	uaOn     bool
	uaCounts map[string]int
	// The connection readings (ingest_ext.go).
	connKnown, connNew, tlsNew, tlsResumed int
	ipsReuse                               map[string]struct{}
	ipsConn                                map[string]int
	ipStack                                map[string]stackTally
	ipHdr                                  map[string]uint8
	ipCk                                   map[string]uint16
	ipRTT                                  map[string]uint32
	ipHO                                   map[string]hoTally
}

// geo is the enricher's LookupGeoFast, once per address per render (the
// whole-crowd and the browser geo spreads read the same addresses).
func (v *vhostShort) geo(e *Engine, ip string) enrich.Result {
	if g, ok := v.geos[ip]; ok {
		return g
	}
	if v.geos == nil {
		v.geos = make(map[string]enrich.Result, vhostProfileASNLookups)
	}
	g := e.enr.LookupGeoFast(ip)
	v.geos[ip] = g
	return g
}

// countKey is firewall.CountKey, once per address per render.
func (v *vhostShort) countKey(ip string) string {
	if k, ok := v.keys[ip]; ok {
		return k
	}
	if v.keys == nil {
		v.keys = make(map[string]string, len(v.ips))
	}
	k := firewall.CountKey(ip)
	v.keys[ip] = k
	return k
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
	return e.vhostProfileShortOf(host, false)
}

// vhostProfileShortTarget is vhostProfileShort plus the would_target inputs
// (ipUA, uaOn, uaCounts), merged under the same read lock: one pass over the
// window for the readings and the segment table.
func (e *Engine) vhostProfileShortTarget(host string) *vhostShort {
	return e.vhostProfileShortOf(host, true)
}

func (e *Engine) vhostProfileShortOf(host string, target bool) *vhostShort {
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
		v.dynRefInt += b.cDynRefInt
		v.connKnown += b.connKnown
		v.connNew += b.connNew
		v.tlsNew += b.tlsNew
		v.tlsResumed += b.tlsResumed
		for ip, t := range b.ipStack {
			if v.ipStack == nil {
				v.ipStack = map[string]stackTally{}
			}
			v.ipStack[ip] = v.ipStack[ip].plus(t)
		}
		for ip, t := range b.ipHO {
			if v.ipHO == nil {
				v.ipHO = map[string]hoTally{}
			}
			v.ipHO[ip] = v.ipHO[ip].plus(t)
		}
		for ip, t := range b.ipRTT {
			if v.ipRTT == nil {
				v.ipRTT = map[string]uint32{}
			}
			v.ipRTT[ip] = rttMin(v.ipRTT[ip], t)
		}
		for ip, t := range b.ipCk {
			if v.ipCk == nil {
				v.ipCk = map[string]uint16{}
			}
			c := v.ipCk[ip]
			n := int(c&0x7fff) + int(t&0x7fff)
			if n > 0x7fff {
				n = 0x7fff
			}
			v.ipCk[ip] = uint16(n) | (c|t)&0x8000
		}
		for ip, f := range b.ipHdr {
			if v.ipHdr == nil {
				v.ipHdr = map[string]uint8{}
			}
			v.ipHdr[ip] |= f
		}
		for ip, n := range b.ipsConn {
			if v.ipsConn == nil {
				v.ipsConn = map[string]int{}
			}
			v.ipsConn[ip] += n
		}
		for ip := range b.ipsReuse {
			if v.ipsReuse == nil {
				v.ipsReuse = map[string]struct{}{}
			}
			v.ipsReuse[ip] = struct{}{}
		}
		v.dynProto += b.cDynProto
		v.dynH1 += b.cDynH1
		v.proto += b.cProto
		// The edge's own endpoints are not the site's traffic
		// (isEdgeOwnEndpoint): left out of the method mix and the UAs.
		v.head += b.cHEAD - b.cHeadOwn
		v.logged += b.cGET + b.cPOST + b.cHEAD + b.cOTHER - b.cOwn
		v.h10Browser += b.cH10Browser
		v.h10All += b.cH10
		for ip := range b.ipsH10 {
			if v.h10IPs == nil {
				v.h10IPs = map[string]struct{}{}
			}
			v.h10IPs[ip] = struct{}{}
		}
		for ip := range b.ipsBotUA {
			if v.botIPs == nil {
				v.botIPs = map[string]struct{}{}
			}
			v.botIPs[ip] = struct{}{}
		}
		if len(b.ipsBotUA) >= maxBotUAIPsPerBucket {
			v.botIPsCapped = true
		}
		v.static += b.staticTotal
		v.originSec += b.originSec
		v.upstream = v.upstream || b.upstreamSeen
		for k, n := range b.uas {
			uas[k] += n - b.uasOwn[k]
		}
		for ip, n := range b.ips {
			v.ips[ip] += n
		}
		if target && b.ipsUA != nil {
			v.mergeBucketUA(b.ipsUA)
		}
		if b.ipsDyn != nil || b.ipsStatic != nil {
			if v.ipsDyn == nil {
				v.ipsDyn, v.ipsStatic = map[string]int{}, map[string]int{}
			}
			v.shapeOn = true
			for ip, n := range b.ipsDyn {
				v.ipsDyn[ip] += n - b.ipsOwn[ip] // the crowd's pages: not the edge's own endpoints
			}
			for ip, n := range b.ipsStatic {
				v.ipsStatic[ip] += n
			}
		}
	}
	for ua, n := range uas {
		if n > v.uaTop {
			v.uaTop = n
		}
		if isBotUA(ua) {
			continue
		}
		v.uaBrowser += n
		if n > v.uaTopBrowser {
			v.uaTopBrowser = n
		}
	}
	if target {
		v.uaCounts = uas
		// The UA kind is measured whenever its map is kept (ABUSE_SHADOW),
		// whatever CHALLENGE_UNIQUA_MIN says.
		v.uaOn = e.cfg.AbuseShadow
	}
	return v
}

// mergeBucketUA folds one bucket's ipsUA (address -> its one UA hash, 0 for
// several) into ipUA: an address keeps its hash while every bucket saw
// exactly that one, and reads 0 (several UAs) otherwise.
func (v *vhostShort) mergeBucketUA(m map[string]uint64) {
	if v.ipUA == nil {
		v.ipUA = make(map[string]uint64, len(m))
	}
	for ip, h := range m {
		if cur, ok := v.ipUA[ip]; ok && cur != h {
			h = 0
		}
		v.ipUA[ip] = h
	}
}

// vhostGeoSpread reads the countries and ASNs of the listed addresses, one
// per client (firewall.CountKey: an IPv6 client rotating in its /64 is one),
// from a live mmdb read (LookupGeoFast: the enricher's cache can hold a
// day-old or empty record, as the solve path found): how many countries and
// ASNs, the top country, its clients and how many clients had a country.
func (e *Engine) vhostGeoSpread(v *vhostShort, list []vpIPN) (ccN, asnN int, ccTop string, ccTopN, known int) {
	if e.enr == nil {
		return 0, 0, "", 0, 0
	}
	geoCC, geoASN := map[string]int{}, map[uint]int{}
	seen := make(map[string]struct{}, len(list))
	for _, x := range list {
		k := v.countKey(x.ip)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		g := v.geo(e, x.ip)
		if cc := strings.ToUpper(g.CountryISO); armCCOK(cc) {
			geoCC[cc]++
		}
		if g.ASN != 0 {
			geoASN[g.ASN]++
		}
	}
	for c, n := range geoCC {
		known += n
		if n > ccTopN || (n == ccTopN && c < ccTop) {
			ccTop, ccTopN = c, n
		}
	}
	return len(geoCC), len(geoASN), ccTop, ccTopN, known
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
	asn, topN, dc, ok := vhostProfileASNCounts(list, total, lookup)
	if !ok {
		return "-", "-"
	}
	return "AS" + strconv.FormatUint(uint64(asn), 10) + ":" + vpPct(topN, total), vpPct(dc, total)
}

// vhostProfileASNCounts is vhostProfileASN's arithmetic: the busiest ASN,
// its requests and the datacenter requests among the listed addresses; ok
// false when nothing is known (no lookup, no address, no known ASN).
func vhostProfileASNCounts(list []vpIPN, total int, lookup func(ip string) (uint, string)) (topASN uint, topN, dc int, ok bool) {
	if lookup == nil || len(list) == 0 || total <= 0 {
		return 0, 0, 0, false
	}
	asns := map[uint]int{}
	known := 0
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
		return 0, 0, 0, false
	}
	for a, n := range asns {
		if n > topN || (n == topN && a < topASN) {
			topASN, topN = a, n
		}
	}
	return topASN, topN, dc, true
}

// vhostProfileShortFields renders the short-window fields for one vhost
// (" ua_top=… contra=…"); every short-window field "-" when the vhost has
// no window.
// originNH is the traffic-mix reading for the vhost, "-" if none.
func (e *Engine) vhostProfileShortFields(v *vhostShort, originNH string) string {
	f, _ := e.vhostProfileShortRender(v, originNH)
	return f
}

// vhostProfileShortRender is vhostProfileShortFields plus the numbers behind
// them, which the contradiction rule (vhostContra) and the auto_on context
// line read: one computation, so the line and the rule cannot disagree.
func (e *Engine) vhostProfileShortRender(v *vhostShort, originNH string) (string, vpReadings) {
	r := vpReadings{uaTopPct: -1, netTopPct: -1, asnTopPct: -1, dcAllPct: -1, noassetPct: -1, staticPct: -1, oneshotPct: -1}
	if v == nil || v.req == 0 {
		return " ua_top=- net_top=- asn_top=- dc_all=- noasset=- direct=- head=- h1=- h10=- origin_s=- origin_nh=" + originNH +
			" ips_botua=- oneshot=- contra=-", r
	}
	r.ok = true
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
	full := list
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
	asnTop, dcAll := "-", "-"
	if asn, topN, dc, ok := vhostProfileASNCounts(list, v.req, lookup); ok {
		asnTop = "AS" + strconv.FormatUint(uint64(asn), 10) + ":" + vpPct(topN, v.req)
		dcAll = vpPct(dc, v.req)
		r.asn, r.asnTopPct, r.dcAllPct = asn, vpPctInt(topN, v.req), vpPctInt(dc, v.req)
	}
	// The geo spread vhost_features reads: the countries and ASNs of the
	// busiest vhostProfileASNLookups addresses, one per client
	// (firewall.CountKey: an IPv6 client rotating in its /64 is one), from a
	// live mmdb read (LookupGeoFast: the enricher's cache can hold a day-old
	// or empty record, as the solve path found).
	r.ccN, r.asnN, r.ccTop, r.ccTopN, r.geoCCKnown = e.vhostGeoSpread(v, list)
	r.refIntPct = vpPctInt(v.dynRefInt, v.dyn-v.dynDirect)
	r.refIntN = v.dyn - v.dynDirect
	r.uaTopPct = vpPctInt(v.uaTop, v.logged)
	r.netTopPct = vpPctInt(netTop, v.req)
	r.staticPct = vpPctInt(v.static, v.logged)
	r.noassetPct, r.noassetN = v.noassetCounts()
	r.oneshotPct, r.oneshotN = v.oneshotCounts()
	r.ips, r.botIPs, r.botCapped = len(v.ips), len(v.botIPs), v.botIPsCapped
	r.clients = v.browserClients()
	r.b = e.vhostBrowserReadings(v, full, lookup, r.staticPct)
	// ips_botua: addresses with a bot UA / all addresses ("+": a bucket hit
	// its cap, a lower bound).
	botua := strconv.Itoa(r.botIPs)
	if r.botCapped {
		botua += "+"
	}
	// clients: "+" when the bot-UA set was capped (an upper bound then).
	clients := strconv.Itoa(r.clients)
	if r.botCapped {
		clients += "+"
	}
	oneshot := "-"
	if r.oneshotPct >= 0 {
		oneshot = strconv.Itoa(r.oneshotPct) + "/" + strconv.Itoa(r.oneshotN)
	}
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
		" origin_nh=" + originNH +
		" ips_botua=" + botua + "/" + strconv.Itoa(r.ips) +
		" clients=" + clients +
		" oneshot=" + oneshot +
		" contra=" + vhostContra(r), r
}

// vpPctInt is vpPct as a number, -1 when d is 0.
func vpPctInt(n, d int) int {
	p := vpPct(n, d)
	if p == "-" {
		return -1
	}
	x, _ := strconv.Atoi(p)
	return x
}

func (v *vhostShort) noasset() string {
	pct, n := v.noassetCounts()
	if pct < 0 {
		return "-"
	}
	return strconv.Itoa(pct) + "/" + strconv.Itoa(n) + "/" + vpPct(v.static, v.logged)
}

// noassetCounts is noasset's share (percent, -1 when not measured) and the
// clients it is taken over.
func (v *vhostShort) noassetCounts() (pct, n int) { return v.noassetOf(false) }

// noassetOf is noassetCounts over every client, or (browser) over the
// addresses with no bot UA only.
func (v *vhostShort) noassetOf(browser bool) (pct, n int) {
	if !v.shapeOn {
		return -1, 0
	}
	dyn, st := v.perClient(browser)
	none := 0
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
		return -1, 0
	}
	return vpPctInt(none, n), n
}

// oneshotCounts reads the clients (firewall.CountKey) that sent dynamic
// requests in the window: the share (percent, -1 when not measured) that
// sent exactly ONE dynamic request and fetched no static asset, and how many
// clients it is taken over. noasset leaves these clients out (it needs 3+
// dynamic requests), and they are the shape of a wide proxy farm: one page
// per address, nothing else (deli-sweet.com, charakidas-store.gr on
// 2026-12-03). A reader opening one article fetches its assets too, unless
// they are cached or served from another host: read it against static=.
func (v *vhostShort) oneshotCounts() (pct, n int) { return v.oneshotOf(false) }

// oneshotOf is oneshotCounts over every client, or (browser) over the
// addresses with no bot UA only.
func (v *vhostShort) oneshotOf(browser bool) (pct, n int) {
	if !v.shapeOn {
		return -1, 0
	}
	dyn, st := v.perClient(browser)
	one := 0
	for k, d := range dyn {
		if d <= 0 {
			continue
		}
		n++
		if d == 1 && st[k] == 0 {
			one++
		}
	}
	if n == 0 {
		return -1, 0
	}
	return vpPctInt(one, n), n
}

// perClient sums Signal C's per-address dynamic and static counts per client
// (firewall.CountKey), leaving out the bot-UA addresses when browser is set.
func (v *vhostShort) perClient(browser bool) (dyn, st map[string]int) {
	dyn, st = map[string]int{}, map[string]int{}
	for ip, d := range v.ipsDyn {
		if browser && v.isBotIP(ip) {
			continue
		}
		dyn[v.countKey(ip)] += d
	}
	for ip, x := range v.ipsStatic {
		if browser && v.isBotIP(ip) {
			continue
		}
		st[v.countKey(ip)] += x
	}
	return dyn, st
}

func (v *vhostShort) isBotIP(ip string) bool {
	_, bot := v.botIPs[ip]
	return bot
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

// browserClients counts the clients (firewall.CountKey: an IPv6 client is
// its /64) among the addresses that sent no bot UA: the contradiction rule's
// size gate. Counted per address, a direct IPv6 client rotating inside its
// /64 would pass it alone (CLAUDE.md §5 "A per-client key"). When a bucket's
// bot-UA set hit its cap (botIPsCapped) the bot addresses past it count here
// as browsers: an upper bound, which contra refuses to size on.
func (v *vhostShort) browserClients() int {
	seen := make(map[string]struct{}, len(v.ips))
	for ip := range v.ips {
		if _, bot := v.botIPs[ip]; bot {
			continue
		}
		seen[v.countKey(ip)] = struct{}{}
	}
	return len(seen)
}
