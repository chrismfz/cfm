package webdetector

import "strconv"

// The anomaly badge's browser readings (docs/challenge-arming.md §2.5,
// 2026-12-06). The badge is for clients that pretend to be people; a
// self-declared bot (bot UA) is handled elsewhere (ignore, throttle, bypass,
// rules). On the first night's reads (2026-12-05) a quarter of a badged
// crowd's addresses had a bot UA (median), and on the people sites
// (polis-hammam.gr, anastasiadi.gr) up to 40 %: crawlers from everywhere,
// one page each, made a crowd of people read worldwide and one-shot. So the
// tells read the addresses with no bot UA only. The vhost_profile /
// vhost_features fields and the contra rule keep reading the whole crowd
// (one series, measured since 2026-12-04); the browser readings ride the
// vhost_features line as the b_* fields.
//
// The asset gate. The behaviour tells oneshot / noasset need the vhost to
// serve its own assets (behind a CDN everyone reads "no asset"), which the
// contra rule reads as the static share of all the logged requests. A wide
// one-shot farm fetches no asset, so it pulls that share down by itself and
// switches off the very tell that would catch it (armafabrics.gr on
// 2026-12-05: 1132 clients, 94-99 % one page and no asset, 4 solves of 2891
// challenges, static share 2 %, no badge). The badge also opens the gate on
// the clients that browse: of the browser clients with 2+ dynamic requests
// (a one-shot farm is not among them), enough fetched several assets from the
// vhost itself. A browser on a CDN site fetches at most a favicon or two from
// the origin, so it does not count.
const (
	anomalyMinClients        = 20 // browser clients (firewall.CountKey) the badge needs
	anomalyGateMinDyn        = 2  // a browsing client: 2+ dynamic requests
	anomalyGateMinStatic     = 3  // ...that fetched 3+ static assets from the vhost
	anomalyGateMinBrowsing   = 5  // browsing clients needed to read the gate
	anomalyGateMinAssetShare = 30 // percent of them that fetched assets
)

// browserReadings are the tells' inputs over the addresses with no bot UA.
// Every percent is -1 when not measured.
type browserReadings struct {
	oneshotPct, oneshotN int
	noassetPct, noassetN int
	uaTopPct, netTopPct  int
	asn                  uint
	asnTopPct, dcAllPct  int
	ccN, asnN            int
	ccTop                string
	ccTopN, geoCCKnown   int
	// The asset gate: browsing clients, how many fetched assets, and whether
	// the gate is open (the whole crowd's static share, or the browsing
	// clients).
	gateBrowsing, gateAssets int
	gateOpen                 bool
	shape                    bool // the per-address page / asset maps were kept
}

// vhostBrowserReadings computes the browser readings. list is every address
// of the window, busiest first.
func (e *Engine) vhostBrowserReadings(v *vhostShort, list []vpIPN, lookup func(string) (uint, string), staticPct int) browserReadings {
	b := browserReadings{uaTopPct: -1, netTopPct: -1, asnTopPct: -1, dcAllPct: -1}
	b.oneshotPct, b.oneshotN = v.oneshotOf(true)
	b.noassetPct, b.noassetN = v.noassetOf(true)
	b.uaTopPct = vpPctInt(v.uaTopBrowser, v.uaBrowser)
	// Networks and requests of the browser addresses.
	nets := map[string]int{}
	req := 0
	blist := make([]vpIPN, 0, len(list))
	for _, x := range list {
		if v.isBotIP(x.ip) {
			continue
		}
		req += x.n
		if k := refJoinNet(x.ip); k != "" {
			nets[k] += x.n
		}
		blist = append(blist, x)
	}
	netTop := 0
	for _, n := range nets {
		if n > netTop {
			netTop = n
		}
	}
	b.netTopPct = vpPctInt(netTop, req)
	if len(blist) > vhostProfileASNLookups {
		blist = blist[:vhostProfileASNLookups]
	}
	if asn, topN, dc, ok := vhostProfileASNCounts(blist, req, lookup); ok {
		b.asn, b.asnTopPct, b.dcAllPct = asn, vpPctInt(topN, req), vpPctInt(dc, req)
	}
	b.ccN, b.asnN, b.ccTop, b.ccTopN, b.geoCCKnown = e.vhostGeoSpread(v, blist)
	b.shape = v.shapeOn
	b.gateBrowsing, b.gateAssets = v.assetGate()
	b.gateOpen = staticPct >= contraMinStaticPct ||
		(b.gateBrowsing >= anomalyGateMinBrowsing && b.gateAssets*100 >= anomalyGateMinAssetShare*b.gateBrowsing)
	return b
}

// assetGate counts the browsing clients (no bot UA, 2+ dynamic requests) and
// those of them that fetched anomalyGateMinStatic+ static assets.
func (v *vhostShort) assetGate() (browsing, assets int) {
	if !v.shapeOn {
		return 0, 0
	}
	dyn, st := v.perClient(true)
	for k, d := range dyn {
		if d < anomalyGateMinDyn {
			continue
		}
		browsing++
		if st[k] >= anomalyGateMinStatic {
			assets++
		}
	}
	return browsing, assets
}

// browserFields renders the browser readings for the vhost_features line:
// b_oneshot, b_noasset, b_ua_top, b_net_top, b_asn_top, b_dc_all, b_cc_top
// and b_gate (<assets>/<browsing>/<open 1|0>). "-" is not measured; every
// field reads "-" when the vhost had no request in the window.
func browserFields(r vpReadings) string {
	if !r.ok {
		return " b_oneshot=- b_noasset=- b_ua_top=- b_net_top=- b_asn_top=- b_dc_all=- b_cc_top=- b_gate=-"
	}
	b := r.b
	pn := func(p, n int) string {
		if p < 0 {
			return "-"
		}
		return strconv.Itoa(p) + "/" + strconv.Itoa(n)
	}
	pct := func(p int) string {
		if p < 0 {
			return "-"
		}
		return strconv.Itoa(p)
	}
	asnTop, dcAll := "-", "-"
	if b.asn != 0 {
		asnTop = "AS" + strconv.FormatUint(uint64(b.asn), 10) + ":" + pct(b.asnTopPct)
		dcAll = pct(b.dcAllPct)
	}
	ccTop := "-"
	if b.geoCCKnown > 0 {
		ccTop = b.ccTop + ":" + strconv.Itoa(vpPctInt(b.ccTopN, b.geoCCKnown)) + "/" + strconv.Itoa(b.geoCCKnown) +
			"/" + strconv.Itoa(b.ccN)
	}
	open := "0"
	if b.gateOpen {
		open = "1"
	}
	gate := strconv.Itoa(b.gateAssets) + "/" + strconv.Itoa(b.gateBrowsing) + "/" + open
	if !b.shape { // no per-address maps: the counts were not measured
		gate = "-/-/" + open
	}
	return " b_oneshot=" + pn(b.oneshotPct, b.oneshotN) +
		" b_noasset=" + pn(b.noassetPct, b.noassetN) +
		" b_ua_top=" + pct(b.uaTopPct) +
		" b_net_top=" + pct(b.netTopPct) +
		" b_asn_top=" + asnTop +
		" b_dc_all=" + dcAll +
		" b_cc_top=" + ccTop +
		" b_gate=" + gate
}
