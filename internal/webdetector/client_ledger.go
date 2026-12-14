package webdetector

// The client ledger (2026-12-14, SHADOW; docs/challenge-arming.md §5.5):
// one JSON line per (vhost, client address) visit, for EVERY client the
// edge logs, challenged or not, written when the client has been idle for
// clientLedgerIdle (or its visit passed clientLedgerMaxAge). It is the
// per-client view the vhost readings (vhost_features: shares over a window)
// cannot give: the 12-14 replay showed a vhost share separates nothing
// (people's arms read sf_miss 95-100 %, real-browser farms 0-2 %), so a
// candidate rule has to be measured per client, against labels (people:
// solved with real input, a returning visitor's cookies; farm: rejects,
// a group's members). The ledger is that corpus; the offline replay reads
// it with the challenges log's outcomes joined by ip and host.
//
// Log only: nothing reads it in the daemon. Written to
// /var/log/cfm/cfm.clients.log (rotated by the /var/log/cfm/*.log block),
// at most clientLedgerPerMin lines a minute node-wide (the rest counted on
// a "suppressed" line), at most clientLedgerMax open visits (a new client
// past the cap is counted, not kept). [webdetector] CLIENT_LEDGER (default
// 1) switches it off; ABUSE_SHADOW off switches it off too.
//
// What a line holds (absent = not reported, never a zero for an unknown):
//
//	ts first last   the visit (RFC 3339) and its first / last request
//	host ip         the vhost and the client's address (a log line keys on
//	                the address, never the /64: CLAUDE.md §5)
//	cc asn asn_name the address's geo at write time
//	n pages assets posts  requests; non-asset GET/HEAD pages; static assets;
//	                POSTs
//	st              status classes "2xx/3xx/4xx/5xx" counts
//	chal own        requests the edge answered with the challenge
//	                (cfm_challenge*), the edge's own challenge / verify
//	                endpoints
//	ua bot bypass px  the first UA (lower-cased, cut), a bot UA, a
//	                bypass-list client, reached through a trusted proxy
//	sf_n sf_mode sf_chua  requests with the header bits over TLS (the
//	                visitor's TLS for a proxied one), of them with
//	                Sec-Fetch-Mode, with Sec-CH-UA
//	ck_n ck_any ck_max  page requests that reported the cookie count, any
//	                with a site cookie, the most cookies on one
//	ja4n tcpfp      the last JA4N and SYN (the JA4T part) seen
//	relay_n relay syn_n syn_mis  connections with a relay reading, of
//	                them relays; with a SYN-vs-UA reading, of them
//	                mismatches (stack_readings.go's definitions)
//	trt             the lowest TCP RTT, µs
//	ho hn           the first page's header-order hash and count
//	ref click path  the first page's Referer class (none / int / ext /
//	                search / social), a click id on it, its path (cut)

import (
	"encoding/json"
	"fmt"
	"hash/maphash"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
)

const (
	clientLedgerIdle    = 5 * time.Minute
	clientLedgerMaxAge  = 30 * time.Minute
	clientLedgerMax     = 100000 // open visits node-wide
	clientLedgerPerMin  = 3000   // lines a minute node-wide
	clientLedgerShards  = 16
	clientLedgerUAMax   = 160
	clientLedgerPathMax = 80
)

var clientLedgerOn atomic.Bool

func init() { clientLedgerOn.Store(true) }

// ConfigureClientLedger applies CLIENT_LEDGER (every reload; default on).
func ConfigureClientLedger(on bool) { clientLedgerOn.Store(on) }

// clientVisit is one (vhost, address) visit so far.
type clientVisit struct {
	host, ip            string
	first, last         time.Time
	n, pages, assets    int32
	posts, chal, own    int32
	st                  [4]int32 // 2xx 3xx 4xx 5xx
	ua                  string
	bot, bypass, px     bool
	sfN, sfMode, sfCHUA int32
	ckN, ckMax          int32
	ckAny               bool
	ja4n, tcpfp         string
	relayN, relay       int32
	synN, synMis        int32
	trt                 uint32
	ho                  uint32
	hn                  uint8
	ref, path           string
	click               bool
	pageSeen            bool
}

type clientLedgerShard struct {
	mu     sync.Mutex
	visits map[string]*clientVisit
}

type clientLedgerT struct {
	seed   maphash.Seed
	shards [clientLedgerShards]clientLedgerShard
	open   atomic.Int64
	// capped: new visits not kept because clientLedgerMax were open
	capped atomic.Int64
	// the node-wide line budget
	mu                sync.Mutex
	minute            time.Time
	spent, suppressed int
}

var clientLedger = newClientLedger()

func newClientLedger() *clientLedgerT {
	l := &clientLedgerT{seed: maphash.MakeSeed()}
	for i := range l.shards {
		l.shards[i].visits = map[string]*clientVisit{}
	}
	return l
}

// clientLedgerLine writes one ledger line (a var so tests read it).
var clientLedgerLine = func(line string) { logging.LogfCLIENTS("%s", line) }

func (l *clientLedgerT) shard(key string) *clientLedgerShard {
	return &l.shards[maphash.String(l.seed, key)%clientLedgerShards]
}

// observe books one request. host is the normalised vhost; at the line's
// time.
func (l *clientLedgerT) observe(rec LogRec, host string, at time.Time) {
	if !clientLedgerOn.Load() || rec.IP == "" || host == "" || rec.Pixel {
		return
	}
	key := host + "|" + rec.IP
	sh := l.shard(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	v := sh.visits[key]
	if v == nil {
		if l.open.Load() >= clientLedgerMax {
			l.capped.Add(1)
			return
		}
		v = &clientVisit{host: strings.Clone(host), ip: strings.Clone(rec.IP), first: at,
			ua: strings.Clone(cutUTF8(rec.UA, clientLedgerUAMax))}
		v.bot = rec.UA != "" && isBotUA(rec.UA)
		sh.visits[key] = v
		l.open.Add(1)
	}
	if at.After(v.last) {
		v.last = at
	}
	v.n++
	if rec.Bypass {
		v.bypass = true
	}
	if rec.Proxied {
		v.px = true
	}
	if s := rec.Status / 100; s >= 2 && s <= 5 {
		v.st[s-2]++
	}
	if strings.HasPrefix(rec.UpstreamName, "cfm_challenge") {
		v.chal++
	}
	path, _, _ := strings.Cut(rec.URI, "?")
	own := isEdgeOwnEndpoint(rec.URI)
	switch {
	case own:
		v.own++
	case isStaticAssetPath(path):
		v.assets++
	case rec.Method == "post":
		v.posts++
	case rec.Method == "get" || rec.Method == "head":
		v.pages++
		if !v.pageSeen {
			v.pageSeen = true
			v.path = strings.Clone(cutUTF8(path, clientLedgerPathMax))
			v.ref, v.click = refClass(rec.Ref, host), hasClickID(rec.URI)
			if rec.HdrOrderN > 0 {
				v.ho, v.hn = rec.HdrOrder, rec.HdrOrderN
			}
		}
		if rec.CookiesKnown && (rec.Status/100 == 2 || rec.Status == 304) {
			v.ckN++
			if c := int32(rec.Cookies); c > 0 {
				v.ckAny = true
				if c > v.ckMax {
					v.ckMax = c
				}
			}
		}
	}
	if rec.HdrKnown && rec.Hdr&hdrTLS != 0 && !own {
		v.sfN++
		if rec.Hdr&hdrMode != 0 {
			v.sfMode++
		}
		if rec.Hdr&hdrCHUA != 0 {
			v.sfCHUA++
		}
	}
	if rec.JA4N != "" && rec.JA4N != v.ja4n {
		v.ja4n = strings.Clone(rec.JA4N)
	}
	if rec.TCPFP != "" {
		if j, _, _ := strings.Cut(rec.TCPFP, "/"); j != v.tcpfp {
			v.tcpfp = strings.Clone(j)
		}
		if mis, known := synMismatch(uaOSFamily(rec.UA), synFamily(rec.TCPFP)); known {
			v.synN++
			if mis {
				v.synMis++
			}
		}
	}
	if rec.TLSRTT != "" {
		if relay, known := relayOf(rec.TLSRTT); known {
			v.relayN++
			if relay {
				v.relay++
			}
		}
	}
	if rec.TCPRTT > 0 && (v.trt == 0 || rec.TCPRTT < v.trt) {
		v.trt = rec.TCPRTT
	}
}

// refClass names a Referer: none, int (the same site), search, social or
// ext (another site).
func refClass(ref, host string) string {
	if ref == "" || ref == "-" {
		return "none"
	}
	if refSameSite(ref, host) {
		return "int"
	}
	r := strings.ToLower(ref)
	for _, s := range []string{"google.", "bing.", "duckduckgo.", "yahoo.", "yandex.", "ecosia.", "baidu."} {
		if strings.Contains(r, s) {
			return "search"
		}
	}
	for _, s := range []string{"facebook.", "fb.", "instagram.", "t.co/", "twitter.", "x.com", "linkedin.", "pinterest.", "tiktok.", "youtube.", "reddit.", "viber.", "whatsapp."} {
		if strings.Contains(r, s) {
			return "social"
		}
	}
	return "ext"
}

// hasClickID reports an ad / campaign click id in the request's query.
func hasClickID(uri string) bool {
	_, q, ok := strings.Cut(uri, "?")
	if !ok {
		return false
	}
	q = strings.ToLower(q)
	for _, k := range []string{"gclid=", "fbclid=", "gbraid=", "wbraid=", "msclkid=", "utm_source=", "utm_campaign="} {
		if strings.Contains(q, k) {
			return true
		}
	}
	return false
}

// clientGeo is a ledger line's geo, looked up at write time.
type clientGeo struct {
	cc      string
	asn     uint
	asnName string
}

// flush writes the visits idle for clientLedgerIdle or older than
// clientLedgerMaxAge, oldest shard first, within the minute's line budget
// (a visit the budget refused is dropped and counted: kept, it would grow
// the open set under a flood).
func (l *clientLedgerT) flush(now time.Time, geo func(ip string) clientGeo) {
	var due []*clientVisit
	for i := range l.shards {
		sh := &l.shards[i]
		sh.mu.Lock()
		for k, v := range sh.visits {
			if now.Sub(v.last) >= clientLedgerIdle || now.Sub(v.first) >= clientLedgerMaxAge {
				due = append(due, v)
				delete(sh.visits, k)
			}
		}
		sh.mu.Unlock()
	}
	l.open.Add(-int64(len(due)))
	for _, v := range due {
		if !l.budget(now) {
			continue
		}
		clientLedgerLine(v.line(now, geo))
	}
	// the cap's count, with or without a visit due (a full ledger keeps no
	// new one, so the count must not wait for one)
	if c := l.capped.Swap(0); c > 0 {
		clientLedgerLine(`{"ts":"` + now.UTC().Format(time.RFC3339) + `","capped":` + strconv.FormatInt(c, 10) +
			`,"max":` + strconv.Itoa(clientLedgerMax) + `}`)
	}
}

// budget spends one of the minute's lines; a minute that ran out writes one
// suppressed line with the next minute's first.
func (l *clientLedgerT) budget(now time.Time) bool {
	l.mu.Lock()
	minute := now.Truncate(time.Minute)
	var suppressed int
	var over time.Time
	if !minute.Equal(l.minute) {
		suppressed, l.suppressed, over = l.suppressed, 0, l.minute
		l.minute, l.spent = minute, 0
	}
	ok := l.spent < clientLedgerPerMin
	if ok {
		l.spent++
	} else {
		l.suppressed++
	}
	l.mu.Unlock()
	if suppressed > 0 {
		clientLedgerLine(`{"ts":"` + now.UTC().Format(time.RFC3339) + `","suppressed":` + strconv.Itoa(suppressed) +
			`,"per_min":` + strconv.Itoa(clientLedgerPerMin) + `,"min":"` + over.UTC().Format(time.RFC3339) + `"}`)
	}
	return ok
}

// clientLine is a ledger line's JSON (omitempty: absent = not reported or
// none, never a fabricated reading; the counts are always written).
type clientLine struct {
	TS      string `json:"ts"`
	First   string `json:"first"`
	Last    string `json:"last"`
	Host    string `json:"host"`
	IP      string `json:"ip"`
	CC      string `json:"cc,omitempty"`
	ASN     uint   `json:"asn,omitempty"`
	ASNName string `json:"asn_name,omitempty"`
	N       int32  `json:"n"`
	Pages   int32  `json:"pages"`
	Assets  int32  `json:"assets"`
	Posts   int32  `json:"posts"`
	St      string `json:"st"`
	Chal    int32  `json:"chal"`
	Own     int32  `json:"own"`
	UA      string `json:"ua,omitempty"`
	Bot     bool   `json:"bot,omitempty"`
	Bypass  bool   `json:"bypass,omitempty"`
	PX      bool   `json:"px,omitempty"`
	SfN     *int32 `json:"sf_n,omitempty"`
	SfMode  *int32 `json:"sf_mode,omitempty"`
	SfCHUA  *int32 `json:"sf_chua,omitempty"`
	CkN     *int32 `json:"ck_n,omitempty"`
	CkAny   *bool  `json:"ck_any,omitempty"`
	CkMax   *int32 `json:"ck_max,omitempty"`
	JA4N    string `json:"ja4n,omitempty"`
	TCPFP   string `json:"tcpfp,omitempty"`
	RelayN  *int32 `json:"relay_n,omitempty"`
	Relay   *int32 `json:"relay,omitempty"`
	SynN    *int32 `json:"syn_n,omitempty"`
	SynMis  *int32 `json:"syn_mis,omitempty"`
	TRT     uint32 `json:"trt,omitempty"`
	HO      string `json:"ho,omitempty"`
	HN      uint8  `json:"hn,omitempty"`
	Ref     string `json:"ref,omitempty"`
	Click   bool   `json:"click,omitempty"`
	Path    string `json:"path,omitempty"`
}

func (v *clientVisit) line(now time.Time, geo func(string) clientGeo) string {
	c := clientLine{
		TS: now.UTC().Format(time.RFC3339), First: v.first.UTC().Format(time.RFC3339), Last: v.last.UTC().Format(time.RFC3339),
		Host: v.host, IP: v.ip, N: v.n, Pages: v.pages, Assets: v.assets, Posts: v.posts,
		St:   strconv.Itoa(int(v.st[0])) + "/" + strconv.Itoa(int(v.st[1])) + "/" + strconv.Itoa(int(v.st[2])) + "/" + strconv.Itoa(int(v.st[3])),
		Chal: v.chal, Own: v.own, UA: v.ua, Bot: v.bot, Bypass: v.bypass, PX: v.px,
		JA4N: v.ja4n, TCPFP: v.tcpfp, TRT: v.trt, Ref: v.ref, Click: v.click, Path: v.path,
	}
	if geo != nil {
		g := geo(v.ip)
		c.CC, c.ASN, c.ASNName = g.cc, g.asn, cutUTF8(g.asnName, 48)
	}
	if v.sfN > 0 {
		c.SfN, c.SfMode, c.SfCHUA = i32p(v.sfN), i32p(v.sfMode), i32p(v.sfCHUA)
	}
	if v.ckN > 0 {
		any := v.ckAny
		c.CkN, c.CkAny, c.CkMax = i32p(v.ckN), &any, i32p(v.ckMax)
	}
	if v.relayN > 0 {
		c.RelayN, c.Relay = i32p(v.relayN), i32p(v.relay)
	}
	if v.synN > 0 {
		c.SynN, c.SynMis = i32p(v.synN), i32p(v.synMis)
	}
	if v.hn > 0 {
		c.HO, c.HN = fmt.Sprintf("%08x", v.ho), v.hn
	}
	b, err := json.Marshal(c)
	if err != nil {
		return `{"ts":"` + c.TS + `","error":"marshal"}`
	}
	return string(b)
}

func i32p(n int32) *int32 { return &n }

// flushClientLedger writes the idle visits with the enricher's geo.
func (e *Engine) flushClientLedger(now time.Time) {
	var geo func(string) clientGeo
	if e.enr != nil {
		geo = func(ip string) clientGeo {
			g := e.enr.LookupGeoFast(ip)
			return clientGeo{cc: g.CountryISO, asn: g.ASN, asnName: g.ASNName}
		}
	}
	clientLedger.flush(now, geo)
}
