package webdetector

// The client ledger (2026-12-14, SHADOW; docs/challenge-arming.md §6.0):
// one JSON line per (vhost, client address) visit, for EVERY client the
// edge logs, challenged or not, written when the client has been idle for
// clientLedgerIdle (or its visit passed clientLedgerMaxAge). It is the
// per-client view the vhost readings (vhost_features: shares over a window)
// cannot give: the 12-14 replay showed a vhost share separates nothing
// (people's arms read sf_miss 95-100 %, real-browser farms 0-2 %), so a
// candidate rule has to be measured per client, against labels (people:
// solved with real input, a returning visitor's cookies; farm: rejects,
// a group's members). The ledger is that corpus; the offline replay reads
// it. Since 2026-12-26 a line also carries what the visit's challenges ended
// in and what the challenge page read ("chk", client_ledger_check.go), so the
// labels need no join with the challenges log.
//
// Log only: it decides nothing. The one reader in the daemon is sfPre
// (challenge_sf_shadow.go), for the sf_pg= reading of a solve line. Written to
// /var/log/cfm/cfm.clients.log (rotated by the /var/log/cfm/*.log block),
// at most clientLedgerPerMin lines a minute node-wide (the rest counted on
// a "suppressed" line), at most clientLedgerMax open visits node-wide and
// clientLedgerPerHost per vhost and clientLedgerPerClient per client
// (ipkey.Client; the Host header is the client's, so a client rotating it
// is bounded here; a bypass-list client, a crawler walking every vhost of
// the node, is not counted against it). A new visit past a cap is not
// kept: the requests the node-wide and per-client caps refused are counted
// on a line with "capped_requests" / "client_capped_requests", a vhost's
// on a line with "overflow_requests" for that vhost, so neither one
// flooded vhost nor one client rotating Host values can blind the others.
// Bounded per client, not per pool: ~1 900 addresses rotating Host still
// fill the node. The per-client cap also drops the 17th+ vhost of a
// shared address (a mobile CGNAT, an uptime monitor). A visit costs
// ~0.8 KB at most, one with a challenge outcome ~1 KB more: the caps bound
// the ledger to ~55 MB, were every open visit a verified one.
// [webdetector] CLIENT_LEDGER (default 1) switches it off; ABUSE_SHADOW
// off switches it off too.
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
//	dv              the page or POST of this visit, counted from 1, that a
//	                challenge keyed on its UA on this vhost would have met
//	                first (distributed_vhost.go, shadow; absent: none, or
//	                DISTRIBUTED_VHOST_SHADOW off). A client holding a
//	                clearance reads it too
//	uc uc_n         the part of the site (url_crawl.go's pattern, shadow) a
//	                challenge on it would have met this client under first,
//	                and the page of the visit, counted from 1; absent: none,
//	                or URL_CRAWL_SHADOW off
//	go              the page or POST of this visit, counted from 1, that came
//	                first on a connection of a Go program while the UA names
//	                a browser (go_stack.go, shadow); absent: none, or its
//	                stack was not reported
//	ua ua_n bot bypass px  the first UA (lower-cased, cut), the distinct
//	                non-empty UAs seen (counted to clientLedgerUAs, 8 = 8
//	                or more),
//	                a bot UA, a bypass-list client, reached through a
//	                trusted proxy
//	sf_n sf_mode sf_chua  requests with the header bits over TLS (the
//	                visitor's TLS for a proxied one), of them with
//	                Sec-Fetch-Mode, with Sec-CH-UA
//	ck_n ck_any ck_max  page requests that reported the cookie count
//	                (answered 2xx / 304, and the challenged page requests
//	                themselves, which the challenge answers 302: chal tells
//	                them apart), any with a site cookie, the most cookies
//	                on one
//	ja4n tcpfp      the last JA4N and SYN (tlsfp.SYNStack) seen
//	qtp             the last QUIC transport parameters' fingerprint seen
//	                (cfm-edge's $cfm_qtp; HTTP/3 connections only)
//	relay_n relay syn_n syn_mis  connections with a relay reading, of
//	                them relays; with a SYN-vs-UA reading, of them
//	                mismatches (stack_readings.go's definitions)
//	trt             the lowest TCP RTT, µs
//	ho hn           the first page's header-order hash and count
//	pf pf_n pf_mis  the Sec-CH-UA-Platform class (w m l a i c o) of the
//	                first page that sent one, the pages that sent one, of
//	                them the ones whose platform contradicts the UA's OS (a
//	                Windows UA saying "Linux"; o, a UA naming no OS, or
//	                Android under a desktop Linux UA — a tablet, "request
//	                desktop site" — is never a mismatch; the pair cannot be
//	                read either way, so a Linux desktop claiming Android
//	                is not counted either: pf_mis 0 is not "clean" there)
//	al ac_n ac_html the Accept-Language class of the first page that sent the hints (a two-letter
//	                tag, x, n none sent), the pages with the Accept class,
//	                of them asking for text/html (a browser's navigation)
//	h2              the last HTTP/2 fingerprint's hash (a connection's)
//	pre             on a line whose visit the edge challenged
//	                (cfm_challenge*): the counts above (n … ac_html), and
//	                pf / al / ja4n / qtp, up to and including its first
//	                challenged request (its own cookies counted when it is
//	                a page GET / HEAD, whatever the challenge answered),
//	                with its time ("at"): what the edge knew when it
//	                challenged, never what the solve or the site set
//	                after. Only pre.* is pre-challenge: the line's counts
//	                and ja4n, tcpfp, h2, trt, pf, al and the first page's
//	                fields may come from after it. Absent when this
//	                line's visit was not challenged in it (a later line of
//	                a client challenged earlier, split at 30 min or after
//	                an idle gap, has none), and on a panel listener's
//	                challenge or an unsolicited one (no cfm_challenge*
//	                request).
//	chk             on a line whose visit had a challenge outcome: what it
//	                was and what the challenge page read
//	                (client_ledger_check.go)
//	rep             on a line of a client with a challenge in the last 3
//	                days: how many it left unsolved, and whether it solved
//	                any, as known when this visit opened (client_repeat.go)
//	ref click path  the first page's Referer class (none / int / ext /
//	                mail / search / social, by the Referer's host), a click id in
//	                its query, its path (cut; lower-cased, as the daemon
//	                reads every URI)

import (
	"encoding/json"
	"fmt"
	"hash/maphash"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/ipkey"
	"cfm/internal/logging"
	"cfm/internal/tlsfp"
)

const (
	clientLedgerIdle    = 5 * time.Minute
	clientLedgerMaxAge  = 30 * time.Minute
	clientLedgerMax     = 30000 // open visits node-wide
	clientLedgerPerHost = 3000  // open visits per vhost
	clientLedgerUAs     = 8     // distinct UAs counted per visit
	// clientLedgerPerClient: open visits per client (ipkey.Client: an IPv6
	// /64 counts once), so one client rotating its Host header cannot fill
	// the node-wide cap.
	clientLedgerPerClient = 16
	clientLedgerPerMin    = 3000 // lines a minute node-wide
	clientLedgerShards    = 16
	clientLedgerUAMax     = 160
	clientLedgerPathMax   = 80
)

var clientLedgerOn atomic.Bool

func init() { clientLedgerOn.Store(true) }

// ConfigureClientLedger applies CLIENT_LEDGER (every reload; default on).
func ConfigureClientLedger(on bool) {
	if was := clientLedgerOn.Swap(on); on && !was && clientRepeat.since.Load() != 0 {
		clientRepeat.since.Store(time.Now().Unix()) // nothing was counted while off
	}
}

// clientVisit is one (vhost, address) visit so far.
type clientVisit struct {
	host, ip            string
	first, last         time.Time
	n, pages, assets    int32
	posts, chal, own    int32
	dv                  int32    // the dynamic request distributed_vhost would challenge first
	uc                  string   // url_crawl's pattern that would challenge first
	ucN                 int32    // the page it is
	goN                 int32    // the page or POST that came first on a Go stack (go_stack.go)
	st                  [4]int32 // 2xx 3xx 4xx 5xx
	ua                  string
	uas                 []uint64 // distinct UA hashes, at most clientLedgerUAs
	bot, bypass, px     bool
	sfN, sfMode, sfCHUA int32
	ckN, ckMax          int32
	ckAny               bool
	ja4n, tcpfp         string
	qtp                 string
	relayN, relay       int32
	synN, synMis        int32
	trt                 uint32
	ho                  uint32
	hn                  uint8
	ref, path           string
	click               bool
	pageSeen            bool
	pf                  byte
	pfN, pfMis          int32
	al                  string
	acN, acHTML         int32
	h2                  uint32
	h2Known             bool
	pre                 *clientPre  // at the first challenged request
	chk                 *checkLine  // the visit's challenge outcomes (client_ledger_check.go)
	rep                 *repeatLine // the client's challenges before this visit (client_repeat.go)
}

type clientKey struct{ host, ip string }

type clientLedgerShard struct {
	mu     sync.Mutex
	visits map[clientKey]*clientVisit
}

type clientLedgerT struct {
	seed   maphash.Seed
	shards [clientLedgerShards]clientLedgerShard
	open   atomic.Int64
	// capped: requests of new visits not kept because clientLedgerMax were
	// open
	capped atomic.Int64
	// per vhost: open visits, and the requests of new clients not kept
	// because clientLedgerPerHost were open (hostMu: taken by every admit
	// attempt the node-wide pre-check lets through, and by flush)
	hostMu     sync.Mutex
	hostOpen   map[string]int
	hostOver   map[string]int
	clientOpen map[string]int // per ipkey.Client
	// clientCapped: requests refused by the per-client cap
	clientCapped atomic.Int64
	// checkNoVisit: challenge outcomes of clients with no open visit
	// (client_ledger_check.go)
	checkNoVisit atomic.Int64
	// the node-wide line budget
	mu                sync.Mutex
	minute            time.Time
	spent, suppressed int
}

var clientLedger = newClientLedger()

func newClientLedger() *clientLedgerT {
	l := &clientLedgerT{seed: maphash.MakeSeed(), hostOpen: map[string]int{}, hostOver: map[string]int{},
		clientOpen: map[string]int{}}
	for i := range l.shards {
		l.shards[i].visits = map[clientKey]*clientVisit{}
	}
	return l
}

// clientLedgerLine writes one ledger line (a var so tests read it).
var clientLedgerLine = func(line string) { logging.LogfCLIENTS("%s", line) }

func (l *clientLedgerT) shard(k clientKey) *clientLedgerShard {
	return &l.shards[(maphash.String(l.seed, k.host)^maphash.String(l.seed, k.ip))%clientLedgerShards]
}

// admit opens a visit on host for client (ipkey.Client) if no cap is
// reached. Every count is checked and taken under hostMu, so concurrent
// observes on other shards cannot overshoot a cap.
func (l *clientLedgerT) admit(host, client string, bypass bool) bool {
	if l.open.Load() >= clientLedgerMax { // lock-free under a flood; re-checked below
		l.capped.Add(1)
		return false
	}
	l.hostMu.Lock()
	defer l.hostMu.Unlock()
	if l.open.Load() >= clientLedgerMax {
		l.capped.Add(1)
		return false
	}
	if !bypass && l.clientOpen[client] >= clientLedgerPerClient {
		l.clientCapped.Add(1)
		return false
	}
	if l.hostOpen[host] >= clientLedgerPerHost {
		l.hostOver[host]++
		return false
	}
	l.hostOpen[host]++
	l.clientOpen[client]++
	l.open.Add(1)
	return true
}

// observe books one request. host is the normalised vhost; at the line's
// time.
func (l *clientLedgerT) observe(rec LogRec, host string, at time.Time) {
	if !clientLedgerOn.Load() || rec.IP == "" || host == "" || rec.Pixel {
		return
	}
	key := clientKey{host, rec.IP}
	opened := l.book(rec, key, at)
	if opened == nil {
		return
	}
	// outside the shard's lock: an IPv6 client's key can wait on nft once
	rep := clientRepeat.prior(opened.ip, at)
	if rep == nil {
		return
	}
	sh := l.shard(key)
	sh.mu.Lock()
	if sh.visits[key] == opened { // not written meanwhile
		opened.rep = rep
	}
	sh.mu.Unlock()
}

// book books one request on key's visit, and returns the visit when the
// request opened it.
func (l *clientLedgerT) book(rec LogRec, key clientKey, at time.Time) (opened *clientVisit) {
	host := key.host
	sh := l.shard(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	v := sh.visits[key]
	if v == nil {
		if !l.admit(host, ipkey.Client(rec.IP), rec.Bypass) {
			clientRepeat.refused.Add(1)
			return nil
		}
		v = &clientVisit{host: strings.Clone(host), ip: strings.Clone(rec.IP), first: at,
			ua: strings.Clone(cutUTF8(rec.UA, clientLedgerUAMax))}
		v.bot = rec.UA != "" && isBotUA(rec.UA)
		sh.visits[clientKey{v.host, v.ip}] = v
		opened = v
	}
	if len(v.uas) < clientLedgerUAs && rec.UA != "" {
		h := maphash.String(l.seed, rec.UA)
		seen := false
		for _, x := range v.uas {
			if x == h {
				seen = true
				break
			}
		}
		if !seen {
			v.uas = append(v.uas, h)
		}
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
	challenged := strings.HasPrefix(rec.UpstreamName, "cfm_challenge")
	if challenged {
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
		// pf / al: the first page that carried them (a fetch / XHR GET or a
		// HEAD carries no hints, and may be the visit's first page)
		if v.pf == 0 && rec.Platform != 0 {
			v.pf = rec.Platform
		}
		if v.al == "" && rec.AcceptLang != "" {
			v.al = strings.Clone(rec.AcceptLang)
		}
		if rec.Platform != 0 {
			v.pfN++
			if pfMismatch(uaOSFamily(rec.UA), rec.Platform) {
				v.pfMis++
			}
		}
		if rec.Accept != 0 {
			v.acN++
			if rec.Accept == 'h' {
				v.acHTML++
			}
		}
		// a page the site answered, or the challenged request itself (the
		// challenge server answers it 302: its cookies are what the edge
		// saw when it challenged)
		if rec.CookiesKnown && (rec.Status/100 == 2 || rec.Status == 304 || challenged) {
			v.ckN++
			if c := int32(rec.Cookies); c > 0 {
				v.ckAny = true
				if c > v.ckMax {
					v.ckMax = c
				}
			}
		}
	}
	if rec.distVhost && v.dv == 0 && (rec.Method == "get" || rec.Method == "head" || rec.Method == "post") {
		v.dv = v.pages + v.posts
	}
	if rec.urlCrawl != "" && v.uc == "" {
		v.uc, v.ucN = rec.urlCrawl, v.pages
	}
	if v.goN == 0 && !own && !isStaticAssetPath(path) &&
		(rec.Method == "get" || rec.Method == "head" || rec.Method == "post") && onGoStack(rec) {
		v.goN = v.pages + v.posts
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
	if rec.QTP != "" && rec.QTP != v.qtp {
		v.qtp = strings.Clone(rec.QTP)
	}
	if rec.TCPFP != "" {
		if j := tlsfp.SYNStack(rec.TCPFP); j != v.tcpfp {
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
	if rec.H2Known {
		v.h2, v.h2Known = rec.H2, true
	}
	if rec.TCPRTT > 0 && (v.trt == 0 || rec.TCPRTT < v.trt) {
		v.trt = rec.TCPRTT
	}
	// the counts up to and including the visit's first challenged request:
	// what the edge knew when it challenged (the replay's pre-challenge
	// view; everything after it, the solve and what the site then set, is
	// not in it)
	if challenged && v.pre == nil {
		v.pre = &clientPre{at: at, n: v.n, pages: v.pages, assets: v.assets, posts: v.posts,
			sfN: v.sfN, sfMode: v.sfMode, sfCHUA: v.sfCHUA, ckN: v.ckN, ckAny: v.ckAny, ckMax: v.ckMax,
			relayN: v.relayN, relay: v.relay, synN: v.synN, synMis: v.synMis,
			pfN: v.pfN, pfMis: v.pfMis, acN: v.acN, acHTML: v.acHTML,
			pf: v.pf, al: v.al, ja4n: v.ja4n, qtp: v.qtp}
	}
	return opened
}

// clientPre is a visit's counts at its first challenged request.
type clientPre struct {
	at                  time.Time
	n, pages, assets    int32
	posts               int32
	sfN, sfMode, sfCHUA int32
	ckN, ckMax          int32
	ckAny               bool
	relayN, relay       int32
	synN, synMis        int32
	pfN, pfMis          int32
	acN, acHTML         int32
	pf                  byte
	al, ja4n            string
	qtp                 string
}

// preLine is the "pre" object of a ledger line: the counts the edge had
// when it first challenged the visit. at / n / pages / assets / posts are
// always written; a reading is absent when it was not reported, as on the
// line itself (never a zero for an unknown).
type preLine struct {
	At     string `json:"at"`
	N      int32  `json:"n"`
	Pages  int32  `json:"pages"`
	Assets int32  `json:"assets"`
	Posts  int32  `json:"posts"`
	SfN    *int32 `json:"sf_n,omitempty"`
	SfMode *int32 `json:"sf_mode,omitempty"`
	SfCHUA *int32 `json:"sf_chua,omitempty"`
	CkN    *int32 `json:"ck_n,omitempty"`
	CkAny  *bool  `json:"ck_any,omitempty"`
	CkMax  *int32 `json:"ck_max,omitempty"`
	RelayN *int32 `json:"relay_n,omitempty"`
	Relay  *int32 `json:"relay,omitempty"`
	SynN   *int32 `json:"syn_n,omitempty"`
	SynMis *int32 `json:"syn_mis,omitempty"`
	PfN    *int32 `json:"pf_n,omitempty"`
	PfMis  *int32 `json:"pf_mis,omitempty"`
	AcN    *int32 `json:"ac_n,omitempty"`
	AcHTML *int32 `json:"ac_html,omitempty"`
	PF     string `json:"pf,omitempty"`
	AL     string `json:"al,omitempty"`
	JA4N   string `json:"ja4n,omitempty"`
	QTP    string `json:"qtp,omitempty"`
}

// pfMismatch reports a Sec-CH-UA-Platform class that contradicts the UA's
// OS family (uaOSFamily); an unknown on either side is no mismatch.
func pfMismatch(uaOS string, pf byte) bool {
	var want string
	switch pf {
	case 'w':
		want = "win"
	case 'm', 'i':
		want = "apple"
	case 'a':
		// Chrome on an Android tablet, or "request desktop site" on a
		// phone, sends a desktop Linux UA and still says Android
		if uaOS == "linux" {
			return false
		}
		want = "android"
	case 'l', 'c':
		want = "linux"
	default:
		return false
	}
	return uaOS != "" && uaOS != want
}

// refClass names a Referer by its host: none, int (the same site), mail
// (a webmail or mail app: a newsletter's click), search, social or ext
// (another site). A name matches a host label by
// label ("google" matches www.google.gr, never google.html in a path).
func refClass(ref, host string) string {
	if ref == "" || ref == "-" {
		return "none"
	}
	if refSameSite(ref, host) {
		return "int"
	}
	rh := strings.ToLower(refHost(ref)) // abuse_shadow_post_solve.go: url.Parse, "?" unparsed
	if rh == "" || rh == "?" {
		return "ext"
	}
	labels := strings.Split(rh, ".")
	has := func(names ...string) bool {
		for _, lb := range labels[:max(len(labels)-1, 0)] { // never the TLD
			for _, n := range names {
				if lb == n {
					return true
				}
			}
		}
		return false
	}
	switch {
	case has("mail", "webmail", "outlook") || rh == "com.google.android.gm" || strings.HasPrefix(rh, "com.google.android.gm."):
		return "mail"
	case has("google", "bing", "duckduckgo", "yahoo", "yandex", "ecosia", "baidu"):
		return "search"
	case has("facebook", "fb", "instagram", "twitter", "linkedin", "pinterest", "tiktok", "youtube", "reddit", "viber", "whatsapp"),
		rh == "t.co", rh == "x.com", strings.HasSuffix(rh, ".x.com"), rh == "lnkd.in":
		return "social"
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
// clientLedgerMaxAge, within the minute's line budget (which visits a full
// budget refuses is the maps' order, not the oldest: a refused visit is
// dropped and counted, kept it would grow the open set under a flood).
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
	if len(due) > 0 {
		l.hostMu.Lock()
		for _, v := range due {
			if l.hostOpen[v.host]--; l.hostOpen[v.host] <= 0 {
				delete(l.hostOpen, v.host)
			}
			c := ipkey.Client(v.ip)
			if l.clientOpen[c]--; l.clientOpen[c] <= 0 {
				delete(l.clientOpen, c)
			}
		}
		l.hostMu.Unlock()
	}
	for _, v := range due {
		// before the line budget: a line not written is still a visit
		if c := v.chk; c != nil && c.Solves > 0 {
			clientRepeat.note(v.ip, v.last, now, true, c.SolvesIn > 0)
		} else if v.chal > 0 {
			clientRepeat.note(v.ip, v.last, now, false, false)
		}
		if !l.budget(now) {
			continue
		}
		clientLedgerLine(v.line(now, geo))
	}
	// the cap's count, with or without a visit due (a full ledger keeps no
	// new one, so the count must not wait for one)
	if c, pc := l.capped.Swap(0), l.clientCapped.Swap(0); c > 0 || pc > 0 {
		clientLedgerLine(`{"ts":"` + now.UTC().Format(time.RFC3339) + `","capped_requests":` + strconv.FormatInt(c, 10) +
			`,"max":` + strconv.Itoa(clientLedgerMax) + `,"client_capped_requests":` + strconv.FormatInt(pc, 10) +
			`,"per_client":` + strconv.Itoa(clientLedgerPerClient) + `}`)
	}
	if c := l.checkNoVisit.Swap(0); c > 0 {
		clientLedgerLine(`{"ts":"` + now.UTC().Format(time.RFC3339) + `","verifies_no_visit":` + strconv.FormatInt(c, 10) + `}`)
	}
	if clientLedgerOn.Load() {
		if s := clientRepeat.status(now); s != "" {
			clientLedgerLine(s)
		}
	}
	// each vhost over its cap: the requests of the clients not kept
	l.hostMu.Lock()
	over := l.hostOver
	l.hostOver = map[string]int{}
	l.hostMu.Unlock()
	for h, n := range over {
		b, _ := json.Marshal(map[string]any{"ts": now.UTC().Format(time.RFC3339), "host": h, "overflow_requests": n, "per_host": clientLedgerPerHost})
		clientLedgerLine(string(b))
	}
	// a minute the budget ran out in, written now if no later line has
	l.drainSuppressed(now)
}

// drainSuppressed writes the suppressed count of a past minute that no
// later budget() call has written yet.
func (l *clientLedgerT) drainSuppressed(now time.Time) {
	l.mu.Lock()
	if l.suppressed == 0 || now.Truncate(time.Minute).Equal(l.minute) {
		l.mu.Unlock()
		return
	}
	n, over := l.suppressed, l.minute
	l.suppressed = 0
	l.mu.Unlock()
	clientLedgerLine(`{"ts":"` + now.UTC().Format(time.RFC3339) + `","suppressed":` + strconv.Itoa(n) +
		`,"per_min":` + strconv.Itoa(clientLedgerPerMin) + `,"min":"` + over.UTC().Format(time.RFC3339) + `"}`)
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
	TS      string   `json:"ts"`
	First   string   `json:"first"`
	Last    string   `json:"last"`
	Host    string   `json:"host"`
	IP      string   `json:"ip"`
	CC      string   `json:"cc,omitempty"`
	ASN     uint     `json:"asn,omitempty"`
	ASNName string   `json:"asn_name,omitempty"`
	N       int32    `json:"n"`
	Pages   int32    `json:"pages"`
	Assets  int32    `json:"assets"`
	Posts   int32    `json:"posts"`
	St      string   `json:"st"`
	Chal    int32    `json:"chal"`
	Own     int32    `json:"own"`
	DV      int32    `json:"dv,omitempty"`
	UC      string   `json:"uc,omitempty"`
	UCN     int32    `json:"uc_n,omitempty"`
	Go      int32    `json:"go,omitempty"`
	UA      string   `json:"ua,omitempty"`
	UAN     int      `json:"ua_n"`
	Bot     bool     `json:"bot,omitempty"`
	Bypass  bool     `json:"bypass,omitempty"`
	PX      bool     `json:"px,omitempty"`
	SfN     *int32   `json:"sf_n,omitempty"`
	SfMode  *int32   `json:"sf_mode,omitempty"`
	SfCHUA  *int32   `json:"sf_chua,omitempty"`
	CkN     *int32   `json:"ck_n,omitempty"`
	CkAny   *bool    `json:"ck_any,omitempty"`
	CkMax   *int32   `json:"ck_max,omitempty"`
	JA4N    string   `json:"ja4n,omitempty"`
	QTP     string   `json:"qtp,omitempty"`
	TCPFP   string   `json:"tcpfp,omitempty"`
	RelayN  *int32   `json:"relay_n,omitempty"`
	Relay   *int32   `json:"relay,omitempty"`
	SynN    *int32   `json:"syn_n,omitempty"`
	SynMis  *int32   `json:"syn_mis,omitempty"`
	TRT     uint32   `json:"trt,omitempty"`
	HO      string   `json:"ho,omitempty"`
	HN      uint8    `json:"hn,omitempty"`
	Ref     string   `json:"ref,omitempty"`
	Click   bool     `json:"click,omitempty"`
	Path    string   `json:"path,omitempty"`
	PF      string   `json:"pf,omitempty"`
	PFN     *int32   `json:"pf_n,omitempty"`
	PFMis   *int32   `json:"pf_mis,omitempty"`
	AL      string   `json:"al,omitempty"`
	ACN     *int32   `json:"ac_n,omitempty"`
	ACHTML  *int32   `json:"ac_html,omitempty"`
	H2      string   `json:"h2,omitempty"`
	Pre     *preLine `json:"pre,omitempty"`

	Chk *checkLine  `json:"chk,omitempty"`
	Rep *repeatLine `json:"rep,omitempty"`
}

func (v *clientVisit) line(now time.Time, geo func(string) clientGeo) string {
	c := clientLine{
		TS: now.UTC().Format(time.RFC3339), First: v.first.UTC().Format(time.RFC3339), Last: v.last.UTC().Format(time.RFC3339),
		Host: v.host, IP: v.ip, N: v.n, Pages: v.pages, Assets: v.assets, Posts: v.posts,
		St:   strconv.Itoa(int(v.st[0])) + "/" + strconv.Itoa(int(v.st[1])) + "/" + strconv.Itoa(int(v.st[2])) + "/" + strconv.Itoa(int(v.st[3])),
		Chal: v.chal, Own: v.own, DV: v.dv, UC: v.uc, UCN: v.ucN, Go: v.goN, UA: v.ua, UAN: len(v.uas), Bot: v.bot, Bypass: v.bypass, PX: v.px,
		JA4N: v.ja4n, QTP: v.qtp, TCPFP: v.tcpfp, TRT: v.trt, Ref: v.ref, Click: v.click, Path: v.path,
		Chk: v.chk, Rep: v.rep,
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
	if v.pf != 0 {
		c.PF = string(v.pf)
	}
	if v.pfN > 0 {
		c.PFN, c.PFMis = i32p(v.pfN), i32p(v.pfMis)
	}
	c.AL = v.al
	if v.acN > 0 {
		c.ACN, c.ACHTML = i32p(v.acN), i32p(v.acHTML)
	}
	if v.h2Known {
		c.H2 = fmt.Sprintf("%08x", v.h2)
	}
	if p := v.pre; p != nil {
		pl := &preLine{At: p.at.UTC().Format(time.RFC3339), N: p.n, Pages: p.pages, Assets: p.assets, Posts: p.posts,
			AL: p.al, JA4N: p.ja4n, QTP: p.qtp}
		if p.sfN > 0 {
			pl.SfN, pl.SfMode, pl.SfCHUA = i32p(p.sfN), i32p(p.sfMode), i32p(p.sfCHUA)
		}
		if p.ckN > 0 {
			ckAny := p.ckAny
			pl.CkN, pl.CkAny, pl.CkMax = i32p(p.ckN), &ckAny, i32p(p.ckMax)
		}
		if p.relayN > 0 {
			pl.RelayN, pl.Relay = i32p(p.relayN), i32p(p.relay)
		}
		if p.synN > 0 {
			pl.SynN, pl.SynMis = i32p(p.synN), i32p(p.synMis)
		}
		if p.pfN > 0 {
			pl.PfN, pl.PfMis = i32p(p.pfN), i32p(p.pfMis)
		}
		if p.acN > 0 {
			pl.AcN, pl.AcHTML = i32p(p.acN), i32p(p.acHTML)
		}
		if p.pf != 0 {
			pl.PF = string(p.pf)
		}
		c.Pre = pl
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
