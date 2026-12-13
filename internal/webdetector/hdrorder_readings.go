package webdetector

import (
	"sort"
	"strconv"
	"strings"
)

// Step 6 of the per-request edge readings (2026-12-13, SHADOW, log only):
// the order of the request headers. log-cfm.lua sends, on a GET for a page
// (Sec-Fetch-Dest document, or no Sec-Fetch-* at all), "ho" = a CRC-32 of
// the header NAMES in arrival order (lower-case; Cookie, Referer, Host, the
// edge's x-cfm-* and the headers one browser adds or drops per page —
// If-None-Match, If-Modified-Since, Cache-Control, Pragma, Sec-Fetch-User,
// Sec-Purpose, Purpose — left out; Host's place under HTTP/2 and HTTP/3 is
// the nginx build's, not the client's) and "hn" = their count. A browser sends one
// fixed order for a page; an HTTP library sends its own, short one; a
// farm's tool may rotate it. CFM's own reading, not JA4H: JA4+ (JA4H, and
// the JA4N / JA4T CFM already reads) is under the FoxIO License 1.1, which
// does not cover a hosting company's paid service (docs/ROADMAP.md).
//
// Readings (vhost_features and auto_on_ctx, after rtt_odd), per client
// (firewall.CountKey: an IPv6 client is its /64; its lowest address stands
// for it):
//
//	ho_div=<orders>/<clients>  how many distinct (browser family, HTTP
//	                   version, order) triples the window's clients carry:
//	                   a crowd of one browser shares a handful, a rotating
//	                   tool many.
//	ho_mix=<pct>/<n>   of the n clients with 2+ page requests, the share
//	                   whose order changed between them.
//
// And a diagnostic line after vhost_features, on a vhost with
// hoSampleMinClients or more clients, the most common pairs:
//
//	[abuse-shadow] signal=hdr_order_sample host=<h> clients=<n> top=<family>|<h1|h2|h3>|<ho>|<hn>|<clients>,…
//
// It is the corpus a later step reads for each browser's real order (a
// "Chrome UA, not a Chrome order" reading is written from it, never from
// memory). Left out: bot UAs, bypass clients, static-asset paths, the
// edge's own endpoints, answers other than 2xx / 304, and requests a
// trusted proxy relayed. Limits: a browser's other per-page variation (an
// optional header sent only sometimes) can still give it two orders, which
// ho_mix reads as a change; a browser update can change its order
// fleet-wide; an extension or a corporate proxy can add headers. A single
// reading convicts nothing.

const (
	hoSampleMax        = 8
	hoSampleMinClients = 5
)

// The browser families the readings group by (hoFamily).
const (
	hoFamOther uint8 = iota + 1
	hoFamChrome
	hoFamEdge
	hoFamOpera
	hoFamSamsung
	hoFamFirefox
	hoFamSafari
)

var hoFamNames = [...]string{"", "other", "chrome", "edge", "opera", "samsung", "firefox", "safari"}

// hoFamily is the UA's browser family, coarse and cheap (descriptive only).
func hoFamily(ua string) uint8 {
	u := strings.ToLower(ua)
	switch {
	case strings.Contains(u, "edg/") || strings.Contains(u, "edga/") || strings.Contains(u, "edgios/"):
		return hoFamEdge
	case strings.Contains(u, "opr/"):
		return hoFamOpera
	case strings.Contains(u, "samsungbrowser/"):
		return hoFamSamsung
	case strings.Contains(u, "firefox/") || strings.Contains(u, "fxios/"):
		return hoFamFirefox
	case strings.Contains(u, "chrome/") || strings.Contains(u, "crios/"):
		return hoFamChrome
	case strings.Contains(u, "safari/") && strings.Contains(u, "version/"):
		return hoFamSafari
	}
	return hoFamOther
}

// hoTally is one address's page header order: the first seen, its family
// and header count, its page requests, and whether a later one differed.
type hoTally struct {
	ho    uint32
	fam   uint8
	proto uint8 // hoProto
	n     uint8
	docs  uint16
	mixed bool
}

// hoProto is the request's HTTP major version (1, 2, 3; 0 unknown): one
// browser sends different orders over HTTP/1.1 and HTTP/2 (no Connection
// on HTTP/2, for one), so a pair is (family, protocol, order).
func hoProto(p string) uint8 {
	switch strings.ToLower(p) { // LogRec.Proto is lower-cased already
	case "http/1.1", "http/1.0":
		return 1
	case "http/2.0":
		return 2
	case "http/3.0":
		return 3
	}
	return 0
}

var hoProtoNames = [...]string{"h?", "h1", "h2", "h3"}

func (t hoTally) plus(u hoTally) hoTally {
	if t.docs == 0 {
		return u
	}
	if u.docs == 0 {
		return t
	}
	if u.ho != t.ho || u.proto != t.proto || u.mixed {
		t.mixed = true
	}
	if s := int(t.docs) + int(u.docs); s > 0xffff {
		t.docs = 0xffff
	} else {
		t.docs = uint16(s)
	}
	return t
}

// noteHdrOrder books a page request's header order into its address.
func (b *bucketSW) noteHdrOrder(rec LogRec) {
	if rec.HdrOrderN == 0 || rec.Bypass || rec.UA == "" || isBotUA(rec.UA) || isEdgeOwnEndpoint(rec.URI) {
		return
	}
	// Pages the site answered (2xx, a 304 revalidation), as ck_none: a
	// scanner's 404s with a browser UA are not a crowd's browsers.
	if rec.Status/100 != 2 && rec.Status != 304 {
		return
	}
	path, _, _ := strings.Cut(rec.URI, "?")
	if isStaticAssetPath(path) {
		return
	}
	if b.ipHO == nil {
		b.ipHO = make(map[string]hoTally)
	}
	key := rec.IP
	t, seen := b.ipHO[key]
	if !seen {
		key = strings.Clone(key) // a key must not pin the log line
	}
	b.ipHO[key] = t.plus(hoTally{ho: rec.HdrOrder, fam: hoFamily(rec.UA), proto: hoProto(rec.Proto), n: rec.HdrOrderN, docs: 1})
}

// hoClient is one client's order: its lowest address's, with its page
// requests and whether its order changed (on one address or between two).
type hoClient struct {
	ip    string
	t     hoTally
	mixed bool
}

func (v *vhostShort) hoClients() map[string]*hoClient {
	out := map[string]*hoClient{}
	for ip, t := range v.ipHO {
		if t.docs == 0 {
			continue
		}
		k := v.countKey(ip)
		c := out[k]
		if c == nil {
			out[k] = &hoClient{ip: ip, t: t, mixed: t.mixed}
			continue
		}
		if t.ho != c.t.ho || t.proto != c.t.proto || t.mixed {
			c.mixed = true
		}
		docs := int(c.t.docs) + int(t.docs)
		if ip < c.ip {
			c.ip, c.t = ip, t
		}
		if docs > 0xffff {
			docs = 0xffff
		}
		c.t.docs = uint16(docs)
	}
	return out
}

// hoFields renders ho_div= / ho_mix= for the window.
func (v *vhostShort) hoFields() string {
	if v == nil || len(v.ipHO) == 0 {
		return " ho_div=- ho_mix=-"
	}
	cl := v.hoClients()
	if len(cl) == 0 {
		return " ho_div=- ho_mix=-"
	}
	pairs := map[uint64]struct{}{}
	mixed, multi := 0, 0
	for _, c := range cl {
		pairs[uint64(c.t.fam)<<40|uint64(c.t.proto)<<32|uint64(c.t.ho)] = struct{}{}
		if c.t.docs >= 2 {
			multi++
			if c.mixed {
				mixed++
			}
		}
	}
	return " ho_div=" + strconv.Itoa(len(pairs)) + "/" + strconv.Itoa(len(cl)) + " ho_mix=" + pctN(mixed, multi)
}

// hoSampleLine is the diagnostic line: the most common (family, order,
// count) triples over the window's clients; "" under hoSampleMinClients.
func (v *vhostShort) hoSampleLine(host string) string {
	if v == nil || len(v.ipHO) == 0 {
		return ""
	}
	cl := v.hoClients()
	if len(cl) < hoSampleMinClients {
		return ""
	}
	type triple struct {
		fam, proto uint8
		ho         uint32
		n          uint8
		hits       int
	}
	byKey := map[uint64]*triple{}
	for _, c := range cl {
		k := uint64(c.t.fam)<<48 | uint64(c.t.proto)<<40 | uint64(c.t.n)<<32 | uint64(c.t.ho)
		x := byKey[k]
		if x == nil {
			x = &triple{fam: c.t.fam, proto: c.t.proto, ho: c.t.ho, n: c.t.n}
			byKey[k] = x
		}
		x.hits++
	}
	ts := make([]*triple, 0, len(byKey))
	for _, x := range byKey {
		ts = append(ts, x)
	}
	sort.Slice(ts, func(i, j int) bool {
		if ts[i].hits != ts[j].hits {
			return ts[i].hits > ts[j].hits
		}
		if ts[i].fam != ts[j].fam {
			return ts[i].fam < ts[j].fam
		}
		if ts[i].proto != ts[j].proto {
			return ts[i].proto < ts[j].proto
		}
		if ts[i].ho != ts[j].ho {
			return ts[i].ho < ts[j].ho
		}
		return ts[i].n < ts[j].n
	})
	if len(ts) > hoSampleMax {
		ts = ts[:hoSampleMax]
	}
	parts := make([]string, 0, len(ts))
	for _, x := range ts {
		h := strconv.FormatUint(uint64(x.ho), 16)
		if len(h) < 8 {
			h = strings.Repeat("0", 8-len(h)) + h
		}
		parts = append(parts, hoFamNames[x.fam]+"|"+hoProtoNames[x.proto]+"|"+h+"|"+strconv.Itoa(int(x.n))+"|"+strconv.Itoa(x.hits))
	}
	return "[abuse-shadow] signal=hdr_order_sample host=" + host + " clients=" + strconv.Itoa(len(cl)) + " top=" + strings.Join(parts, ",")
}
