package webdetector

import (
	"strconv"
	"strings"

	"cfm/internal/edgenative"
	"cfm/internal/tlsfp"
)

// The ingest extension column (2026-12-13, SHADOW). log-cfm.lua sends one
// more TSV column, always the 17th field, holding a JSON object for the
// per-request readings the fixed columns do not carry; the 15th (login
// facts) and 16th (form facts) are "-" on such a line where they carry
// nothing. A key that is absent was not reported, never a zero. An older
// daemon reads at most 16 fields: the object lands in the form facts
// field, whose parser finds no "k=v" pair in it and ignores it (and on a
// form POST the last fact keeps a stray tail for the seconds an upgrade
// takes), so the edge and the daemon still ship together.
//
// Keys today (log-cfm.lua ext_field):
//
//	cr  $connection_requests: this request's number on its connection (a
//	    browser reuses one connection for many requests; a farm on a
//	    rotating proxy pool opens a new one, and so a fresh TLS handshake,
//	    for nearly every request).
//	rs  $ssl_session_reused as 1 / 0 (TLS, cr = 1 only): a returning
//	    browser resumes its session; a fresh exit does not.
//	j / rtt / tcp  the connection's JA4N, $cfm_tls_rtt and its SYN
//	    ($cfm_syn) (cr = 1 only; stack_readings.go).
//	qt  the QUIC transport parameters' fingerprint ($cfm_qtp, cr = 1
//	    on HTTP/3 only; 2026-12-15): kept on the client ledger line.
//	sf  the browser-header presence bits (header_readings.go).
//	ck  the count of site cookie names (header_readings.go).
//	trt $tcpinfo_rtt in microseconds (cr = 1 only; rtt_readings.go).
//	cs / cy / cn / cw  the Site Cache's: its word on the request (h m e b s
//	    u r), why a page was not asked of it, the name of the cookie that kept
//	    it out ("." may be in it), 1 a save or 2 an order
//	    (site_cache_history.go, site_cache_cookies.go, site_cache_autopurge.go).
//	ho / hn  the header order: a CRC-32 of the request header names in
//	    arrival order (8 hex digits) and their count, on a GET for a page
//	    only (hdrorder_readings.go).
//
// Readings (vhost_features and auto_on_ctx, after vol_z, connFields):
//
//	conn_new=<pct>/<n>  of the n requests reporting cr, the share that opened
//	                    their connection (cr = 1).
//	tls_rs=<pct>/<n>    of the n requests that opened a TLS connection with
//	                    rs reported, the share that resumed a session.
//	noreuse=<pct>/<n>   of the n clients (firewall.CountKey) with 3+ lines
//	                    in the window that reported cr, the share that never
//	                    sent one on a reused connection.
//
// "-" = not measured. Read against the arm labels before any decision
// (docs/challenge-arming.md §5.3); a single reading convicts nothing.
// Limits: a request a trusted proxy relayed (Cloudflare) carries only "px"
// and the visitor's own headers ("sf", "ck"; parseIngestExt drops anything
// else, its connection is the proxy's); HTTP/1.0 clients without keep-alive read
// as new connections, and an HTTP/1.1 browser's short visit over up to 6
// parallel connections can read as noreuse; an edge reload rotates the TLS
// ticket keys, so tls_rs drops toward 0 for every client for a while after
// it. A trusted peer that sends no client header (no realip rewrite)
// reports its own pooled connections. Left out of every reading: a client
// the challenge never reaches (vhostChallengeExemptClient: the bypass list,
// a verified crawler, an exclude-file rule), a bot UA and an empty UA. The object is flat:
// integers, and strings of [A-Za-z0-9_/-]; the reader tracks no nesting and
// no escapes, so neither may ever be added to it.

const maxIngestExt = 2048

type ingestExt struct {
	ConnReq    int
	TLSResumed int8
	// The stack (step 2): JA4N, $cfm_tls_rtt in cfm_tlsfp's shapes and the
	// SYN in tlsfp's own layout; "" = not reported.
	JA4N, TLSRTT, TCPFP string
	// QTP: the QUIC transport parameters' fingerprint ($cfm_qtp);
	// "" = not reported.
	QTP string
	// Hdr: the browser-header presence bits (step 3, header_readings.go);
	// HdrKnown false = not reported.
	Hdr      uint8
	HdrKnown bool
	// Cookies: the count of site cookie names (step 4); -1 = not reported.
	Cookies int8
	// TCPRTT: $tcpinfo_rtt in microseconds on a connection's first request
	// (step 5, rtt_readings.go); 0 = not reported.
	TCPRTT uint32
	// HdrOrder / HdrOrderN: the header order's hash and count (step 6,
	// hdrorder_readings.go); HdrOrderN 0 = not reported.
	HdrOrder  uint32
	HdrOrderN uint8
	// Page hints (2026-12-14, client_ledger.go): on a page GET, the classes
	// of Sec-CH-UA-Platform (Platform: w m l a i c o; 0 = not sent or not
	// reported), Accept-Language (AcceptLang: a two-letter tag, "x", "n"
	// none; "" not reported) and Accept (Accept: h s o n; 0 not reported).
	Platform   byte
	AcceptLang string
	Accept     byte
	// H2: the HTTP/2 fingerprint's hash on a connection's first request
	// (H2Known false = not reported).
	H2      uint32
	H2Known bool
	// Proxied: "px":1, a request a trusted proxy relayed (log-cfm.lua
	// proxied_ext, 2026-12-14): only the visitor's own headers (sf, ck) are
	// read from it, booked apart (header_readings.go px_*).
	Proxied bool
	// The Site Cache's (0, "", 0 = not reported).
	CacheStatus byte
	CacheWhy    string
	CacheCookie string
	CacheWrote  int8
}

// parseIngestExt reads the extension column; anything unreadable or out of
// range is "not reported". A small reader of the object's flat keys
// (integers and plain strings), not encoding/json: it runs on every socket line (json.Unmarshal more than
// doubled parseSocketTSV's cost). Keys it does not know are skipped; a value
// that is not a plain non-negative integer leaves its key unreported.
func parseIngestExt(s string) ingestExt {
	out := ingestExt{TLSResumed: -1, Cookies: -1}
	if len(s) < 2 || len(s) > maxIngestExt || s[0] != '{' || s[len(s)-1] != '}' {
		return out
	}
	// The stack strings are shape-checked (three regexes) only when the line
	// is a connection's first request, the one noteStack reads: on every
	// line they doubled parseSocketTSV's cost (the 2026-12-13 cross-PR
	// review measured 1.8 µs against 0.8).
	var rawJ, rawQT, rawRTT, rawTCP, rawHO, rawH2 string
	hn := 0
	for _, kv := range strings.Split(s[1:len(s)-1], ",") {
		k, v, ok := strings.Cut(kv, ":")
		if !ok || len(v) == 0 {
			continue
		}
		if v[0] == '"' {
			if len(v) < 2 || v[len(v)-1] != '"' {
				continue
			}
			sv := v[1 : len(v)-1]
			switch k {
			case `"j"`:
				rawJ = sv
			case `"qt"`:
				rawQT = sv
			case `"rtt"`:
				rawRTT = sv
			case `"tcp"`:
				rawTCP = sv
			case `"ho"`:
				rawHO = sv
			case `"h2"`:
				rawH2 = sv
			case `"pf"`:
				if len(sv) == 1 && strings.IndexByte("wmlaico", sv[0]) >= 0 {
					out.Platform = sv[0]
				}
			case `"al"`:
				if sv == "x" || sv == "n" || (len(sv) == 2 && sv[0] >= 'a' && sv[0] <= 'z' && sv[1] >= 'a' && sv[1] <= 'z') {
					out.AcceptLang = sv
				}
			case `"cs"`:
				if len(sv) == 1 && strings.IndexByte("hmebsur", sv[0]) >= 0 {
					out.CacheStatus = sv[0]
				}
			case `"cy"`:
				if len(sv) <= 40 {
					out.CacheWhy = sv
				}
			case `"cn"`:
				if len(sv) <= 64 && siteCacheCookieToken(sv) {
					out.CacheCookie = sv
				}
			case `"ac"`:
				if len(sv) == 1 && strings.IndexByte("hson", sv[0]) >= 0 {
					out.Accept = sv[0]
				}
			}
			continue
		}
		if len(v) > 10 {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || v[0] == '+' || v[0] == '-' {
			continue
		}
		switch k {
		case `"cr"`:
			if n >= 1 && n <= 1<<30 {
				out.ConnReq = n
			}
		case `"rs"`:
			if n == 0 || n == 1 {
				out.TLSResumed = int8(n)
			}
		case `"hn"`:
			if n >= 1 && n <= 99 {
				hn = n
			}
		case `"trt"`:
			if n >= 1 && n <= 60_000_000 {
				out.TCPRTT = uint32(n)
			}
		case `"ck"`:
			if n <= 99 {
				out.Cookies = int8(n)
			}
		case `"sf"`:
			if n <= hdrAllBits {
				out.Hdr, out.HdrKnown = uint8(n), true
			}
		case `"cw"`:
			if n == 1 || n == 2 {
				out.CacheWrote = int8(n)
			}
		case `"px"`:
			out.Proxied = n == 1
		}
	}
	if out.Proxied {
		// the connection is the proxy's: nothing of it is the visitor's,
		// whatever the line carried (the page hints are the visitor's
		// headers)
		return ingestExt{TLSResumed: -1, Hdr: out.Hdr, HdrKnown: out.HdrKnown, Cookies: out.Cookies, Proxied: true,
			Platform: out.Platform, AcceptLang: out.AcceptLang, Accept: out.Accept,
			CacheStatus: out.CacheStatus, CacheWhy: out.CacheWhy, CacheCookie: out.CacheCookie, CacheWrote: out.CacheWrote}
	}
	if out.ConnReq == 1 && len(rawH2) == 8 && rawH2 == strings.ToLower(rawH2) {
		if h, err := strconv.ParseUint(rawH2, 16, 32); err == nil {
			out.H2, out.H2Known = uint32(h), true
		}
	}
	if hn > 0 && len(rawHO) == 8 {
		if h, err := strconv.ParseUint(rawHO, 16, 32); err == nil && rawHO == strings.ToLower(rawHO) {
			out.HdrOrder, out.HdrOrderN = uint32(h), uint8(hn)
		}
	}
	if out.ConnReq != 1 {
		out.TCPRTT = 0 // booked on a connection's first request only
	}
	if out.ConnReq == 1 {
		if rawJ != "" {
			out.JA4N = tlsfp.JA4Field(rawJ)
		}
		if rawQT != "" {
			out.QTP = tlsfp.QTPField(rawQT)
		}
		if rawRTT != "" {
			out.TLSRTT = tlsfp.TLSRTTField(rawRTT)
		}
		if rawTCP != "" {
			out.TCPFP = tlsfp.TCPFPField(rawTCP)
		}
		// a value of another shape is an edge worker's from before an upgrade
		// (the older layout): not counted
		edgenative.SYN.See(out.TCPFP != "", out.TLSRTT != "" && rawTCP == "")
	}
	return out
}

// noteConn books one request's connection readings into its bucket.
func (b *bucketSW) noteConn(rec LogRec) {
	// A bypass-list client (a crawler, QUIC.cloud) is left out, as from the
	// stack and header readings: its connections are a server's by design;
	// so is a bot UA or none, as from every other reading (the ingest call
	// also leaves out any client the challenge never reaches).
	if rec.ConnReq <= 0 || rec.Bypass || rec.UA == "" || isBotUA(rec.UA) {
		return
	}
	b.connKnown++
	if b.ipsConn == nil {
		b.ipsConn = make(map[string]int)
	}
	if _, ok := b.ipsConn[rec.IP]; ok {
		b.ipsConn[rec.IP]++
	} else {
		b.ipsConn[strings.Clone(rec.IP)] = 1 // a key must not pin the log line
	}
	if rec.ConnReq == 1 {
		b.connNew++
		b.noteStack(rec)
		b.noteRTT(rec)
		if rec.TLSResumed >= 0 {
			b.tlsNew++
			if rec.TLSResumed == 1 {
				b.tlsResumed++
			}
		}
		return
	}
	if b.ipsReuse == nil {
		b.ipsReuse = make(map[string]struct{})
	}
	if _, ok := b.ipsReuse[rec.IP]; !ok {
		b.ipsReuse[strings.Clone(rec.IP)] = struct{}{}
	}
}

// connFields renders conn_new= / tls_rs= / noreuse= for the window.
func (v *vhostShort) connFields() string {
	if v == nil {
		return " conn_new=- tls_rs=- noreuse=-"
	}
	out := " conn_new=" + pctN(v.connNew, v.connKnown) + " tls_rs=" + pctN(v.tlsResumed, v.tlsNew)
	// noreuse: per client, over the clients with 3+ lines in the window that
	// reported cr (ipsConn: a proxied client's lines, an older edge's, and
	// the edge's WAF hits injected apart are simply not counted, so a mixed
	// vhost still reads its direct clients and no share can be wrong).
	if v.connKnown == 0 {
		return out + " noreuse=-"
	}
	per := map[string]int{}
	reuse := map[string]bool{}
	for ip, n := range v.ipsConn {
		k := v.countKey(ip)
		per[k] += n
		if _, ok := v.ipsReuse[ip]; ok {
			reuse[k] = true
		}
	}
	n, none := 0, 0
	for k, c := range per {
		if c < 3 {
			continue
		}
		n++
		if !reuse[k] {
			none++
		}
	}
	return out + " noreuse=" + pctN(none, n)
}

// pctN renders "<pct>/<n>", "-" when n is 0.
func pctN(x, n int) string {
	if n <= 0 {
		return "-"
	}
	return vpPct(x, n) + "/" + strconv.Itoa(n)
}
