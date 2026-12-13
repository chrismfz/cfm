package webdetector

import (
	"strconv"
	"strings"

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
//	rs  $ssl_session_reused as 1 / 0 (TLS only): a returning browser
//	    resumes its session; a fresh exit does not.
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
// Limits: a request a trusted proxy relayed (Cloudflare) carries no object
// (its connection is the proxy's); HTTP/1.0 clients without keep-alive read
// as new connections; an edge reload rotates the TLS ticket keys, so tls_rs
// drops toward 0 for every client for a while after it. A trusted peer that
// sends no client header (no realip rewrite), and a CDN on the bypass list
// that is not in set_real_ip_from (QUIC.cloud), report their own pooled
// connections. The object is flat with integer values only: the reader does
// not track nesting, so a nested object must never be added to it.

const maxIngestExt = 2048

type ingestExt struct {
	ConnReq    int
	TLSResumed int8
	// The stack (step 2): JA4N, $cfm_tls_rtt, $cfm_tcpfp in cfm_tlsfp's
	// shapes; "" = not reported.
	JA4N, TLSRTT, TCPFP string
	// Hdr: the browser-header presence bits (step 3, header_readings.go);
	// HdrKnown false = not reported.
	Hdr      uint8
	HdrKnown bool
	// Cookies: the count of site cookie names (step 4); -1 = not reported.
	Cookies int8
}

// parseIngestExt reads the extension column; anything unreadable or out of
// range is "not reported". A small reader of the object's integer keys, not
// encoding/json: it runs on every socket line (json.Unmarshal more than
// doubled parseSocketTSV's cost). Keys it does not know are skipped; a value
// that is not a plain non-negative integer leaves its key unreported.
func parseIngestExt(s string) ingestExt {
	out := ingestExt{TLSResumed: -1, Cookies: -1}
	if len(s) < 2 || len(s) > maxIngestExt || s[0] != '{' || s[len(s)-1] != '}' {
		return out
	}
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
				out.JA4N = tlsfp.JA4Field(sv)
			case `"rtt"`:
				out.TLSRTT = tlsfp.TLSRTTField(sv)
			case `"tcp"`:
				out.TCPFP = tlsfp.TCPFPField(sv)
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
		case `"ck"`:
			if n <= 99 {
				out.Cookies = int8(n)
			}
		case `"sf"`:
			if n <= hdrAllBits {
				out.Hdr, out.HdrKnown = uint8(n), true
			}
		}
	}
	return out
}

// noteConn books one request's connection readings into its bucket.
func (b *bucketSW) noteConn(rec LogRec) {
	if rec.ConnReq <= 0 {
		b.connUnknown++ // a line that did not report it (a proxied client, an older edge)
		return
	}
	b.connKnown++
	if b.ipsConn == nil {
		b.ipsConn = make(map[string]int)
	}
	b.ipsConn[rec.IP]++
	if rec.ConnReq == 1 {
		b.connNew++
		b.noteStack(rec)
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
	b.ipsReuse[rec.IP] = struct{}{}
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
