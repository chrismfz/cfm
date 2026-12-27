package webdetector

import (
	"cfm/internal/edgenative"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParseIngestExt(t *testing.T) {
	cases := []struct {
		in string
		cr int
		rs int8
	}{
		{"", 0, -1},
		{"-", 0, -1},
		{`{"cr":3,"rs":1}`, 3, 1},
		{`{"cr":1,"rs":0}`, 1, 0},
		{`{"cr":1}`, 1, -1},
		{`{"rs":1}`, 0, 1},
		{`{"cr":0,"rs":2}`, 0, -1},
		{`{"cr":-4}`, 0, -1},
		{`{"cr":"3"}`, 0, -1},
		{`{"cr":3`, 0, -1},
		{`b=1;f=x`, 0, -1},
		{`{"cr":3,"future":"x"}`, 3, -1},
		{"{" + strings.Repeat(" ", maxIngestExt) + "}", 0, -1},
		{`{"cr":+3,"rs":-1}`, 0, -1},
		{`{"cr":12345678901}`, 0, -1},
		{`{"rs":1,"cr":7}`, 7, 1},
	}
	for _, c := range cases {
		got := parseIngestExt(c.in)
		if got.ConnReq != c.cr || got.TLSResumed != c.rs {
			t.Errorf("%q -> %+v, want cr %d rs %d", c.in, got, c.cr, c.rs)
		}
	}
}

// The socket line: the 17th field is the extension object; "-" in 15 and 16
// reads as no login facts and no form facts; a 14- or 16-field line is read
// as before (no readings).
func TestParseSocketTSV_ExtColumn(t *testing.T) {
	base := "1000.1\t203.0.113.9\tx.gr\tGET\t/\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\tMozilla/5.0\tcfm_apache\t0"
	r, ok := parseSocketTSV(base + "\t-\t-\t" + `{"cr":4,"rs":1}`)
	if !ok || r.ConnReq != 4 || r.TLSResumed != 1 || r.Auth != "" || r.Form != "" {
		t.Fatalf("17 fields: %+v", r)
	}
	r, ok = parseSocketTSV(base + "\t-\tb=1;ac=0;aj=0;j=0;f=email\t" + `{"cr":2}`)
	if !ok || r.Form != "b=1;ac=0;aj=0;j=0;f=email" || r.ConnReq != 2 || r.TLSResumed != -1 {
		t.Fatalf("form + ext: %+v", r)
	}
	r, ok = parseSocketTSV(base)
	if !ok || r.ConnReq != 0 || r.TLSResumed != -1 {
		t.Fatalf("14 fields: %+v", r)
	}
	r, ok = parseSocketTSV(base + "\t-\tb=1;ac=0;aj=0;j=0;f=email")
	if !ok || r.Form != "b=1;ac=0;aj=0;j=0;f=email" || r.ConnReq != 0 {
		t.Fatalf("16 fields: %+v", r)
	}
	// An older daemon reads at most 16 fields: the object lands in its form
	// field, where the form parser finds no fact (the compatibility claim).
	if _, ok := parseFormField("-\t" + `{"cr":4,"rs":1}`); ok {
		t.Fatal("an older daemon would read form facts out of the object")
	}
	if _, ok := parseAuthField(`{"cr":4,"rs":1}`); ok {
		t.Fatal("an older daemon would read login facts out of the object")
	}
}

// End to end through ingest: browsers reuse connections and resume TLS, a
// farm opens a new connection with a full handshake for every request.
func TestConnFields_EndToEnd(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	n := 0
	add := func(host, ip string, cr int, rs int8) {
		n++
		e.ingest(LogRec{TS: now + float64(n)*0.001, IP: ip, Host: host, Method: "get", URI: fmt.Sprintf("/p%d", n),
			Proto: "http/2.0", UA: "mozilla/5.0 (windows nt 10.0) chrome/131.0", Status: 200, ConnReq: cr, TLSResumed: rs}, "raw")
	}
	// people.gr: 10 browsers, 5 requests each on one connection; half resumed.
	for i := 0; i < 10; i++ {
		rs := int8(0)
		if i%2 == 0 {
			rs = 1
		}
		for j := 1; j <= 5; j++ {
			add("people.gr", fmt.Sprintf("10.1.0.%d", i+1), j, rs)
		}
	}
	// farm.gr: 10 addresses, 4 requests each, every one on a new connection.
	for i := 0; i < 10; i++ {
		for j := 0; j < 4; j++ {
			add("farm.gr", fmt.Sprintf("10.2.0.%d", i+1), 1, 0)
		}
	}
	if got := e.vhostProfileShort("people.gr").connFields(); got != " conn_new=20/50 tls_rs=50/10 noreuse=0/10" {
		t.Fatalf("people.gr: %q", got)
	}
	if got := e.vhostProfileShort("farm.gr").connFields(); got != " conn_new=100/40 tls_rs=0/40 noreuse=100/10" {
		t.Fatalf("farm.gr: %q", got)
	}
	// The edge's WAF hits injected apart (InjectObserved) are not lines:
	// they leave noreuse measured.
	e.InjectObserved("10.2.0.1", "farm.gr", "/x", "GET", 403, "WAF_SQLI", 0, "mozilla/5.0")
	if got := e.vhostProfileShort("farm.gr").connFields(); !strings.Contains(got, " noreuse=100/10") {
		t.Fatalf("an injected WAF hit hid noreuse: %q", got)
	}
	// Lines that did not report cr (a proxied client, an older edge) are not
	// counted: the direct clients still read.
	for i := 0; i < 5; i++ {
		e.ingest(LogRec{TS: now + 1 + float64(i)*0.001, IP: "10.2.0.99", Host: "farm.gr", Method: "get", URI: "/x", Status: 200, TLSResumed: -1}, "raw")
	}
	if got := e.vhostProfileShort("farm.gr").connFields(); !strings.HasSuffix(got, " noreuse=100/10") {
		t.Fatalf("mixed window: %q", got)
	}
	// Without the readings at all: every field "-".
	e.ingest(LogRec{TS: now + 2, IP: "10.3.0.1", Host: "old.gr", Method: "get", URI: "/", Status: 200, TLSResumed: -1}, "raw")
	if got := e.vhostProfileShort("old.gr").connFields(); got != " conn_new=- tls_rs=- noreuse=-" {
		t.Fatalf("no readings: %q", got)
	}
	var nilV *vhostShort
	if got := nilV.connFields(); got != " conn_new=- tls_rs=- noreuse=-" {
		t.Fatalf("nil window: %q", got)
	}
}

// The cross-PR review's fixes: the stack strings are read (and shape-
// checked) on a connection's first request only; a bypass-list client is
// left out of the connection readings; a future 18th column does not hide
// the 17th.
func TestIngestExt_CrossReviewFixes(t *testing.T) {
	stack := `"j":"t13d1516h2_8daaf6152771_bc9a4605e104","rtt":"4842/3953/1142/0","tcp":"64240_2-1-3-1-1-4_1452_8/123/d"`
	if x := parseIngestExt(`{"cr":2,` + stack + `}`); x.JA4N != "" || x.TLSRTT != "" || x.TCPFP != "" {
		t.Fatalf("cr 2 kept the stack: %+v", x)
	}
	if x := parseIngestExt(`{` + stack + `,"cr":1}`); x.JA4N == "" || x.TLSRTT == "" || x.TCPFP == "" {
		t.Fatalf("cr 1 (after the strings) lost the stack: %+v", x)
	}
	// syn, the same SYN in CFM's own layout: compared with tcp, never read
	before := edgenative.SYN.Read()
	const syn = `"syn":"mnwnns/64240/1452/8/123/d"`
	if x := parseIngestExt(`{"cr":1,` + syn + `}`); x.TCPFP != "" {
		t.Fatalf("syn was read: %+v", x)
	}
	for _, l := range []string{
		`{"cr":1,` + stack + `,` + syn + `}`,
		`{"cr":2,` + stack + `,` + syn + `}`,        // not a first request
		`{"cr":1,"px":1,` + stack + `,` + syn + `}`, // a proxy's connection
		`{"cr":1,` + stack + `}`,
		`{"cr":1,` + stack + `,"syn":"mstnw/64240/1452/8/123/d"}`,
	} {
		parseIngestExt(l)
	}
	got := edgenative.SYN.Read()
	if got.Same-before.Same != 1 || got.OlderOnly-before.OlderOnly != 1 || got.Differ-before.Differ != 1 || got.NewOnly-before.NewOnly != 1 ||
		got.Older != "mnwnns/64240/1452/8/123/d" || got.New != "mstnw/64240/1452/8/123/d" {
		t.Fatalf("compared: %+v, before %+v", got, before)
	}
	base := "1000.1\t203.0.113.9\tx.gr\tGET\t/\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\tMozilla/5.0\tcfm_apache\t0"
	r, ok := parseSocketTSV(base + "\t-\t-\t" + `{"cr":4}` + "\tfuture")
	if !ok || r.ConnReq != 4 {
		t.Fatalf("an 18th column hid the object: %+v", r)
	}
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true})
	now := float64(time.Now().Unix())
	for i := 0; i < 4; i++ {
		e.ingest(LogRec{TS: now + float64(i)*0.001, IP: "66.249.66.1", Host: "byp.gr", Method: "get", URI: fmt.Sprintf("/p%d", i),
			Status: 200, UA: "mozilla/5.0 (compatible; googlebot/2.1)", ConnReq: 1, TLSResumed: 0, Bypass: true}, "raw")
	}
	if got := e.vhostProfileShort("byp.gr").connFields(); got != " conn_new=- tls_rs=- noreuse=-" {
		t.Fatalf("a bypass client counted: %q", got)
	}
}

// A client the challenge never reaches (here an exclude-file rule) is left
// out of every per-request reading, with the uniqIP exemption on or off; a
// bot UA is left out of the connection readings too.
func TestShadowReadings_LeaveOutExemptClients(t *testing.T) {
	for _, uniqExempt := range []bool{true, false} {
		e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true, AbuseShadowRateOutlier: true,
			ChallengeSuspiciousUniqIPExempt: uniqExempt})
		e.nginxBridge.ChalExcludeHot = func(ip, host, ua string, asn, ptr func() string, rule string) (string, string, bool) {
			return "skip", "ua=*exemptbot*", strings.Contains(ua, "exemptbot")
		}
		now := float64(time.Now().Unix())
		n := 0
		add := func(ip, ua, obj string) {
			n++
			r, ok := parseSocketTSV(fmt.Sprintf("%.3f\t%s\tex.gr\tGET\t/p%d\tHTTP/2.0\t200\t10\t0.1\t0.1\t-\t%s\tcfm_apache\t0\t-\t-\t%s", now+float64(n)*0.001, ip, n, ua, obj))
			if !ok {
				t.Fatal("parse")
			}
			e.ingest(r, "raw")
		}
		br := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0"
		add("10.1.0.1", br, `{"cr":1,"rs":0,"ck":2,"trt":15000,"ho":"0000000a","hn":12}`)                         // a visitor
		add("10.2.0.1", "Mozilla/5.0 exemptbot/1.0", `{"cr":1,"rs":0,"ck":0,"trt":15000,"ho":"0000000b","hn":4}`) // exempt
		add("10.3.0.1", "python-requests/2.31", `{"cr":1,"rs":0}`)                                                // a bot UA
		v := e.vhostProfileShort("ex.gr")
		if got := v.connFields(); !strings.HasPrefix(got, " conn_new=100/1 tls_rs=0/1 ") {
			t.Errorf("uniqExempt=%v: conn readings %q, want the visitor only", uniqExempt, got)
		}
		if len(v.ipHO) != 1 || len(v.ipRTT) != 1 || len(v.ipCk) != 1 {
			t.Errorf("uniqExempt=%v: maps ho=%d rtt=%d ck=%d, want the visitor only", uniqExempt, len(v.ipHO), len(v.ipRTT), len(v.ipCk))
		}
	}
}

// "px":1 keeps only the visitor's headers and cookies: whatever else the
// line carried is the proxy's connection.
func TestParseIngestExt_Proxied(t *testing.T) {
	got := parseIngestExt(`{"px":1,"sf":26,"ck":2,"cr":1,"rs":1,"trt":1500,"ho":"6cc0e47b","hn":4,"j":"t13d1516h2_8daaf6152771_bc9a4605e104"}`)
	want := ingestExt{TLSResumed: -1, Hdr: 26, HdrKnown: true, Cookies: 2, Proxied: true}
	if got != want {
		t.Fatalf("%+v, want %+v", got, want)
	}
	if p := parseIngestExt(`{"px":0,"cr":1}`); p.Proxied || p.ConnReq != 1 {
		t.Fatalf("px 0: %+v", p)
	}
}

// The page hints and the h2 hash: valid classes only; h2 on a connection's
// first request only; a proxied line keeps the hints (the visitor's
// headers) and drops h2 (the proxy's connection).
func TestParseIngestExt_PageHints(t *testing.T) {
	got := parseIngestExt(`{"cr":1,"pf":"w","al":"el","ac":"h","h2":"0a1b2c3d"}`)
	if got.Platform != 'w' || got.AcceptLang != "el" || got.Accept != 'h' || !got.H2Known || got.H2 != 0x0a1b2c3d {
		t.Fatalf("%+v", got)
	}
	for _, in := range []string{`{"cr":1,"pf":"q","al":"ELL","ac":"z","h2":"0A1B2C3D"}`, `{"cr":1,"pf":"ww","al":"e1","h2":"123"}`} {
		g := parseIngestExt(in)
		if g.Platform != 0 || g.AcceptLang != "" || g.Accept != 0 || g.H2Known {
			t.Errorf("%s -> %+v", in, g)
		}
	}
	if g := parseIngestExt(`{"cr":2,"h2":"0a1b2c3d"}`); g.H2Known {
		t.Errorf("h2 on a reused connection: %+v", g)
	}
	g := parseIngestExt(`{"px":1,"pf":"a","al":"x","ac":"s","h2":"0a1b2c3d","cr":1}`)
	if !g.Proxied || g.Platform != 'a' || g.AcceptLang != "x" || g.Accept != 's' || g.H2Known {
		t.Errorf("proxied: %+v", g)
	}
}
