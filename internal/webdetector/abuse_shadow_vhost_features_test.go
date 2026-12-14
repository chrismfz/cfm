package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestRefSameSite(t *testing.T) {
	for _, c := range []struct {
		ref, host string
		want      bool
	}{
		{"https://shop.gr/cart", "shop.gr", true},
		{"https://www.shop.gr/", "shop.gr", true},      // www. twin
		{"http://shop.gr:8080/x", "www.shop.gr", true}, // port, apex twin
		{"https://SHOP.GR?q=1", "shop.gr", true},
		{"https://user@shop.gr/", "shop.gr", true},
		{"https://shop.gr.evil.com/", "shop.gr", false},
		{"https://evil.com/?u=https://shop.gr/", "shop.gr", false},
		{"https://google.com/", "shop.gr", false},
		{"shop.gr/page", "shop.gr", false}, // not an absolute URL
		{"-", "shop.gr", false},
		{"", "shop.gr", false},
		{"https://m.shop.gr/", "shop.gr", false}, // another subdomain is another site
	} {
		if got := refSameSite(c.ref, c.host); got != c.want {
			t.Errorf("refSameSite(%q, %q) = %v, want %v", c.ref, c.host, got, c.want)
		}
	}
}

// ref_int from real ingests: of the dynamic requests that carried a Referer,
// the share referred by the site itself; direct requests and assets are left
// out.
func TestVhostFeatures_RefInt(t *testing.T) {
	e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	now := float64(time.Now().Unix())
	const host = "news.example.gr"
	in := func(ip, uri, ref string, i int) {
		e.ingest(LogRec{TS: now + float64(i)*0.01, IP: ip, Host: host, Method: "get", URI: uri, Proto: "http/2.0",
			UA: "mozilla/5.0 (windows nt 10.0) chrome/131.0", Ref: ref, Status: 200, Upstream: true,
			UpstreamName: "cfm_apache", URT: 0.1, RT: 0.1}, "raw")
	}
	in("10.0.0.1", "/a", "https://news.example.gr/", 0)     // internal
	in("10.0.0.1", "/b", "https://www.news.example.gr/", 1) // internal (www.)
	in("10.0.0.1", "/c", "https://www.google.com/", 2)      // outside
	in("10.0.0.2", "/d", "", 3)                             // direct: not counted
	in("10.0.0.2", "/e.css", "https://news.example.gr/", 4) // an asset: not counted
	_, r := e.vhostProfileShortRender(e.vhostProfileShort(host), "-")
	if r.refIntN != 3 || r.refIntPct != 67 {
		t.Fatalf("ref_int = %d/%d, want 67/3", r.refIntPct, r.refIntN)
	}
	if tail := vhostFeaturesTail(r); !strings.Contains(tail, " ref_int=67/3 ") || !strings.Contains(tail, " cc_n=- asn_n=- cc_top=-") {
		t.Fatalf("tail: %q (no enricher: geo fields read -)", tail)
	}
}

func TestVhostFeaturesTail_Geo(t *testing.T) {
	r := vpReadings{refIntPct: -1, ccN: 3, asnN: 5, ccTop: "GR", ccTopN: 17, geoCCKnown: 20}
	if got := vhostFeaturesTail(r); got != " ref_int=- cc_n=3 asn_n=5 cc_top=GR:85/20" {
		t.Fatalf("tail: %q", got)
	}
}

// The emit: gated on ABUSE_SHADOW, throttled, 20+ addresses, busiest first,
// at most vhostFeaturesMaxLines, a forging Host skipped, and the line is the
// head, the shared short-window fields and the P6 tail.
func TestVhostFeaturesEmit(t *testing.T) {
	resetVhostFeaturesForTest()
	t.Cleanup(resetVhostFeaturesForTest)
	var lines []string
	orig := vhostFeaturesLog
	vhostFeaturesLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { vhostFeaturesLog = orig })
	now := time.Now()

	(&Engine{}).emitAbuseShadowVhostFeatures(now)
	if len(lines) != 0 {
		t.Fatal("ran with ABUSE_SHADOW off")
	}
	e := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	snap := map[string]MiniMetrics{
		"small.gr": {RPSTotal: 1, UniqueIPs: 19},
		"low.gr":   {RPSTotal: 1, UniqueIPs: 25},
		"big.gr":   {RPSTotal: 1, UniqueIPs: 300},
		"bad host": {RPSTotal: 1, UniqueIPs: 500},
		`q"x.gr`:   {RPSTotal: 1, UniqueIPs: 500},
	}
	for i := 0; i < vhostFeaturesMaxLines+5; i++ {
		snap[fmt.Sprintf("fill%02d.gr", i)] = MiniMetrics{RPSTotal: 1, UniqueIPs: 100}
	}
	e.longwin.Tick(now, snap)
	e.emitAbuseShadowVhostFeatures(now)
	if len(lines) != vhostFeaturesMaxLines {
		t.Fatalf("%d lines", len(lines))
	}
	if !strings.HasPrefix(lines[0], "[abuse-shadow] signal=vhost_features host=big.gr chal=none uniq=300 ") {
		t.Fatalf("busiest first: %s", lines[0])
	}
	if !strings.HasSuffix(lines[0], " contra=- ref_int=- cc_n=- asn_n=- cc_top=- b_oneshot=- b_noasset=- b_ua_top=- b_net_top=- b_asn_top=- b_dc_all=- b_cc_top=- b_gate=- arm_on=- arm_min=- arm_ch=- arm_bot=- arm_sol=- arm_rej=- arm_rejc=- arm_rejn=- arm_ask=- arm_askc=- arm_clk=- arm_aud=- arm_farm=- anomaly=- shift=- vol_z=- vol_n=- vol_med=- vol_days=0 ref_ext=- conn_new=- tls_rs=- noreuse=- relay=- syn_mis=- ja4n_top=- ch_miss=- sf_miss=- ck_none=- px_ch_miss=- px_sf_miss=- px_ck_none=- rtt_cc=- rtt_odd=- ho_div=- ho_mix=-") { // shift= (2026-12-08), then vol_z / ref_ext (2026-12-12), then the connection readings (2026-12-13), then the proxied ones (2026-12-14)
		t.Fatalf("fields: %s", lines[0])
	}
	for _, l := range lines {
		for _, bad := range []string{"host=small.gr ", "host=bad ", `host=q"x`} {
			if strings.Contains(l, bad) {
				t.Fatalf("unexpected %s in %s", bad, l)
			}
		}
	}
	// Throttled.
	n := len(lines)
	e.emitAbuseShadowVhostFeatures(now.Add(time.Minute))
	if len(lines) != n {
		t.Fatal("not throttled")
	}
	// 20+ addresses with more room: low.gr (25) is read.
	resetVhostFeaturesForTest()
	lines = nil
	e2 := NewEngine(Config{Every: 5 * time.Second, Window: 2 * time.Minute, AbuseShadow: true})
	e2.longwin.Tick(now, map[string]MiniMetrics{"low.gr": {RPSTotal: 1, UniqueIPs: 25}, "small.gr": {RPSTotal: 1, UniqueIPs: 19}})
	e2.emitAbuseShadowVhostFeatures(now)
	if len(lines) != 1 || !strings.Contains(lines[0], " host=low.gr ") {
		t.Fatalf("20+ addresses: %v", lines)
	}
}
