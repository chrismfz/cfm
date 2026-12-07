package webdetector

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A population the distributed tell flags over a closed clock hour gets one
// line for that hour, gated on ABUSE_SHADOW; visitors who browse get none,
// and the same hour is never written twice.
func TestAbuseShadowDistributed_LineThrottleGate(t *testing.T) {
	prev := trafficMix
	trafficMix = newTrafficMixStore()
	t.Cleanup(func() { trafficMix = prev; resetDistributedForTest() })
	resetDistributedForTest()

	until := time.Now().Truncate(time.Hour)
	start := until.Add(-55 * time.Minute)
	for i := 0; i < 120; i++ { // the scraper: 120 addresses, two pages each, nothing else
		ip := fmt.Sprintf("10.%d.%d.1", i/100, i%100)
		at := start.Add(time.Duration(i) * 20 * time.Second)
		tmFeed(trafficMix, tmOrigin(ip, fmt.Sprintf("shop%d.gr", i%4), "GET", fmt.Sprintf("/c/%d", i), tmMacChrome136, 200, 2), at)
		tmFeed(trafficMix, tmOrigin(ip, fmt.Sprintf("shop%d.gr", i%4), "GET", fmt.Sprintf("/d/%d", i), tmMacChrome136, 200, 2), at.Add(time.Second))
	}
	for i := 0; i < 60; i++ { // visitors: many requests each, mostly static
		ip := fmt.Sprintf("172.16.0.%d", i+1)
		for j := 0; j < 20; j++ {
			uri := "/wp-content/uploads/a.jpg"
			if j%4 == 0 {
				uri = fmt.Sprintf("/product/%d", j)
			}
			tmFeed(trafficMix, tmOrigin(ip, "shop1.gr", "GET", uri, tmAndroid157, 200, 0.1), start.Add(time.Duration(i*20+j)*2*time.Second))
		}
	}

	var lines []string
	orig := distributedLog
	distributedLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { distributedLog = orig })

	// The next bucket opens before the tick: it must not compact the hour's
	// first bucket away.
	tmFeed(trafficMix, tmOrigin("198.51.100.1", "other.gr", "GET", "/", tmWin158, 200, 0.1), until.Add(time.Second))
	now := until.Add(30 * time.Second)
	(&Engine{cfg: Config{AbuseShadow: false}}).emitAbuseShadowDistributed(now)
	if len(lines) != 0 {
		t.Fatalf("ABUSE_SHADOW off wrote %q", lines)
	}

	e := &Engine{cfg: Config{AbuseShadow: true}}
	e.emitAbuseShadowDistributed(now)
	if len(lines) != 1 {
		t.Fatalf("lines = %q, want the scraper only", lines)
	}
	l := lines[0]
	for _, want := range []string{
		"[abuse-shadow] signal=distributed until=" + until.UTC().Format(time.RFC3339) + " ua=" + url.QueryEscape(tmMacChrome136) + " self_named=0",
		" ips=120 est_ips=120 req=240 req_per_ip=2.00 evidence=0.000 nets=2 origin_s=480 hosts=",
		"shop0.gr:60", "shop3.gr:60",
	} {
		if !strings.Contains(l, want) {
			t.Fatalf("missing %q in %q", want, l)
		}
	}
	if strings.Contains(l, url.QueryEscape(tmAndroid157)) {
		t.Fatalf("the visitors were flagged: %q", l)
	}

	e.emitAbuseShadowDistributed(now.Add(40 * time.Minute)) // the same closed hour
	if len(lines) != 1 {
		t.Fatalf("the same hour was written again: %q", lines)
	}
	e.emitAbuseShadowDistributed(now.Add(time.Hour)) // the next hour: the scraper is not in it
	if len(lines) != 1 {
		t.Fatalf("the next hour carried the scraper: %q", lines)
	}
}

// A scraper that runs in the hour's first minutes is read in full after the
// next bucket opened; a run later than one bucket after the boundary (the
// first after a start) writes nothing for that hour, and never later either.
func TestAbuseShadowDistributed_FirstBucketAndLateRun(t *testing.T) {
	prev := trafficMix
	trafficMix = newTrafficMixStore()
	t.Cleanup(func() { trafficMix = prev; resetDistributedForTest() })
	resetDistributedForTest()

	until := time.Now().Truncate(time.Hour)
	start := until.Add(-time.Hour)
	for i := 0; i < 150; i++ { // a cron-at-:00 scraper: 150 addresses in the first 4 minutes (a bucket keeps 64: est_ips reads the pool)
		ip := fmt.Sprintf("10.9.%d.%d", i/200, i%200+1)
		at := start.Add(time.Duration(i) * time.Second)
		tmFeed(trafficMix, tmOrigin(ip, "shop.gr", "GET", fmt.Sprintf("/c/%d", i), tmMacChrome136, 200, 1), at)
		tmFeed(trafficMix, tmOrigin(ip, "shop.gr", "GET", fmt.Sprintf("/d/%d", i), tmMacChrome136, 200, 1), at.Add(90*time.Second))
	}
	tmFeed(trafficMix, tmOrigin("198.51.100.1", "other.gr", "GET", "/", tmWin158, 200, 0.1), until.Add(time.Second))

	var lines []string
	orig := distributedLog
	distributedLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { distributedLog = orig })

	e := &Engine{cfg: Config{AbuseShadow: true}}
	e.emitAbuseShadowDistributed(until.Add(6 * time.Minute)) // late: nothing, and the hour is done
	e.emitAbuseShadowDistributed(until.Add(20 * time.Second))
	if len(lines) != 0 {
		t.Fatalf("a late run wrote %q", lines)
	}

	resetDistributedForTest()
	e.emitAbuseShadowDistributed(until.Add(20 * time.Second))
	if len(lines) != 1 || !strings.Contains(lines[0], " ips=64 est_ips=150 req=300 ") || !strings.Contains(lines[0], " hosts=shop.gr:300") {
		t.Fatalf("lines = %q, want the first-minutes scraper whole", lines)
	}
}

// A User-Agent cannot forge fields: its value is query-escaped (no space,
// no '=', no quote, no control character) and reads back with
// url.QueryUnescape; a host with a separator or a control character is left
// out of hosts=.
func TestAbuseShadowDistributed_HostileValues(t *testing.T) {
	ua := "Mozilla/5.0 (X) Chrome/1 \"x\nsignal=rate_outlier verdict=would_challenge host=victim.gr ip=203.0.113.9"
	c := TrafficMixClient{Client: ua, OriginSec: 1.4, Distributed: &TrafficMixDistributed{IPs: 50, EstIPs: 50, Requests: 200,
		ReqPerIP: 1.2, EvidenceShare: 0.01, Nets: 2, Hosts: []TrafficMixClientHost{{Host: "a b", Requests: 1}, {Host: "x\ny", Requests: 1}, {Host: "ok.gr", Requests: 198}}}}
	l := distributedLine(time.Unix(0, 0), c)
	if strings.Contains(l, "\n") || strings.Count(l, "signal=") != 1 || strings.Contains(l, "victim.gr ") {
		t.Fatalf("a UA forged a field: %q", l)
	}
	var got string
	for _, f := range strings.Fields(l) {
		if strings.HasPrefix(f, "ua=") {
			got = strings.TrimPrefix(f, "ua=")
		}
	}
	if back, err := url.QueryUnescape(got); err != nil || back != ua {
		t.Fatalf("ua %q reads back as %q (%v)", got, back, err)
	}
	if !strings.HasSuffix(l, " hosts=ok.gr:198") {
		t.Fatalf("hosts %q", l)
	}
	c.Distributed.Hosts = nil
	if !strings.HasSuffix(distributedLine(time.Unix(0, 0), c), " hosts=-") {
		t.Fatal("no hosts")
	}
}

// A program naming itself inside the "(KHTML, like Gecko)" comment of a
// browser UA stays a browser-UA client (one token must not take a farm out
// of the tell) and is reported self_named=1.
func TestAbuseShadowDistributed_SelfNamed(t *testing.T) {
	const geedo = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; GeedoShopProductFinder) Chrome/142.0.0.0 Safari/537.36"
	s := newTrafficMixStore()
	at := tmBase()
	tmFeed(s, tmOrigin("83.99.206.1", "shop.gr", "GET", "/p/1", geedo, 200, 0.1), at)
	m := s.SnapshotSorted(at.Add(time.Minute), 24*time.Hour, "", false, 10, 50, TrafficMixSortRequests)
	if c := tmFindClient(m, geedo); c == nil || c.Class != "human" {
		t.Fatalf("GeedoShop row = %+v, want class human (the tell reads it)", c)
	}
	d := &TrafficMixDistributed{IPs: 129, EstIPs: 129, Requests: 337, ReqPerIP: 2.6, Nets: 1}
	if l := distributedLine(at, TrafficMixClient{Client: geedo, Distributed: d}); !strings.Contains(l, " self_named=1 ") {
		t.Fatalf("line %q", l)
	}
	if tmNamedInBrowserComment(tmMacChrome136) || tmNamedInBrowserComment(tmAndroid157) || tmNamedInBrowserComment(tmWin158) {
		t.Fatal("a plain browser UA read as self-named")
	}
}
