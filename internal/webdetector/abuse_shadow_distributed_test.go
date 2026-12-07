package webdetector

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A population the distributed tell flags gets one line an hour, gated on
// ABUSE_SHADOW; visitors who browse get none.
func TestAbuseShadowDistributed_LineThrottleGate(t *testing.T) {
	prev := trafficMix
	trafficMix = newTrafficMixStore()
	t.Cleanup(func() { trafficMix = prev; resetDistributedForTest() })
	resetDistributedForTest()

	now := time.Now()
	start := now.Add(-50 * time.Minute)
	for i := 0; i < 120; i++ { // the scraper: 120 addresses, one page each, nothing else
		ip := fmt.Sprintf("10.%d.%d.1", i/100, i%100)
		tmFeed(trafficMix, tmOrigin(ip, fmt.Sprintf("shop%d.gr", i%4), "GET", fmt.Sprintf("/c/%d", i), tmMacChrome136, 200, 2), start.Add(time.Duration(i)*20*time.Second))
		tmFeed(trafficMix, tmOrigin(ip, fmt.Sprintf("shop%d.gr", i%4), "GET", fmt.Sprintf("/d/%d", i), tmMacChrome136, 200, 2), start.Add(time.Duration(i)*20*time.Second+time.Second))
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

	off := &Engine{cfg: Config{AbuseShadow: false}}
	off.emitAbuseShadowDistributed(now)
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
		`[abuse-shadow] signal=distributed ua="` + tmMacChrome136 + `"`,
		" ips=120 est_ips=120 req=240 req_per_ip=2.00 evidence=0.000 nets=2 origin_s=480 hosts=",
		"shop0.gr:60", "shop3.gr:60",
	} {
		if !strings.Contains(l, want) {
			t.Fatalf("missing %q in %q", want, l)
		}
	}
	if strings.Contains(l, tmAndroid157) {
		t.Fatalf("the visitors were flagged: %q", l)
	}

	e.emitAbuseShadowDistributed(now.Add(30 * time.Minute))
	if len(lines) != 1 {
		t.Fatalf("a second run inside the hour wrote again: %q", lines)
	}
}

// The UA is quoted: a '"' or a control character cannot end the field or
// split the line; a host with a separator is left out of hosts=.
func TestAbuseShadowDistributed_Quoting(t *testing.T) {
	if got := distributedQuote("a\"b\\c\nd\te"); got != "a_b_c_d_e" {
		t.Fatalf("quote %q", got)
	}
	c := TrafficMixClient{Client: `x"y`, OriginSec: 1.4, Distributed: &TrafficMixDistributed{IPs: 50, EstIPs: 50, Requests: 60,
		ReqPerIP: 1.2, EvidenceShare: 0.01, Nets: 2, Hosts: []TrafficMixClientHost{{Host: "a b", Requests: 1}, {Host: "ok.gr", Requests: 59}}}}
	if got := distributedLine(c); !strings.HasSuffix(got, ` hosts=ok.gr:59`) || !strings.Contains(got, `ua="x_y"`) {
		t.Fatalf("line %q", got)
	}
	c.Distributed.Hosts = nil
	if got := distributedLine(c); !strings.HasSuffix(got, " hosts=-") {
		t.Fatalf("no hosts %q", got)
	}
}

// A program naming itself inside the "(KHTML, like Gecko)" comment of a
// browser UA is labelled a bot (virgo, 2026-12-07); a browser is not.
func TestTrafficMix_NamedInBrowserCommentIsABot(t *testing.T) {
	const geedo = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; GeedoShopProductFinder) Chrome/142.0.0.0 Safari/537.36"
	s := newTrafficMixStore()
	at := tmBase()
	tmFeed(s, tmOrigin("83.99.206.1", "shop.gr", "GET", "/p/1", geedo, 200, 0.1), at)
	tmFeed(s, tmOrigin("79.129.88.1", "shop.gr", "GET", "/p/1", tmWin158, 200, 0.1), at.Add(time.Second))
	m := s.SnapshotSorted(at.Add(time.Minute), 24*time.Hour, "", false, 10, 50, TrafficMixSortRequests)
	if c := tmFindClient(m, geedo); c == nil || c.Class != "bot" {
		t.Fatalf("GeedoShop row = %+v, want class bot", c)
	}
	if c := tmFindClient(m, tmWin158); c == nil || c.Class != "human" {
		t.Fatalf("browser row = %+v, want class human", c)
	}
	if tmNamedInBrowserComment(tmMacChrome136) || tmNamedInBrowserComment(tmAndroid157) {
		t.Fatal("a plain browser UA read as named")
	}
}
