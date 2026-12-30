package webdetector

import (
	"fmt"
	"testing"
	"time"

	core "cfm/internal/detectors/core"
	"cfm/internal/proxyipfilter"
)

func TestOrigin5xxSpan_FailingFor(t *testing.T) {
	// a, b, c drew 5xx; d only 200s.
	s := origin5xxSpan{
		total: 100, c5xx: 40,
		client5xx:   map[string]int{"a": 30, "b": 5, "c": 5},
		clientTotal: map[string]int{"a": 30, "b": 10, "c": 10},
	}
	// For a: others b, c (2 clients) drew 10 of 70 = 14%: under a fifth.
	if s.failingFor("a") {
		t.Errorf("a's own 5xx must not make the vhost fail for a")
	}
	// For b: others a, c drew 35 of 90 = 39%, from 2 clients.
	if !s.failingFor("b") {
		t.Errorf("b: others show the origin failing")
	}
	// For d: others a, b, c drew 40 of 100.
	if !s.failingFor("d") {
		t.Errorf("d: others show the origin failing")
	}
	// One other client is not enough, whatever its share.
	one := origin5xxSpan{total: 50, c5xx: 50,
		client5xx: map[string]int{"a": 25, "b": 25}, clientTotal: map[string]int{"a": 25, "b": 25}}
	if one.failingFor("a") {
		t.Errorf("a single other client must not make the vhost fail")
	}
	if (&origin5xxSpan{}).failingFor("a") {
		t.Errorf("empty span")
	}
}

// Heavy clients are left out of the others: b and c cannot exempt each other.
func TestOrigin5xxSpan_HeavyOthersLeftOut(t *testing.T) {
	mk := func() origin5xxSpan {
		return origin5xxSpan{
			total: 260, c5xx: 240,
			client5xx:   map[string]int{"b": 80, "c": 80, "d": 80},
			clientTotal: map[string]int{"b": 80, "c": 80, "d": 80, "v": 20},
		}
	}
	s := mk()
	if !s.failingFor("b") {
		t.Errorf("without a heavy set the others do show failing")
	}
	s.setHeavy(map[string]bool{"b": true, "c": true, "d": true})
	if s.failingFor("b") || s.failingFor("v") {
		t.Errorf("heavy others must not make the vhost fail")
	}
}

// The running sums add and remove keep the heavy sums setHeavy computes, so
// failingFor answers the same as on a span built whole.
func TestOrigin5xxSpan_RunningHeavySums(t *testing.T) {
	heavy := map[string]bool{"h": true}
	b1 := origin5xxSpan{total: 30, c5xx: 25,
		client5xx: map[string]int{"h": 20, "a": 5}, clientTotal: map[string]int{"h": 20, "a": 10}}
	b2 := origin5xxSpan{total: 20, c5xx: 10,
		client5xx: map[string]int{"b": 5, "c": 5}, clientTotal: map[string]int{"b": 10, "c": 10}}
	var run origin5xxSpan
	run.setHeavy(heavy)
	run.add(&b1, 1)
	run.add(&b2, 1)
	var whole origin5xxSpan
	whole.add(&b1, 1)
	whole.add(&b2, 1)
	whole.setHeavy(heavy)
	if run.hTotal != whole.hTotal || run.h5xx != whole.h5xx || run.h5xxClients != whole.h5xxClients {
		t.Fatalf("running %+v, whole %+v", run, whole)
	}
	run.add(&b1, -1)
	if run.hTotal != 0 || run.h5xx != 0 || run.h5xxClients != 0 {
		t.Fatalf("after removing b1: %+v", run)
	}
	for _, k := range []string{"a", "b", "z"} {
		if run.failingFor(k) != b2.failingFor(k) {
			t.Fatalf("failingFor(%s) differs after removal", k)
		}
	}
}

func origin5xxTestEngine() *Engine {
	return NewEngine(Config{
		Every: time.Second, Window: 2 * time.Minute,
		OpenRestySock:          "/nonexistent/cfm_origin5xx_test.sock",
		ChallengeIPErrRatioMin: 0.4,
		ChallengeIP5xxRPSMin:   0.1, // 30 in 120 s = 0.25/s
		ChallengeIP4xxRPSMin:   1,   // out of the way
	})
}

func emitPerIPAlerts(e *Engine) map[string]core.Alert {
	out := make(chan core.Alert, 256)
	e.emitIPChallenges(time.Now(), out)
	close(out)
	got := map[string]core.Alert{}
	for a := range out {
		if string(a.Kind) == "WEB/CHALLENGE" {
			got[a.Key] = a
		}
	}
	return got
}

func emitPerIP(e *Engine) map[string]string {
	got := map[string]string{}
	for k, a := range emitPerIPAlerts(e) {
		got[k] = a.Extra["rule"]
	}
	return got
}

func ingest502(e *Engine, ts float64, ip, host string, n int) {
	for i := 0; i < n; i++ {
		e.ingest(LogRec{TS: ts, IP: ip, Host: host, Method: "get",
			URI: "/api/zones/agent", Status: 502, Bytes: 150, UA: "agent/1.0",
			Upstream: true, UpstreamName: "cfm_apache"}, "raw")
	}
}

// 2026-12-08: mars's Apache was down, the edge answered 502 to every request
// for controller.myip.gr, and the three fleet nodes polling its API were
// challenged under CHALLENGE_ERR_RATIO.
func TestOriginDown_5xxNotHeldAgainstClients(t *testing.T) {
	e := origin5xxTestEngine()
	now := float64(time.Now().Unix())
	for c := 0; c < 3; c++ {
		ingest502(e, now, fmt.Sprintf("203.0.113.%d", 10+c), "controller.example", 30)
	}
	if got := emitPerIP(e); len(got) != 0 {
		t.Fatalf("clients of a vhost whose origin is down were challenged: %v", got)
	}
	if _, ok := e.origin5xxPrev()["controller.example"]; !ok {
		t.Fatalf("the vhost must be recorded as failing")
	}
}

// A vhost with a single consumer has no other client to show the origin
// failing: that consumer is still judged on its 5xx (a fleet node is
// exempted by the allow list instead).
func TestOriginDown_SingleConsumerStillCounted(t *testing.T) {
	e := origin5xxTestEngine()
	ingest502(e, float64(time.Now().Unix()), "203.0.113.10", "api.example", 30)
	if got := emitPerIP(e); got["203.0.113.10"] == "" {
		t.Fatalf("a lone consumer's 5xx must still count: %v", got)
	}
}

// A healthy, busy vhost: a client that alone draws 5xx is still challenged.
func TestHealthyOrigin_Lone5xxClientStillCounts(t *testing.T) {
	e := origin5xxTestEngine()
	now := float64(time.Now().Unix())
	for c := 0; c < 20; c++ {
		for i := 0; i < 10; i++ {
			e.ingest(LogRec{TS: now, IP: fmt.Sprintf("198.51.100.%d", 10+c), Host: "shop.example",
				Method: "get", URI: fmt.Sprintf("/p/%d", i), Status: 200, Bytes: 5000, UA: "mozilla",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	const probe = "203.0.113.50"
	for i := 0; i < 30; i++ {
		e.ingest(LogRec{TS: now, IP: probe, Host: "shop.example", Method: "post",
			URI: "/crash.php", Status: 500, Bytes: 100, UA: "x",
			Upstream: true, UpstreamName: "cfm_apache"}, "raw")
	}
	got := emitPerIP(e)
	if got[probe] != "CHALLENGE_RPS_5XX" {
		t.Fatalf("a lone client drawing 5xx from a healthy origin must still be challenged: %v", got)
	}
	if len(got) != 1 {
		t.Fatalf("only the probe should be challenged: %v", got)
	}
}

// A client that alone drives a small vhost into 5xx (a flood hitting the
// account's LVE limit) must not exempt itself, even when its 5xx are most
// of the vhost's answers and a visitor or two drew one too.
func TestOriginOverloadedByOneClient_NotSelfExempt(t *testing.T) {
	e := origin5xxTestEngine()
	now := float64(time.Now().Unix())
	const flood = "203.0.113.90"
	for i := 0; i < 60; i++ {
		e.ingest(LogRec{TS: now, IP: flood, Host: "small.example", Method: "get",
			URI: "/?s=" + fmt.Sprint(i), Status: 508, Bytes: 100, UA: "x",
			Upstream: true, UpstreamName: "cfm_apache"}, "raw")
	}
	for c := 0; c < 2; c++ {
		ip := fmt.Sprintf("198.51.100.%d", 40+c)
		for i := 0; i < 20; i++ {
			st := 200
			if i == 0 {
				st = 508
			}
			e.ingest(LogRec{TS: now, IP: ip, Host: "small.example", Method: "get",
				URI: fmt.Sprintf("/p/%d", i), Status: st, Bytes: 5000, UA: "mozilla",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	got := emitPerIP(e)
	if got[flood] != "CHALLENGE_RPS_5XX" {
		t.Fatalf("the client driving the vhost into 5xx exempted itself: %v", got)
	}
}

// On a busy vhost an outage that began seconds ago is far under a fifth of
// the window, but the recent span shows it: a visitor whose page load all
// drew 502s is not challenged.
func TestOriginDown_RecentSpanCatchesOutageStart(t *testing.T) {
	e := origin5xxTestEngine()
	base := float64(time.Now().Unix()) - 110
	// In time order: ingest files a record into the newest bucket.
	for i := 0; i < 30; i++ {
		for c := 0; c < 30; c++ {
			e.ingest(LogRec{TS: base + float64(i*3), IP: fmt.Sprintf("198.51.100.%d", 100+c), Host: "busy.example",
				Method: "get", URI: fmt.Sprintf("/p/%d", i), Status: 200, Bytes: 5000, UA: "mozilla",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	outage := base + 100
	for c := 0; c < 10; c++ {
		ingest502(e, outage, fmt.Sprintf("192.0.2.%d", 10+c), "busy.example", 5)
	}
	const visitor = "203.0.113.77"
	ingest502(e, outage+5, visitor, "busy.example", 25)
	if got := emitPerIP(e); got[visitor] != "" {
		t.Fatalf("a visitor of a vhost whose outage began seconds ago was challenged (%s)", got[visitor])
	}
}

// A failing origin hides only the 5xx: a scanner's 404s still count, with the
// 502s it drew left in its total, and its sample does not show a 502 that
// did not count.
func TestOriginDown_4xxStillCount(t *testing.T) {
	e := origin5xxTestEngine()
	now := float64(time.Now().Unix())
	const scanner = "203.0.113.60"
	for i := 0; i < 20; i++ {
		e.ingest(LogRec{TS: now, IP: scanner, Host: "site.example", Method: "get",
			URI: fmt.Sprintf("/wp-%d.php", i), Status: 404, Bytes: 100, UA: "x",
			Upstream: true, UpstreamName: "cfm_apache"}, "raw")
	}
	visitors := []string{"203.0.113.61", "203.0.113.62"}
	for _, v := range visitors {
		ingest502(e, now, v, "site.example", 30)
	}
	ingest502(e, now, scanner, "site.example", 10) // its last request: a 502
	got := emitPerIPAlerts(e)
	a, ok := got[scanner]
	if !ok || a.Extra["rule"] != "CHALLENGE_ERR_RATIO" {
		t.Fatalf("the scanner's 404s must still count: %v", got)
	}
	if a.Extra["status"] != "" || a.Extra["status_uncounted"] != "502" {
		t.Fatalf("the sample must not show the uncounted 502 as the status: status=%q status_uncounted=%q",
			a.Extra["status"], a.Extra["status_uncounted"])
	}
	for _, v := range visitors {
		if _, ok := got[v]; ok {
			t.Fatalf("a visitor who only drew the failing origin's 502s was challenged: %v", got)
		}
	}
}

// With both 5xx triggers off, vhosts are not judged at all.
func TestOrigin5xx_NotJudgedWithout5xxTriggers(t *testing.T) {
	e := NewEngine(Config{
		Every: time.Second, Window: 2 * time.Minute,
		OpenRestySock:        "/nonexistent/cfm_origin5xx_test.sock",
		ChallengeIP4xxRPSMin: 1,
	})
	now := float64(time.Now().Unix())
	for c := 0; c < 3; c++ {
		for i := 0; i < 30; i++ {
			e.ingest(LogRec{TS: now, IP: fmt.Sprintf("203.0.113.%d", 10+c), Host: "x.example",
				Method: "get", URI: "/", Status: 502, Bytes: 1, UA: "a",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	emitPerIP(e)
	if len(e.origin5xxPrev()) != 0 {
		t.Fatalf("a vhost was judged failing with both 5xx triggers off")
	}
}

// "Answering again" is reported only for a vhost that answered non-5xx
// recently, never for one whose traffic stopped or that was dropped.
func TestNoteOrigin5xxFailing_RecoveryNeedsAnAnswer(t *testing.T) {
	e := origin5xxTestEngine()
	turned, _ := e.noteOrigin5xxFailing(map[string]origin5xxUncounted{"a": {}, "b": {}, "c": {}}, nil)
	if fmt.Sprint(turned) != "[a b c]" {
		t.Fatalf("turned = %v", turned)
	}
	turned, recovered := e.noteOrigin5xxFailing(map[string]origin5xxUncounted{"c": {}},
		map[string]origin5xxRecent{"a": {ok: 12, c5xx: 1}, "b": {}, "d": {}})
	if len(turned) != 0 || fmt.Sprint(recovered) != "[a]" {
		t.Fatalf("turned = %v, recovered = %v (b answered nothing)", turned, recovered)
	}
	// A vhost whose recent answers are still mostly 5xx (a lone or heavy
	// client's, never left out) is not reported answering.
	e.noteOrigin5xxFailing(map[string]origin5xxUncounted{"x": {}}, nil)
	_, recovered = e.noteOrigin5xxFailing(nil, map[string]origin5xxRecent{"x": {ok: 1, c5xx: 30}})
	if len(recovered) != 0 {
		t.Fatalf("a vhost still answering 5xx was reported answering: %v", recovered)
	}
}

// An address on an nft allow source (here the fleet allow feed) is never
// challenged by the per-IP triggers, and gets no challenge_issued record;
// a vhost in lockdown withdraws that exemption.
func TestAllowListedClientNotChallenged(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	const node, other = "157.90.128.246", "203.0.113.70"
	proxyipfilter.SetFeed("MYALLOW", true, []string{node}, nil)

	e := origin5xxTestEngine()
	now := float64(time.Now().Unix())
	for i := 0; i < 30; i++ {
		for _, ip := range []string{node, other} {
			e.ingest(LogRec{TS: now, IP: ip, Host: "api.example", Method: "get",
				URI: fmt.Sprintf("/api/x/%d", i), Status: 404, Bytes: 100, UA: "agent/1.0",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	got := emitPerIP(e)
	if r, ok := got[node]; ok {
		t.Fatalf("an allow-listed fleet node was challenged (%s)", r)
	}
	if got[other] != "CHALLENGE_ERR_RATIO" {
		t.Fatalf("the same traffic from an address not on the list must be challenged: %v", got)
	}
	if _, ok := e.chalAPI.GetIP(node); ok {
		t.Fatalf("an allow-listed client got a challenge_issued record")
	}
	if why := e.challengeSkip(node, "api.example", "", "CHALLENGE_ERR_RATIO"); why != "allow:feed:MYALLOW" {
		t.Fatalf("challengeSkip(node) = %q", why)
	}
	e.nginxBridge.setVhostLockdowns(map[string]time.Time{"api.example": time.Now().Add(time.Hour)})
	if why := e.challengeSkip(node, "api.example", "", "CHALLENGE_ERR_RATIO"); why != "" {
		t.Fatalf("a lockdown must withdraw the allow-list exemption: %q", why)
	}
	// The triggers sum a client's requests across vhosts: a lockdown on any
	// vhost the client reached in the window withdraws it, whatever the
	// sample's host.
	if why := e.challengeSkip(node, "other.example", "", "CHALLENGE_ERR_RATIO"); why != "" {
		t.Fatalf("a lockdown on a vhost the client reached must withdraw it: %q", why)
	}
	// An IPv6 client counts as its /64: a sibling address on a locked-down
	// vhost withdraws the exemption.
	const v6a, v6b = "2001:db8:1:2::a", "2001:db8:1:2::b"
	proxyipfilter.SetFeed("MYALLOW", true, []string{node, "2001:db8:1:2::/64"}, nil)
	e.ingest(LogRec{TS: now, IP: v6b, Host: "api.example", Method: "get", URI: "/", Status: 200,
		Bytes: 1, UA: "a", Upstream: true, UpstreamName: "cfm_apache"}, "raw")
	if why := e.challengeSkip(v6a, "other.example", "", "CHALLENGE_ERR_RATIO"); why != "" {
		t.Fatalf("a /64 sibling on a locked-down vhost must withdraw it: %q", why)
	}
	// A lockdown on a vhost the client never reached does not.
	e.nginxBridge.setVhostLockdowns(map[string]time.Time{"elsewhere.example": time.Now().Add(time.Hour)})
	if why := e.challengeSkip(node, "other.example", "", "CHALLENGE_ERR_RATIO"); why != "allow:feed:MYALLOW" {
		t.Fatalf("a lockdown on a vhost the client never reached must not: %q", why)
	}
}

// A short outage early in the window: once the origin answers again, the
// 502s a client drew during it stay uncounted, although the window as a
// whole (now mostly healthy traffic) no longer shows the origin failing.
func TestOriginRecovered_OutageBucketsStayUncounted(t *testing.T) {
	e := origin5xxTestEngine()
	base := float64(time.Now().Unix()) - 110
	for c := 0; c < 10; c++ {
		ingest502(e, base, fmt.Sprintf("192.0.2.%d", 10+c), "busy.example", 5)
	}
	const visitor = "203.0.113.77"
	ingest502(e, base+1, visitor, "busy.example", 25)
	for i := 0; i < 30; i++ {
		for c := 0; c < 30; c++ {
			e.ingest(LogRec{TS: base + 20 + float64(i*3), IP: fmt.Sprintf("198.51.100.%d", 100+c), Host: "busy.example",
				Method: "get", URI: fmt.Sprintf("/p/%d", i), Status: 200, Bytes: 5000, UA: "mozilla",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	if got := emitPerIP(e); got[visitor] != "" {
		t.Fatalf("a visitor's 502s from an outage that has since ended counted against it (%s)", got[visitor])
	}
	// The origin has answered for 90 s: it is not reported failing, although
	// the outage's buckets are still skipped.
	if _, ok := e.origin5xxPrev()["busy.example"]; ok {
		t.Fatalf("a vhost whose origin answers again is still reported failing")
	}
}

// The outage is reported failing while it lasts, and answering again as soon
// as the last originSpan holds no uncounted 5xx, not when the window ages out.
func TestOrigin5xxFailing_ReportedWhileItLasts(t *testing.T) {
	e := origin5xxTestEngine()
	base := float64(time.Now().Unix()) - 110
	for c := 0; c < 3; c++ {
		ingest502(e, base, fmt.Sprintf("192.0.2.%d", 10+c), "x.example", 10)
	}
	emitPerIP(e)
	if _, ok := e.origin5xxPrev()["x.example"]; !ok {
		t.Fatalf("the outage must be reported failing")
	}
	for i := 0; i < 20; i++ {
		for c := 0; c < 5; c++ {
			e.ingest(LogRec{TS: base + 40 + float64(i*3), IP: fmt.Sprintf("198.51.100.%d", c), Host: "x.example",
				Method: "get", URI: "/", Status: 200, Bytes: 1, UA: "m",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	emitPerIP(e)
	if _, ok := e.origin5xxPrev()["x.example"]; ok {
		t.Fatalf("still reported failing 60 s after the origin answered again")
	}
}

// With the shipped CHALLENGE_RPS_5XX_MIN = 0.9 (108 5xx in the window) a
// visitor that reaches it is heavy next to a site's one-hit bots: it is still
// exempted when those light clients show the origin failing (LVE 508).
func TestOriginDown_ProductionThreshold_HeavyVisitorExempt(t *testing.T) {
	e := NewEngine(Config{
		Every: time.Second, Window: 2 * time.Minute,
		OpenRestySock:          "/nonexistent/cfm_origin5xx_test.sock",
		ChallengeIP5xxRPSMin:   0.9,
		ChallengeIPErrRatioMin: 0.99,
		ChallengeIP4xxRPSMin:   10,
	})
	now := float64(time.Now().Unix())
	for c := 0; c < 50; c++ {
		ingest502(e, now, fmt.Sprintf("198.51.100.%d", c), "lve.example", 1)
	}
	const visitor = "203.0.113.80"
	ingest502(e, now, visitor, "lve.example", 120)
	if got := emitPerIP(e); got[visitor] != "" {
		t.Fatalf("a visitor of a vhost at its LVE limit was challenged (%s)", got[visitor])
	}
	// Control: on a healthy vhost the same visitor is challenged.
	e2 := NewEngine(Config{
		Every: time.Second, Window: 2 * time.Minute,
		OpenRestySock:        "/nonexistent/cfm_origin5xx_test.sock",
		ChallengeIP5xxRPSMin: 0.9, ChallengeIP4xxRPSMin: 10,
	})
	ingest502(e2, now, visitor, "lve.example", 120)
	if got := emitPerIP(e2); got[visitor] != "CHALLENGE_RPS_5XX" {
		t.Fatalf("control: %v", got)
	}
}

// Three flooders who drive a small vhost into 508 must not exempt each other:
// each is heavy next to the vhost's visitors, and a heavy client's 5xx always
// count.
func TestOriginOverloadedByCooperatingFlooders_NotExempt(t *testing.T) {
	e := origin5xxTestEngine()
	now := float64(time.Now().Unix())
	flooders := []string{"203.0.113.91", "203.0.113.92", "203.0.113.93"}
	for _, f := range flooders {
		for i := 0; i < 80; i++ {
			e.ingest(LogRec{TS: now, IP: f, Host: "small.example", Method: "get",
				URI: "/?s=" + fmt.Sprint(i), Status: 508, Bytes: 100, UA: "x",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	for c := 0; c < 10; c++ {
		for i := 0; i < 3; i++ {
			e.ingest(LogRec{TS: now, IP: fmt.Sprintf("198.51.100.%d", 40+c), Host: "small.example", Method: "get",
				URI: fmt.Sprintf("/p/%d", i), Status: 200, Bytes: 5000, UA: "mozilla",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
	}
	got := emitPerIP(e)
	for _, f := range flooders {
		if got[f] != "CHALLENGE_RPS_5XX" {
			t.Fatalf("cooperating flooder %s exempted: %v", f, got)
		}
	}
}

// The WooCommerce admin API requests the client counts leave out do not make
// the vhost read as failing either: their 5xx are no other client's.
func TestOrigin5xx_WooAdminAPINotOthers5xx(t *testing.T) {
	const woo = "/wp-json/wc/v3/orders"
	if !isWooAdminAPIPath(woo) {
		t.Fatalf("%s must be a Woo admin API path", woo)
	}
	e := origin5xxTestEngine()
	now := float64(time.Now().Unix())
	for c := 0; c < 2; c++ {
		ip := fmt.Sprintf("198.51.100.%d", 60+c)
		rec := func(uri string, st int) {
			e.ingest(LogRec{TS: now, IP: ip, Host: "shop.example", Method: "get",
				URI: uri, Status: st, Bytes: 100, UA: "WooCommerce/9",
				Upstream: true, UpstreamName: "cfm_apache"}, "raw")
		}
		rec("/cart", 500)
		for i := 0; i < 20; i++ {
			rec(fmt.Sprintf("/p/%d", i), 200)
		}
		for i := 0; i < 40; i++ {
			rec(woo, 500)
		}
	}
	const probe = "203.0.113.50"
	for i := 0; i < 30; i++ {
		e.ingest(LogRec{TS: now, IP: probe, Host: "shop.example", Method: "post",
			URI: "/crash.php", Status: 500, Bytes: 100, UA: "x",
			Upstream: true, UpstreamName: "cfm_apache"}, "raw")
	}
	if got := emitPerIP(e); got[probe] != "CHALLENGE_RPS_5XX" {
		t.Fatalf("Woo admin API 500s made the vhost read as failing: %v", got)
	}
}

// Every section records its sample through sampleStatus: an uncounted 5xx is
// moved to status_uncounted, matched on the normalised host.
func TestOrigin5xxJudgement_SampleStatus(t *testing.T) {
	j := &origin5xxJudgement{at: map[string]bool{"192.0.2.1|site.example": true}}
	extra := map[string]string{}
	if st := j.sampleStatus("192.0.2.1", " Site.Example ", 502, extra); st != 0 ||
		extra["status_uncounted"] != "502" || extra["status"] != "" {
		t.Fatalf("uncounted 502: st=%d extra=%v", st, extra)
	}
	extra = map[string]string{}
	if st := j.sampleStatus("192.0.2.1", "site.example", 404, extra); st != 404 || extra["status"] != "404" {
		t.Fatalf("404: st=%d extra=%v", st, extra)
	}
	extra = map[string]string{}
	if st := (*origin5xxJudgement)(nil).sampleStatus("192.0.2.1", "site.example", 502, extra); st != 502 || extra["status"] != "502" {
		t.Fatalf("nil judgement: st=%d extra=%v", st, extra)
	}
}

// CHALLENGE_PATHS records its sample (the client's last error, whose host
// and URI the alert carries) through sampleStatus too: a 502 left out there
// is status_uncounted.
func TestChallengePaths_SampleStatusUncounted(t *testing.T) {
	e := NewEngine(Config{
		Every: time.Second, Window: 2 * time.Minute,
		OpenRestySock:          "/nonexistent/cfm_origin5xx_test.sock",
		ChallengeIPErrRatioMin: 0.4, ChallengeIP5xxRPSMin: 0.1, ChallengeIP4xxRPSMin: 1,
		ChallengePathsEnabled: true, ChallengePathsList: []string{"/.env"}, ChallengePathsCount: 1,
	})
	now := float64(time.Now().Unix())
	for c := 0; c < 3; c++ {
		ingest502(e, now, fmt.Sprintf("192.0.2.%d", 10+c), "down.example", 10)
	}
	const scanner = "203.0.113.66"
	e.ingest(LogRec{TS: now, IP: scanner, Host: "up.example", Method: "get", URI: "/.env",
		Status: 404, Bytes: 1, UA: "x", Upstream: true, UpstreamName: "cfm_apache"}, "raw")
	ingest502(e, now, scanner, "down.example", 1) // its last request: an uncounted 502
	var a core.Alert
	out := make(chan core.Alert, 64)
	e.emitIPChallenges(time.Now(), out)
	close(out)
	for x := range out {
		if x.Key == scanner && x.Extra["rule"] == "CHALLENGE_PATHS" {
			a = x
		}
	}
	if a.Key == "" {
		t.Fatalf("the scanner was not challenged for its /.env")
	}
	if a.Extra["host"] != "down.example" || a.Extra["status_uncounted"] != "502" || a.Extra["status"] != "" {
		t.Fatalf("the uncounted 502 must be status_uncounted: host=%q status=%q status_uncounted=%q", a.Extra["host"],
			a.Extra["status"], a.Extra["status_uncounted"])
	}
}

// The ignore list exempts from the per-IP triggers as an allow source does, and a
// lockdown withdraws it the same way.
func TestChallengeSkipNoBanFeed(t *testing.T) {
	proxyipfilter.ResetForTest()
	t.Cleanup(proxyipfilter.ResetForTest)
	const monitor = "192.0.2.10"
	proxyipfilter.PrepareNoBanFeed("MYNOBAN", []string{monitor}, nil).Publish()
	e := origin5xxTestEngine()
	if why := e.challengeSkip(monitor, "a.example", "", "CHALLENGE_ERR_RATIO"); why != "noban:feed:MYNOBAN" {
		t.Fatalf("challengeSkip(listed) = %q", why)
	}
	if why := e.challengeSkip("192.0.2.11", "a.example", "", "CHALLENGE_ERR_RATIO"); why != "" {
		t.Fatalf("challengeSkip(unlisted) = %q", why)
	}
	e.nginxBridge.setVhostLockdowns(map[string]time.Time{"a.example": time.Now().Add(time.Hour)})
	if why := e.challengeSkip(monitor, "a.example", "", "CHALLENGE_ERR_RATIO"); why != "" {
		t.Fatalf("a lockdown must withdraw it: %q", why)
	}
}
