package webdetector

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

const dvUA = "mozilla/5.0 (macintosh; intel mac os x 10_15_7) applewebkit/537.36 (khtml, like gecko) chrome/142.0.0.0 safari/537.36"
const dvUA2 = "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/159.0.0.0 safari/537.36"

func dvIP(i int) string { return fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255) }

func dvRec(ip, uri, ua string) LogRec { return tmOrigin(ip, "shop.gr", "get", uri, ua, 200, 0.5) }

// dvCrowd sends one page from each of n addresses, one a second from at, and
// returns how many were hits.
func dvCrowd(d *distributedVhostT, from, n int, ua string, at time.Time) (hits int) {
	for i := 0; i < n; i++ {
		if d.observe(dvRec(dvIP(from+i), fmt.Sprintf("/p/%d", i), ua), "shop.gr", true, at.Add(time.Duration(i)*time.Second)) {
			hits++
		}
	}
	return hits
}

// dvBase is a bucket boundary in the past.
func dvBase() time.Time { return time.Now().Add(-6 * time.Hour).Truncate(dvBucketSec * time.Second) }

func dvField(t *testing.T, line, key string) string {
	t.Helper()
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	t.Fatalf("no %s= in %q", key, line)
	return ""
}

func TestDistributedVhost_EpisodeAndCounts(t *testing.T) {
	d := newDistributedVhost()
	t0 := dvBase()
	hits := dvCrowd(d, 0, 100, dvUA, t0)
	// The rule is read every dvEvalEvery, so it fires within that of the
	// 30th client, and only what comes after is a hit.
	if hits < 100-dvMinIPs-int(dvEvalEvery/time.Second)-1 || hits > 100-dvMinIPs {
		t.Fatalf("hits %d of 100", hits)
	}
	// The same vhost's visitors on another UA are not hit, nor is the UA on
	// another vhost.
	now := t0.Add(101 * time.Second)
	if d.observe(dvRec("192.0.2.1", "/", dvUA2), "shop.gr", true, now) {
		t.Error("another UA on the vhost was hit")
	}
	if d.observe(dvRec("192.0.2.1", "/", dvUA), "other.gr", true, now) {
		t.Error("the UA on another vhost was hit")
	}
	// A person wearing the UA: a page, its files, a second page. A
	// challenged one, whose request the origin never saw.
	if !d.observe(dvRec("192.0.2.2", "/", dvUA), "shop.gr", true, now) {
		t.Fatal("a page of the UA was not a hit")
	}
	for i := 0; i < 3; i++ {
		if d.observe(dvRec("192.0.2.2", fmt.Sprintf("/a%d.css?v=1", i), dvUA), "shop.gr", true, now) {
			t.Fatal("a static file was a hit")
		}
	}
	d.observe(dvRec("192.0.2.2", "/two", dvUA), "shop.gr", true, now)
	met := dvRec("192.0.2.3", "/", dvUA)
	met.UpstreamName, met.Status = "cfm_challenge", 302
	d.observe(met, "shop.gr", true, now)

	lines := d.flush(now)
	if len(lines) != 1 {
		t.Fatalf("lines %q", lines)
	}
	on := lines[0]
	for k, want := range map[string]string{"signal": "distributed_vhost", "state": "on", "host": "shop.gr",
		"ua": url.QueryEscape(dvUA), "for": "0", "evidence": "0.000", "host_ev": "-", "capped": "0", "hit": "0", "req_per_ip": "1.00"} {
		if got := dvField(t, on, k); got != want {
			t.Errorf("on: %s=%s, want %s", k, got, want)
		}
	}
	if l := d.flush(now.Add(dvHold - time.Minute)); len(l) != 0 {
		t.Fatalf("closed while held: %q", l)
	}
	end := now.Add(dvHold + time.Minute)
	lines = d.flush(end)
	if len(lines) != 1 {
		t.Fatalf("lines %q", lines)
	}
	off := lines[0]
	for k, want := range map[string]string{"state": "off", "hit": fmt.Sprint(hits + 2), "met": "1", "reached": fmt.Sprint(hits + 1),
		"browse": "1", "hit_req": fmt.Sprint(hits + 3), "reached_req": fmt.Sprint(hits + 2)} {
		if got := dvField(t, off, k); got != want {
			t.Errorf("off: %s=%s, want %s (%s)", k, got, want, off)
		}
	}
	if d.observe(dvRec("192.0.2.9", "/", dvUA), "shop.gr", true, end) {
		t.Error("a hit after the episode closed")
	}
	// Idle pairs and vhosts are forgotten.
	d.flush(end.Add(time.Hour))
	d.flush(end.Add(time.Hour))
	if len(d.entries) != 0 || len(d.hosts) != 0 {
		t.Errorf("kept %d pairs, %d hosts", len(d.entries), len(d.hosts))
	}
}

// What must never open an episode.
func TestDistributedVhost_NotAPopulation(t *testing.T) {
	crowd := func(name string, n int, each func(d *distributedVhostT, ip string, i int, at time.Time) bool) {
		t.Helper()
		d := newDistributedVhost()
		hit := false
		t0 := dvBase()
		for i := 0; i < n; i++ {
			hit = each(d, dvIP(i), i, t0.Add(time.Duration(i)*time.Second)) || hit
		}
		if l := d.flush(t0.Add(time.Duration(n) * time.Second)); hit || len(l) != 0 {
			t.Errorf("%s: hit=%v lines=%q", name, hit, l)
		}
	}
	page := func(mod func(*LogRec), browser bool) func(*distributedVhostT, string, int, time.Time) bool {
		return func(d *distributedVhostT, ip string, i int, at time.Time) bool {
			r := dvRec(ip, fmt.Sprintf("/p/%d", i), dvUA)
			mod(&r)
			return d.observe(r, "shop.gr", browser, at)
		}
	}
	crowd("under the bar", dvMinIPs-1, page(func(*LogRec) {}, true))
	crowd("behind a trusted proxy", 200, page(func(r *LogRec) { r.Proxied = true }, true))
	crowd("bypass-list clients", 200, page(func(r *LogRec) { r.Bypass = true }, true))
	crowd("not a browser", 200, page(func(*LogRec) {}, false))
	crowd("a bot UA", 200, page(func(r *LogRec) { r.UA = "mozilla/5.0 (compatible; googlebot/2.1)" }, true))
	crowd("the challenge's own endpoints", 200, page(func(r *LogRec) { r.URI = challengePath + "?next=/" }, true))
	crowd("one /64", 200, func(d *distributedVhostT, _ string, i int, at time.Time) bool {
		return d.observe(dvRec(fmt.Sprintf("2001:db8:1:2::%x", i+1), fmt.Sprintf("/p/%d", i), dvUA), "shop.gr", true, at)
	})
	crowd("visitors with their files", 200, func(d *distributedVhostT, ip string, i int, at time.Time) bool {
		h := d.observe(dvRec(ip, "/a.css", dvUA), "shop.gr", true, at)
		return d.observe(dvRec(ip, "/", dvUA), "shop.gr", true, at) || h
	})
	crowd("visitors behind a static CDN browse on", 200, func(d *distributedVhostT, ip string, i int, at time.Time) bool {
		h := false
		for j := 0; j < 4; j++ {
			h = d.observe(dvRec(ip, fmt.Sprintf("/p/%d", j), dvUA), "shop.gr", true, at) || h
		}
		return h
	})
	// Slower than the window holds: 1 client a minute is 15 in it.
	d := newDistributedVhost()
	t0 := dvBase()
	for i := 0; i < 120; i++ {
		if d.observe(dvRec(dvIP(i), "/", dvUA), "shop.gr", true, t0.Add(time.Duration(i)*time.Minute)) {
			t.Fatal("a trickle was hit")
		}
	}
}

// host_ev reads the vhost's OTHER browser traffic.
func TestDistributedVhost_HostEvidence(t *testing.T) {
	d := newDistributedVhost()
	t0 := dvBase()
	for i := 0; i < 10; i++ {
		uri := "/"
		if i%2 == 0 {
			uri = "/a.png"
		}
		d.observe(dvRec("192.0.2.1", uri, dvUA2), "shop.gr", true, t0)
	}
	dvCrowd(d, 0, 60, dvUA, t0)
	l := d.flush(t0.Add(time.Minute))
	if len(l) != 1 || dvField(t, l[0], "host_ev") != "0.500" {
		t.Fatalf("lines %q", l)
	}
}

// A long episode reports every dvReport, each line counting its own period.
func TestDistributedVhost_RunLines(t *testing.T) {
	d := newDistributedVhost()
	t0 := dvBase()
	var run []string
	for m := 0; m < 125; m += 5 {
		at := t0.Add(time.Duration(m) * time.Minute)
		dvCrowd(d, m*1000, 40, dvUA, at)
		run = append(run, d.flush(at.Add(time.Minute))...)
	}
	if len(run) != 3 || dvField(t, run[0], "state") != "on" || dvField(t, run[1], "state") != "run" || dvField(t, run[2], "state") != "run" {
		t.Fatalf("lines %q", run)
	}
	if a, b := dvField(t, run[1], "hit"), dvField(t, run[2], "hit"); b != "480" || a == "0" {
		t.Errorf("hit per hour %s, %s, want 12 x 40 in the second", a, b)
	}
	if f := dvField(t, run[2], "for"); f != "120" {
		t.Errorf("for=%s", f)
	}
}

// Host, UA and the address are the client's: every map is bounded, and what
// a cap refused is reported.
func TestDistributedVhost_Bounds(t *testing.T) {
	d := newDistributedVhost()
	t0 := dvBase()
	for i := 0; i < dvMaxKeysPerHost+50; i++ {
		d.observe(dvRec("192.0.2.1", "/", fmt.Sprintf("mozilla/5.0 (x%d)", i)), "shop.gr", true, t0)
	}
	if len(d.entries) != dvMaxKeysPerHost {
		t.Errorf("%d pairs on a vhost", len(d.entries))
	}
	for i := 0; i < dvMaxHosts+50; i++ {
		d.observe(dvRec("192.0.2.1", "/", dvUA), fmt.Sprintf("h%d.gr", i), true, t0)
	}
	if len(d.hosts) > dvMaxHosts || len(d.entries) > dvMaxKeys {
		t.Errorf("%d hosts, %d pairs", len(d.hosts), len(d.entries))
	}
	l := d.flush(t0)
	if len(l) != 1 || !strings.Contains(l[0], "signal=distributed_vhost_caps lines_dropped=0 requests_uncounted=101") {
		t.Errorf("caps line %q", l)
	}

	// One pair past the per-bucket client cap and the per-period one.
	d = newDistributedVhost()
	for i := 0; i < dvMaxClients+1500; i++ {
		d.observe(dvRec(dvIP(i), "/", dvUA), "shop.gr", true, t0.Add(time.Duration(i)*20*time.Millisecond))
	}
	at := t0.Add(2 * time.Hour)
	l = d.flush(at)
	if len(l) != 2 {
		t.Fatalf("lines %q", l)
	}
	if h := dvField(t, l[1], "hit"); h != fmt.Sprintf("%d+", dvMaxClients) {
		t.Errorf("hit=%s", h)
	}
	if dvField(t, l[1], "capped") != "1" || dvField(t, l[1], "ips") != fmt.Sprint(dvMaxIPsPerBucket) || dvField(t, l[1], "req_per_ip") != "1.00" {
		t.Errorf("sampled reading %q", l[1])
	}
}

// Through ingest: the ledger marks the client, the switches hold.
func TestIngest_DistributedVhostReachesTheLedger(t *testing.T) {
	oldD, oldL, oldLine := distributedVhost, clientLedger, clientLedgerLine
	t.Cleanup(func() {
		distributedVhost, clientLedger, clientLedgerLine = oldD, oldL, oldLine
		ConfigureDistributedVhostShadow(true)
	})
	var out []string
	clientLedgerLine = func(l string) { out = append(out, l) }
	run := func(shadow, on bool) map[string]int32 {
		t.Helper()
		distributedVhost, clientLedger, out = newDistributedVhost(), newClientLedger(), nil
		ConfigureDistributedVhostShadow(on)
		e := NewEngine(Config{Every: time.Second, Window: 2 * time.Minute, AbuseShadow: shadow})
		t0 := time.Now().Add(-time.Minute)
		send := func(ip, uri string, at time.Time) {
			r := dvRec(ip, uri, dvUA)
			r.TS = float64(at.UnixMilli()) / 1000
			e.ingest(r, "raw")
		}
		send("192.0.2.7", "/first", t0)
		for i := 0; i < 50; i++ {
			send(dvIP(i), "/p", t0.Add(time.Duration(i)*time.Second))
		}
		send("192.0.2.7", "/a.css", t0.Add(51*time.Second))
		send("192.0.2.7", "/second", t0.Add(52*time.Second))
		send("192.0.2.7", "/third", t0.Add(53*time.Second))
		clientLedger.flush(time.Now().Add(time.Hour), nil)
		dv := map[string]int32{}
		for _, l := range out {
			var c struct {
				IP string `json:"ip"`
				DV int32  `json:"dv"`
			}
			if err := json.Unmarshal([]byte(l), &c); err != nil {
				t.Fatalf("%v: %s", err, l)
			}
			dv[c.IP] = c.DV
		}
		return dv
	}
	dv := run(true, true)
	if dv["192.0.2.7"] != 2 || dv[dvIP(0)] != 0 || dv[dvIP(49)] != 1 {
		t.Errorf("dv: returning %d (want 2), first of the crowd %d (0), last %d (1)", dv["192.0.2.7"], dv[dvIP(0)], dv[dvIP(49)])
	}
	if dv = run(true, false); len(dv) == 0 || dv[dvIP(49)] != 0 {
		t.Errorf("DISTRIBUTED_VHOST_SHADOW off still marks: %v", dv[dvIP(49)])
	}
	if run(false, true); len(distributedVhost.entries) != 0 {
		t.Error("ABUSE_SHADOW off still counts")
	}
}

func BenchmarkDistributedVhostObserve(b *testing.B) {
	d := newDistributedVhost()
	t0 := dvBase()
	recs := make([]LogRec, 4096)
	for i := range recs {
		recs[i] = dvRec(dvIP(i), "/p/x?a=1", fmt.Sprintf("%s v%d", dvUA, i%40))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		d.observe(recs[i%len(recs)], "shop.gr", true, t0.Add(time.Duration(i)*time.Millisecond))
	}
}
