package webdetector

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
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

// dvWarmed is a store with no warm-up (TestDistributedVhost_WarmUp has it).
func dvWarmed() *distributedVhostT {
	d := newDistributedVhost()
	d.warm = 0
	return d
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
	d := dvWarmed()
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
		"browse": "1", "origin_s": fmt.Sprintf("%.0f", float64(hits+2)/2), "hit_req": fmt.Sprint(hits + 3), "reached_req": fmt.Sprint(hits + 2)} {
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
		d := dvWarmed()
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
	d := dvWarmed()
	t0 := dvBase()
	for i := 0; i < 120; i++ {
		if d.observe(dvRec(dvIP(i), "/", dvUA), "shop.gr", true, t0.Add(time.Duration(i)*time.Minute)) {
			t.Fatal("a trickle was hit")
		}
	}
}

// host_ev reads the vhost's OTHER browser traffic.
func TestDistributedVhost_HostEvidence(t *testing.T) {
	d := dvWarmed()
	t0 := dvBase()
	for i := 0; i < 10; i++ {
		uri := "/"
		if i%2 == 0 {
			uri = "/a.png"
		}
		d.observe(dvRec("192.0.2.1", uri, dvUA2), "shop.gr", true, t0)
	}
	// older than the window: not in it
	for i := 0; i < 40; i++ {
		d.observe(dvRec("192.0.2.1", "/old.png", dvUA2), "shop.gr", true, t0.Add(-4*dvBucketSec*time.Second))
	}
	dvCrowd(d, 0, 60, dvUA, t0)
	l := d.flush(t0.Add(time.Minute))
	if len(l) != 1 || dvField(t, l[0], "host_ev") != "0.500" {
		t.Fatalf("lines %q", l)
	}
}

// browse needs both: three files and two dynamic requests.
func TestDistributedVhost_BrowseBar(t *testing.T) {
	d := dvWarmed()
	t0 := dvBase()
	dvCrowd(d, 0, 60, dvUA, t0)
	at := t0.Add(time.Minute)
	for i, c := range []struct{ pages, files int }{{2, 2}, {1, 5}, {2, 3}} {
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		for j := 0; j < c.pages; j++ {
			d.observe(dvRec(ip, "/", dvUA), "shop.gr", true, at)
		}
		for j := 0; j < c.files; j++ {
			d.observe(dvRec(ip, "/a.css", dvUA), "shop.gr", true, at)
		}
	}
	l := d.flush(at.Add(dvHold + time.Minute))
	if len(l) != 2 || dvField(t, l[1], "browse") != "1" {
		t.Fatalf("lines %q", l)
	}
}

// A long episode reports every dvReport, each line counting its own period.
func TestDistributedVhost_RunLines(t *testing.T) {
	d := dvWarmed()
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
	d := dvWarmed()
	t0 := dvBase()
	for i := 0; i < 2*dvMaxKeysPerHost+50; i++ { // one eviction, then full
		d.observe(dvRec("192.0.2.1", "/", fmt.Sprintf("mozilla/5.0 (x%d)", i)), "shop.gr", true, t0)
	}
	if n := d.hosts["shop.gr"].keys; n > dvMaxKeysPerHost || n != len(d.entries) {
		t.Errorf("%d pairs on a vhost, %d in all", n, len(d.entries))
	}
	for i := 0; i < dvMaxHosts+50; i++ {
		d.observe(dvRec("192.0.2.1", "/", dvUA), fmt.Sprintf("h%d.gr", i), true, t0)
	}
	if len(d.hosts) > dvMaxHosts || len(d.entries) > dvMaxKeys {
		t.Errorf("%d hosts, %d pairs", len(d.hosts), len(d.entries))
	}
	if len(d.refusedBy) > dvMaxRefused {
		t.Errorf("%d refused vhosts kept", len(d.refusedBy))
	}
	l := d.flush(t0)
	if len(l) != 1 || !strings.HasPrefix(l[0], "[abuse-shadow] signal=distributed_vhost_caps lines_dropped=0 requests_uncounted=") || !strings.Contains(l[0], " top=shop.gr:") {
		t.Errorf("caps line %q", l)
	}
	d.refuse("shop.gr")
	if l = d.flush(t0.Add(time.Minute)); len(l) != 0 {
		t.Errorf("a second caps line within the hour: %q", l)
	}

	// One pair past the per-bucket client cap and the per-period one.
	d = dvWarmed()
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
	n, _ := strconv.Atoi(dvField(t, l[1], "ips"))
	if dvField(t, l[1], "capped") != "1" || n < dvMaxClients || n > (dvMaxClients+1500)*3/2 || dvField(t, l[1], "req_per_ip") != "1.00" {
		t.Errorf("sampled reading %q", l[1])
	}
	if d.kept != 0 {
		t.Errorf("%d clients still on the budget", d.kept)
	}
}

// dv names a page or a POST: a hit of another method is not one.
func TestClientLedger_DVCountsPages(t *testing.T) {
	oldLine := clientLedgerLine
	t.Cleanup(func() { clientLedgerLine = oldLine })
	var out string
	clientLedgerLine = func(l string) { out = l }
	l := newClientLedger()
	now := time.Now()
	for _, c := range []struct {
		method string
		hit    bool
	}{{"get", false}, {"options", true}, {"get", true}} {
		r := dvRec("192.0.2.1", "/", dvUA)
		r.Method, r.distVhost = c.method, c.hit
		l.observe(r, "shop.gr", now)
	}
	l.flush(now.Add(time.Hour), nil)
	if !strings.Contains(out, `"dv":2,`) {
		t.Errorf("%s", out)
	}
}

// Through ingest: the ledger marks the client, the switches hold.
func TestIngest_DistributedVhostReachesTheLedger(t *testing.T) {
	oldD, oldL, oldLine, oldFiles := distributedVhost, clientLedger, clientLedgerLine, crowdFiles
	t.Cleanup(func() {
		distributedVhost, clientLedger, clientLedgerLine, crowdFiles = oldD, oldL, oldLine, oldFiles
		ConfigureDistributedVhostShadow(true)
	})
	var out []string
	clientLedgerLine = func(l string) { out = append(out, l) }
	run := func(shadow, on bool) map[string]int32 {
		t.Helper()
		distributedVhost, clientLedger, crowdFiles, out = dvWarmed(), newClientLedger(), newCrowdFiles(), nil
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
	if h := crowdFiles.hosts["shop.gr"]; h == nil || len(h.clients) != 1 {
		t.Error("the file loaded did not reach the crowd challenge's store")
	}
	if dv["192.0.2.7"] != 2 || dv[dvIP(0)] != 0 || dv[dvIP(49)] != 1 {
		t.Errorf("dv: returning %d (want 2), first of the crowd %d (0), last %d (1)", dv["192.0.2.7"], dv[dvIP(0)], dv[dvIP(49)])
	}
	if dv = run(true, false); len(dv) == 0 || dv[dvIP(49)] != 0 {
		t.Errorf("DISTRIBUTED_VHOST_SHADOW off still marks: %v", dv[dvIP(49)])
	}
	if run(false, true); len(distributedVhost.entries) != 0 {
		t.Error("ABUSE_SHADOW off still counts")
	}
	// Switched off, the tick forgets what was open.
	run(true, true)
	if len(distributedVhost.entries) == 0 {
		t.Fatal("nothing to forget")
	}
	(&Engine{cfg: Config{AbuseShadow: false}}).flushDistributedVhost(time.Now())
	if len(distributedVhost.entries) != 0 || distributedVhost.kept != 0 {
		t.Error("switched off, the state stays")
	}
}

// The bars, from both sides.
func TestDistributedVhost_Bars(t *testing.T) {
	// pages requests per client, files static ones per hundred clients
	fires := func(clients, pages, files int) bool {
		d := dvWarmed()
		t0 := dvBase()
		for i := 0; i < clients; i++ {
			for j := 0; j < pages; j++ {
				d.observe(dvRec(dvIP(i), fmt.Sprintf("/p/%d", j), dvUA), "shop.gr", true, t0)
			}
			if i%100 < files {
				d.observe(dvRec(dvIP(i), "/a.css", dvUA), "shop.gr", true, t0)
			}
		}
		// a client of the crowd once more, past the last evaluation
		d.observe(dvRec(dvIP(0), "/", dvUA), "shop.gr", true, t0.Add(time.Minute))
		return len(d.flush(t0.Add(time.Minute))) == 1
	}
	for _, c := range []struct {
		name                  string
		clients, pages, files int
		want                  bool
	}{
		{"at the client bar", dvMinIPs, 1, 0, true},
		{"under it", dvMinIPs - 1, 1, 0, false},
		{"two pages each", 100, 2, 0, true},
		{"three pages each", 100, 3, 0, false},
		{"8 % files", 100, 1, 8, true},
		{"15 % files", 100, 1, 15, false},
	} {
		if got := fires(c.clients, c.pages, c.files); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// Steady visitors of a busy site whose files live elsewhere: a page every
// 150 s is 4 to 6 in the window, whatever the sampling keeps of them.
func TestDistributedVhost_SamplingKeepsVisitorsWhole(t *testing.T) {
	d := dvWarmed()
	t0 := dvBase()
	const visitors, every = 2000, 150
	hits := 0
	for s := 0; s < 3600; s++ {
		at := t0.Add(time.Duration(s) * time.Second)
		for v := s % every; v < visitors; v += every {
			if d.observe(dvRec(dvIP(v), "/p", dvUA), "shop.gr", true, at) && s > 2400 {
				hits++
			}
		}
	}
	if hits != 0 {
		t.Errorf("%d hits on steady visitors after 40 minutes", hits)
	}
	// The same number of addresses, a page each, is a population.
	d = dvWarmed()
	if n := func() (n int) {
		for v := 0; v < 5000; v++ {
			if d.observe(dvRec(dvIP(v), "/p", dvUA), "shop.gr", true, t0.Add(time.Duration(v)*100*time.Millisecond)) {
				n++
			}
		}
		return
	}(); n < 4800 {
		t.Errorf("%d of 5000 hit", n)
	}
}

// With no history a visitor's first page looks like a scraper's only one:
// after a start, on a new vhost, and after a silence as long as the window.
func TestDistributedVhost_WarmUp(t *testing.T) {
	d := newDistributedVhost()
	t0 := dvBase()
	if n := dvCrowd(d, 0, 600, dvUA, t0); n != 0 {
		t.Errorf("%d hits in the first window", n)
	}
	// a late record does not end it early
	d.observe(dvRec("192.0.2.1", "/", dvUA), "shop.gr", true, t0.Add(-time.Hour))
	if n := dvCrowd(d, 1000, 200, dvUA, t0.Add(600*time.Second)); n != 0 {
		t.Errorf("%d hits before the window passed", n)
	}
	if n := dvCrowd(d, 2000, 100, dvUA, t0.Add(dvWarm)); n < 90 {
		t.Errorf("%d hits after it", n)
	}
	if n := dvCrowd(d, 3000, 100, dvUA, t0.Add(3*dvWarm)); n != 0 {
		t.Errorf("%d hits right after a silence", n)
	}
}

// One client rotating its UA or its Host, all the while a crowd arrives, does
// not hide the crowd. At a rate that refills the cap between two evictions it
// can (hidden), and then the caps line says so.
func TestDistributedVhost_RotationDoesNotBlind(t *testing.T) {
	for _, c := range []struct {
		name        string
		junk, every int // junk pairs a second; a crowd client every n seconds
		hosts       bool
		hidden      bool
	}{
		{"UAs, slow", 10, 20, false, false}, {"UAs", 50, 5, false, false}, {"UAs, fast", 400, 1, false, true},
		{"Hosts", 300, 10, true, false},
	} {
		d := dvWarmed()
		t0 := dvBase()
		hits, crowd, j := 0, 0, 0
		var lines []string
		for s := 0; s < 1500; s++ {
			at := t0.Add(time.Duration(s) * time.Second)
			for i := 0; i < c.junk; i++ {
				j++
				if c.hosts {
					d.observe(dvRec("192.0.2.1", "/", dvUA2), fmt.Sprintf("h%d.gr", j), true, at)
				} else {
					d.observe(dvRec("192.0.2.1", "/", fmt.Sprintf("mozilla/5.0 (x%d)", j)), "shop.gr", true, at)
				}
			}
			if s%c.every == 0 {
				crowd++
				if d.observe(dvRec(dvIP(crowd), "/", dvUA), "shop.gr", true, at) {
					hits++
				}
			}
			if s%5 == 0 {
				lines = append(lines, d.flush(at)...)
			}
		}
		if !c.hidden && hits < crowd/3 {
			t.Errorf("%s: %d hits on a crowd of %d", c.name, hits, crowd)
		}
		caps := 0
		for _, l := range lines {
			if strings.Contains(l, "signal=distributed_vhost_caps") {
				caps++
				if dvField(t, l, "pairs_evicted") == "0" || !c.hosts && !strings.HasPrefix(dvField(t, l, "top"), "shop.gr:") {
					t.Errorf("%s: %q", c.name, l)
				}
			}
		}
		if caps != 1 {
			t.Errorf("%s: %d caps lines in 25 minutes", c.name, caps)
		}
		if d.kept < 0 || len(d.entries) > dvMaxKeys || len(d.hosts) > dvMaxHosts {
			t.Errorf("%s: kept=%d pairs=%d hosts=%d", c.name, d.kept, len(d.entries), len(d.hosts))
		}
		n := 0
		for _, h := range d.hosts {
			n += h.keys
		}
		if n != len(d.entries) {
			t.Errorf("%s: vhosts count %d pairs of %d", c.name, n, len(d.entries))
		}
	}
}

// An eviction never takes an open episode or a pair of dvSmall clients, and a
// dropped episode gives its clients back to the budget.
func TestDistributedVhost_EvictSparesAndDropPays(t *testing.T) {
	d := dvWarmed()
	t0 := dvBase()
	dvCrowd(d, 0, 60, dvUA, t0)
	open, big, one := dvKey{"shop.gr", dvUA}, dvKey{"shop.gr", "big"}, dvKey{"shop.gr", "one"}
	for i := 0; i < dvSmall; i++ {
		d.observe(dvRec(dvIP(i), "/", "big"), "shop.gr", true, t0)
	}
	d.observe(dvRec(dvIP(1), "/", "one"), "shop.gr", true, t0)
	d.entries[open].buckets = [dvBuckets]dvBucket{} // a quiet window inside its hold
	d.evict("shop.gr", t0.Add(time.Minute))
	d.evict("", t0.Add(time.Minute))
	if d.entries[open] == nil || d.entries[big] == nil || d.entries[one] != nil {
		t.Errorf("open=%v big=%v one=%v", d.entries[open] != nil, d.entries[big] != nil, d.entries[one] != nil)
	}
	if d.kept == 0 {
		t.Fatal("no clients held")
	}
	d.drop(open)
	if d.kept != 0 {
		t.Errorf("%d clients still on the budget", d.kept)
	}
}

// 64 rotated Hosts do not keep the most refused vhost out of top=.
func TestDistributedVhost_CapsLineNamesTheWorst(t *testing.T) {
	d := dvWarmed()
	for i := 0; i < 500; i++ {
		d.refuse(fmt.Sprintf("h%d.gr", i))
		if i > 100 {
			d.refuse("shop.gr")
		}
	}
	if l := d.capsLine(); !strings.HasPrefix(dvField(t, l, "top"), "shop.gr:") || len(d.refusedBy) > dvMaxRefused {
		t.Errorf("%q (%d names)", l, len(d.refusedBy))
	}
}

// A switch off leaves nothing for the caps line of the next switch on.
func TestDistributedVhost_ResetForgetsTheCounters(t *testing.T) {
	d := dvWarmed()
	d.refuse("shop.gr")
	d.evictions, d.dropped = 7, 1
	d.reset()
	if out := d.flush(dvBase()); len(out) != 0 {
		t.Errorf("%q", out)
	}
}

// Times out of line: a late record counts for nothing it could spoil, one
// ahead of the clock is read as now, and a clock that came back frees what
// it held.
func TestDistributedVhost_Clock(t *testing.T) {
	d := dvWarmed()
	now := time.Now()
	d.observe(dvRec("192.0.2.1", "/", dvUA), "shop.gr", true, now.Add(48*time.Hour))
	k := dvKey{"shop.gr", dvUA}
	if e := d.entries[k]; e == nil || e.seen.After(now.Add(dvSkew)) {
		t.Fatalf("a record 48 h ahead stands: %+v", e)
	}
	for _, bad := range []time.Time{{}, time.Unix(0, 0), time.Unix(-5, 0)} {
		if d.observe(dvRec("192.0.2.1", "/", dvUA), "shop.gr", true, bad) {
			t.Error("a hit with no time")
		}
	}
	// The clock was two days ahead while the pair was written.
	d.entries[k].seen, d.entries[k].nextEval, d.hosts["shop.gr"].seen = now.Add(48*time.Hour), now.Add(48*time.Hour), now.Add(48*time.Hour)
	d.evicted, d.capsAt = now.Add(48*time.Hour), now.Add(48*time.Hour)
	d.flush(now)
	d.flush(now)
	if d.entries[k] != nil || d.hosts["shop.gr"] != nil || d.evicted.After(now) {
		t.Error("the pair is held until the clock gets there")
	}

	d = dvWarmed()
	t0 := dvBase()
	dvCrowd(d, 0, 60, dvUA, t0)
	d.observe(dvRec("192.0.2.1", "/", dvUA), "shop.gr", true, t0.Add(-dvWarm)) // the same slot, a window ago
	if b := d.entries[k].buckets[t0.Unix()/dvBucketSec%dvBuckets]; b.req != 60 || len(b.ips) != 60 {
		t.Errorf("a late record changed the bucket: %d requests, %d clients", b.req, len(b.ips))
	}
}

// The Host is the client's: it forges no field and is not kept unbounded.
func TestDistributedVhost_HostileHost(t *testing.T) {
	d := dvWarmed()
	t0 := dvBase()
	for i := 0; i < 60; i++ {
		at := t0.Add(time.Duration(i) * time.Second)
		d.observe(dvRec(dvIP(i), "/", dvUA), "x.gr hit=9999", true, at)
		if d.observe(dvRec(dvIP(i), "/", dvUA), strings.Repeat("a", dvMaxHostLen+1), true, at) {
			t.Fatal("an overlong host was counted")
		}
	}
	d.refuse("y.gr top=z")
	l := d.flush(t0.Add(time.Minute))
	if len(l) != 2 || dvField(t, l[0], "host") != "-" || strings.Contains(l[0], "9999") || dvField(t, l[1], "top") != "-" {
		t.Errorf("lines %q", l)
	}
}

// The hit clients are bounded node-wide too.
func TestDistributedVhost_ClientBudget(t *testing.T) {
	d := dvWarmed()
	t0 := dvBase()
	dvCrowd(d, 0, 60, dvUA, t0)
	d.kept = dvClientBudget
	at := t0.Add(time.Minute)
	if !d.observe(dvRec("192.0.2.1", "/", dvUA), "shop.gr", true, at) {
		t.Fatal("no hit")
	}
	if e := d.entries[dvKey{"shop.gr", dvUA}]; !e.clientsCapped || d.kept != dvClientBudget {
		t.Errorf("capped=%v kept=%d", e.clientsCapped, d.kept)
	}
}

func BenchmarkDistributedVhostObserve(b *testing.B) {
	d := dvWarmed()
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
