package webdetector

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

var volT0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func volRec(ip, uri, ref, ua string) LogRec {
	return LogRec{IP: ip, Host: "shop.gr", Method: "GET", URI: uri, Ref: ref, UA: ua, Status: 200}
}

const volChrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"

// volNow books a request (an asset of another host) at t: the log reached
// t's bin, so the bins before it can close.
func volNow(s *vhostVolStore, t time.Time) {
	s.observe(volRec("10.255.255.1", "/tick.css", "", volChrome), "tick.invalid", t)
}

// volUp books a tick every bin from from to to: the node ingesting through
// them (a resumed log's first bin is partial).
func volUp(s *vhostVolStore, from, to time.Time) {
	for at := from; at.Before(to); at = at.Add(volBin) {
		volNow(s, at)
	}
}

// volRead reads host at now with the log at now.
func volRead(s *vhostVolStore, host string, now time.Time) (volReading, bool) {
	volNow(s, now)
	return s.read(host, now)
}

func volFields(s *vhostVolStore, host string, now time.Time) string {
	volNow(s, now)
	return s.fields(host, now)
}

// volFill books n distinct clients into the bin at t.
func volFill(s *vhostVolStore, host string, t time.Time, n int, tag string) {
	for i := 0; i < n; i++ {
		r := volRec(fmt.Sprintf("10.%d.%d.%d", len(tag), i/250, i%250+1), "/p", "", volChrome)
		r.Host = host
		s.observe(r, host, t)
	}
}

// volDays books perBin clients into every bin of the given days (relative
// to volT0, negative = before), at the same hour ± the baseline span.
func volDays(s *vhostVolStore, host string, days []int, perBin int) {
	for _, d := range days {
		for k := -8; k <= 8; k++ {
			volFill(s, host, volT0.Add(time.Duration(d)*24*time.Hour+time.Duration(k)*volBin), perBin, "d")
		}
	}
}

func TestVolExtRefHost(t *testing.T) {
	yes := []string{
		"https://www.google.com/", "https://www.google.gr/search?q=x", "https://google.com.gr/",
		"https://m.facebook.com/", "https://l.instagram.com/", "http://t.co/abc", "https://www.bing.com/",
		"android-app://com.google.android.gm/", "https://uk.yahoo.co.uk/", "https://user@www.youtube.com/watch",
	}
	no := []string{
		"", "-", "https://shop.gr/", "https://google.evil.example.com/", "https://notgoogle.com/",
		"https://facebook.com.evil.gr/", "ftp://www.google.com/", "android-app://com.example.app/",
		"https://www.google.verylong/", "google.com",
	}
	for _, r := range yes {
		if !volExtRefHost(r) {
			t.Errorf("volExtRefHost(%q) = false, want true", r)
		}
	}
	for _, r := range no {
		if volExtRefHost(r) {
			t.Errorf("volExtRefHost(%q) = true, want false", r)
		}
	}
}

func TestVolHasClickID(t *testing.T) {
	yes := []string{"/p?fbclid=1", "/p?a=1&gclid=x", "/p?utm_source=fb", "/__cfm_challenge?next=%2Fp%3Ffbclid%3D1", "/p?x=1%26gclid%3D2"}
	no := []string{"/p", "/p?q=fbclid", "/p?xfbclid=1", "/fbclid=1", "/p?a=utm_source"}
	for _, u := range yes {
		if !volHasClickID(u) {
			t.Errorf("volHasClickID(%q) = false", u)
		}
	}
	for _, u := range no {
		if volHasClickID(u) {
			t.Errorf("volHasClickID(%q) = true", u)
		}
	}
}

func TestVolUAExcluded(t *testing.T) {
	for _, ua := range []string{"", "-", "Googlebot/2.1", "python-requests/2.31", "Go-http-client/2.0", "okhttp/4.12", "UptimeRobot/2.0", "facebookexternalhit/1.1"} {
		if !volUAExcluded(ua) {
			t.Errorf("volUAExcluded(%q) = false", ua)
		}
	}
	if volUAExcluded(volChrome) {
		t.Error("a browser UA is excluded")
	}
}

func TestVol_ZAgainstTheSameHour(t *testing.T) {
	s := newVhostVolStore()
	volDays(s, "shop.gr", []int{-3, -2, -1}, 3)
	// Today: a quiet bin then a burst in the bin before now.
	volUp(s, volT0.Add(-30*time.Minute), volT0)
	volFill(s, "shop.gr", volT0.Add(-volBin), 40, "now")
	r, ok := volRead(s, "shop.gr", volT0)
	if !ok || !r.haveZ {
		t.Fatalf("no reading: %+v ok=%v", r, ok)
	}
	if r.n != 40 || r.med != 3 || r.days != 3 {
		t.Fatalf("reading %+v, want n=40 med=3 days=3", r)
	}
	// MAD 0, floor max(2, sqrt 3) = 2: (40-3)/2.
	if r.z < 18.4 || r.z > 18.6 {
		t.Fatalf("z = %.2f, want 18.5", r.z)
	}
	f := volFields(s, "shop.gr", volT0)
	for _, want := range []string{" vol_z=18.5", " vol_n=40", " vol_med=3.0", " vol_days=3"} {
		if !strings.Contains(f, want) {
			t.Errorf("fields %q lack %q", f, want)
		}
	}
}

func TestVol_NeedsTwoDays(t *testing.T) {
	s := newVhostVolStore()
	volDays(s, "shop.gr", []int{-1}, 3)
	volUp(s, volT0.Add(-30*time.Minute), volT0)
	volFill(s, "shop.gr", volT0.Add(-volBin), 40, "now")
	r, ok := volRead(s, "shop.gr", volT0)
	if !ok || r.haveZ || r.days != 1 || r.n != 40 {
		t.Fatalf("one day of history must give no z: %+v", r)
	}
	if f := volFields(s, "shop.gr", volT0); !strings.Contains(f, " vol_z=- ") || !strings.Contains(f, " vol_med=- ") {
		t.Fatalf("fields %q", f)
	}
}

// A downtime is unknown, never a quiet vhost: days the daemon did not
// ingest at that hour do not count, and the zero bins of a covered day do.
func TestVol_DowntimeIsUnknown(t *testing.T) {
	s := newVhostVolStore()
	volDays(s, "shop.gr", []int{-3}, 3)
	// Day -2 and -1 at that hour: the node ingested (another host), the
	// vhost had no client -> zeros that count.
	volDays(s, "other.gr", []int{-2}, 1)
	volUp(s, volT0.Add(-30*time.Minute), volT0)
	volFill(s, "shop.gr", volT0.Add(-volBin), 10, "now")
	r, _ := volRead(s, "shop.gr", volT0)
	if r.days != 2 {
		t.Fatalf("days = %d, want 2 (day -3 and the covered quiet day -2; day -1 uncovered)", r.days)
	}
	// 12 points of 3 and 12 of 0: median 1.5.
	if r.med != 1.5 {
		t.Fatalf("med = %v, want 1.5", r.med)
	}
}

func TestVol_ChallengedBinsLeaveTheBaseline(t *testing.T) {
	s := newVhostVolStore()
	volDays(s, "shop.gr", []int{-3, -2}, 3)
	// Day -1: every bin a challenged crowd of 50 (all sent the challenge).
	for k := -8; k <= 8; k++ {
		at := volT0.Add(-24*time.Hour + time.Duration(k)*volBin)
		for i := 0; i < 50; i++ {
			r := volRec(fmt.Sprintf("10.9.0.%d", i+1), "/__cfm_challenge", "", volChrome)
			r.UpstreamName = "cfm_challenge"
			s.observe(r, "shop.gr", at)
		}
	}
	volUp(s, volT0.Add(-30*time.Minute), volT0)
	volFill(s, "shop.gr", volT0.Add(-volBin), 3, "now")
	r, _ := volRead(s, "shop.gr", volT0)
	if r.days != 2 || r.med != 3 {
		t.Fatalf("challenged day must be left out: %+v", r)
	}
}

func TestVol_ArmedBinsLeaveTheBaseline(t *testing.T) {
	s := newVhostVolStore()
	volDays(s, "shop.gr", []int{-3, -2}, 3)
	armed := false
	chal := func(string) bool { return armed }
	// Day -1: 3 quiet clients a bin, then an arm from the hour's bin on.
	for k := -8; k <= 8; k++ {
		at := volT0.Add(-24*time.Hour + time.Duration(k)*volBin)
		if k == 0 {
			armed = true
		}
		n := 3
		if armed {
			n = 80
		}
		volFill(s, "shop.gr", at, n, "d1")
		s.lastRefresh = time.Time{}
		s.refresh(at, chal)
	}
	armed = false
	s.lastRefresh = time.Time{}
	s.refresh(volT0.Add(-24*time.Hour+9*volBin), chal)
	volUp(s, volT0.Add(-30*time.Minute), volT0)
	volFill(s, "shop.gr", volT0.Add(-volBin), 3, "now")
	r, _ := volRead(s, "shop.gr", volT0)
	// Day -1 keeps k = -6..-4 (k = -3..-1 are the pad before the arm, k >= 0 armed): 3 points, under volMinDayPts.
	if r.days != 2 || r.med != 3 {
		t.Fatalf("armed bins and the pad before them must be left out: %+v", r)
	}
}

func TestVol_BotsAndAssetsAreNotClients(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-time.Hour), volT0.Add(-volBin)) // the process started earlier
	at := volT0.Add(-volBin)
	s.observe(volRec("10.0.0.1", "/p", "", "Googlebot/2.1"), "shop.gr", at)
	s.observe(volRec("10.0.0.2", "/app.css?v=1", "", volChrome), "shop.gr", at)
	s.observe(volRec("10.0.0.3", "/p", "", volChrome), "shop.gr", at)
	s.observe(volRec("2001:db8::1", "/p", "", volChrome), "shop.gr", at)
	s.observe(volRec("2001:db8::2", "/p", "", volChrome), "shop.gr", at) // same /64
	s.observe(volRec("10.0.0.4", "/q", "", volChrome), "shop.gr", at)
	r, _ := volRead(s, "shop.gr", volT0)
	if r.n != 3 {
		t.Fatalf("n = %d, want 3 (two IPv4, one /64)", r.n)
	}
}

func TestVol_RefExt(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-time.Hour), volT0.Add(-volBin)) // the process started earlier
	at := volT0.Add(-volBin)
	s.observe(volRec("10.0.0.1", "/p", "https://www.google.gr/", volChrome), "shop.gr", at) // entry, ext
	s.observe(volRec("10.0.0.2", "/p?fbclid=x", "", volChrome), "shop.gr", at)              // entry, ext
	s.observe(volRec("10.0.0.3", "/p", "", volChrome), "shop.gr", at)                       // entry
	s.observe(volRec("10.0.0.4", "/p", "https://other.gr/", volChrome), "shop.gr", at)      // entry
	s.observe(volRec("10.0.0.5", "/q", "https://www.shop.gr/p", volChrome), "shop.gr", at)  // navigation
	// A client's first page decides: a later page from Google is not an entry.
	s.observe(volRec("10.0.0.5", "/r", "https://www.google.gr/", volChrome), "shop.gr", at)
	if f := volFields(s, "shop.gr", volT0); !strings.Contains(f, " ref_ext=50/4") {
		t.Fatalf("fields %q, want ref_ext=50/4", f)
	}
}

func TestVol_FieldsWithoutAHost(t *testing.T) {
	s := newVhostVolStore()
	if f := volFields(s, "none.gr", volT0); f != " vol_z=- vol_n=- vol_med=- vol_days=0 ref_ext=-" {
		t.Fatalf("fields %q", f)
	}
}

// The open bin is closed by the read: the last closed bin is the one before now's.
func TestVol_ReadClosesTheOpenBin(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-time.Hour), volT0.Add(-volBin)) // the process started earlier
	volUp(s, volT0.Add(-30*time.Minute), volT0)
	volFill(s, "shop.gr", volT0.Add(-volBin), 7, "x")
	r, ok := volRead(s, "shop.gr", volT0.Add(2*time.Minute))
	if !ok || r.n != 7 {
		t.Fatalf("%+v %v", r, ok)
	}
	// Two bins later with no client: n reads 0 where the node was up.
	volFill(s, "other.gr", volT0.Add(volBin), 1, "o")
	r, ok = volRead(s, "shop.gr", volT0.Add(2*volBin))
	if !ok || r.n != 0 {
		t.Fatalf("an idle bin with the node up reads 0: %+v %v", r, ok)
	}
}

func TestVol_SaveAndLoad(t *testing.T) {
	s := newVhostVolStore()
	volDays(s, "shop.gr", []int{-3, -2, -1}, 3)
	// Close the last day's bins.
	_, _ = volRead(s, "shop.gr", volT0.Add(-23*time.Hour))
	path := t.TempDir() + "/vv.json.gz"
	if err := s.saveTo(path, volT0); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s2 := newVhostVolStore()
	n, err := s2.loadFrom(bytes.NewReader(b), volT0)
	if err != nil || n != 1 {
		t.Fatalf("load: n=%d err=%v", n, err)
	}
	volNow(s2, volT0.Add(-2*volBin)) // the restarted process's first, partial bin
	volFill(s2, "shop.gr", volT0.Add(-volBin), 40, "now")
	r, _ := volRead(s2, "shop.gr", volT0)
	if !r.haveZ || r.days != 3 || r.med != 3 || r.n != 40 {
		t.Fatalf("restored baseline: %+v", r)
	}
}

// After a restore, the bins between the last saved one and the next client
// read zero where the daemon ingested, never a ring's-span-old value.
func TestVol_RestoreZeroesTheGap(t *testing.T) {
	s := newVhostVolStore()
	// 8 days ago, the slot of "now - 1 bin" held 99.
	old := volT0.Add(-volBin - volRingDays*24*time.Hour)
	volFill(s, "shop.gr", old, 99, "old")
	_, _ = volRead(s, "shop.gr", old.Add(volBin))
	path := t.TempDir() + "/vv.json.gz"
	if err := s.saveTo(path, volT0); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s2 := newVhostVolStore()
	if _, err := s2.loadFrom(bytes.NewReader(b), volT0); err != nil {
		t.Fatal(err)
	}
	// The node is up (another host) in the bin before now; shop.gr's next
	// client comes now.
	volFill(s2, "other.gr", volT0.Add(-volBin), 1, "o")
	volFill(s2, "shop.gr", volT0, 1, "n")
	r, ok := volRead(s2, "shop.gr", volT0.Add(volBin))
	if !ok {
		t.Fatal("no reading")
	}
	if got := s2.hosts["shop.gr"].ring[volAbs(volT0.Add(-volBin))%volSlots] & volCountMask; got != 0 {
		t.Fatalf("stale slot reads %d, want 0", got)
	}
	if r.n != 1 {
		t.Fatalf("n = %d", r.n)
	}
}

func TestVol_LoadRejectsGarbage(t *testing.T) {
	s := newVhostVolStore()
	if _, err := s.loadFrom(strings.NewReader("not gzip"), volT0); err == nil {
		t.Fatal("garbage loaded")
	}
}

func TestVol_SaveBeforeLoadWritesNothing(t *testing.T) {
	old := vhostVol
	defer func() { vhostVol = old }()
	vhostVol = newVhostVolStore()
	if err := SaveVhostVolume(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(VhostVolumePath); !os.IsNotExist(err) {
		t.Fatalf("a save before the load wrote %s", VhostVolumePath)
	}
}

func TestVol_ClientCap(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-time.Hour), volT0.Add(-volBin)) // the process started earlier
	at := volT0.Add(-volBin)
	for i := 0; i < volMaxClientsPerBin+10; i++ {
		s.observe(volRec(fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256), "/p", "", volChrome), "shop.gr", at)
	}
	r, _ := volRead(s, "shop.gr", volT0)
	if r.n != volMaxClientsPerBin {
		t.Fatalf("n = %d, want the cap", r.n)
	}
	if l := len(s.hosts["shop.gr"].clients); l != 0 {
		t.Fatalf("closed bin keeps %d clients", l)
	}
}

// Review 12-12 (1): the bin open at a save is not saved as covered, so a
// restart never reads it as a quiet zero.
func TestVol_RestartLeavesTheOpenBinUnknown(t *testing.T) {
	s := newVhostVolStore()
	volNow(s, volT0.Add(-time.Hour))
	b0 := volT0.Add(-3 * volBin)
	volFill(s, "shop.gr", b0, 50, "x") // open at the save
	path := t.TempDir() + "/vv.json.gz"
	if err := s.saveTo(path, b0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s2 := newVhostVolStore()
	if _, err := s2.loadFrom(bytes.NewReader(b), volT0); err != nil {
		t.Fatal(err)
	}
	volFill(s2, "shop.gr", volT0, 3, "y")
	volNow(s2, volT0.Add(volBin))
	if s2.readable(volAbs(b0)) {
		t.Fatal("the bin open at the save reads as covered after the restart")
	}
}

// Review 12-12 (2): bins close against the log, not the wall clock: a
// lagging log's clients land in their own bin.
func TestVol_LaggingLogKeepsItsBins(t *testing.T) {
	s := newVhostVolStore()
	volNow(s, volT0.Add(-time.Hour))
	b0 := volT0
	volFill(s, "shop.gr", b0, 5, "a")
	// The tick reads two bins later by the wall clock; the log is still in b0.
	_ = s.fields("shop.gr", b0.Add(2*volBin))
	s.lastRefresh = time.Time{}
	s.refresh(b0.Add(2*volBin), func(string) bool { return false })
	// The lagging records of b0+1 arrive.
	volFill(s, "shop.gr", b0.Add(volBin), 30, "b")
	r, ok := volRead(s, "shop.gr", b0.Add(2*volBin))
	if !ok || r.n != 30 {
		t.Fatalf("bin b0+1 reads %+v (ok=%v), want 30 clients", r, ok)
	}
	if got := s.hosts["shop.gr"].ring[volAbs(b0)%volSlots] & volCountMask; got != 5 {
		t.Fatalf("bin b0 = %d, want 5", got)
	}
}

func TestVol_StaleLogIsUnknown(t *testing.T) {
	s := newVhostVolStore()
	volNow(s, volT0.Add(-time.Hour))
	volFill(s, "shop.gr", volT0, 5, "a")
	if _, ok := s.read("shop.gr", volT0.Add(30*time.Minute)); ok {
		t.Fatal("a log silent for 30 minutes must read unknown")
	}
}

// Review 12-12 (3): a sprayed Host header from one address never enters the
// store; a vhost three clients visit does.
func TestVol_SprayedHostsAreNotAdmitted(t *testing.T) {
	s := newVhostVolStore()
	at := volT0
	for i := 0; i < 6000; i++ {
		s.observe(volRec("10.66.0.1", "/", "", volChrome), fmt.Sprintf("junk%d.example", i), at)
	}
	if len(s.hosts) != 0 {
		t.Fatalf("%d sprayed hosts admitted", len(s.hosts))
	}
	volFill(s, "shop.gr", at, 3, "r")
	if s.hosts["shop.gr"] == nil {
		t.Fatal("a vhost with 3 clients was not admitted")
	}
	if n := len(s.hosts["shop.gr"].clients); n != 3 {
		t.Fatalf("the admitting bin holds %d clients, want 3", n)
	}
	// An hour on, the never-admitted names are pruned.
	volNow(s, at.Add(2*time.Hour))
	if len(s.pending) > 1 {
		t.Fatalf("%d pending hosts kept after an hour", len(s.pending))
	}
}

func TestVol_FullTableEvictsTheIdlest(t *testing.T) {
	s := newVhostVolStore()
	old := volT0.Add(-2 * 24 * time.Hour)
	for i := 0; i < volMaxHosts; i++ {
		for c := 0; c < 3; c++ {
			s.observe(volRec(fmt.Sprintf("10.%d.%d.%d", 100+c, i/250, i%250+1), "/p", "", volChrome), fmt.Sprintf("h%d.gr", i), old)
		}
	}
	if len(s.hosts) != volMaxHosts {
		t.Fatalf("%d hosts", len(s.hosts))
	}
	volFill(s, "new.gr", volT0, 3, "n")
	if s.hosts["new.gr"] == nil || len(s.hosts) != volMaxHosts {
		t.Fatalf("new.gr admitted=%v hosts=%d", s.hosts["new.gr"] != nil, len(s.hosts))
	}
	// Nothing idle a day: the table refuses instead.
	volFill(s, "new2.gr", volT0, 3, "m")
	volFill(s, "new3.gr", volT0.Add(time.Minute), 3, "k")
	if s.hosts["new3.gr"] != nil && s.hosts["new.gr"] == nil {
		t.Fatal("a fresh host was evicted")
	}
}

// Review 12-12 (7): a snapshot written by a clock that ran ahead.
func TestVol_LoadDropsTheFuture(t *testing.T) {
	s := newVhostVolStore()
	fut := volT0.Add(48 * time.Hour)
	volNow(s, fut.Add(-time.Hour))
	volFill(s, "shop.gr", fut.Add(-volBin), 5, "f")
	volNow(s, fut)
	path := t.TempDir() + "/vv.json.gz"
	if err := s.saveTo(path, fut); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s2 := newVhostVolStore()
	n, err := s2.loadFrom(bytes.NewReader(b), volT0)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("%d hosts from the future restored", n)
	}
	for i, v := range s2.cov {
		if v >= volAbs(volT0) {
			t.Fatalf("cov[%d] = %d from the future", i, v)
		}
	}
}

// Review 12-12 (8): a file that cannot be read is moved aside, not
// overwritten by the next save.
func TestVol_BadFileMovedAside(t *testing.T) {
	old, oldPath := vhostVol, VhostVolumePath
	defer func() { vhostVol, VhostVolumePath = old, oldPath }()
	vhostVol = newVhostVolStore()
	VhostVolumePath = t.TempDir() + "/vhost_volume.json.gz"
	if err := os.WriteFile(VhostVolumePath, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadVhostVolume(); err == nil {
		t.Fatal("garbage loaded")
	}
	if b, err := os.ReadFile(VhostVolumePath + ".bad"); err != nil || string(b) != "garbage" {
		t.Fatalf("not moved aside: %v", err)
	}
}

// Review 12-12 round 2 (A): a host's bin still open below the log's latest
// bin at a save is closed into its ring, not lost as a covered zero.
func TestVol_SaveClosesBinsBelowTheLog(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-time.Hour), volT0.Add(-volBin))
	volFill(s, "shop.gr", volT0.Add(-volBin), 3, "q") // open at the save
	volNow(s, volT0)                                  // another host reached the next bin
	path := t.TempDir() + "/vv.json.gz"
	if err := s.saveTo(path, volT0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s2 := newVhostVolStore()
	if _, err := s2.loadFrom(bytes.NewReader(b), volT0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	h := s2.hosts["shop.gr"]
	x := volAbs(volT0.Add(-volBin))
	if h == nil || !s2.readable(x) || h.ring[x%volSlots]&volCountMask != 3 {
		t.Fatalf("the bin below the log reads covered=%v value=%v", s2.readable(x), h != nil && h.ring[x%volSlots] != 0)
	}
}

// Review 12-12 round 2 (B, E): one address spraying names opens at most
// volPendingPerClient of them; a real vhost is still admitted. A name the
// edge did not serve never counts.
func TestVol_SprayCannotBlockAdmission(t *testing.T) {
	s := newVhostVolStore()
	for i := 0; i < 60000; i++ {
		s.observe(volRec("10.66.0.1", "/", "", volChrome), fmt.Sprintf("junk%d.example", i), volT0)
	}
	if len(s.pending) != volPendingPerClient {
		t.Fatalf("%d pending names from one address, want %d", len(s.pending), volPendingPerClient)
	}
	volFill(s, "shop.gr", volT0, 3, "r")
	if s.hosts["shop.gr"] == nil {
		t.Fatal("the spray kept a real vhost out")
	}
	for c := 0; c < 3; c++ {
		r := volRec(fmt.Sprintf("10.67.0.%d", c+1), "/", "", volChrome)
		r.Status = 444
		s.observe(r, "default.example", volT0)
	}
	if s.hosts["default.example"] != nil || s.pending["default.example"] != nil {
		t.Fatal("a name the edge refused was counted")
	}
}

// Review 12-12 round 2 (C): admission counts only the clients of the
// admitting bin.
func TestVol_AdmissionCountsItsOwnBin(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-time.Hour), volT0)
	for i, d := range []time.Duration{-50 * time.Minute, -25 * time.Minute, 0} {
		s.observe(volRec(fmt.Sprintf("10.68.0.%d", i+1), "/p", "", volChrome), "shop.gr", volT0.Add(d))
	}
	if h := s.hosts["shop.gr"]; h == nil || len(h.clients) != 1 {
		t.Fatalf("admitting bin holds %v clients, want 1", h)
	}
}

// Review 12-12 round 2 (D): a restored host does not reopen a saved bin.
func TestVol_RestoredHostKeepsItsClosedBins(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-time.Hour), volT0.Add(-volBin))
	volFill(s, "shop.gr", volT0.Add(-2*volBin), 4, "a")
	volNow(s, volT0.Add(-volBin))
	path := t.TempDir() + "/vv.json.gz"
	if err := s.saveTo(path, volT0); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s2 := newVhostVolStore()
	if _, err := s2.loadFrom(bytes.NewReader(b), volT0); err != nil {
		t.Fatal(err)
	}
	volFill(s2, "shop.gr", volT0.Add(-2*volBin), 9, "late")
	x := volAbs(volT0.Add(-2 * volBin))
	if v := s2.hosts["shop.gr"].ring[x%volSlots] & volCountMask; v != 4 {
		t.Fatalf("saved bin now %d, want 4", v)
	}
}

// Review 12-12 round 2 (F): a record from beyond the wall clock is dropped.
func TestVol_FutureRecordDropped(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-time.Hour), volT0)
	volFill(s, "shop.gr", volT0.Add(-volBin), 3, "a")
	s.observe(volRec("10.69.0.1", "/p", "", volChrome), "shop.gr", time.Now().Add(6*time.Hour))
	if s.hw != volAbs(volT0.Add(-volBin)) {
		t.Fatalf("hw moved to %d", s.hw)
	}
}

// Review 12-12 round 2 (G): the first bin after the log fell silent is
// partial.
func TestVol_ResumedLogFirstBinIsPartial(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-2*time.Hour), volT0.Add(-time.Hour))
	volNow(s, volT0) // an hour of silence, then ingest resumes
	if s.readable(volAbs(volT0)) {
		t.Fatal("the resumed bin reads as complete")
	}
}

// Review 12-12 round 3 (L1): a partial bin stays unreadable after a later
// silence, and is not saved as covered.
func TestVol_PartialBinsStayPartial(t *testing.T) {
	s := newVhostVolStore()
	start := volT0.Add(-2 * time.Hour)
	volUp(s, start, volT0.Add(-time.Hour))
	volNow(s, volT0) // resumes after an hour
	if s.readable(volAbs(start)) || s.readable(volAbs(volT0)) {
		t.Fatal("a partial bin reads as complete")
	}
	volNow(s, volT0.Add(volBin))
	path := t.TempDir() + "/vv.json.gz"
	if err := s.saveTo(path, volT0.Add(volBin)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s2 := newVhostVolStore()
	if _, err := s2.loadFrom(bytes.NewReader(b), volT0.Add(volBin)); err != nil {
		t.Fatal(err)
	}
	if s2.readable(volAbs(start)) || s2.readable(volAbs(volT0)) {
		t.Fatal("a partial bin was saved as covered")
	}
	if !s2.readable(volAbs(start.Add(volBin))) {
		t.Fatal("a complete bin was lost")
	}
}

// Review 12-12 round 3 (L3): a log ahead of the wall clock (it stepped back)
// reads unknown.
func TestVol_ClockSteppedBackIsUnknown(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-time.Hour), volT0)
	volFill(s, "shop.gr", volT0.Add(-volBin), 5, "a")
	volNow(s, volT0)
	if _, ok := s.read("shop.gr", volT0.Add(-50*time.Minute)); ok {
		t.Fatal("a reading with the log ahead of the clock")
	}
}

// Review 12-12 round 3 (L6): a bypass client is not counted.
func TestVol_BypassIsNotAClient(t *testing.T) {
	s := newVhostVolStore()
	volUp(s, volT0.Add(-time.Hour), volT0.Add(-volBin))
	volFill(s, "shop.gr", volT0.Add(-volBin), 3, "a")
	r := volRec("10.70.0.1", "/p", "", volChrome)
	r.Bypass = true
	s.observe(r, "shop.gr", volT0.Add(-volBin))
	if got, _ := volRead(s, "shop.gr", volT0); got.n != 3 {
		t.Fatalf("n = %d, want 3", got.n)
	}
}
