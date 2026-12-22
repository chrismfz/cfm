package takeover

// The second independent review's findings (Dec 2026), each as it was shown.

import (
	"compress/gzip"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cfm/internal/logins"
)

// Root logs in with keys, and once with a password: that one day must not
// switch the judging of its password off.
func TestOnePasswordLoginDoesNotBlindAKeyLogin(t *testing.T) {
	e, rec := loginEngine(t, Config{})
	sshDays(e, "root", ipHome, "SHA256:home", 25)
	one(e, sshIn(day0.Add(-40*time.Hour), "root", ipHome, ""))
	e.Tick(day0.Add(-30 * time.Hour))
	one(e, sshIn(day0, "root", ipThief, ""))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" {
		t.Fatalf("%+v", rec.got)
	}
}

// A thief's quiet session, learned before the next one acts, teaches
// nothing: not to the next session, not once the finding is out.
func TestQuietSessionBeforeTheFinding(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	for m := 1; m < 60; m++ {
		e.Tick(day0.Add(time.Duration(m) * time.Minute))
	}
	later := day0.Add(5 * time.Hour)
	e.OnAccessLine(page(later, ipThief, usTok2, "/frontend/jupiter/index.html"))
	upload1(e, later.Add(time.Minute), ipThief, usTok2)
	e.Tick(later.Add(2 * time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" {
		t.Fatalf("%+v", rec.got)
	}
	wantUSUnknown(t, e)
	e.Tick(later.Add(3 * time.Hour))
	back := day0.AddDate(0, 0, 9)
	e.OnAccessLine(page(back, ipThief, "cpsess4400000003", "/frontend/jupiter/index.html"))
	upload1(e, back.Add(time.Minute), ipThief, "cpsess4400000003")
	e.Tick(back.Add(2 * time.Minute))
	if len(rec.got) != 2 {
		t.Fatalf("back nine days later: %+v", rec.got)
	}

	// one FTP session, quiet long enough to be learned, then the script,
	// also across a rebuild in between
	for _, rebuild := range []bool{false, true} {
		e, rec = homeEngine(t)
		one(e, ftpIn(day0, "shopacct", ipThief))
		e.Tick(day0.Add(20 * time.Minute))
		if rebuild {
			e = reload(t, e, rec, day0.Add(21*time.Minute))
		}
		one(e, ftpUp(day0.Add(25*time.Minute), "shopacct", ipThief, "php"))
		if len(rec.got) != 1 || rec.got[0].Severity != "critical" {
			t.Fatalf("rebuild=%v: %+v", rebuild, rec.got)
		}
		wantUSUnknown(t, e)
	}
}

// An owner's trip is known by the next day.
func TestTripIsKnownTheNextDay(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	e.Tick(day0.Add(3 * time.Hour))
	next := day0.Add(25 * time.Hour)
	e.OnAccessLine(page(next, ipThief, usTok2, "/frontend/jupiter/index.html"))
	upload1(e, next.Add(time.Minute), ipThief, usTok2)
	e.Tick(next.Add(time.Hour))
	if len(rec.got) != 0 {
		t.Fatalf("%+v", rec.got)
	}
}

// Fifty images before the script hide nothing.
func TestManyUploadsHideNothing(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	at := day0
	for i := 0; i < 120; i++ {
		at = at.Add(2 * time.Second)
		e.OnAccessLine(edge(at, ipThief, "shopacct", "POST", "/"+usTok+"/execute/Fileman/upload_files"))
		e.OnBodyLine(bodyLine(at, ipThief, usTok, "F:file-0:.jpg:image/jpeg:image:100"))
	}
	upload1(e, at.Add(2*time.Second), ipThief, usTok)
	e.OnAccessLine(edge(at.Add(3*time.Second), ipThief, "shopacct", "POST", "/"+usTok+"/execute/Ftp/add_ftp"))
	e.Tick(at.Add(time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" || len(rec.got[0].Samples) > maxActions+2 ||
		!strings.Contains(rec.got[0].Message, "created an FTP account") {
		t.Fatalf("%+v", rec.got)
	}

	// the script first, the images after it, all read in one run
	e, rec = homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	upload1(e, day0.Add(time.Second), ipThief, usTok)
	for i := 0; i < 300; i++ {
		at := day0.Add(time.Duration(10+i) * time.Second)
		e.OnBodyLine(bodyLine(at, ipThief, usTok, "F:file-0:.jpg:image/jpeg:image:100"))
	}
	e.Tick(day0.Add(6 * time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" {
		t.Fatalf("%+v", rec.got)
	}
}

// Two uploads in one second, one of them a script, are one script.
func TestFactsAreMatchedOnce(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	at := day0.Add(time.Minute)
	upload1(e, at, ipThief, usTok)
	e.OnAccessLine(edge(at, ipThief, "shopacct", "POST", "/"+usTok+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(at, ipThief, usTok, "F:file-0:.jpg:image/jpeg:image:100"))
	e.Tick(at.Add(time.Minute))
	if len(rec.got) != 1 || !strings.Contains(rec.got[0].Message, " 1 executable file(s)") {
		t.Fatalf("%+v", rec.got)
	}
}

// A refused script does not borrow the answer an image got.
func TestRefusedScriptAndAnsweredImage(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	php, jpg := day0.Add(time.Minute), day0.Add(2*time.Minute)
	e.OnAccessLine(accessLine(php, "127.0.0.1", "shopacct", "POST", "/"+usTok+"/execute/Fileman/upload_files", 403, ipThief, 2083))
	e.OnBodyLine(bodyLine(php, ipThief, usTok, phpPart))
	e.OnAccessLine(edge(jpg, ipThief, "shopacct", "POST", "/"+usTok+"/execute/Fileman/upload_files"))
	e.OnBodyLine(bodyLine(jpg, ipThief, usTok, "F:file-0:.jpg:image/jpeg:image:100"))
	e.Tick(day0.Add(3 * time.Minute))
	e.Tick(day0.Add(30 * time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "warning" {
		t.Fatalf("%+v", rec.got)
	}
}

// Posts to invented tokens, from anyone, never push out the facts of an open
// session.
func TestInventedTokensDoNotHideAnUpload(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	upload1(e, day0.Add(time.Minute), ipThief, usTok)
	for i := 0; i < 2*maxUploads; i++ {
		e.OnBodyLine(bodyLine(day0.Add(time.Minute), ipVPN, fmt.Sprintf("cpsess%010d", i), "F:file-0:.jpg:image/jpeg:image:1"))
	}
	e.Tick(day0.Add(2 * time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" || len(e.uploads) > maxUploads {
		t.Fatalf("%d uploads, %+v", len(e.uploads), rec.got)
	}
}

// An FTP virtual user has a password of its own: its finding does not
// silence the account's.
func TestVirtualUserAndAccountAreTwoIncidents(t *testing.T) {
	e, rec := homeEngine(t)
	const dev = "dev@shop.example.gr"
	one(e, ftpIn(day0, dev, ipThief), ftpUp(day0.Add(time.Minute), dev, ipThief, "php"))
	at := day0.Add(time.Hour)
	e.OnAccessLine(page(at, ipThief, usTok, "/frontend/jupiter/index.html"))
	upload1(e, at.Add(time.Minute), ipThief, usTok)
	e.Tick(at.Add(2 * time.Minute))
	if len(rec.got) != 2 || rec.got[0].Key == rec.got[1].Key {
		t.Fatalf("%+v", rec.got)
	}
}

// A key first seen from an address no database places is still a key it
// never used.
func TestKeySeenNowhereIsNotKnown(t *testing.T) {
	e, rec := loginEngine(t, Config{})
	sshDays(e, "deploy", ipHome, "", 5)
	one(e, sshIn(day0.Add(-40*time.Hour), "deploy", "203.0.113.250", "SHA256:new")) // no country
	e.Tick(day0.Add(-30 * time.Hour))
	one(e, sshIn(day0, "deploy", ipThief, "SHA256:new"))
	if len(rec.got) != 1 || !strings.Contains(rec.got[0].Message, "never used") {
		t.Fatalf("%+v", rec.got)
	}
}

// The owner's map failing once does not change whose history is used.
func TestOwnerLookupFailingOnce(t *testing.T) {
	const dev = "dev@shop.example.gr"
	e, rec := loginEngine(t, Config{})
	for i := 5; i >= 1; i-- {
		one(e, ftpIn(day0.AddDate(0, 0, -i), dev, ipHome))
		e.Tick(day0.AddDate(0, 0, -i).Add(3 * time.Hour))
	}
	good := e.ownersOf
	e.owners, e.ownersOf = map[string]ownerSeen{}, func([]string) map[string]string { return nil }
	one(e, ftpIn(day0, dev, ipThief))
	e.ownersOf = good
	one(e, ftpUp(day0.Add(2*time.Minute), dev, ipThief, "php"))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" {
		t.Fatalf("%+v", rec.got)
	}
	if e.Tick(day0.Add(10 * time.Minute)); e.ownerOf("shop.example.gr", day0.Add(10*time.Minute)) != "shopacct" {
		t.Fatal("the miss was kept")
	}
}

// Root's transfer is root's whichever of the two logs is read first, and
// across a rebuild between them.
func TestTransferExplainedLate(t *testing.T) {
	id := "AbCdEfGh12345675"
	link := sessionLine(day0, "shopacct:"+id+" address=127.0.0.1,app=cpaneld,creator=root,method=handle_auth_transfer,path=xfercpanel")
	open := page(day0, ipThief, usTok, "/login/?session=shopacct:"+id+",ff")
	for _, tc := range []struct {
		name            string
		before, rebuild bool // the NEW line read before the login line; a rebuild between
	}{{"late", false, false}, {"late, rebuilt", false, true}, {"early, rebuilt", true, true}} {
		e, rec := loginEngine(t, Config{SkipRootTransfer: true})
		homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
		first, second := func() { e.OnAccessLine(open) }, func() { e.OnSessionLine(link) }
		if tc.before {
			first, second = second, first
		}
		first()
		e.Tick(day0.Add(5 * time.Second))
		if tc.rebuild {
			e = reload(t, e, rec, day0.Add(6*time.Second))
		}
		upload := day0.Add(8 * time.Second)
		if tc.before {
			second()
			upload1(e, upload, ipThief, usTok)
		} else {
			upload1(e, upload, ipThief, usTok)
			e.Tick(day0.Add(10 * time.Second)) // critical, but not explained yet
			second()
		}
		e.Tick(day0.Add(time.Hour))
		if len(rec.got) != 0 {
			t.Errorf("%s: the operator was flagged: %+v", tc.name, rec.got)
		}
	}
	// a flood of other links does not push it out
	e, rec := loginEngine(t, Config{SkipRootTransfer: true})
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 10)
	for i := 0; i < maxLinks; i++ {
		e.OnSessionLine(sessionLine(day0.Add(-time.Minute), fmt.Sprintf("x%d:%016d address=127.0.0.1,creator=x,method=y", i, i)))
	}
	e.OnSessionLine(link)
	e.OnAccessLine(open)
	upload1(e, day0.Add(8*time.Second), ipThief, usTok)
	e.Tick(day0.Add(time.Hour))
	if len(rec.got) != 0 || len(e.links) > maxLinks {
		t.Fatalf("%d links, %+v", len(e.links), rec.got)
	}
}

// An owner who changes provider is told of once, then the network is known.
func TestChangedProviderIsLearned(t *testing.T) {
	e, rec := loginEngine(t, Config{ASNMinDays: 14})
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 20)
	for i := 0; i < 15; i++ {
		at := day0.AddDate(0, 0, 8*i)
		tok := fmt.Sprintf("cpsess66000000%02d", i)
		e.OnAccessLine(page(at, ipOtherG, tok, "/frontend/jupiter/index.html"))
		upload1(e, at.Add(time.Minute), ipOtherG, tok)
		e.Tick(at.Add(3 * time.Hour))
	}
	if len(rec.got) != 1 || rec.got[0].Novelty != "asn" {
		t.Fatalf("%d findings", len(rec.got))
	}
}

// A corporate gateway's exit has no place: no country, no network.
func TestGatewayHasNoNetwork(t *testing.T) {
	e, rec := loginEngine(t, Config{ASNMinDays: 14})
	e.gateway = func(asn uint) bool { return asn == testGeo[ipOtherG].asn }
	homeDays(e, "shopacct", day0.Add(-2*time.Hour), 20)
	e.OnAccessLine(page(day0, ipOtherG, usTok, "/frontend/jupiter/index.html"))
	upload1(e, day0.Add(time.Minute), ipOtherG, usTok)
	e.Tick(day0.Add(time.Hour))
	if len(rec.got) != 0 {
		t.Fatalf("%+v", rec.got)
	}
	// nor does it count as a second network of the account's
	const other = "198.51.100.77"
	testGeo[other] = struct {
		cc  string
		asn uint
	}{"GR", 64501}
	t.Cleanup(func() { delete(testGeo, other) })
	at := day0.Add(48 * time.Hour)
	e.OnAccessLine(page(at, other, usTok2, "/frontend/jupiter/index.html"))
	upload1(e, at.Add(time.Minute), other, usTok2)
	e.Tick(at.Add(time.Hour))
	if len(rec.got) != 1 || rec.got[0].Novelty != "asn" {
		t.Fatalf("after a gateway's day: %+v", rec.got)
	}
}

// ALLOW_NETS added while a session is open covers it.
func TestAllowNetsCoversAnOpenSession(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	e.OnAccessLine(edge(day0.Add(time.Minute), ipThief, "shopacct", "POST", "/"+usTok+"/execute/Email/passwd_pop"))
	e.cfg.AllowNets = []netip.Prefix{netip.MustParsePrefix(ipThief + "/32")}
	e = reload(t, e, rec, day0.Add(2*time.Minute))
	e.Tick(day0.Add(time.Hour))
	if len(rec.got) != 0 {
		t.Fatalf("%+v", rec.got)
	}
}

// Calls with no session token (the password sent along, or an API token)
// are judged too, and teach the password no place.
func TestCallsWithoutASession(t *testing.T) {
	e, rec := homeEngine(t)
	call := func(at time.Time, ip, uri string, status int) {
		e.OnAccessLine(accessLine(at, "127.0.0.1", "shopacct", "POST", uri, status, ip, 2083))
	}
	call(day0, ipThief, "/execute/Email/list_pops", 401) // refused: nobody is in
	e.Tick(day0.Add(time.Second))
	if len(e.sessions) != 0 {
		t.Fatalf("a refused call opened a session")
	}
	at := day0.Add(time.Minute)
	call(at, ipThief, "/execute/Fileman/upload_files", 200)
	e.OnBodyLine(strings.Replace(bodyLine(at, ipThief, "TOKEN", phpPart), "/TOKEN", "", 1))
	e.Tick(at.Add(time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" || !strings.Contains(rec.got[0].Message, "no session") {
		t.Fatalf("%+v", rec.got)
	}
	// a monitoring service's calls from Albania are not the owner's place
	for i := 0; i < 5; i++ {
		d := day0.AddDate(0, 0, i+1)
		call(d, ipVPN, "/execute/ResourceUsage/get_usages", 200)
		e.Tick(d.Add(3 * time.Hour))
	}
	if v := e.hist.all("shopacct"); v.CCDays["AL"] != 0 || v.KeyCC["AL"] == 0 {
		t.Fatalf("%+v", v)
	}
}

// What a client writes in the request or its own header changes nothing.
func TestParseAccessHostile(t *testing.T) {
	at := time.Date(2026, 12, 21, 17, 31, 58, 0, time.UTC)
	up := "/cpsess1234567890/execute/Fileman/upload_files"
	for name, uri := range map[string]string{
		"a quote":      up + `?x="404`,
		"encoded":      "/cpsess1234567890/execute/Fileman/upload%5Ffiles",
		"double slash": "//cpsess1234567890//execute/Fileman/upload_files",
		"plain":        up,
	} {
		r, ok := parseAccess(edge(at, ipThief, "shopacct", "POST", uri))
		if !ok || r.Status != 200 || r.Token != "cpsess1234567890" || classify(r) != actUpload || r.Client != ipThief {
			t.Errorf("%s: %+v %v", name, r, ok)
		}
	}
	forged := accessLine(at, "127.0.0.1", "shopacct", "POST", up, 200, `x "X-Forwarded-For: 192.0.2.1" y, `+ipThief, 443)
	if r, ok := parseAccess(forged); !ok || r.Client != ipThief {
		t.Errorf("forged header: %+v", r)
	}
}

// An encoded path keeps its body facts too.
func TestEncodedUploadKeepsItsFacts(t *testing.T) {
	e, rec := homeEngine(t)
	e.OnAccessLine(page(day0, ipThief, usTok, "/frontend/jupiter/index.html"))
	at := day0.Add(time.Minute)
	enc := func(l string) string {
		return strings.Replace(l, "/execute/Fileman/upload_files", "//execute/Fileman/upload%5Ffiles", 1)
	}
	e.OnAccessLine(enc(edge(at, ipThief, "shopacct", "POST", "/"+usTok+"/execute/Fileman/upload_files")))
	e.OnBodyLine(enc(bodyLine(at, ipThief, usTok, phpPart)))
	e.Tick(at.Add(time.Minute))
	if len(rec.got) != 1 || rec.got[0].Severity != "critical" {
		t.Fatalf("%+v", rec.got)
	}
}

// ---- the detector ----

func liveSinks(t *testing.T) (alerts *int, rows *[]string) {
	t.Helper()
	alerts, rows = new(int), &[]string{}
	origGeo := defaultGeo
	defaultGeo = func(ip string) (string, uint) { g := testGeo[ip]; return g.cc, g.asn }
	SetNotifySink(func(Finding) { *alerts++ })
	SetHistorySink(func(_, sev, key, _ string, _ time.Time) bool { *rows = append(*rows, sev+" "+key); return true })
	logins.Take()
	os.Remove(HistoryPath)
	t.Cleanup(func() {
		defaultGeo = origGeo
		SetNotifySink(nil)
		SetHistorySink(nil)
		os.Remove(HistoryPath)
	})
	return alerts, rows
}

func run(t *testing.T, d *Detector) {
	t.Helper()
	if err := d.RunOnce(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
}

// seeded is a detector with ten home days built and saved, its logs empty
// from here on.
func seeded(t *testing.T, cfg *DetectorConfig) *Detector {
	t.Helper()
	dir := t.TempDir()
	cfg.AccessLog, cfg.SessionLog, cfg.BodyFactsLog = filepath.Join(dir, "a"), filepath.Join(dir, "s"), filepath.Join(dir, "b")
	var old []string
	for i := 10; i >= 1; i-- {
		old = append(old, page(time.Now().AddDate(0, 0, -i), ipHome, fmt.Sprintf("cpsess%010d", i), "/frontend/jupiter/index.html"))
	}
	writeLines(t, cfg.AccessLog, old)
	writeLines(t, cfg.SessionLog, nil)
	writeLines(t, cfg.BodyFactsLog, nil)
	d := New(*cfg)
	for i := 0; i < 20 && (d.seeding || !d.loaded); i++ {
		run(t, d)
	}
	if d.seeding || d.hist.all("shopacct").PwDays != 10 {
		t.Fatalf("not seeded: %+v", d.hist.all("shopacct"))
	}
	return d
}

// A backlog read in pieces is judged on the logs' clock.
func TestBacklogInPieces(t *testing.T) {
	alerts, _ := liveSinks(t)
	cfg := DetectorConfig{MaxLinesPerRun: 3}
	d := seeded(t, &cfg)
	if err := d.Shutdown(); err != nil {
		t.Fatal(err)
	}
	at := time.Now().Add(-5 * time.Hour)
	for i := 0; i < 5; i++ {
		appendLines(t, cfg.AccessLog, page(at.Add(time.Duration(i)*time.Minute), ipThief, usTok, "/frontend/jupiter/index.html"))
	}
	appendLines(t, cfg.AccessLog, edge(at.Add(6*time.Minute), ipThief, "shopacct", "POST", "/"+usTok+"/execute/Fileman/upload_files"))
	d = New(cfg)
	for i := 0; i < 8; i++ {
		run(t, d)
	}
	if *alerts != 1 || d.hist.all("shopacct").CCDays["US"] != 0 {
		t.Fatalf("%d alerts, %+v", *alerts, d.hist.all("shopacct"))
	}
	if err := d.Shutdown(); err != nil {
		t.Fatal(err)
	}

	// root's transfer, explained in the first piece and used in a later one
	at = time.Now().Add(-4 * time.Hour)
	cfg.Engine.SkipRootTransfer = true
	appendLines(t, cfg.SessionLog, sessionLine(at.Add(2*time.Second), "shopacct:AbCdEfGh12345678 address=127.0.0.1,app=cpaneld,creator=root,method=handle_auth_transfer,path=xfercpanel"))
	for i := 0; i < 5; i++ {
		appendLines(t, cfg.AccessLog, page(at.Add(time.Duration(i)*time.Second), ipHome, "cpsess4400000009", "/frontend/jupiter/index.html"))
	}
	appendLines(t, cfg.AccessLog, page(at.Add(5*time.Second), ipVPN, usTok2, "/login/?session=shopacct:AbCdEfGh12345678,ff"),
		edge(at.Add(time.Minute), ipVPN, "shopacct", "POST", "/"+usTok2+"/execute/Email/passwd_pop"))
	d = New(cfg)
	for i := 0; i < 8; i++ {
		run(t, d)
	}
	if *alerts != 1 {
		t.Fatalf("the operator was flagged in a backlog: %d alerts", *alerts)
	}
}

// A store that cannot be read stops the judging, not the store.
func TestUnreadableStoreIsNotAFirstRun(t *testing.T) {
	liveSinks(t)
	orig := HistoryPath
	HistoryPath = t.TempDir() // a directory: reading it fails, whoever runs this
	defer func() { HistoryPath = orig }()
	d := New(DetectorConfig{})
	run(t, d)
	if d.loaded {
		t.Fatal("started over on an unreadable store")
	}
	if err := d.Shutdown(); err != nil {
		t.Fatal(err)
	}
}

// The webdetector registers the history sink after this detector's first
// run: the row waits for it.
func TestRowWaitsForTheSink(t *testing.T) {
	alerts, rows := liveSinks(t)
	sink, _ := sinks()
	SetHistorySink(nil)
	cfg := DetectorConfig{}
	d := seeded(t, &cfg)
	now := time.Now()
	appendLines(t, cfg.AccessLog, page(now, ipThief, usTok, "/frontend/jupiter/index.html"),
		edge(now, ipThief, "shopacct", "POST", "/"+usTok+"/execute/Fileman/upload_files"))
	appendLines(t, cfg.BodyFactsLog, bodyLine(now, ipThief, usTok, phpPart))
	run(t, d)
	if *alerts != 1 || len(*rows) != 0 {
		t.Fatalf("%d alerts, rows %v", *alerts, *rows)
	}
	if err := d.Shutdown(); err != nil {
		t.Fatal(err)
	}
	SetHistorySink(sink)
	d = New(cfg)
	run(t, d)
	if *alerts != 1 || len(*rows) != 1 || (*rows)[0] != "critical takeover:shopacct:US" {
		t.Fatalf("%d alerts, rows %v", *alerts, *rows)
	}
}

// cPanel's log coming up after the first run still gets its history built,
// archives included, and the ssh history learned meanwhile stays.
func TestCPanelComesUpLate(t *testing.T) {
	liveSinks(t)
	dir := t.TempDir()
	cfg := DetectorConfig{AccessLog: filepath.Join(dir, "a"), ArchiveDir: dir, Engine: Config{SSH: true}}
	f, err := os.Create(filepath.Join(dir, "access_log-11-2026.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	for i := 10; i >= 1; i-- {
		fmt.Fprintln(zw, page(time.Now().AddDate(0, 0, -i), ipHome, fmt.Sprintf("cpsess%010d", i), "/frontend/jupiter/index.html"))
	}
	zw.Close()
	f.Close()
	logins.Report(sshIn(time.Now().Add(-20*time.Minute), "deploy", ipHome, ""))
	d := New(cfg)
	run(t, d)
	run(t, d)
	if d.cpanel || d.hist.all("deploy").PwDays != 1 {
		t.Fatalf("%+v", d.hist.Accounts)
	}
	writeLines(t, cfg.AccessLog, []string{page(time.Now(), ipHome, usTok, "/")})
	for i := 0; i < 5; i++ {
		run(t, d)
	}
	if d.hist.all("shopacct").PwDays < 10 || d.hist.all("deploy").PwDays != 1 || !d.hist.CPanel {
		t.Fatalf("shopacct %+v deploy %+v", d.hist.all("shopacct"), d.hist.all("deploy"))
	}
}

// A run cut short (a reload) in a backlog does not judge by the wall clock,
// and does not take the history for built.
func TestCancelledRun(t *testing.T) {
	alerts, _ := liveSinks(t)
	cfg := DetectorConfig{}
	if err := seeded(t, &cfg).Shutdown(); err != nil {
		t.Fatal(err)
	}
	d := New(cfg)
	run(t, d)
	at := time.Now().Add(-5 * time.Hour)
	d.eng.OnAccessLine(page(at, ipThief, usTok, "/frontend/jupiter/index.html"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.RunOnce(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if d.hist.all("shopacct").CCDays["US"] != 0 {
		t.Fatal("half a session was closed and learned")
	}
	d.eng.OnAccessLine(edge(at.Add(time.Minute), ipThief, "shopacct", "POST", "/"+usTok+"/execute/Email/passwd_pop"))
	run(t, d)
	if *alerts != 1 {
		t.Fatalf("%d alerts", *alerts)
	}

	os.Remove(HistoryPath)
	d = New(cfg)
	if err := d.RunOnce(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if !d.seeding || d.hist.CPanel {
		t.Fatal("a cancelled run took the history for built")
	}
	// nor does a log that is gone at that moment
	if err := os.Rename(cfg.AccessLog, cfg.AccessLog+".1"); err != nil {
		t.Fatal(err)
	}
	run(t, d)
	if !d.seeding || d.hist.CPanel {
		t.Fatal("a log never opened was taken for read")
	}
	if err := os.Rename(cfg.AccessLog+".1", cfg.AccessLog); err != nil {
		t.Fatal(err)
	}
	run(t, d)
	if d.seeding || d.hist.all("shopacct").PwDays != 10 {
		t.Fatalf("seeding=%v %+v", d.seeding, d.hist.all("shopacct"))
	}
}
