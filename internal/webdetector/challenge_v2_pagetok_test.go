package webdetector

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"cfm/internal/ipkey"
)

// pageSigFor is the page signature a page served to ip with cookie carries.
func pageSigFor(ip, cookie string) string {
	return trapSigOfToken(issueToken(ip, pixelTestUA, cookie))
}

func TestResPageSig(t *testing.T) {
	sig := pageSigFor("203.0.113.5", "c1")
	if !resPageSigOK(sig) || resPageSigLen != 16 {
		t.Fatalf("a page signature %q (len %d) is not well-formed", sig, resPageSigLen)
	}
	for _, bad := range []string{"", sig[:15], sig + "A", "AAAAAAAAAAAAAAA)", "AAAAAAAAAAAAAA}A", "AAAAAAAAAAAAAAA=", "AAAAAAAAAAAAAA%2", "AAAAAAAAAAAAAAA\x00"} {
		if resPageSigOK(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if got := resCSSLinkURL(sig); got != "/__cfm_verify?c=1&p="+sig {
		t.Fatalf("link %q", got)
	}
	css := string(resCSSBodyFor(sig, true))
	for _, want := range []string{"url(/__cfm_verify?b=1&p=" + sig + ")", "url(/__cfm_verify?f=1&p=" + sig + ") format(\"woff2\")", ".cfm-r{", ".cfm-f{font-family:cfmr}"} {
		if !strings.Contains(css, want) {
			t.Errorf("stylesheet lacks %s: %s", want, css)
		}
	}
	if string(resCSSBodyFor("", false)) != string(resCSSBody) {
		t.Fatal("the plain stylesheet drifted")
	}
	// The engine's line matcher accepts the longer stylesheet, and not past it.
	if !isResourceLine("GET", resCSSLinkURL(sig), 200, int64(len(css))) ||
		isResourceLine("GET", resCSSLinkURL(sig), 200, int64(len(css))+1) ||
		isResourceLine("GET", "/__cfm_verify?c=1&p=bad", 200, int64(len(css))) {
		t.Fatal("isResourceLine and the page-signed stylesheet disagree")
	}
	// The page's view of the resources still recognises the signed URLs.
	page := challengeHTML()
	for _, want := range []string{"'/__cfm_verify?c=1'", "'/__cfm_verify?b=1'", "'/__cfm_verify?f=1'"} {
		if !strings.Contains(page, "n.indexOf("+want+")") {
			t.Fatalf("cfmResSeen lost %s", want)
		}
	}
}

// One page, four fetches of its stylesheet: the page's own browser (bound:
// no orphan line), another exit without the cookie, the right cookie with
// another page's signature, and no signature at all.
func TestServeResource_PageSignature(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	var lines []string
	old := resOrphanLog
	resOrphanLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { resOrphanLog = old })

	sig := pageSigFor("203.0.113.5", "c1")
	fetch := func(uri, ip, cookie string) string {
		t.Helper()
		r := pixelReq(http.MethodGet, uri, ip, cookie)
		r.Host = "www.example.gr"
		rec := httptest.NewRecorder()
		serveResource(rec, r, resRequestKind(r))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s from %s: %d", uri, ip, rec.Code)
		}
		b, _ := io.ReadAll(rec.Body)
		return string(b)
	}
	now := time.Now()
	k := resPageTrackKey(sig)

	body := fetch(resCSSLinkURL(sig), "203.0.113.5", "c1")
	if !strings.Contains(body, "?b=1&p="+sig) || len(lines) != 0 {
		t.Fatalf("own page: body %q lines %v", body, lines)
	}
	if ip, ok := resPages[resCSS].fetchedBy(k, now); !ok || ip != "203.0.113.5" {
		t.Fatalf("own fetch not marked: %q %v", ip, ok)
	}

	fetch(resCSSLinkURL(sig), "198.51.100.7", "")
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "[challenge] res_orphan=nocookie kind=css ip=198.51.100.7 host=www.example.gr tls_fp=- ua=") {
		t.Fatalf("no-cookie exit: %v", lines)
	}
	if ip, _ := resPages[resCSS].fetchedBy(k, now); ip != "198.51.100.7" {
		t.Fatalf("the latest fetcher is not named: %q", ip)
	}
	// The same again within the minute: counted once, logged once.
	fetch(resCSSLinkURL(sig), "198.51.100.7", "")
	if len(lines) != 1 {
		t.Fatalf("throttle: %v", lines)
	}

	fetch(resCSSLinkURL(pageSigFor("203.0.113.5", "other")), "203.0.113.5", "c1")
	fetch("/__cfm_verify?b=1", "192.0.2.9", "c9")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "[challenge] res_orphan=othertok kind=css ip=203.0.113.5 ") ||
		!strings.HasPrefix(lines[2], "[challenge] res_orphan=nop kind=bg ip=192.0.2.9 ") {
		t.Fatalf("othertok / nop: %v", lines)
	}
	if n := resOrphans.count("WWW.example.gr", now); n != 3 {
		t.Fatalf("orphan clients %d, want 3", n)
	}
	// A malformed signature is no signature: the plain stylesheet.
	if body := fetch("/__cfm_verify?c=1&p=AAAAAAAAAAAAAA)}", "203.0.113.5", "c1"); body != string(resCSSBody) {
		t.Fatalf("a malformed p= was echoed: %q", body)
	}
}

func TestObservePageResources(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	now := time.Now()
	sig := pageSigFor("203.0.113.5", "c1")
	k := resPageTrackKey(sig)
	resPages[resCSS].mark(k, "198.51.100.7", now, pixelTTL())
	resPages[resBG].mark(k, "203.0.113.5", now, pixelTTL())
	hs := parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":0}`))
	s := ChallengeSolve{HumanityScored: true, pxClient: "203.0.113.5", pxKeyOK: true, pageSig: sig}
	s.observeResources(hs, now)
	if s.ResPg != "x10" || !strings.HasSuffix(s.CorpusSuffix(), " res=000 res_pg=x10") {
		t.Fatalf("res_pg=%q suffix=%q", s.ResPg, s.CorpusSuffix())
	}
	// What the page saw (rsp) or still waits for (rsw) is unknown.
	s = ChallengeSolve{HumanityScored: true, pxClient: "203.0.113.5", pxKeyOK: true, pageSig: sig}
	s.observeResources(parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":4}`)), now)
	if s.ResPg != "x1-" {
		t.Fatalf("waiting font: %q", s.ResPg)
	}
	// The restart gate: no known miss.
	old := pixelSince
	pixelSince = now
	t.Cleanup(func() { pixelSince = old })
	s = ChallengeSolve{HumanityScored: true, pxClient: "203.0.113.5", pxKeyOK: true, pageSig: sig}
	s.observeResources(hs, now)
	if s.ResPg != "x1-" {
		t.Fatalf("restart gate: %q", s.ResPg)
	}
	pixelSince = old
	// The verifying client capped: a miss is unknown.
	resPages[resFont].capClient("203.0.113.5", now, pixelUnknownTTL())
	s = ChallengeSolve{HumanityScored: true, pxClient: "203.0.113.5", pxKeyOK: true, pageSig: sig}
	s.observeResources(hs, now)
	if s.ResPg != "x1-" {
		t.Fatalf("capped: %q", s.ResPg)
	}
	// No signature (a malformed one): no reading, and res= alone.
	s = ChallengeSolve{HumanityScored: true, pxClient: "203.0.113.5", pxKeyOK: true, pageSig: "short"}
	s.observeResources(hs, now)
	if s.ResPg != "" || strings.Contains(s.CorpusSuffix(), "res_pg") {
		t.Fatalf("a reading without a signature: %q", s.CorpusSuffix())
	}
}

// res_pg= x is the res_away member; resOrphanCtxMin orphan clients on a
// vhost put orph in ask_ctx, one fewer does not.
func TestWouldAskPageSignature(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	ResetSolverFarmMarks()
	ResetDCFracShadowMarks()
	t.Cleanup(func() { ResetSolverFarmMarks(); ResetDCFracShadowMarks() })
	zero := 0
	noIn := &humanitySignals{PTR: &zero, TCH: &zero, KEY: &zero}
	now := time.Now()
	for i := 0; i < resOrphanCtxMin-1; i++ {
		resOrphans.note("orph.gr", "198.51.100."+string(rune('1'+i)), now)
	}
	s := ChallengeSolve{Scope: "web", HumanityScored: true, Host: "orph.gr", ResPg: "x--", Src: []string{"vhost:suspicious_vhost"}}
	s.observeWouldAsk(noIn, true)
	if s.WouldAsk != "res_away" || s.AskCtx != "auto" {
		t.Fatalf("below the orphan bar: ask=%q ctx=%q", s.WouldAsk, s.AskCtx)
	}
	resOrphans.note("orph.gr", "198.51.100.99", now)
	MarkDCFracShadowBulk(map[string]int{"orph.gr": 60}, time.Hour)
	s.observeWouldAsk(noIn, true)
	if got := s.ShadowScoreSuffix(); got != " would_ask=res_away ask_ctx=auto+orph+dc" {
		t.Fatalf("suffix %q", got)
	}
	// The members' order: res_css_away before res_away, hs_mid after.
	s = ChallengeSolve{Scope: "web", HumanityScored: true, HumanityScore: 30, Host: "calm.gr", Res: "-11", resCSSSureMiss: true, ResPg: "-x1"}
	s.observeWouldAsk(noIn, true)
	if s.WouldAsk != "res_css_away+res_away+hs_mid" {
		t.Fatalf("order %q", s.WouldAsk)
	}
	// A window-old orphan no longer counts.
	if n := resOrphans.count("orph.gr", now.Add(resOrphanWindow+time.Second)); n != 0 {
		t.Fatalf("expired orphans counted: %d", n)
	}
	// Never on a solve with input.
	one := 1
	in := ChallengeSolve{Scope: "web", HumanityScored: true, Host: "orph.gr", ResPg: "x--"}
	in.observeWouldAsk(&humanitySignals{PTR: &one}, true)
	if in.WouldAsk != "" || in.AskCtx != "" {
		t.Fatalf("with input: %q %q", in.WouldAsk, in.AskCtx)
	}
}

// The orphan ledger's bounds: a host past its per-host bound still reads
// orph; a new host past the host bound is not counted.
func TestOrphanLedgerBounds(t *testing.T) {
	var o orphanLedger
	now := time.Now()
	for i := 0; i < resOrphanPerHostMax+10; i++ {
		o.note("big.gr", "c"+strconv.Itoa(i), now)
	}
	if n := o.count("big.gr", now); n != resOrphanPerHostMax {
		t.Fatalf("per-host bound: %d", n)
	}
	for i := 0; i < resOrphanMaxHosts+5; i++ {
		o.note("h"+strconv.Itoa(i)+".gr", "c", now)
	}
	if len(o.hosts) != resOrphanMaxHosts {
		t.Fatalf("host bound: %d", len(o.hosts))
	}
	// Past the window, a sweep makes room again.
	later := now.Add(resOrphanWindow + time.Minute)
	o.note("fresh.gr", "c", later)
	if o.count("fresh.gr", later) != 1 || o.count("big.gr", later) != 0 {
		t.Fatal("the sweep did not make room")
	}
	o.note("", "c", now)
	o.note("x.gr", "", now)
	if o.count("x.gr", now) != 0 {
		t.Fatal("an empty client counted")
	}
}

// Through the verify handler's routing: the stylesheet with a signature and
// no cookie is answered and recorded.
func TestVerify_PageSignatureEndToEnd(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	base, _ := startVerifyServer(t)
	sig := pageSigFor("203.0.113.44", "pagecookie")
	req, _ := http.NewRequest(http.MethodGet, base+resCSSLinkURL(sig), nil)
	req.Header.Set("User-Agent", pixelTestUA)
	req.Header.Set("X-Real-IP", "198.51.100.44")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "&p="+sig) {
		t.Fatalf("through the handler: %d %q", resp.StatusCode, b)
	}
	if ip, ok := resPages[resCSS].fetchedBy(resPageTrackKey(sig), time.Now()); !ok || ip != "198.51.100.44" {
		t.Fatalf("not recorded: %q %v", ip, ok)
	}
}

// The core property end to end: the page the daemon renders carries the
// signature the binding expects. Its own browser's stylesheet writes no
// orphan and reads res_pg=1 at the verify; the same stylesheet fetched by
// another address without the cookie writes nocookie and reads x.
func TestVerify_PageSignatureRenderedPage(t *testing.T) {
	resetCorpusTrackersForTest()
	t.Cleanup(resetCorpusTrackersForTest)
	var lines []string
	var mu sync.Mutex
	old := resOrphanLog
	resOrphanLog = func(l string) { mu.Lock(); lines = append(lines, l); mu.Unlock() }
	t.Cleanup(func() { resOrphanLog = old })
	base, capt := startVerifyServer(t)
	const (
		ip     = "203.0.113.61"
		host   = "page.example.gr"
		cookie = "pagecookie61"
	)
	get := func(uri, from, ck string) string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, base+uri, nil)
		req.Header.Set("User-Agent", pixelTestUA)
		req.Header.Set("X-Real-IP", from)
		req.Header.Set("X-Forwarded-Host", host)
		if ck != "" {
			req.AddCookie(&http.Cookie{Name: "cfm_chal", Value: ck})
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s from %s: %d", uri, from, resp.StatusCode)
		}
		return string(b)
	}
	page := get(challengePath+"?next=/", ip, cookie)
	m := regexp.MustCompile(`href="(/__cfm_verify\?c=1&amp;p=|/__cfm_verify\?c=1&p=)([A-Za-z0-9_-]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("the rendered page carries no signed stylesheet link")
	}
	sig := m[2]
	if sig != pageSigFor(ip, cookie) {
		t.Fatalf("rendered signature %q is not the binding's", sig)
	}
	get(resCSSLinkURL(sig), ip, cookie)
	mu.Lock()
	n := len(lines)
	mu.Unlock()
	if n != 0 {
		t.Fatalf("its own browser's stylesheet wrote an orphan: %v", lines)
	}
	body := `{"v":1,"pxv":1,"rsw":0,"ptr":0,"tch":0,"key":0}`
	if resp := postVerifyCookie(t, base, verifyPath, ip, host, pixelTestUA, body, cookie, nil); resp.StatusCode >= 400 {
		t.Fatalf("verify: %d", resp.StatusCode)
	}
	// Another address, no cookie: the farm's stylesheet exit.
	get(resCSSLinkURL(sig), "198.51.100.61", "")
	if resp := postVerifyCookie(t, base, verifyPath, ip, host, pixelTestUA, body, cookie, nil); resp.StatusCode >= 400 {
		t.Fatalf("verify: %d", resp.StatusCode)
	}
	// A token re-encoded with the last character's unused bits flipped
	// verifies too; res_pg is read from the canonical one.
	tok := issueToken(ip, pixelTestUA, cookie)
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	variant := tok[:len(tok)-1] + string(alpha[strings.IndexByte(alpha, tok[len(tok)-1])^1])
	if variant == tok || !verifyToken(variant, ip, pixelTestUA, cookie) {
		t.Fatal("the test's variant token does not verify")
	}
	if resp := postVerifyCookie(t, base, verifyPath, ip, host, pixelTestUA, body, cookie, map[string]string{"X-CFM-Token": variant}); resp.StatusCode >= 400 {
		t.Fatalf("variant verify: %d", resp.StatusCode)
	}
	capt.mu.Lock()
	defer capt.mu.Unlock()
	if len(capt.solved) != 3 || capt.solved[0].ResPg != "100" || capt.solved[1].ResPg != "x00" || capt.solved[2].ResPg != "x00" {
		var got []string
		for _, s := range capt.solved {
			got = append(got, s.ResPg)
		}
		t.Fatalf("res_pg across the two verifies: %v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "[challenge] res_orphan=nocookie kind=css ip=198.51.100.61 host="+host+" ") {
		t.Fatalf("orphan lines: %v", lines)
	}
}

// The branches the other tests leave: the budget reads '-', an IPv6
// address of the page's /64 reads 1, a HEAD orphan is one, a stylesheet
// from an old page (no p=) makes its image and font nop orphans, and a
// host that is not one is logged "-" and counted nowhere.
func TestPageResourceEdges(t *testing.T) {
	resetResourcesForTest()
	t.Cleanup(resetResourcesForTest)
	var lines []string
	old := resOrphanLog
	resOrphanLog = func(l string) { lines = append(lines, l) }
	t.Cleanup(func() { resOrphanLog = old })
	now := time.Now()
	hs := parseHumanityBody([]byte(`{"v":1,"pxv":1,"rsw":0}`))

	sig := pageSigFor("203.0.113.5", "c1")
	for i := range resPages {
		resPages[i].fullUntil = now.Add(time.Minute)
	}
	s := ChallengeSolve{HumanityScored: true, pxClient: "203.0.113.5", pxKeyOK: true, pageSig: sig}
	s.observeResources(hs, now)
	if s.ResPg != "---" {
		t.Fatalf("budget: %q", s.ResPg)
	}
	resetResourcesForTest()

	v6 := "2001:db8:1:2::10"
	sig6 := pageSigFor(v6, "c6")
	resPages[resCSS].mark(resPageTrackKey(sig6), ipkeyClientForTest("2001:db8:1:2::99"), now, pixelTTL())
	s = ChallengeSolve{HumanityScored: true, pxClient: ipkeyClientForTest(v6), pxKeyOK: true, pageSig: sig6}
	s.observeResources(hs, now)
	if s.ResPg != "100" {
		t.Fatalf("same /64: %q", s.ResPg)
	}

	r := pixelReq(http.MethodHead, "/__cfm_verify?c=1&p="+sig, "198.51.100.8", "")
	r.Host = "www.example.gr"
	rec := httptest.NewRecorder()
	serveResource(rec, r, resCSS)
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 || len(lines) != 1 || !strings.HasPrefix(lines[0], "[challenge] res_orphan=nocookie kind=css ") {
		t.Fatalf("HEAD: %d %d %v", rec.Code, rec.Body.Len(), lines)
	}

	for _, u := range []string{"/__cfm_verify?b=1", "/__cfm_verify?f=1"} {
		r := pixelReq(http.MethodGet, u, "203.0.113.5", "c1")
		r.Host = "www.example.gr"
		serveResource(httptest.NewRecorder(), r, resRequestKind(r))
	}
	// One line per client, host and reason a minute: the font's is throttled.
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "[challenge] res_orphan=nop kind=bg ip=203.0.113.5 ") {
		t.Fatalf("old page: %v", lines)
	}

	r = pixelReq(http.MethodGet, "/__cfm_verify?c=1", "192.0.2.77", "")
	r.Host = strings.Repeat("a", maxHostLen+1)
	serveResource(httptest.NewRecorder(), r, resCSS)
	r = pixelReq(http.MethodGet, "/__cfm_verify?c=1", "192.0.2.78", "")
	r.Host = "bad host<x>"
	serveResource(httptest.NewRecorder(), r, resCSS)
	if len(lines) != 4 || !strings.Contains(lines[2], " host=- ") || !strings.Contains(lines[3], " host=- ") {
		t.Fatalf("junk hosts: %v", lines)
	}
	resOrphans.mu.Lock()
	nh := len(resOrphans.hosts)
	resOrphans.mu.Unlock()
	if nh != 1 {
		t.Fatalf("junk hosts counted: %d hosts", nh)
	}
}

func ipkeyClientForTest(a string) string { return ipkey.Client(a) }
