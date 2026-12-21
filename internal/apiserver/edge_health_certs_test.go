package apiserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"cfm/internal/sslcollector"
)

// testLeaf makes a self-signed leaf for names, valid until notAfter.
func testLeaf(t *testing.T, notAfter time.Time, names ...string) *x509.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: notAfter.Add(-90 * 24 * time.Hour), NotAfter: notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func entryOf(c *x509.Certificate, changed time.Time) sslcollector.IndexEntry {
	return sslcollector.IndexEntry{Fingerprint: certFP(c), NotBefore: c.NotBefore, NotAfter: c.NotAfter, CertMTime: changed}
}

// certWorld is an index and what the edge serves per SNI.
type certWorld struct {
	view    sslcollector.IndexView
	served  map[string]*x509.Certificate
	failing map[string]bool
	failErr error           // what a failing probe returns (default: a plain error)
	slow    map[string]bool // blocks until the budget runs out
	edgeVer string
	// edgeVerFn, when set, answers the edge's version (and can move the index).
	edgeVerFn func() string
	// afterProbe changes the index's version once the probes ran.
	afterProbe string
	probed     []string
}

func (w *certWorld) install(t *testing.T) {
	t.Helper()
	oIdx, oIdxV, oProbe, oVer, oShuf, oPorts := edgeHealthCertIndex, edgeHealthCertIndexVersion, edgeHealthCertProbe, edgeHealthEdgeCertVersion, edgeHealthCertShuffle, edgeHealthCertPorts
	t.Cleanup(func() {
		edgeHealthCertIndex, edgeHealthCertIndexVersion, edgeHealthCertProbe, edgeHealthEdgeCertVersion, edgeHealthCertShuffle, edgeHealthCertPorts = oIdx, oIdxV, oProbe, oVer, oShuf, oPorts
	})
	edgeHealthCertIndexVersion = nil // read through edgeHealthCertIndex
	var mu sync.Mutex
	probing := false
	edgeHealthCertIndex = func() (sslcollector.IndexView, bool) {
		mu.Lock()
		defer mu.Unlock()
		v := w.view
		if probing && w.afterProbe != "" {
			v.Version = w.afterProbe
		}
		return v, true
	}
	edgeHealthCertProbe = func(ctx context.Context, addr, sni string) (*x509.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		probing = true
		w.probed = append(w.probed, sni)
		if addr != "127.0.0.1:9043" {
			return nil, errors.New("wrong address " + addr)
		}
		if w.failing[sni] {
			if w.failErr != nil {
				return nil, w.failErr
			}
			return nil, errors.New("handshake failed")
		}
		if w.slow[sni] {
			mu.Unlock()
			<-ctx.Done()
			mu.Lock()
			return nil, ctx.Err()
		}
		if c, ok := w.served[sni]; ok {
			return c, nil
		}
		return nil, errors.New("no stub for " + sni)
	}
	edgeHealthEdgeCertVersion = func(context.Context, int) (bool, string, error) {
		if w.edgeVerFn != nil {
			return true, w.edgeVerFn(), nil
		}
		return true, w.edgeVer, nil
	}
	edgeHealthCertShuffle = func([]string) {}
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
}

// healthyCertWorld: two exact names and a wildcard zone, all served as indexed.
func healthyCertWorld(t *testing.T, now time.Time) *certWorld {
	a := testLeaf(t, now.Add(60*24*time.Hour), "a.example.gr", "www.a.example.gr")
	w := testLeaf(t, now.Add(60*24*time.Hour), "*.wild.gr", "wild.gr")
	probe := edgeHealthCertProbeLabel + ".wild.gr"
	return &certWorld{
		view: sslcollector.IndexView{
			Version: "v1", Since: now.Add(-time.Hour),
			Exact: map[string]sslcollector.IndexEntry{
				"a.example.gr": entryOf(a, now.Add(-30*24*time.Hour)), "www.a.example.gr": entryOf(a, now.Add(-30*24*time.Hour)),
				"wild.gr": entryOf(w, now.Add(-30*24*time.Hour)),
			},
			Wild: map[string]sslcollector.IndexEntry{"wild.gr": entryOf(w, now.Add(-30*24*time.Hour))},
		},
		served:  map[string]*x509.Certificate{"a.example.gr": a, "www.a.example.gr": a, "wild.gr": w, probe: w},
		edgeVer: "v1",
	}
}

// stubServedCertHealthy is stubEdgeHealth's Check J: everything matches.
func stubServedCertHealthy(t *testing.T) func() {
	t.Helper()
	oIdx, oIdxV, oProbe, oVer, oShuf, oPorts := edgeHealthCertIndex, edgeHealthCertIndexVersion, edgeHealthCertProbe, edgeHealthEdgeCertVersion, edgeHealthCertShuffle, edgeHealthCertPorts
	w := healthyCertWorld(t, time.Now())
	edgeHealthCertIndex = func() (sslcollector.IndexView, bool) { return w.view, true }
	edgeHealthCertIndexVersion = func() string { return w.view.Version }
	edgeHealthCertProbe = func(_ context.Context, _, sni string) (*x509.Certificate, error) {
		if c, ok := w.served[sni]; ok {
			return c, nil
		}
		return nil, errors.New("no stub for " + sni)
	}
	edgeHealthEdgeCertVersion = func(context.Context, int) (bool, string, error) { return true, "v1", nil }
	edgeHealthCertShuffle = func([]string) {}
	edgeHealthCertPorts = func() (int, int) { return 9080, 9043 }
	// and Check L: the native store holds the same version
	oNat, oSnap, oDrop := edgeHealthEdgeNativeCert, edgeHealthSnapshotVersion, edgeHealthCertsDropIn
	edgeHealthEdgeNativeCert = func(context.Context, int) (edgeNativeCertState, error) {
		return edgeNativeCertState{state: "ok", version: "v1", generation: 3}, nil
	}
	edgeHealthSnapshotVersion = func() (string, bool, bool) { return "v1", true, true }
	edgeHealthCertsDropIn = func() bool { return true }
	return func() {
		edgeHealthCertIndex, edgeHealthCertIndexVersion, edgeHealthCertProbe, edgeHealthEdgeCertVersion, edgeHealthCertShuffle, edgeHealthCertPorts = oIdx, oIdxV, oProbe, oVer, oShuf, oPorts
		edgeHealthEdgeNativeCert, edgeHealthSnapshotVersion, edgeHealthCertsDropIn = oNat, oSnap, oDrop
	}
}

func runJ(now time.Time) map[string]any {
	sev := severityTracker{}
	return servedCertFinding(context.Background(), "cfm-edge", now, &sev)
}

func TestServedCert_AllMatch(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.install(t)
	f := runJ(now)
	if f["severity"] != "ok" {
		t.Fatalf("all served as indexed: %v", f)
	}
	ev := f["evidence"].(map[string]any)
	if ev["probed"] != 4 || ev["matched"] != 4 {
		t.Fatalf("probed/matched = %v/%v, want 4/4 (3 exact + 1 wildcard zone)", ev["probed"], ev["matched"])
	}
}

func TestServedCert_NoEdgeNoIndex(t *testing.T) {
	sev := severityTracker{}
	if f := servedCertFinding(context.Background(), "", time.Now(), &sev); f["severity"] != "ok" || f["evidence"].(map[string]any)["measured"] != false {
		t.Fatalf("no edge: %v", f)
	}
	o := edgeHealthCertIndex
	edgeHealthCertIndex = nil
	defer func() { edgeHealthCertIndex = o }()
	if f := runJ(time.Now()); f["severity"] != "unknown" {
		t.Fatalf("no index: %v", f)
	}
}

// A served certificate that does not cover the name (nginx's default, or
// another site's) while the daemon holds a valid one: critical.
func TestServedCert_WrongIsCritical(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.served["a.example.gr"] = testLeaf(t, now.Add(time.Hour*24*300), "localhost")
	w.install(t)
	f := runJ(now)
	if f["severity"] != "critical" || !strings.Contains(f["summary"].(string), "a.example.gr") {
		t.Fatalf("wrong certificate: %v", f)
	}
}

// An expired copy of the name's certificate: critical too.
func TestServedCert_ExpiredIsCritical(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.served["www.a.example.gr"] = testLeaf(t, now.Add(-time.Hour), "a.example.gr", "www.a.example.gr")
	w.install(t)
	if f := runJ(now); f["severity"] != "critical" {
		t.Fatalf("expired certificate: %v", f)
	}
}

// A valid certificate for the name, just not the index's (an older copy the
// edge kept): warn.
func TestServedCert_OlderValidIsWarn(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.served["a.example.gr"] = testLeaf(t, now.Add(10*24*time.Hour), "a.example.gr")
	w.install(t)
	f := runJ(now)
	if f["severity"] != "warn" {
		t.Fatalf("older valid copy: %v", f)
	}
	if d := f["evidence"].(map[string]any)["different"].([]map[string]any); len(d) != 1 || d[0]["served_covers_name"] != true {
		t.Fatalf("different = %v", d)
	}
}

// The daemon's own entry is expired: the edge serving something else that
// does not cover the name is not the edge's fault, so warn, not critical.
func TestServedCert_ExpiredIndexIsNotCritical(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	old := testLeaf(t, now.Add(-time.Hour), "a.example.gr")
	w.view.Exact["a.example.gr"] = entryOf(old, now.Add(-100*24*time.Hour))
	w.served["a.example.gr"] = testLeaf(t, now.Add(time.Hour), "localhost")
	w.install(t)
	if f := runJ(now); f["severity"] != "warn" {
		t.Fatalf("index itself expired: %v", f)
	}
}

func TestServedCert_HandshakeFailures(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.failing = map[string]bool{"a.example.gr": true}
	w.install(t)
	if f := runJ(now); f["severity"] != "warn" {
		t.Fatalf("one failed handshake: %v", f)
	}
	// Every handshake failed after the connect: the edge is there and serves
	// nobody, a finding, not an unknown.
	w.failing = map[string]bool{"a.example.gr": true, "www.a.example.gr": true, "wild.gr": true, edgeHealthCertProbeLabel + ".wild.gr": true}
	if f := runJ(now); f["severity"] != "warn" {
		t.Fatalf("every handshake failed: %v", f)
	}
	// No TCP connection at all: unknown.
	w.failErr = &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	if f := runJ(now); f["severity"] != "unknown" {
		t.Fatalf("no connection: %v", f)
	}
	// The edge refuses the handshake with an alert for a name it holds a
	// valid certificate for: visitors cannot connect, critical.
	// (the shape Go's client really returns over TCP; see
	// TestProbeFailure_RealServerAlert).
	w.failErr = &net.OpError{Op: "remote error", Err: errors.New("tls: handshake failure")}
	w.failing = map[string]bool{"a.example.gr": true}
	if f := runJ(now); f["severity"] != "critical" || len(f["evidence"].(map[string]any)["handshake_refused"].([]map[string]any)) != 1 {
		t.Fatalf("refused handshake: %v", f)
	}
}

// The edge on another version: not compared while it may still be fetching,
// a warning once it has been behind for edgeHealthCertBehind.
func TestServedCert_EdgeOnAnotherVersion(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.edgeVer = "v0"
	w.view.Since = now.Add(-time.Minute)
	w.install(t)
	f := runJ(now)
	if f["severity"] != "ok" || f["evidence"].(map[string]any)["measured"] != false || len(w.probed) != 0 {
		t.Fatalf("edge still fetching: %v (probed %v)", f, w.probed)
	}
	w.view.Since = now.Add(-edgeHealthCertBehind - time.Minute)
	f = runJ(now)
	if f["severity"] != "warn" || len(w.probed) == 0 || f["evidence"].(map[string]any)["edge_behind"] != true {
		t.Fatalf("edge behind: %v (probed %v)", f, w.probed)
	}
	// Behind AND serving an expired copy: the probes name it, critical.
	w.served["a.example.gr"] = testLeaf(t, now.Add(-time.Hour), "a.example.gr")
	if f := runJ(now); f["severity"] != "critical" || !strings.Contains(f["summary"].(string), "a.example.gr") {
		t.Fatalf("edge behind, expired copy served: %v", f)
	}
}

// A served certificate not valid yet is as bad as an expired one.
func TestServedCert_NotYetValidServedIsCritical(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	c := testLeaf(t, now.Add(200*24*time.Hour), "a.example.gr") // NotBefore = NotAfter - 90 d: in the future
	w.served["a.example.gr"] = c
	w.install(t)
	if f := runJ(now); f["severity"] != "critical" {
		t.Fatalf("not yet valid served: %v", f)
	}
}

// A version younger than the settle time is not compared; an index that
// changes during the probe is not compared either.
func TestServedCert_SettleAndMovingIndex(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.view.Since = now.Add(-30 * time.Second)
	w.served["a.example.gr"] = testLeaf(t, now.Add(time.Hour), "localhost")
	w.install(t)
	if f := runJ(now); f["severity"] != "ok" || len(w.probed) != 0 {
		t.Fatalf("settling: %v", f)
	}
	w.view.Since = now.Add(-time.Hour)
	w.afterProbe = "v2"
	if f := runJ(now); f["severity"] != "ok" || f["evidence"].(map[string]any)["measured"] != false {
		t.Fatalf("index moved during the probe: %v", f)
	}
}

// The sample: recent changes first (newest first, capped), then the rest, then
// wildcard zones through the probe label; never a name with a '*'.
func TestServedCert_Sample(t *testing.T) {
	now := time.Now()
	c := testLeaf(t, now.Add(time.Hour*24*60), "x.gr")
	v := sslcollector.IndexView{Exact: map[string]sslcollector.IndexEntry{}, Wild: map[string]sslcollector.IndexEntry{}}
	for i := 0; i < 30; i++ {
		v.Exact["r"+itoa(100+i)+".gr"] = sslcollector.IndexEntry{Fingerprint: "f", NotAfter: c.NotAfter, CertMTime: now.Add(-time.Duration(i) * time.Hour)}
	}
	for i := 0; i < 50; i++ {
		v.Exact["o"+itoa(100+i)+".gr"] = sslcollector.IndexEntry{Fingerprint: "f", NotAfter: c.NotAfter, CertMTime: now.Add(-60 * 24 * time.Hour)}
	}
	v.Exact["*.bad.gr"] = sslcollector.IndexEntry{Fingerprint: "f"}
	for i := 0; i < 15; i++ {
		v.Wild["w"+itoa(100+i)+".gr"] = sslcollector.IndexEntry{Fingerprint: "w"}
	}
	o := edgeHealthCertShuffle
	edgeHealthCertShuffle = func([]string) {}
	defer func() { edgeHealthCertShuffle = o }()
	s := edgeCertSample(v, now)
	if len(s) != edgeHealthCertExact+edgeHealthCertWild {
		t.Fatalf("sample size %d", len(s))
	}
	for i := 0; i < edgeHealthCertMaxRecent; i++ {
		if want := "r" + itoa(100+i) + ".gr"; s[i].name != want || !s[i].recent {
			t.Fatalf("sample[%d] = %+v, want recent %s", i, s[i], want)
		}
	}
	for _, p := range s {
		if strings.Contains(p.name, "*") {
			t.Fatalf("a '*' name was probed: %s", p.name)
		}
	}
	last := s[len(s)-1]
	if !strings.HasPrefix(last.name, edgeHealthCertProbeLabel+".w") || last.expected.Fingerprint != "w" {
		t.Fatalf("wildcard probe = %+v", last)
	}
}

// probeServedCert against a real TLS listener: the leaf for the SNI asked.
func TestProbeServedCert_RealHandshake(t *testing.T) {
	now := time.Now()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "a.example.gr"},
		DNSNames: []string{"a.example.gr"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	var gotSNI string
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		gotSNI = h.ServerName
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	leaf, err := probeServedCert(context.Background(), ln.Addr().String(), "a.example.gr")
	if err != nil {
		t.Fatal(err)
	}
	if gotSNI != "a.example.gr" || leaf.SerialNumber.Int64() != 7 {
		t.Fatalf("sni %q serial %v", gotSNI, leaf.SerialNumber)
	}
}

// A probe the budget cut off is not a failed handshake: it is left out
// (not_probed), and the rest decide.
func TestServedCert_BudgetCutIsNotAFailure(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.slow = map[string]bool{"wild.gr": true}
	w.install(t)
	o := edgeHealthCertBudget
	edgeHealthCertBudget = 50 * time.Millisecond
	defer func() { edgeHealthCertBudget = o }()
	f := runJ(now)
	ev := f["evidence"].(map[string]any)
	if f["severity"] != "ok" || ev["not_probed"] != 1 || len(ev["handshake_failed"].([]map[string]any)) != 0 {
		t.Fatalf("budget cut: %v", f)
	}
	w.slow = map[string]bool{"a.example.gr": true, "www.a.example.gr": true, "wild.gr": true, edgeHealthCertProbeLabel + ".wild.gr": true}
	if f := runJ(now); f["severity"] != "unknown" {
		t.Fatalf("nothing finished: %v", f)
	}
}

// IP addresses (a certificate's CN) cannot be asked by SNI: never sampled.
func TestServedCert_IPNamesNotSampled(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	ip := testLeaf(t, now.Add(24*time.Hour), "192.0.2.7")
	w.view.Exact["192.0.2.7"] = entryOf(ip, now)
	w.view.Exact["2001:db8::7"] = entryOf(ip, now)
	w.view.Exact["ünï.gr"] = entryOf(ip, now)
	w.install(t)
	if f := runJ(now); f["severity"] != "ok" {
		t.Fatalf("IP / non-ASCII names: %v (probed %v)", f, w.probed)
	}
	for _, n := range w.probed {
		if n == "192.0.2.7" || n == "2001:db8::7" || n == "ünï.gr" {
			t.Fatalf("probed %q", n)
		}
	}
	// Only such names: nothing to compare, ok and not measured.
	w.view.Exact = map[string]sslcollector.IndexEntry{"192.0.2.7": entryOf(ip, now)}
	w.view.Wild = map[string]sslcollector.IndexEntry{}
	if f := runJ(now); f["severity"] != "ok" || f["evidence"].(map[string]any)["measured"] != false {
		t.Fatalf("no probeable name: %v", f)
	}
}

// An empty index is ok, not unknown (`cfm edge check` must be able to exit 0).
func TestServedCert_EmptyIndex(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.view.Exact, w.view.Wild = map[string]sslcollector.IndexEntry{}, map[string]sslcollector.IndexEntry{}
	w.install(t)
	if f := runJ(now); f["severity"] != "ok" || len(w.probed) != 0 {
		t.Fatalf("empty index: %v", f)
	}
}

// The index moves between its read and the edge's: the edge is ahead, not
// behind, so nothing is compared and nothing warns.
func TestServedCert_IndexMovesBeforeEdgeRead(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.view.Since = now.Add(-3 * time.Hour)
	moved := false
	w.edgeVerFn = func() string { moved = true; return "v2" }
	w.install(t)
	idx := edgeHealthCertIndex
	edgeHealthCertIndex = func() (sslcollector.IndexView, bool) {
		v, ok := idx()
		if moved {
			v.Version = "v2"
		}
		return v, ok
	}
	if f := runJ(now); f["severity"] != "ok" || f["evidence"].(map[string]any)["measured"] != false {
		t.Fatalf("index moved: %v", f)
	}
}

// A not-yet-valid index entry is not "a valid one the edge failed to serve".
func TestServedCert_NotYetValidIndexIsNotCritical(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	e := w.view.Exact["a.example.gr"]
	e.NotBefore = now.Add(time.Hour)
	w.view.Exact["a.example.gr"] = e
	w.served["a.example.gr"] = testLeaf(t, now.Add(time.Hour), "localhost")
	w.install(t)
	if f := runJ(now); f["severity"] != "warn" {
		t.Fatalf("not yet valid index entry: %v", f)
	}
}

func TestReadEdgeCertVersion(t *testing.T) {
	body, code := "ready=1\nversion=abc123\n", 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/__ssl_debug" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	port, _ := strconv.Atoi(srv.URL[strings.LastIndex(srv.URL, ":")+1:])
	ready, v, err := readEdgeCertVersion(context.Background(), port)
	if err != nil || !ready || v != "abc123" {
		t.Fatalf("ready %v version %q err %v", ready, v, err)
	}
	body = "ready=0\n"
	if ready, v, err := readEdgeCertVersion(context.Background(), port); err != nil || ready || v != "-" {
		t.Fatalf("no version: ready %v version %q err %v", ready, v, err)
	}
	code = 403
	if _, _, err := readEdgeCertVersion(context.Background(), port); err == nil {
		t.Fatal("a 403 must be an error")
	}
}

// A real server that refuses the handshake (no certificate for the SNI, as
// set_cert leaves it after clear_certs) is classified "refused": Go's client
// reports the alert as *net.OpError{Op: "remote error"}, not tls.AlertError.
func TestProbeFailure_RealServerAlert(t *testing.T) {
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return nil, errors.New("no certificate")
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	_, perr := probeServedCert(context.Background(), ln.Addr().String(), "a.example.gr")
	if perr == nil {
		t.Fatal("handshake without a certificate succeeded")
	}
	if k := probeFailure(perr); k != probeRefused {
		t.Fatalf("server alert %T %v classified %q, want %q", perr, perr, k, probeRefused)
	}
	// A refused TCP connect is a dial failure.
	addr := ln.Addr().String()
	ln.Close()
	if _, derr := probeServedCert(context.Background(), addr, "a.example.gr"); derr == nil || probeFailure(derr) != probeDialFailed {
		t.Fatalf("closed port: %v classified %q", derr, probeFailure(derr))
	}
}

// The edge just started (no version yet, not ready): not compared, and never
// "behind" with probes that meet nginx's fallback certificate.
func TestServedCert_EdgeNotReady(t *testing.T) {
	now := time.Now()
	w := healthyCertWorld(t, now)
	w.view.Since = now.Add(-72 * time.Hour)
	w.edgeVer = "-"
	w.install(t)
	if f := runJ(now); f["severity"] != "unknown" || len(w.probed) != 0 {
		t.Fatalf("edge not ready: %v (probed %v)", f, w.probed)
	}
}

// What answers on the edge's port is not trusted: no redirect is followed,
// and a version that is not a plain token reads "-".
func TestReadEdgeCertVersion_Untrusted(t *testing.T) {
	followed := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed = true
			_, _ = w.Write([]byte("ready=1\nversion=x\n"))
			return
		}
		_, _ = w.Write([]byte("ready=1\nversion=\x1b[31mevil\n"))
	}))
	defer srv.Close()
	port, _ := strconv.Atoi(srv.URL[strings.LastIndex(srv.URL, ":")+1:])
	if _, v, err := readEdgeCertVersion(context.Background(), port); err != nil || v != "-" {
		t.Fatalf("escape in version: %q %v", v, err)
	}
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+"/elsewhere", http.StatusFound)
	}))
	defer redir.Close()
	rport, _ := strconv.Atoi(redir.URL[strings.LastIndex(redir.URL, ":")+1:])
	if _, _, err := readEdgeCertVersion(context.Background(), rport); err == nil || followed {
		t.Fatalf("redirect followed=%v err=%v", followed, err)
	}
	if hostLike("a.example.gr") != "a.example.gr" || hostLike("x\x1b[0m") != "(other)" || hostLike("*.Wild.gr") != "*.Wild.gr" {
		t.Fatal("hostLike")
	}
}
