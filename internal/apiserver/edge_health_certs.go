package apiserver

// Check J: does the edge serve the certificate the daemon's index names
// (`served-cert`)?
//
// The edge chooses a certificate per SNI from its own copy of the daemon's
// index (sslcollector.lua today; cfm-edge's native store later, cfm-edge
// ROADMAP.md §4). Nothing checked that copy against the daemon: a store left
// on an old version, a pair it kept (`keep_old`, `merge_shrink`), a worker
// that never took a new version, or no certificate at all (nginx's default)
// went unseen until a visitor hit it. This check asks the edge itself: a TLS
// handshake on the edge's HTTPS listener (127.0.0.1, the DNAT target) per
// sampled name, the leaf's sha256 compared with the index's fingerprint.
// Only the handshake: no request is sent, so nothing is logged or counted as
// a visit.
//
// The sample: the names whose certificate changed in the last
// edgeHealthCertRecent (renewals, where a stale copy shows first), then
// random exact names, then random wildcard zones through a made-up label.
// The comparison waits until the index's version has been stable for
// edgeHealthCertSettle and the edge reports that version (/__ssl_debug), so
// a renewal the workers are still fetching is not a finding. The edge's
// version is one shared key that the FIRST worker to poll /stats sets, before
// any worker has taken the new dump in: a match says the edge's polling sees
// the version, not that every worker holds it (the sampled handshakes say
// that). A mismatch past edgeHealthCertBehind therefore means the edge's
// /stats polling is failing (socket, token, backoff).
//
// Severity: a served certificate that does not cover the name or has
// expired, where the index holds a valid one, is `critical` (visitors get a
// certificate error); any other difference (a valid certificate for the name,
// just not the index's: an older copy the edge kept) is `warn`, as is a
// failed handshake. A probe that cannot be made is `unknown`, never `ok`.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"cfm/internal/dnat"
	"cfm/internal/sslcollector"
)

const (
	// edgeHealthCertSettle: how long a new index version is left to the
	// edge's workers (they poll every 10 s and fetch the dump) before served
	// certificates are compared with it.
	edgeHealthCertSettle = 2 * time.Minute
	// edgeHealthCertBehind: an edge that still reports another version this
	// long after the index changed is a finding.
	edgeHealthCertBehind = 10 * time.Minute
	// The sample: recent changes first, then random exact names, then
	// random wildcard zones.
	edgeHealthCertRecent     = 7 * 24 * time.Hour
	edgeHealthCertMaxRecent  = 20
	edgeHealthCertExact      = 40 // recent included
	edgeHealthCertWild       = 10
	edgeHealthCertProbeLabel = "cfm-edge-health-probe"
	// Probing: a few at once, each bounded, the whole bounded.
	edgeHealthCertParallel = 4
	edgeHealthCertTimeout  = 3 * time.Second
	// edgeHealthCertListMax bounds each list in the evidence.
	edgeHealthCertListMax = 20
)

// edgeHealthCertBudget bounds all the handshakes of one check (a var: tests).
var edgeHealthCertBudget = 15 * time.Second

var (
	// edgeHealthCertIndex reads the daemon's certificate index and
	// edgeHealthCertIndexVersion only its version (no copy); nil when this
	// process has none (Start sets both from the collector it is given).
	edgeHealthCertIndex        func() (sslcollector.IndexView, bool)
	edgeHealthCertIndexVersion func() string
	// edgeHealthCertProbe makes one handshake and returns the served leaf.
	edgeHealthCertProbe = probeServedCert
	// edgeHealthEdgeCertVersion reads the version the edge's store reports.
	edgeHealthEdgeCertVersion = readEdgeCertVersion
	// edgeHealthCertShuffle orders the random part of the sample (tests pin it).
	edgeHealthCertShuffle = func(s []string) {
		rand.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
	}
	edgeHealthCertPorts = func() (httpPort, httpsPort int) {
		for _, p := range dnat.WebEdgePorts() {
			if p.TLS {
				httpsPort = p.Port
			} else {
				httpPort = p.Port
			}
		}
		return httpPort, httpsPort
	}
)

// probeServedCert completes a TLS handshake with sni on addr and returns the
// leaf the edge served. Verification is off on purpose: the point is to see
// what is served, valid or not; the check judges it.
func probeServedCert(ctx context.Context, addr, sni string) (*x509.Certificate, error) {
	cctx, cancel := context.WithTimeout(ctx, edgeHealthCertTimeout)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: sni, InsecureSkipVerify: true}} //nolint:gosec // inspects what is served, judged below
	c, err := d.DialContext(cctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("no certificate served")
	}
	return certs[0], nil
}

// readEdgeCertVersion asks the edge's /__ssl_debug (loopback only, the DNAT
// health probe's URL) for its store's version: "ready=1\nversion=<v>".
func readEdgeCertVersion(ctx context.Context, httpPort int) (ready bool, version string, err error) {
	cctx, cancel := context.WithTimeout(ctx, edgeHealthCertTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/__ssl_debug", httpPort), nil)
	if err != nil {
		return false, "", err
	}
	// No keep-alive: one GET per check, nothing left open on the edge.
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}).Do(req)
	if err != nil {
		return false, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return false, "", fmt.Errorf("/__ssl_debug answered %s", resp.Status)
	}
	version = "-"
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ready":
			ready = v == "1"
		case "version":
			version = v
		}
	}
	return ready, version, nil
}

// certProbe is one sampled name and what the edge served for it.
type certProbe struct {
	name     string
	recent   bool
	expected sslcollector.IndexEntry
	served   *x509.Certificate
	err      error
	// skipped: never started, or cut off by the budget or the caller (not a
	// failed handshake: nothing is known about it).
	skipped bool
}

// sniProbeable says whether the edge can be asked about name by SNI: a TLS
// client sends no SNI for an IP address (the edge then serves its fallback
// certificate), and only a plain ASCII host name goes out as it is. Such
// names are in the index (a certificate's CN) but no visitor reaches them by
// SNI either.
func sniProbeable(name string) bool {
	if name == "" || strings.Contains(name, "*") || net.ParseIP(name) != nil {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}

// edgeCertSample picks the names to probe from the index.
func edgeCertSample(v sslcollector.IndexView, now time.Time) []certProbe {
	var recent, rest []string
	for h, e := range v.Exact {
		if !sniProbeable(h) {
			continue
		}
		changed := e.CertMTime
		if e.NotBefore.After(changed) {
			changed = e.NotBefore
		}
		if now.Sub(changed) < edgeHealthCertRecent {
			recent = append(recent, h)
		} else {
			rest = append(rest, h)
		}
	}
	// The newest changes first (name order breaks ties: deterministic).
	changedAt := func(h string) time.Time {
		e := v.Exact[h]
		if e.NotBefore.After(e.CertMTime) {
			return e.NotBefore
		}
		return e.CertMTime
	}
	sort.Slice(recent, func(i, j int) bool {
		a, b := changedAt(recent[i]), changedAt(recent[j])
		if !a.Equal(b) {
			return a.After(b)
		}
		return recent[i] < recent[j]
	})
	if len(recent) > edgeHealthCertMaxRecent {
		rest = append(rest, recent[edgeHealthCertMaxRecent:]...)
		recent = recent[:edgeHealthCertMaxRecent]
	}
	sort.Strings(rest)
	edgeHealthCertShuffle(rest)
	out := make([]certProbe, 0, edgeHealthCertExact+edgeHealthCertWild)
	for _, h := range recent {
		out = append(out, certProbe{name: h, recent: true})
	}
	for _, h := range rest {
		if len(out) >= edgeHealthCertExact {
			break
		}
		out = append(out, certProbe{name: h})
	}
	zones := make([]string, 0, len(v.Wild))
	for s := range v.Wild {
		zones = append(zones, s)
	}
	sort.Strings(zones)
	edgeHealthCertShuffle(zones)
	for _, s := range zones {
		if len(out) >= edgeHealthCertExact+edgeHealthCertWild {
			break
		}
		if name := edgeHealthCertProbeLabel + "." + s; sniProbeable(name) {
			out = append(out, certProbe{name: name})
		}
	}
	// Each probe's expected entry is what the edge's lookup gives the name.
	kept := out[:0]
	for _, p := range out {
		if e, ok := v.Lookup(p.name); ok {
			p.expected = e
			kept = append(kept, p)
		}
	}
	return kept
}

// runCertProbes probes every name, a few at once, within the budget.
func runCertProbes(ctx context.Context, addr string, probes []certProbe) {
	bctx, cancel := context.WithTimeout(ctx, edgeHealthCertBudget)
	defer cancel()
	sem := make(chan struct{}, edgeHealthCertParallel)
	var wg sync.WaitGroup
	for i := range probes {
		select {
		case sem <- struct{}{}:
		case <-bctx.Done():
		}
		if bctx.Err() != nil {
			for j := i; j < len(probes); j++ {
				probes[j].skipped = true
			}
			break
		}
		wg.Add(1)
		go func(p *certProbe) {
			defer wg.Done()
			defer func() { <-sem }()
			p.served, p.err = edgeHealthCertProbe(bctx, addr, p.name)
			// Cut off by the budget or the caller: not a failed handshake.
			if p.err != nil && bctx.Err() != nil {
				p.skipped, p.err = true, nil
			}
		}(&probes[i])
	}
	wg.Wait()
}

func certFP(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

func shortFP(fp string) string {
	if len(fp) > 16 {
		return fp[:16]
	}
	return fp
}

// servedCertFinding runs Check J.
func servedCertFinding(ctx context.Context, engine string, now time.Time, sev *severityTracker) map[string]any {
	const check = "served-cert"
	if engine == "" {
		return sev.add(check, "ok", "no edge engine is active here, so none serves a certificate",
			map[string]any{"measured": false}, "")
	}
	if edgeHealthCertIndex == nil {
		return sev.add(check, "unknown", "this process holds no certificate index to compare with (the sslcollector is not running in it)",
			map[string]any{}, "")
	}
	idx, ok := edgeHealthCertIndex()
	if !ok {
		return sev.add(check, "unknown", "the daemon's certificate index kept changing while it was read",
			map[string]any{}, "run it again in a minute")
	}
	if len(idx.Exact) == 0 && len(idx.Wild) == 0 {
		return sev.add(check, "ok", "the daemon's index holds no certificate, so there is none the edge should serve",
			map[string]any{"measured": false}, "")
	}
	// The index's version now, without a copy (the re-reads below).
	indexVersion := func() string {
		if edgeHealthCertIndexVersion != nil {
			return edgeHealthCertIndexVersion()
		}
		v, _ := edgeHealthCertIndex()
		return v.Version
	}
	httpPort, httpsPort := edgeHealthCertPorts()
	ts := func(t time.Time) string { return t.UTC().Format(time.RFC3339) }
	ev := map[string]any{
		"index_version": idx.Version, "index_version_since": ts(idx.Since),
		"index_exact": len(idx.Exact), "index_wildcards": len(idx.Wild),
		"https_port": httpsPort, "settle_sec": int(edgeHealthCertSettle / time.Second),
	}
	ready, edgeVer, err := edgeHealthEdgeCertVersion(ctx, httpPort)
	if err != nil {
		ev["error"] = err.Error()
		return sev.add(check, "unknown", "cannot read the edge's certificate store version from /__ssl_debug",
			ev, "check that the edge answers on 127.0.0.1:"+itoa(httpPort)+" (the DNAT health probe uses the same URL)")
	}
	ev["edge_ready"], ev["edge_version"] = ready, edgeVer
	age := now.Sub(idx.Since)
	if edgeVer != idx.Version {
		// The index may have moved between the two reads (the edge ahead of
		// the copy, not behind it).
		if v := indexVersion(); v != idx.Version {
			ev["measured"] = false
			return sev.add(check, "ok", "not compared: the daemon's index changed while it was being read", ev, "run it again in a few minutes")
		}
		if age < edgeHealthCertBehind {
			ev["measured"] = false
			return sev.add(check, "ok", "not compared: the daemon's index changed "+age.Truncate(time.Second).String()+" ago and the edge still reports another version (its workers poll /stats every 10 s; a finding after "+edgeHealthCertBehind.String()+")", ev, "")
		}
		return sev.add(check, "warn", "the edge reports certificate version "+edgeVer+" while the daemon's index has been "+idx.Version+" for "+age.Truncate(time.Minute).String()+": no edge worker has seen the new version on the daemon's /stats, so its polling is failing and renewals and new sites since then are likely not served",
			ev, "edge_error_tail with `sslcollector` shows why the workers' /stats poll fails (the socket, its token, a backoff); a reload of the edge makes every worker seed from the snapshot again")
	}
	if age < edgeHealthCertSettle {
		ev["measured"] = false
		return sev.add(check, "ok", "not compared yet: the index changed "+age.Truncate(time.Second).String()+" ago; each edge worker takes it on its own poll", ev, "")
	}

	probes := edgeCertSample(idx, now)
	runCertProbes(ctx, fmt.Sprintf("127.0.0.1:%d", httpsPort), probes)

	// An index that changed during the probe cannot be compared with it.
	if indexVersion() != idx.Version {
		ev["measured"] = false
		return sev.add(check, "ok", "not compared: the daemon's index changed while the edge was probed", ev, "run it again in a few minutes")
	}

	matched, recentN, skipped := 0, 0, 0
	var wrong, differ, failed []map[string]any
	for _, p := range probes {
		if p.skipped {
			skipped++
			continue
		}
		if p.recent {
			recentN++
		}
		item := map[string]any{"name": p.name, "expected_fp": shortFP(p.expected.Fingerprint),
			"expected_not_after": ts(p.expected.NotAfter)}
		if p.err != nil {
			item["error"] = p.err.Error()
			failed = append(failed, item)
			continue
		}
		fp := certFP(p.served)
		if fp == p.expected.Fingerprint {
			matched++
			continue
		}
		covers := p.served.VerifyHostname(p.name) == nil
		expired := now.After(p.served.NotAfter)
		item["served_fp"], item["served_not_after"] = shortFP(fp), ts(p.served.NotAfter)
		item["served_subject"], item["served_covers_name"] = p.served.Subject.CommonName, covers
		expectedGood := !p.expected.SelfSigned && now.Before(p.expected.NotAfter) && !now.Before(p.expected.NotBefore)
		if (!covers || expired) && expectedGood {
			wrong = append(wrong, item)
		} else {
			differ = append(differ, item)
		}
	}
	clip := func(l []map[string]any) []map[string]any {
		if len(l) > edgeHealthCertListMax {
			return l[:edgeHealthCertListMax]
		}
		return l
	}
	probed := len(probes) - skipped
	ev["probed"], ev["recent_changes_probed"], ev["matched"], ev["not_probed"] = probed, recentN, matched, skipped
	ev["wrong"], ev["different"], ev["handshake_failed"] = clip(wrong), clip(differ), clip(failed)
	if probed == 0 {
		ev["measured"] = false
		if skipped > 0 {
			return sev.add(check, "unknown", "no handshake with the edge finished within "+edgeHealthCertBudget.String(), ev, "run it again; a slow edge answers handshakes late")
		}
		return sev.add(check, "ok", "not compared: no name in the index can be asked by SNI (IP addresses, wildcards only)", ev, "")
	}
	if len(failed) == probed {
		return sev.add(check, "unknown", "every TLS handshake with the edge on 127.0.0.1:"+itoa(httpsPort)+" failed ("+itoa(len(failed))+" names)",
			ev, "check that the edge listens on that port (`cfm dnat status`)")
	}
	names := func(l []map[string]any) string {
		var n []string
		for i, it := range l {
			if i == 3 {
				n = append(n, "+"+itoa(len(l)-3)+" more")
				break
			}
			n = append(n, it["name"].(string))
		}
		return strings.Join(n, ", ")
	}
	var parts []string
	if len(wrong) > 0 {
		parts = append(parts, itoa(len(wrong))+" name(s) served a certificate that does not cover them or has expired while the daemon holds a valid one ("+names(wrong)+"): visitors get a certificate error")
	}
	if len(differ) > 0 {
		parts = append(parts, itoa(len(differ))+" name(s) served another certificate than the daemon's index names ("+names(differ)+"): an older copy the edge kept, or a worker on an old version")
	}
	if len(failed) > 0 {
		parts = append(parts, itoa(len(failed))+" TLS handshake(s) with the edge failed ("+names(failed)+")")
	}
	next := "compare with `cfm ssl dump <name>` (the daemon's pair) and edge_error_tail `sslcollector` (the edge's ingest lines); a reload of the edge makes every worker seed its store from the daemon again"
	switch {
	case len(wrong) > 0:
		return sev.add(check, "critical", strings.Join(parts, "; "), ev, next)
	case len(parts) > 0:
		return sev.add(check, "warn", strings.Join(parts, "; "), ev, next)
	}
	return sev.add(check, "ok", "the edge served the daemon's certificate for all "+itoa(probed)+" sampled names ("+itoa(recentN)+" renewed in the last "+itoa(int(edgeHealthCertRecent/(24*time.Hour)))+" days), on version "+idx.Version, ev, "")
}
