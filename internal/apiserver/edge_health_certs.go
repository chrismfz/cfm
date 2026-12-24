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
// Severity: a served certificate that does not cover the name, has expired
// or is not valid yet, or a handshake the edge refused with an alert, where
// the index holds a valid one, is `critical` (visitors get a certificate
// error or cannot connect); any other difference (a valid certificate for
// the name, just not the index's: an older copy the edge kept) is `warn`, as
// is a handshake that failed otherwise, and an edge whose /stats polling is
// behind (still probed: that is when it serves an expired copy). A probe
// that cannot be made (no TCP connection, out of time) is `unknown`, never
// `ok`.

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
// It is small because the whole edge_health report is one whats_wrong
// section with a 25 s budget, and checks A–I run before this one.
var edgeHealthCertBudget = 8 * time.Second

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
	// No keep-alive: one GET per check, nothing left open on the edge. No
	// redirect: whatever answers on the port (a local user's listener while
	// the edge is down) cannot send the root daemon elsewhere.
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if !sslDebugAnswered(resp.StatusCode, body) {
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
			version = safeToken(v, 128)
		}
	}
	return ready, version, nil
}

// sslDebugAnswered: the status is /__ssl_debug's own. It is 200, or, with
// own=on (phase 4c), 503 with the same body when the native store cannot
// serve the node.
func sslDebugAnswered(status int, body []byte) bool {
	return status == http.StatusOK ||
		status == http.StatusServiceUnavailable && strings.Contains(string(body), "\nnative_own=")
}

// safeToken keeps s only when it is a short plain token ([A-Za-z0-9._:-]),
// else "-": the value comes from whatever answers on a local port and ends up
// in summaries `cfm edge check` prints to a terminal.
func safeToken(s string, max int) string {
	if s == "" || len(s) > max {
		return "-"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == ':' || c == '-') {
			return "-"
		}
	}
	return s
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
			if p.err != nil && bctx.Err() != nil &&
				(errors.Is(p.err, context.DeadlineExceeded) || errors.Is(p.err, context.Canceled)) {
				p.skipped, p.err = true, nil
			}
		}(&probes[i])
	}
	wg.Wait()
}

// Kinds of a failed probe.
const (
	probeDialFailed = "dial"    // no TCP connection: the edge is not there to ask
	probeRefused    = "refused" // the edge answered the handshake with a TLS alert
	probeFailed     = "failed"  // anything else after the connect (a timeout, a chain Go cannot parse)
)

func probeFailure(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return probeDialFailed
	}
	// A TLS alert from the server: over TCP, Go's client returns it as a
	// *net.OpError with Op "remote error" around its unexported alert type
	// (crypto/tls conn.go); tls.AlertError is only the QUIC path's. Both are
	// matched. TestProbeFailure_RealServerAlert pins it against a real server.
	if errors.As(err, &op) && op.Op == "remote error" {
		return probeRefused
	}
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return probeRefused
	}
	return probeFailed
}

// hostLike keeps a certificate's CN (a tenant chooses it) only when it looks
// like a host name (as sniProbeable, plus '*' and upper case), else "(other)".
func hostLike(cn string) string {
	if len(cn) > 253 {
		return "(other)"
	}
	for i := 0; i < len(cn); i++ {
		c := cn[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '*') {
			return "(other)"
		}
	}
	return cn
}

// certVerdict is what one probe says of the served certificate.
type certVerdict int

const (
	certUnasked certVerdict = iota // skipped: nothing is known
	certMatch                      // the index's certificate
	certDiffer                     // another one, valid for the name (or the index's own is not good)
	certWrong                      // does not cover the name or has expired, and the index holds a good one
	certRefused                    // the edge refused the handshake, and the index holds a good one
	certNoDial                     // no TCP connection
	certFailed                     // the handshake failed otherwise
)

// expectedGood: the index's certificate for the name is one a visitor accepts
// as far as its own fields say.
func (p certProbe) expectedGood(now time.Time) bool {
	return !p.expected.SelfSigned && now.Before(p.expected.NotAfter) && !now.Before(p.expected.NotBefore)
}

func (p certProbe) verdict(now time.Time) certVerdict {
	switch {
	case p.skipped:
		return certUnasked
	case p.err != nil:
		switch kind := probeFailure(p.err); {
		case kind == probeDialFailed:
			return certNoDial
		case kind == probeRefused && p.expectedGood(now):
			return certRefused
		}
		return certFailed
	case certFP(p.served) == p.expected.Fingerprint:
		return certMatch
	}
	covers := p.served.VerifyHostname(p.name) == nil
	expired := now.After(p.served.NotAfter) || now.Before(p.served.NotBefore)
	if (!covers || expired) && p.expectedGood(now) {
		return certWrong
	}
	return certDiffer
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
		return sev.add(check, "unknown", "the daemon's certificate index is not built yet or kept changing while it was read",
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
	// No version or not ready: the edge has just (re)started and its workers
	// have not seeded yet (they serve nginx's fallback until they do), or it
	// never ingested. Not a comparison either way, and never "behind".
	if !ready || edgeVer == "-" {
		return sev.add(check, "unknown", "the edge's certificate store reports no version yet (ready="+fmt.Sprint(ready)+"): it has just started, or its workers never took the daemon's certificates in",
			ev, "run it again in a minute; if it stays so, edge_error_tail with `sslcollector` shows why the workers do not ingest")
	}
	age := now.Sub(idx.Since)
	// behind: the edge has not seen the index's version for
	// edgeHealthCertBehind. It is still probed: that is when it serves an old,
	// maybe expired, certificate, and the probes name the hosts.
	behind := ""
	// With the Lua's store asleep (phase 4b) the version is the native
	// store's, which holds the daemon's snapshot: during the shrink guard's
	// hold that has a version of its own, and every name of the index.
	held := false
	if sslcollector.IsHeldVersion(edgeVer) {
		snapVer, _, snapOK := edgeHealthSnapshotVersion()
		held = snapOK && snapVer == edgeVer
		ev["edge_version_held"] = held
		// The hold has just ended (or changed): from the file's change on.
		if r := edgeHealthSnapshotReplaced(); !held && r.After(idx.Since) {
			age = now.Sub(r)
		}
	}
	if edgeVer != idx.Version && !held {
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
		behind = "the edge reports certificate version " + edgeVer + " while the daemon's index has been " + idx.Version + " for " + age.Truncate(time.Minute).String() + ": no edge worker has seen the new version on the daemon's /stats, so its polling is failing and renewals and new sites since then are likely not served (where the Lua's store sleeps, alone=on: the native store has not taken the daemon's file, see certs-native-fresh)"
		ev["edge_behind"] = true
	} else if age < edgeHealthCertSettle {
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

	matched, recentN, skipped, dialFailed := 0, 0, 0, 0
	var wrong, differ, failed, refused []map[string]any
	for _, p := range probes {
		v := p.verdict(now)
		if v == certUnasked {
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
			item["failure"] = probeFailure(p.err)
			switch v {
			case certNoDial:
				dialFailed++
				failed = append(failed, item)
			case certRefused:
				// The edge refused the handshake for a name it holds a valid
				// certificate for: a visitor cannot connect at all.
				refused = append(refused, item)
			default:
				failed = append(failed, item)
			}
			continue
		}
		if v == certMatch {
			matched++
			continue
		}
		item["served_fp"], item["served_not_after"] = shortFP(certFP(p.served)), ts(p.served.NotAfter)
		item["served_subject"], item["served_covers_name"] = hostLike(p.served.Subject.CommonName), p.served.VerifyHostname(p.name) == nil
		if v == certWrong {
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
	ev["wrong"], ev["different"], ev["handshake_failed"], ev["handshake_refused"] = clip(wrong), clip(differ), clip(failed), clip(refused)
	if probed == 0 {
		ev["measured"] = false
		switch {
		case skipped > 0 && ctx.Err() != nil:
			return sev.add(check, "unknown", "not compared: the caller cancelled the check before a handshake finished", ev, "")
		case skipped > 0:
			return sev.add(check, "unknown", "no handshake with the edge finished within "+edgeHealthCertBudget.String(), ev, "run it again; a slow edge answers handshakes late")
		}
		return sev.add(check, "ok", "not compared: no name in the index can be asked by SNI (IP addresses, wildcards only)", ev, "")
	}
	// No TCP connection at all: the edge is not there to ask (the DNAT
	// failsafe covers a down edge). A refused handshake is not this case.
	if dialFailed == probed {
		return sev.add(check, "unknown", "no TCP connection to the edge on 127.0.0.1:"+itoa(httpsPort)+" ("+itoa(dialFailed)+" names)",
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
	if behind != "" {
		parts = append(parts, behind)
	}
	if len(refused) > 0 {
		parts = append(parts, itoa(len(refused))+" name(s) had their TLS handshake refused by the edge ("+names(refused)+"): visitors cannot connect at all")
	}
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
	case len(wrong) > 0 || len(refused) > 0:
		return sev.add(check, "critical", strings.Join(parts, "; "), ev, next)
	case len(parts) > 0:
		return sev.add(check, "warn", strings.Join(parts, "; "), ev, next)
	}
	return sev.add(check, "ok", "the edge served the daemon's certificate for all "+itoa(probed)+" sampled names ("+itoa(recentN)+" renewed in the last "+itoa(int(edgeHealthCertRecent/(24*time.Hour)))+" days), on version "+idx.Version, ev, "")
}
