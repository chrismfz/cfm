package apiserver

// The served-certificate guard (own=on, phase 4c; docs/ssl-collector.md
// "Phase 4c"). /__ssl_debug says 503 when cfm-edge's certificate store knows
// that it cannot serve. A store that answers with another site's certificate
// thinks it is well: this asks from outside.
//
// Every minute it asks the edge for a few names of the daemon's index whose
// certificate is good, by SNI on loopback, as check J does
// (edge_health_certs.go), and compares:
//   - EVERY name asked is wrong (the served certificate does not cover it or
//     has expired, or the handshake was refused, while the index holds a
//     good one), they are of at least three certificates, and of more than
//     cfm-edge has set aside, three times running: dnat.SetServedCertsWrong, so the DNAT
//     failsafe hands the node to the origin, whose certificates are its own;
//     a CERTS/WRONG_ALL alert;
//   - some names wrong, or all of one or two certificates: a CERTS/WRONG
//     alert, never an action (one bad pair must not cost a small node its
//     WAF);
//   - one name right takes the first back, whatever version the edge holds.
//     A daemon restart keeps it (dnat.LoadServedCertsWrong).
//
// Only where own=on runs: elsewhere the Lua's store is behind the native
// one, as before. It compares nothing, and counts nothing, unless the edge
// holds the very version of the index and both have settled
// (edgeHealthCertSettle): a renewal on its way is no wrong certificate. A
// worker without a reader slot (native=busy) cannot say its version and is
// asked all the same: with none left in any worker nothing else would tell. What
// it cannot tell is unknown: it breaks the count, and leaves a verdict it
// has already given as it is.
//
// CFM_DNAT_FAILSAFE_CERTS=0 in the daemon's environment turns the action
// off (the alerts stay).

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"cfm/internal/dnat"
	"cfm/internal/edgecerts"
	"cfm/internal/logging"
	"cfm/internal/notify"
	"cfm/internal/sslcollector"
)

const (
	servedCertGuardEvery = time.Minute
	// servedCertGuardNames is how many names it asks for each time.
	servedCertGuardNames = 10
	// servedCertGuardPairs is how many certificates have to be wrong.
	servedCertGuardPairs = 3
	// servedCertGuardRuns: every name wrong this many times running acts.
	servedCertGuardRuns = 3
	// servedCertGuardRemind: the same alert again at most this often.
	servedCertGuardRemind = time.Hour
)

type servedCertGuard struct {
	index    func() (sslcollector.IndexView, bool)
	native   func(ctx context.Context, httpPort int) (edgeNativeCertState, error)
	replaced func() time.Time // when the daemon's snapshot got its version
	ports    func() (httpPort, httpsPort int)
	set      func(reason string)
	alert    func(ev notify.Event)
	act      bool

	run      int  // times running every name was wrong
	wrong    bool // set was called with a reason
	alerted  string
	alertedA time.Time
}

// StartServedCertGuard runs it until ctx ends.
func StartServedCertGuard(ctx context.Context, col *sslcollector.Collector) {
	if col == nil {
		return
	}
	g := &servedCertGuard{
		index:    col.IndexView,
		native:   readEdgeNativeCertState,
		replaced: sslcollector.SnapshotReplaced,
		ports:    edgeHealthCertPorts,
		set:      dnat.SetServedCertsWrong,
		alert:    func(ev notify.Event) { _ = notify.Emit(ev) },
		act:      strings.TrimSpace(os.Getenv("CFM_DNAT_FAILSAFE_CERTS")) != "0",
	}
	if g.act {
		if why := dnat.LoadServedCertsWrong(); why != "" {
			g.wrong = true
			logging.Logf("[edge:certs] before this start: %s; it stays until a name is right", why)
		}
	} else {
		dnat.SetServedCertsWrong("")
	}
	go func() {
		t := time.NewTicker(servedCertGuardEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				g.tick(ctx, time.Now())
			}
		}
	}()
}

type servedCertResult int

const (
	servedUnknown servedCertResult = iota
	servedNotOwn                   // own=on does not run here
	servedOK
	servedSomeWrong
	servedFewWrong // all, but of too few certificates to act on
	servedAllWrong
)

func (g *servedCertGuard) tick(ctx context.Context, now time.Time) {
	res, names, asked := g.look(ctx, now)
	if ctx.Err() != nil {
		return
	}
	switch res {
	case servedUnknown:
		g.run = 0
		return
	case servedFewWrong:
		g.run = 0
		g.tell(now, "CERTS/WRONG", "warning", "the edge serves a wrong certificate for some names",
			fmt.Sprintf("a wrong certificate for all %d names asked, of too few certificates to act on: %s (`cfm edge check`, served-cert)", asked, names))
		return
	case servedAllWrong:
		g.run++
		if g.run < servedCertGuardRuns {
			logging.Logf("[edge:certs] the edge served a wrong certificate for all %d names asked (%s), %d of %d", asked, names, g.run, servedCertGuardRuns)
			return
		}
		why := fmt.Sprintf("the edge serves a wrong certificate for every name asked (%d, %d times running): %s", asked, g.run, names)
		if g.act && !g.wrong {
			g.wrong = true
			logging.Logf("[edge:certs] %s: the DNAT failsafe hands the node to the origin", why)
			g.set("served certificates: " + why)
		}
		next := "the DNAT failsafe takes the edge out of the path until one is right"
		if !g.act {
			next = "nothing is done about it (CFM_DNAT_FAILSAFE_CERTS=0)"
		}
		g.tell(now, "CERTS/WRONG_ALL", "critical", "the edge serves a wrong certificate for every name asked", why+"; "+next)
		return
	}
	g.run = 0
	if g.wrong {
		g.wrong = false
		logging.Logf("[edge:certs] the edge serves right certificates again (or own=on is off): the failsafe may bring it back")
		g.set("")
	}
	if res == servedSomeWrong {
		g.tell(now, "CERTS/WRONG", "warning", "the edge serves a wrong certificate for some names",
			fmt.Sprintf("a wrong certificate for some of %d names asked: %s (`cfm edge check`, served-cert)", asked, names))
	} else {
		g.alerted = ""
	}
}

// tell alerts once per kind, and again every servedCertGuardRemind. The
// reason stays the same from one to the next (the notifier's dedupe reads
// it); the names go with it as a sample.
func (g *servedCertGuard) tell(now time.Time, kind, severity, reason, detail string) {
	if g.alerted == kind && now.Sub(g.alertedA) < servedCertGuardRemind {
		return
	}
	g.alerted, g.alertedA = kind, now
	logging.Logf("[edge:certs] %s", detail)
	g.alert(notify.Event{Kind: kind, Section: "certs", When: now, Reason: reason, Severity: severity, Samples: []string{detail}})
}

// look asks the edge once. names are the wrong ones (3 at most), asked how
// many answers were judged.
func (g *servedCertGuard) look(ctx context.Context, now time.Time) (res servedCertResult, names string, asked int) {
	httpPort, httpsPort := g.ports()
	st, err := g.native(ctx, httpPort)
	switch {
	case err != nil:
		return servedUnknown, "", 0
	case st.own == "":
		// CFM's own configuration always reports it: missing there means its
		// Lua reader did not load, never that own=on is off
		if shipped, serr := edgecerts.Shipped(); shipped || serr != nil {
			return servedUnknown, "", 0
		}
		return servedNotOwn, "", 0
	case st.own != "on":
		return servedUnknown, "", 0 // the endpoint says 503 for it
	}
	idx, ok := g.index()
	if !ok {
		return servedUnknown, "", 0
	}
	settled := (st.state == "busy" || st.state == "ok" && st.version == idx.Version) &&
		now.Sub(idx.Since) >= edgeHealthCertSettle && now.Sub(g.replaced()) >= edgeHealthCertSettle
	if !settled && !g.wrong {
		return servedUnknown, "", 0
	}
	probes := servedCertProbes(idx, now)
	if len(probes) == 0 {
		if !settled {
			return servedUnknown, "", 0 // a first scan that found nothing yet
		}
		return servedOK, "", 0 // no name of the node has a certificate to miss
	}
	runCertProbes(ctx, fmt.Sprintf("127.0.0.1:%d", httpsPort), probes)
	if after, ok := g.index(); !ok || after.Version != idx.Version {
		return servedUnknown, "", 0
	}
	var wrong []string
	pairs := map[string]bool{} // the certificates that are wrong
	right, unknown := 0, 0
	for _, p := range probes {
		switch p.verdict(now) {
		case certWrong, certRefused:
			wrong = append(wrong, p.name)
			pairs[p.expected.Fingerprint] = true
		case certMatch, certDiffer:
			right++
		default:
			unknown++
		}
	}
	asked = len(wrong) + right
	names = strings.Join(wrong[:min(3, len(wrong))], ", ")
	switch {
	case asked == 0, right == 0 && unknown > 0:
		return servedUnknown, names, asked
	case right == 0 && !settled:
		return servedUnknown, names, asked
	case right == 0 && (len(pairs) < servedCertGuardPairs || len(pairs) <= st.aside):
		return servedFewWrong, names, asked
	case right == 0:
		return servedAllWrong, names, asked
	case len(wrong) > 0:
		return servedSomeWrong, names, asked
	}
	return servedOK, "", asked
}

// servedCertProbes picks the names to ask for, out of every name of the index
// whose own certificate is good (the others say nothing: no draw over all of
// them, which on a node of mostly self-signed names holds no good one half the
// time). Each certificate once before a second name of one, in random order.
func servedCertProbes(idx sslcollector.IndexView, now time.Time) []certProbe {
	names := make([]string, 0, len(idx.Exact)+len(idx.Wild))
	for h := range idx.Exact {
		names = append(names, h)
	}
	for z := range idx.Wild {
		names = append(names, edgeHealthCertProbeLabel+"."+z)
	}
	sort.Strings(names)
	edgeHealthCertShuffle(names)
	seen := map[string]bool{}
	var first, more []certProbe
	for _, n := range names {
		if !sniProbeable(n) {
			continue
		}
		p := certProbe{name: n}
		var ok bool
		// what the edge's own lookup gives the name
		if p.expected, ok = idx.Lookup(n); !ok || !p.expectedGood(now) {
			continue
		}
		if fp := p.expected.Fingerprint; !seen[fp] {
			seen[fp] = true
			first = append(first, p)
		} else if len(more) < servedCertGuardNames {
			more = append(more, p)
		}
	}
	all := append(first, more...)
	return all[:min(len(all), servedCertGuardNames)]
}
