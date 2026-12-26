package solverfarm

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	enrich "cfm/internal/enrich"
	"cfm/internal/logging"
)

// The JA4N shadow (docs/challenge.md §11, "The JA4N shadow"; step 3 of the
// JA4N plan in §14).
//
// The detector groups by the coarse TLS id (tls_fp, cfm_tlsfp.lua), and that
// id is a population: on titan on 2026-12-12 c28caa00 held 5 JA4s, and its
// 228 solves came mostly from Greek home lines; read as "the farm", it
// inflated the week's farm passes about 7×. JA4N (cfm_ja4.lua, the JA4 without
// the session-resumption extensions) splits a browser family into its builds.
//
// The shadow is a twin Detector: the same tracks and thresholds, fed the same
// solves with Fingerprint = JA4N, and run at the end of the primary's pass. It
// is SHADOW ONLY:
//   - no alert, no mark (onFarm / onFarmFP are never set on it), no finding to
//     the fleet store (publishFinding is not called), no notification;
//   - only the fingerprint tracks report (a subnet-spread verdict needs no
//     fingerprint, so it would repeat the primary's);
//   - one [abuse-shadow] signal=farm_ja4n line per finding, with the cooldown
//     the primary has, carrying the evidence to compare the two keys: the
//     cluster's humanity split, the solves that had input (in GR/CY apart)
//     and those that reported none, the top ASNs of its address sample, and
//     whether the primary flagged the same vhost this pass (tlsfp_flag, any
//     track, subnet spread included).
//
// The other side of the comparison: while a twin is attached, every finding
// the primary hands off also writes the same line as signal=farm_tlsfp (key
// tls_fp=, no flag), so a read sets the two keys' clusters side by side.
//
// The twin reads the solves the primary would count: the primary's ALLOW_*
// filters, and no solve whose tls_fp the operator exempted (ALLOW_FPS).
//
// A JA4N is a population too (every client of one browser build): the
// shadow measures whether it separates better, nothing more. Solves with no
// JA4 (plain HTTP, a hello the edge does not read, a panel port on a cfm-edge
// without its own fingerprints) never reach the twin; signal=farm_ja4n_cov counts them hourly, and no_tlsfp= the part of
// them that had no tls_fp either (mostly a trusted proxy such as Cloudflare
// terminated the TLS, or plain HTTP; also an edge that stamped no valid
// X-CFM-TLS header; this count does not tell which), which neither key can
// see. missing - no_tlsfp is the JA4N's own gap.

// ShadowFinding is what the twin reports for one finding.
type ShadowFinding struct {
	Finding
	// PrimaryFlagged: the tls_fp detector flagged the same vhost this pass
	// (any track, before its cooldown).
	PrimaryFlagged bool
}

// shadowCovEvery is how often the twin writes its coverage line.
const shadowCovEvery = time.Hour

// shadowLogf writes the shadow's own lines (the primary's farm_tlsfp line
// and the twin's coverage line); a var so tests can read them.
var shadowLogf = logging.LogfABUSESHADOW

// SetShadow makes d a twin: emit reports through fn instead of sending an
// alert, and the subnet-spread verdict is never reported. Call before use.
func (d *Detector) SetShadow(fn func(ShadowFinding)) { d.shadowFn = fn }

// SetTwin attaches a shadow twin to the primary d: the primary runs it at the
// end of every pass and forwards its enricher to it.
func (d *Detector) SetTwin(t *Detector) {
	d.twin = t
	if t != nil && t.countryFn == nil {
		t.countryFn = d.countryFn
	}
}

// Coverage is the twin's coverage counts since its last line (tests).
func (d *Detector) Coverage() (total, withJA4N, noTLSFP int) {
	d.covMu.Lock()
	defer d.covMu.Unlock()
	return d.covTotal, d.covWith, d.covNoTLS
}

// CountCoverage records, on the twin, whether one solve carried a JA4N (the
// twin's input) and, when it did not, whether it carried no tls_fp either.
// Called by the register for every solve it publishes.
func (d *Detector) CountCoverage(hasJA4N, hasTLSFP bool) {
	d.covMu.Lock()
	d.covTotal++
	if hasJA4N {
		d.covWith++
	} else if !hasTLSFP {
		d.covNoTLS++
	}
	d.covMu.Unlock()
}

// runTwin runs the twin's pass, after the primary's, with the primary's
// flagged vhosts. A twin's emit never fails, so its RunOnce returns only a
// cancellation, which is returned (the primary has emitted by then).
func (d *Detector) runTwin(ctx context.Context, flagged map[string]bool) error {
	t := d.twin
	if t == nil {
		return nil
	}
	t.primaryFlagged = flagged
	if err := t.RunOnce(ctx, nil); err != nil {
		return err
	}
	t.writeCoverage()
	return nil
}

// writeCoverage writes signal=farm_ja4n_cov once per shadowCovEvery: the
// solves seen, how many carried a JA4N, and how many of the rest carried no
// tls_fp either (no_tlsfp=), since the last line.
func (d *Detector) writeCoverage() {
	now := d.nowFn()
	if d.covAt.IsZero() {
		// The first pass starts the clock; what came before it is dropped so
		// a line never counts solves older than its since=.
		d.covMu.Lock()
		d.covTotal, d.covWith, d.covNoTLS = 0, 0, 0
		d.covMu.Unlock()
		d.covAt = now
		return
	}
	if now.Sub(d.covAt) < shadowCovEvery {
		return
	}
	d.covMu.Lock()
	total, with, noTLS := d.covTotal, d.covWith, d.covNoTLS
	d.covTotal, d.covWith, d.covNoTLS = 0, 0, 0
	d.covMu.Unlock()
	// geo=0: no GeoIP, so neither detector's fingerprint tracks can run and
	// no farm_ja4n line can come, whatever the coverage.
	shadowLogf("[abuse-shadow] signal=farm_ja4n_cov since=%s solves=%d ja4n=%d missing=%d no_tlsfp=%d geo=%d",
		d.covAt.Format(time.RFC3339), total, with, total-with, noTLS, b2i(d.countryFn != nil))
	d.covAt = now
}

// asnLabel names one address's AS ("AS?" when the database has none).
func (d *Detector) asnLabel(ip string) string {
	if d.asnFn == nil {
		return ""
	}
	if n := d.asnFn(ip); n != 0 {
		return fmt.Sprintf("AS%d", n)
	}
	return "AS?"
}

// setEnricherShadow wires the AS lookup the shadow line reports.
func (d *Detector) setEnricherShadow(e *enrich.Enricher) {
	d.asnFn = func(ip string) uint { return e.LookupGeoFast(ip).ASN }
}

// ShadowLine renders a twin's finding as its signal=farm_ja4n line.
func (d *Detector) ShadowLine(sf ShadowFinding) string {
	return d.shadowLine("farm_ja4n", "ja4n", true, sf)
}

// primaryLine renders a primary finding as its signal=farm_tlsfp line.
func (d *Detector) primaryLine(f Finding) string {
	return d.shadowLine("farm_tlsfp", "tls_fp", false, ShadowFinding{Finding: f})
}

// shadowLine renders one finding. Values are made space- and '='-free
// (token); lists are comma-joined key:count pairs. A reading that was not
// measured is "-": share= outside the cross-host track, asn_top= without
// GeoIP.
func (d *Detector) shadowLine(signal, key string, withFlag bool, sf ShadowFinding) string {
	f := sf.Finding
	var b strings.Builder
	share := "-"
	if strings.Contains(f.Tracks, "cross_host") {
		share = fmt.Sprintf("%.0f", f.HostShare*100)
	}
	fmt.Fprintf(&b, "[abuse-shadow] signal=%s host=%s %s=%s tracks=%s solves=%d ips=%d subnets=%d countries=%d hosts=%d share=%s spi=%.2f",
		signal, token(f.Host), key, token(f.Fingerprint), token(f.Tracks), f.Solves, f.DistinctIPs, f.Subnets, f.Countries, f.Hosts,
		share, f.SolvesPerIP)
	if withFlag {
		fmt.Fprintf(&b, " tlsfp_flag=%d", b2i(sf.PrimaryFlagged))
	}
	// The top ASNs of the finding's address sample (at most maxFindingIPs
	// addresses, counted once each).
	if d.asnFn != nil && len(f.IPs) > 0 {
		asns := map[string]int{}
		for _, ip := range f.IPs {
			asns[d.asnLabel(ip)]++
		}
		fmt.Fprintf(&b, " asn_top=%s asn_n=%d", joinKC(topKeys(asns, humanityTopN)), len(f.IPs))
	} else {
		b.WriteString(" asn_top=-")
	}
	h := f.Humanity
	if h == nil {
		b.WriteString(" n=0")
		return b.String()
	}
	hs := make([]KeyCount, 0, hsBucketCount)
	for _, k := range hsBucketOrder {
		if c := h.Buckets[hsBucketNames[k]]; c > 0 {
			hs = append(hs, KeyCount{Key: hsBucketNames[k], N: c})
		}
	}
	inGRCY := h.InputByCountry["GR"] + h.InputByCountry["CY"]
	fmt.Fprintf(&b, " cluster=%s n=%d hs=%s input=%d input_grcy=%d input_none=%d cc_top=%s truncated=%d",
		token(h.Cluster), h.N, joinKC(hs), h.Input, inGRCY, h.InputNone, joinKC(h.Countries), b2i(h.Truncated))
	return b.String()
}

// token makes a value safe for a space-separated key=value line.
func token(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	return strings.Map(func(r rune) rune {
		if r <= ' ' || r == 0x7f || r == '=' {
			return '_'
		}
		return r
	}, s)
}

func joinKC(kc []KeyCount) string {
	if len(kc) == 0 {
		return "-"
	}
	parts := make([]string, len(kc))
	for i, k := range kc {
		parts[i] = token(k.Key) + ":" + fmt.Sprint(k.N)
	}
	return strings.Join(parts, ",")
}

func b2i(v bool) int {
	if v {
		return 1
	}
	return 0
}

// shadowFields is the twin's state, embedded in Detector.
type shadowFields struct {
	// shadowFn is set on a twin only: findings go here, never to an alert.
	shadowFn func(ShadowFinding)
	// twin is set on the primary only.
	twin *Detector
	// primaryFlagged is the primary's flagged vhosts of this pass, set before
	// each twin pass (owned by RunOnce, serial).
	primaryFlagged map[string]bool
	// asnFn maps an address to its AS (0 = none); nil without an enricher.
	asnFn func(string) uint

	covMu             sync.Mutex
	covTotal, covWith int
	covNoTLS          int       // of the solves without a JA4N, those without a tls_fp too
	covAt             time.Time // owned by the twin's RunOnce
}
