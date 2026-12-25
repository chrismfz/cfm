package sslcollector

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"cfm/internal/logging"
)

// errKeyUnusable: buildEntry found no readable, non-empty key file.
var errKeyUnusable = errors.New("key file missing or empty")

// errNoPEMBlock: the cert file holds no PEM block.
var errNoPEMBlock = errors.New("cert file has no PEM block")

// errPairTooBig: a pair the edge's list has no room for.
var errPairTooBig = errors.New("certificate files too big to serve")

// What cfm-edge takes. The payload repeats a pair's PEMs once per name, for
// every site of the node in one file, and past any of these the edge refuses
// that file WHOLE: no site's renewal reaches it any more, and an edge that
// starts has no certificate. On a Virtualmin node the files are the tenant's
// own. So the daemon keeps its list inside them, and leaves out what costs most
// when it would not be: never a pair because of what else its files hold (of a
// large one only the PEM blocks go out, onlyBlocks). A certificate with its chain and key is under 10 KB
// (the fleet's largest, 2026-12-25: 6919 bytes), and the fleet's largest list,
// 7300 names, 58 MB.
const (
	maxPairFile = 4 << 20       // a file read at all
	maxPairText = blobMaxString // the certificates, or the key, as sent
)

// The edge's limits are 256 MiB for the file and 96 MiB for its store (max=);
// the margin is for the names and the index. Vars for the tests.
var (
	maxListBytes  int64 = 200 << 20
	maxStoreBytes int64 = 80 << 20
)

type Pair struct {
	Source    Source
	CertPath  string
	KeyPath   string
	ChainPath string
}

// discoverPairsHook replaces discoverPairs' result in Refresh. Tests only:
// the scanners read fixed system paths.
var discoverPairsHook func() []Pair

func (c *Collector) Refresh(ctx context.Context) error {
	c.refreshCallCount.Add(1)
	pairs := c.discoverPairs()
	if discoverPairsHook != nil {
		pairs = discoverPairsHook()
	}

	nextExact := map[string]*Entry{}
	nextWild := map[string]*Entry{}
	nextFiles := map[string]struct{}{}
	now := time.Now()

	prev := c.entriesByPair()
	seen := map[pairKey]bool{}
	failed := map[pairKey]bool{}
	tooBig := map[pairKey]bool{}

	var all []*Entry // every pair built or carried, winner of a name or not
	index := func(e *Entry) {
		for _, n := range e.Names {
			n = strings.TrimSpace(strings.ToLower(strings.TrimSuffix(n, ".")))
			// no client can ask for a longer one, and a name past 1 MiB
			// makes the edge refuse the whole list
			if n == "" || len(n) > 255 {
				continue
			}

			// wildcard
			if strings.HasPrefix(n, "*.") {
				suf := normalizeHost(strings.TrimPrefix(n, "*."))
				if suf != "" {
					if old, ok := nextWild[suf]; !ok || betterEntry(e, old, now) {
						nextWild[suf] = e
					}
				}
				continue
			}

			host := normalizeHost(n)
			if host != "" {
				if old, ok := nextExact[host]; !ok || betterEntry(e, old, now) {
					nextExact[host] = e
				}
			}
		}
	}

	add := func(e *Entry) {
		// track known files for stat loop.
		// ChainPath is included so the 60s statTicker -> anyKnownFileChanged
		// loop also detects chain-only rotations (eg DA rewriting
		// <domain>.cacert during an LE intermediate transition) when the
		// fsnotify watcher is unavailable. Without this entry, the only
		// fallback for chain-only changes is the 15-minute discoTicker.
		nextFiles[absClean(e.CertPath)] = struct{}{}
		nextFiles[absClean(e.KeyPath)] = struct{}{}
		if e.ChainPath != "" && e.ChainPath != e.CertPath {
			nextFiles[absClean(e.ChainPath)] = struct{}{}
		}
		all = append(all, e)
		index(e)
	}

	for _, p := range pairs {
		k := pairKeyOf(p.CertPath, p.KeyPath)
		seen[k] = true
		e, err := c.buildPair(k, p, now)
		if err != nil {
			if errors.Is(err, errPairTooBig) {
				tooBig[k] = true
				c.tellTooBig(k, err, now)
			}
			if errors.Is(err, errKeyMismatch) || errors.Is(err, errPairTooBig) {
				// watched like an indexed pair's, so the write that makes
				// the pair whole is seen by the stat loop
				nextFiles[absClean(p.CertPath)] = struct{}{}
				nextFiles[absClean(p.KeyPath)] = struct{}{}
				if p.ChainPath != "" {
					nextFiles[absClean(p.ChainPath)] = struct{}{}
				}
			}
			// A pair indexed before that fails now keeps its entry for a
			// while: see buildFailCarry.
			failed[k] = true
			old := prev[k]
			if old == nil || !c.carryOver(k, now) {
				continue
			}
			e = old
		}
		if len(e.Names) == 0 {
			continue
		}
		add(e)
	}

	// An indexed pair the scanners did not find this time, although its cert
	// file is still there, is carried the same way: most scanners skip an
	// empty cert file, which is what a truncate-then-write looks like for a
	// moment. A cert file that is gone (the account or domain removed) drops
	// the entry at once.
	for k, old := range prev {
		if seen[k] {
			continue
		}
		// Stat, not Lstat: a dangling symlink (an LE live/ link whose
		// archive was removed) is a removed cert, not one mid-rewrite.
		if _, err := os.Stat(old.CertPath); err != nil {
			continue
		}
		failed[k] = true
		if c.carryOver(k, now) && len(old.Names) > 0 {
			add(old)
		}
	}

	for {
		out := leaveOutTheLargest(nextExact, nextWild, maxListBytes, maxStoreBytes)
		if len(out) == 0 {
			break
		}
		for _, e := range out {
			k := pairKeyOf(e.CertPath, e.KeyPath)
			tooBig[k] = true
			c.tellTooBig(k, fmt.Errorf("%w: %s: %d names, %d bytes each, and the whole list is over what the edge takes", errPairTooBig, e.CertPath, len(e.Names), e.cost), now)
		}
		// their names go to the next best pair that has them, which may be
		// too much again
		all = slices.DeleteFunc(all, func(e *Entry) bool { return slices.Contains(out, e) })
		clear(nextExact)
		clear(nextWild)
		for _, e := range all {
			index(e)
		}
	}

	c.mu.Lock()
	c.exact = nextExact
	c.wildSuffix = nextWild
	c.mu.Unlock()
	c.forgetStats() // the old maps go now, not at the next /stats
	c.forgetBuildFailures(failed, tooBig)
	c.forgetKeyChecks(seen)

	c.filesMu.Lock()
	c.knownFiles = nextFiles
	// keep memo map; it will be updated by stat loop
	c.filesMu.Unlock()

	// Persist the snapshot so workers (cfm-edge) can load it on
	// init_worker before the sslcollector socket is reachable. Best-effort:
	// errors are logged inside WriteSnapshot; do not propagate, since a
	// failed snapshot write must never break the running daemon. A
	// ReadOnly collector (the `cfm ssl` CLI) never writes it: the file is
	// the daemon's.
	if !c.cfg.ReadOnly {
		c.WriteSnapshot()
	}

	// Mark as refreshed so Run()'s startup path can skip its own
	// initial Refresh when the caller already invoked one
	// synchronously (eg the early-start path in cmd/cfm/main.go).
	c.refreshedOnce.Store(true)

	return nil
}

// buildFailCarry: how long an indexed pair that fails to build keeps its
// previous entry. A cert or key caught mid-rewrite when Refresh runs (a
// truncate-then-write, an empty key for a moment) used to leave the index at
// once. The payload is still complete without it, the edge REPLACES its store
// on a complete payload (sslcollector.lua ingest_dumpall), and the site served
// the default cert until the next Refresh. Carried, the entry stays in the
// index, and getPEM leaves it out of the payload when its files cannot be
// read, hold no PEM (empty, cut mid-write), or changed since the scan that
// built the carried entry (unchangedSinceScan: a carried pair is usually
// one whose files were rewritten): the payload is then incomplete, and the
// edge merges it, keeping the pair it held. A pair still failing after this long (a
// key that became a dangling symlink) leaves the index at the first Refresh
// past it.
const buildFailCarry = 10 * time.Minute

// pairKey identifies a cert/key pair across Refreshes.
type pairKey struct{ cert, key string }

func pairKeyOf(cert, key string) pairKey { return pairKey{absClean(cert), absClean(key)} }

// entriesByPair indexes the current entries by their cert/key pair.
func (c *Collector) entriesByPair() map[pairKey]*Entry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make(map[pairKey]*Entry, len(c.exact)+len(c.wildSuffix))
	for _, m := range []map[string]*Entry{c.exact, c.wildSuffix} {
		for _, e := range m {
			if e != nil {
				out[pairKeyOf(e.CertPath, e.KeyPath)] = e
			}
		}
	}
	return out
}

// carryOver reports whether an indexed pair that failed to build at now may
// keep its previous entry: for buildFailCarry from its first failure.
func (c *Collector) carryOver(k pairKey, now time.Time) bool {
	c.carryMu.Lock()
	defer c.carryMu.Unlock()
	if c.buildFailSince == nil {
		c.buildFailSince = map[pairKey]time.Time{}
	}
	since, ok := c.buildFailSince[k]
	if !ok {
		c.buildFailSince[k] = now
		return true
	}
	return now.Sub(since) < buildFailCarry
}

// tellTooBig logs a pair left out for its size, once a day: every Refresh
// meets it again.
func (c *Collector) tellTooBig(k pairKey, err error, now time.Time) {
	c.carryMu.Lock()
	defer c.carryMu.Unlock()
	if at, ok := c.tooBigTold[k]; ok && now.Sub(at) < 24*time.Hour {
		return
	}
	if c.tooBigTold == nil {
		c.tooBigTold = map[pairKey]time.Time{}
	}
	c.tooBigTold[k] = now
	if c.cfg.ReadOnly {
		return // `cfm ssl`: a line would go to stdout, ahead of its --json
	}
	logging.Logf("[sslcollector] %v: this pair is left out, the others are served", err)
}

// forgetBuildFailures drops the failure clock of every pair that did not fail
// in this Refresh (it built again, or is no longer discovered).
func (c *Collector) forgetBuildFailures(failed, tooBig map[pairKey]bool) {
	c.carryMu.Lock()
	defer c.carryMu.Unlock()
	for k := range c.buildFailSince {
		if !failed[k] {
			delete(c.buildFailSince, k)
		}
	}
	for k := range c.tooBigTold {
		if !tooBig[k] {
			delete(c.tooBigTold, k)
		}
	}
}

// pairCost is what a pair adds to the payload per name.
func pairCost(p Pair) (int64, error) {
	for _, f := range []string{p.KeyPath, p.ChainPath} {
		if st, err := os.Stat(f); f != "" && err == nil && st.Size() > maxPairFile {
			return 0, fmt.Errorf("%w: %s is over %d bytes", errPairTooBig, f, maxPairFile)
		}
	}
	certs, err := assembleCertPEM(p.CertPath, p.ChainPath)
	if err != nil {
		return 0, err
	}
	key, err := os.ReadFile(p.KeyPath)
	if err != nil {
		return 0, errKeyUnusable
	}
	key = privateKeyBlocksOnly(key)
	// none: a large file with no such block at all (onlyBlocks)
	if len(certs) == 0 || len(key) == 0 || len(certs) > maxPairText || len(key) > maxPairText {
		return 0, fmt.Errorf("%w: %s: %d bytes of certificates, %d of key", errPairTooBig, p.CertPath, len(certs), len(key))
	}
	return int64(sentSize(certs) + sentSize(key)), nil
}

// leaveOutTheLargest takes the costliest pairs out of the index until the list
// fits (listBytes with a name's every copy, storeBytes with each pair once),
// and returns them.
func leaveOutTheLargest(exact, wild map[string]*Entry, listBytes, storeBytes int64) []*Entry {
	names := map[*Entry]int64{}
	for _, m := range []map[string]*Entry{exact, wild} {
		for _, e := range m {
			names[e]++
		}
	}
	const perName = 512 // the entry around the PEMs
	inList := func(e *Entry) int64 { return (e.cost + perName) * names[e] }
	inStore := func(e *Entry) int64 { return e.cost }
	var list, store int64
	for e := range names {
		list += inList(e)
		store += inStore(e)
	}
	var out []*Entry
	drop := func(cost func(*Entry) int64, over func() bool) {
		if !over() {
			return
		}
		es := make([]*Entry, 0, len(names))
		for e := range names {
			es = append(es, e)
		}
		sort.Slice(es, func(i, j int) bool {
			if a, b := cost(es[i]), cost(es[j]); a != b {
				return a > b
			}
			return es[i].CertPath+es[i].KeyPath < es[j].CertPath+es[j].KeyPath
		})
		for _, e := range es {
			if !over() {
				return
			}
			list -= inList(e)
			store -= inStore(e)
			delete(names, e)
			out = append(out, e)
		}
	}
	drop(inStore, func() bool { return store > storeBytes })
	drop(inList, func() bool { return list > listBytes })
	if len(out) == 0 {
		return nil
	}
	for _, m := range []map[string]*Entry{exact, wild} {
		for n, e := range m {
			if _, ok := names[e]; !ok {
				delete(m, n)
			}
		}
	}
	return out
}

func buildEntry(p Pair, now time.Time) (*Entry, error) {
	e, _, err := buildEntryCert(p, now)
	return e, err
}

// buildEntryCert is buildEntry that also returns the leaf it parsed.
func buildEntryCert(p Pair, now time.Time) (*Entry, *x509.Certificate, error) {
	// The key must be there too. Not every scanner checks it (the Virtualmin
	// ones glob for it, so a dangling ssl.key symlink matched), and an entry
	// whose key cannot be read is left out of every /dumpall payload, which
	// then says complete=false: the edge merges an incomplete payload instead
	// of replacing its store, so one such key stopped every worker on the
	// node from dropping a stale name (sslcollector.lua ingest_dumpall).
	if !fileOK(p.KeyPath) {
		return nil, nil, errKeyUnusable
	}
	// The cert is stat'ed on the descriptor it is read from, before the
	// read: a stat after it could record a renewal's mtime next to the old
	// bytes' fingerprint and names, and the payload's check against the scan
	// (unchangedSinceScan) would then pass the new bytes under them.
	cf, err := os.Open(p.CertPath)
	if err != nil {
		return nil, nil, err
	}
	stC, serr := cf.Stat()
	b, err := io.ReadAll(io.LimitReader(cf, maxPairFile+1))
	_ = cf.Close()
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxPairFile {
		return nil, nil, fmt.Errorf("%w: %s is over %d bytes", errPairTooBig, p.CertPath, maxPairFile)
	}
	if serr != nil {
		stC = nil
	}
	block, _ := pem.Decode(b)
	if block == nil {
		// err is nil here (the read succeeded): returning it made Refresh
		// read Names off a nil entry and panic on any non-PEM cert file.
		return nil, nil, errNoPEMBlock
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}

	names := []string{}
	if cn := cert.Subject.CommonName; cn != "" {
		names = append(names, cn)
	}
	names = append(names, cert.DNSNames...)
	names = uniqNamesKeepWild(names)

	stK, _ := os.Stat(p.KeyPath)
	var stChain os.FileInfo
	if p.ChainPath != "" && p.ChainPath != p.CertPath {
		stChain, _ = os.Stat(p.ChainPath)
	}

	cost, err := pairCost(p)
	if err != nil {
		return nil, nil, err
	}

	fp := sha256.Sum256(cert.Raw)

	e := &Entry{
		Source:      p.Source,
		Names:       names,
		CertPath:    p.CertPath,
		KeyPath:     p.KeyPath,
		ChainPath:   p.ChainPath,
		NotBefore:   cert.NotBefore,
		NotAfter:    cert.NotAfter,
		SelfSigned:  isSelfSigned(cert),
		Fingerprint: hex.EncodeToString(fp[:]),
		LastSeen:    now,
		cost:        cost,
	}
	if stC != nil {
		e.CertMTime = stC.ModTime()
		e.CertSize = stC.Size()
	}
	if stK != nil {
		e.KeyMTime = stK.ModTime()
		e.KeySize = stK.Size()
	}
	if stChain != nil {
		e.ChainMTime = stChain.ModTime()
		e.ChainSize = stChain.Size()
	}
	return e, cert, nil
}

func uniqNamesKeepWild(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, n := range in {
		n = strings.TrimSpace(strings.ToLower(strings.TrimSuffix(n, ".")))
		if n == "" {
			continue
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	return out
}

func certValidityRank(e *Entry, now time.Time) int {
	if now.Before(e.NotBefore) {
		return 1 // not yet valid
	}
	if now.After(e.NotAfter) {
		return 0 // expired
	}
	return 2 // currently valid
}

func betterEntry(a, b *Entry, now time.Time) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}

	// 1) Prefer certs that are valid now over not-yet-valid over expired.
	va, vb := certValidityRank(a, now), certValidityRank(b, now)
	if va != vb {
		return va > vb
	}

	// 2) Prefer non-self-signed over self-signed.
	if a.SelfSigned != b.SelfSigned {
		return !a.SelfSigned
	}

	// 3) Preserve source preference as primary policy.
	if prefer(a.Source, b.Source) != prefer(b.Source, a.Source) {
		return prefer(a.Source, b.Source)
	}

	// 4) Prefer longer remaining/newer expiry.
	if !a.NotAfter.Equal(b.NotAfter) {
		return a.NotAfter.After(b.NotAfter)
	}

	// 5) deterministic tie-breaker to avoid map-order surprises.
	if a.CertPath != b.CertPath {
		return a.CertPath < b.CertPath
	}
	return a.KeyPath < b.KeyPath
}

func isSelfSigned(cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	// Fast check first, then cryptographic self-signature verification.
	if cert.Issuer.String() != cert.Subject.String() {
		return false
	}
	return cert.CheckSignatureFrom(cert) == nil
}

func prefer(a, b Source) bool {
	order := map[Source]int{
		SrcLetsEncrypt: 5,
		SrcCPanel:      4,
		SrcDirectAdmin: 4,
		SrcVirtualmin:  3,
		SrcWebmin:      3,
		SrcGeneric:     1,
	}
	return order[a] > order[b]
}
