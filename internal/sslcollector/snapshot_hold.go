package sslcollector

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"cfm/internal/logging"
)

// The snapshot's shrink guard: a dump that would lose more than a third of
// the names in the one on disk (names lost, whatever it gains) is not
// written as it is. It is written with
// the lost names' pairs kept from the file on disk, each for
// snapshotHoldFor after this daemon first missed it, so a scan that lost a
// mount takes no site's certificate away, and every renewal and new site
// still reaches the file (cfm-edge ROADMAP.md §4: in phase 4 the edge has no
// other source).
//
//   - Each name has its own clock, so a mount lost near the end of a real
//     bulk removal's hour still gets its whole hour. Once a hold runs, any
//     name lost joins it, whatever the size of that loss, and it ends when
//     every missing name is back or has been missing long enough.
//   - A name is not held on an expired pair, nor when the index has a valid
//     wildcard for it (covered).
//   - The clocks are this daemon's own, never the file's age: after a boot
//     that followed downtime the file is always old, and a scan that lost a
//     mount was written at once. They are in memory, so a daemon restart
//     starts them again (the file's version says a hold is running). That
//     keeps removed names longer; it holds nothing else back.
//   - A loss of a third or less, with no hold running, is written at once:
//     an ordinary removal and a small lost mount look the same from here.
//
// A file with held names has a version of its own (heldVersion): it is not
// the index's content, and phase 3b serves a pair natively only when the
// store's version is the Lua's.

// snapshotHoldFor is how long a missing name's pair is kept. A write comes
// only with a Refresh, so it goes at the first one after that (the daemon's
// discovery tick is hourly: within two hours).
var snapshotHoldFor = time.Hour

// snapshotNow is the clock (tests).
var snapshotNow = time.Now

type certName struct {
	wild bool
	name string
}

// snapshotHoldState is the hold between writes, under snapshotMu.
type snapshotHoldState struct {
	// missing: when this daemon first missed each name; empty: no hold
	missing map[certName]time.Time
	// the last held file written, to skip rebuilding it: its version, the
	// index it was made from, and when its first name is due to go
	file, index string
	until       time.Time
}

var snapshotHold snapshotHoldState

// current: the file on disk (version) is the held one made from this index,
// and no name in it is due.
func (h *snapshotHoldState) current(version, index string, now time.Time) bool {
	return version != "" && h.file == version && h.index == index && !now.After(h.until)
}

type keptPair struct {
	cert, key, fp string
	notAfter      time.Time
	sum           [sha256.Size]byte
}

// snapshotKeep is one build's view of the previous snapshot.
type snapshotKeep struct {
	old     map[certName]*keptPair
	since   map[certName]time.Time // the hold's clocks before this build
	now     time.Time
	missing map[certName]time.Time // the clocks after it, only names still kept
	held    []certName
	dropped int
	// holding: the names are held; false: only counted (lost)
	holding bool
	lost    int
	// the index's wildcards, and whether an entry's pair goes into this
	// build (covered)
	wild  map[string]*Entry
	reads func(*Entry) bool
}

// loadSnapshotKeep reads every pair of the snapshot at path. Pairs are
// shared: a pair covers several names, and the file repeats it for each.
func loadSnapshotKeep(path string, since map[certName]time.Time, now time.Time) (*snapshotKeep, error) {
	f, err := openSnapshotFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	k := &snapshotKeep{
		old: map[certName]*keptPair{}, since: since, now: now,
		missing: map[certName]time.Time{},
	}
	pairs := map[[sha256.Size]byte]*keptPair{}
	dec := json.NewDecoder(bufio.NewReaderSize(f, 256<<10))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("%s: not a JSON object", path)
	}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := t.(string)
		if key != "exact" && key != "wild" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return nil, err
			}
			continue
		}
		if t, err := dec.Token(); err != nil || t != json.Delim('[') {
			return nil, fmt.Errorf("%s: %s is not an array", path, key)
		}
		for dec.More() {
			var e struct {
				Host        string `json:"host"`
				Suffix      string `json:"suffix"`
				CertPEM     string `json:"cert_pem"`
				KeyPEM      string `json:"key_pem"`
				Fingerprint string `json:"fingerprint"`
				NotAfter    string `json:"not_after"`
			}
			if err := dec.Decode(&e); err != nil {
				return nil, err
			}
			n := certName{key == "wild", e.Host}
			if n.wild {
				n.name = e.Suffix
			}
			if n.name == "" || !hasPEMBlock([]byte(e.CertPEM)) || !hasPEMBlock([]byte(e.KeyPEM)) {
				continue
			}
			h := sha256.New()
			for _, s := range []string{e.CertPEM, e.KeyPEM, e.Fingerprint, e.NotAfter} {
				fmt.Fprintf(h, "%d:%s", len(s), s)
			}
			var sum [sha256.Size]byte
			h.Sum(sum[:0])
			p := pairs[sum]
			if p == nil {
				na, _ := time.Parse(time.RFC3339, e.NotAfter)
				p = &keptPair{cert: e.CertPEM, key: e.KeyPEM, fp: e.Fingerprint, notAfter: na, sum: sum}
				pairs[sum] = p
			}
			k.old[n] = p
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return k, nil
}

// union is keys (the index's, sorted) with the previous snapshot's names
// the index lacks, sorted.
func (k *snapshotKeep) union(keys []string, index map[string]*Entry, wild bool) []string {
	for n := range k.old {
		if n.wild == wild && index[n.name] == nil {
			keys = append(keys, n.name)
		}
	}
	sort.Strings(keys)
	return keys
}

// take is the kept pair of a name this build has none for, unless it has
// been missing for longer than snapshotHoldFor. Called once per name.
func (k *snapshotKeep) take(wild bool, name string) (*Entry, string, string, bool) {
	if k == nil {
		return nil, "", "", false
	}
	n := certName{wild, name}
	p := k.old[n]
	if p == nil {
		return nil, "", "", false
	}
	if !k.holding {
		k.lost++
		return nil, "", "", false
	}
	if k.covered(n, p) {
		k.dropped++
		return nil, "", "", false
	}
	first, ok := k.since[n]
	if !ok {
		first = k.now
	}
	if k.now.Sub(first) > snapshotHoldFor {
		k.dropped++
		return nil, "", "", false
	}
	k.missing[n] = first
	k.held = append(k.held, n)
	return &Entry{Fingerprint: p.fp, NotAfter: p.notAfter}, p.cert, p.key, true
}

const (
	heldVersionPrefix = "held-"
	heldVersionLen    = len(heldVersionPrefix) + 2*sha256.Size
)

// IsHeldVersion says whether a snapshot's version is one of a file with
// held names (see the top of this file).
func IsHeldVersion(v string) bool {
	return len(v) == heldVersionLen && v[:len(heldVersionPrefix)] == heldVersionPrefix
}

// version names the content: the index's version and every held name with
// its pair.
func (k *snapshotKeep) version(index string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s", len(index), index)
	for _, n := range k.held { // in the payload's order: sorted
		fmt.Fprintf(h, "%t %d:%s", n.wild, len(n.name), n.name)
		h.Write(k.old[n].sum[:])
	}
	return heldVersionPrefix + hex.EncodeToString(h.Sum(nil))
}

// until is when the first held name is due to go.
func (k *snapshotKeep) until() time.Time {
	var first time.Time
	for _, t := range k.missing {
		if first.IsZero() || t.Before(first) {
			first = t
		}
	}
	return first.Add(snapshotHoldFor)
}

// buildSnapshot writes the payload to a new temp file for path, holding the
// names a large loss would drop (more than a third of the file's names, a
// strict third avoiding integer-division asymmetry at small counts). A file
// that already holds names is a hold still running, though this daemon has
// just started: what is missing may be few by now. keep is nil when there is
// no file to keep from, or the write is forced.
func (c *Collector) buildSnapshot(path string) (tmp *os.File, blob *certBlob, res payloadResult, keep *snapshotKeep, err error) {
	if !forceSnapshot() {
		if prev, ok := readSnapshotHeader(path, false); ok {
			keep, err = loadSnapshotKeep(path, snapshotHold.missing, snapshotNow())
			if err != nil {
				// cut off or not JSON: the edge cannot read it either
				logging.Logf("[sslcollector] snapshot: shrink guard: the previous snapshot cannot be read, nothing is kept from it: %v", err)
				keep = nil
			} else {
				keep.holding = len(snapshotHold.missing) > 0 || IsHeldVersion(prev.Version) || keep.large(c.absent(keep))
			}
		}
	}
	for {
		if tmp, err = openSnapshotTmp(path); err != nil {
			return nil, nil, res, nil, err
		}
		blob = newCertBlob()
		if res, err = c.writePayloadKeep(tmp, tmp, blob, keep); err != nil {
			discardSnapshotTmp(tmp)
			return nil, nil, res, nil, fmt.Errorf("build payload: %w", err)
		}
		if keep == nil || keep.holding || !keep.large(keep.lost) {
			return tmp, blob, res, keep, nil
		}
		// files the scan saw do not read now: once more, holding
		discardSnapshotTmp(tmp)
		keep.holding = true
	}
}

// absent counts the previous snapshot's names the index lacks.
func (c *Collector) absent(k *snapshotKeep) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n := 0
	for name := range k.old {
		m := c.exact
		if name.wild {
			m = c.wildSuffix
		}
		if m[name.name] == nil {
			n++
		}
	}
	return n
}

func (k *snapshotKeep) large(lost int) bool { return lost*3 > len(k.old) }

// covered: this file gets a valid wildcard for this exact name's parent (its
// files read in this build, and the edge looks it up: a parent of one label
// never is), or the pair is expired. Such a pair is not held: the edge looks an exact name
// up first, so it would hide the certificate a visitor can use.
func (k *snapshotKeep) covered(n certName, p *keptPair) bool {
	if !p.notAfter.IsZero() && !k.now.Before(p.notAfter) {
		return true
	}
	if n.wild {
		return false
	}
	_, parent, ok := strings.Cut(n.name, ".")
	if !ok || !strings.Contains(parent, ".") {
		return false
	}
	e := k.wild[parent]
	return e != nil && !e.SelfSigned && k.now.Before(e.NotAfter) && !k.now.Before(e.NotBefore) && k.reads(e)
}
