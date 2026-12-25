package sslcollector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// hasPEMBlock reports whether b holds at least one complete PEM block.
func hasPEMBlock(b []byte) bool {
	blk, _ := pem.Decode(b)
	return blk != nil
}

// assembleCertPEM reads CertPath and, when ChainPath is set and points
// to a different file, appends the chain, so the result is a leaf+chain PEM
// blob for cfm-edge's store or tls.X509KeyPair (Collector.GetCertificate).
// The certificate file goes out as it is, so that what it serves never depends
// on this process reading it like OpenSSL does; one too large to be only
// certificates goes out without the rest (onlyBlocks).
//
// A failure to read the chain file is non-fatal: the leaf bytes are
// returned and the caller continues with leaf-only behaviour. Only a
// failure to read CertPath itself is propagated as an error, because
// without the leaf there is nothing to serve.
func assembleCertPEM(certPath, chainPath string) ([]byte, error) {
	b, err := assembleFiles(certPath, chainPath)
	if err != nil {
		return nil, err
	}
	// the old label of the same thing, which cfm-edge's store does not know
	b = bytes.ReplaceAll(b, []byte("-----BEGIN X509 CERTIFICATE-----"), []byte("-----BEGIN CERTIFICATE-----"))
	b = bytes.ReplaceAll(b, []byte("-----END X509 CERTIFICATE-----"), []byte("-----END CERTIFICATE-----"))
	if sentSize(b) > plainText {
		b = onlyBlocks(b, func(t string) bool { return t == "CERTIFICATE" || t == "TRUSTED CERTIFICATE" })
	}
	return b, nil
}

func assembleFiles(certPath, chainPath string) ([]byte, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	if chainPath == "" || chainPath == certPath {
		return certPEM, nil
	}
	chainPEM, cerr := os.ReadFile(chainPath)
	if cerr != nil || len(chainPEM) == 0 {
		return certPEM, nil
	}
	scrubbed := stripPrivateKeyBlocks(chainPEM)
	if len(scrubbed) == 0 {
		return certPEM, nil
	}
	if len(certPEM) > 0 && certPEM[len(certPEM)-1] != '\n' {
		certPEM = append(certPEM, '\n')
	}
	certPEM = append(certPEM, scrubbed...)
	return certPEM, nil
}

// stripPrivateKeyBlocks returns pemData with any PEM block whose Type
// contains "PRIVATE KEY" removed. Used to defensively scrub chain files
// that some panels (eg older DA "<domain>.combined") write as
// key+leaf+chain bundles — we never want a private key inside the
// cert_pem field shipped to workers or persisted to disk snapshots.
func stripPrivateKeyBlocks(pemData []byte) []byte {
	rest := pemData
	var out bytes.Buffer
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if strings.Contains(blk.Type, "PRIVATE KEY") {
			continue
		}
		_ = pem.Encode(&out, blk)
	}
	if out.Len() == 0 {
		return nil
	}
	return out.Bytes()
}

// privateKeyBlocksOnly returns the PRIVATE KEY blocks of a key file, the
// mirror of stripPrivateKeyBlocks for chain files. Panels write key files as
// bundles too (cPanel's combined key+leaf+chain, DirectAdmin's .combined,
// Virtualmin's ssl.combined), and the whole file used to go out as key_pem:
// every chain twice in the payload and on disk (rigel, 2026-11-23: 1952 of the
// snapshot's 3940 certificates sat inside key_pem), decoded again by every
// worker on every /dumpall. Nothing reads a certificate from key_pem: the edge
// (ngx.ssl.parse_pem_priv_key) and tls.X509KeyPair take the key from it and
// the chain from cert_pem. A file with no PRIVATE KEY block is returned as it
// is, so what is sent never gets less parseable than the file.
func privateKeyBlocksOnly(pemData []byte) []byte {
	rest := pemData
	var out bytes.Buffer
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if strings.Contains(blk.Type, "PRIVATE KEY") {
			_ = pem.Encode(&out, blk)
		}
	}
	b := out.Bytes()
	if len(b) == 0 {
		b = pemData
	}
	if sentSize(b) > plainText {
		b = onlyBlocks(pemData, func(t string) bool { return strings.Contains(t, "PRIVATE KEY") })
	}
	return b
}

// plainText: a file's text up to this size, as sent, goes out untouched. Over
// ten times the fleet's largest (6919 bytes, 2026-12-25).
const plainText = 64 << 10

// sentSize is at least what b takes in the payload: JSON writes a byte that is
// not plain text as up to six.
func sentSize(b []byte) int {
	n := len(b)
	for _, c := range b {
		switch {
		case c == '\n' || c == '\r' || c == '\t' || c == '"' || c == '\\':
			n++
		case c < 0x20 || c > 0x7e:
			n += 5
		}
	}
	return n
}

// onlyBlocks returns the PEM blocks of b whose type keep takes, encoded anew,
// and nothing else; nil when there is none. For a text past plainText: on a
// Virtualmin node the files are the tenant's own, and a valid certificate with
// a megabyte of text after it made cfm-edge refuse the whole node's list. The
// bytes OpenSSL passes over at a line's end and Go does not (a byte order mark,
// a non-breaking space, a Ctrl-Z) are blanks first, or their block would be
// lost.
func onlyBlocks(b []byte, keep func(string) bool) []byte {
	rest := bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	rest = bytes.Map(func(r rune) rune {
		if r == '\n' || r >= 0x20 && r <= 0x7e {
			return r
		}
		return ' '
	}, rest)
	var out bytes.Buffer
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if !keep(blk.Type) {
			continue
		}
		// an encrypted key's own two, and no others
		for h := range blk.Headers {
			if h != "Proc-Type" && h != "DEK-Info" {
				delete(blk.Headers, h)
			}
		}
		_ = pem.Encode(&out, blk)
	}
	if out.Len() == 0 {
		return nil
	}
	return out.Bytes()
}

// dumpAllAfterStatsHook runs between writePayload's version read and its
// copy of the index. Tests only (a Refresh landing in that window).
var dumpAllAfterStatsHook func()

// payloadResult is what writePayload wrote.
type payloadResult struct {
	Version       string // the label written: the index version read first
	ExactN, WildN int
	// Complete: every name in the index made it into the payload. An entry
	// whose PEM could not be read is skipped (getPEM); such a payload is
	// still written and served, but never taken as current — the snapshot
	// is rewritten until a whole one is made.
	Complete bool
	// Changed: pairs left out because a file changed since the scan
	// (unchangedSinceScan); each also makes the payload not complete.
	Changed int
	// onlyChanged: not complete for that reason alone (every other name in,
	// the index unchanged meanwhile): dumpAllBuilt shares such a build for
	// its version, as a rescan is already asked for.
	onlyChanged bool
	// Held: names written from the previous snapshot (snapshotKeep), counted
	// in ExactN / WildN too. With any, Version is the held one
	// (heldVersion), never the index's: the content is not the index's.
	Held int
	// index is the index version the payload was made from (Version, unless
	// names are held)
	index string
}

// unchangedSinceScan reports whether e's cert, key and chain files still
// have the mtime and size the scan recorded (buildEntry). Checked after the
// read: a file rewritten before or during it has a new mtime by now. A file
// whose stat failed at the scan (zero mtime: unknown) is not compared; the
// version does not cover it either.
func unchangedSinceScan(e *Entry) bool {
	same := func(path string, mt time.Time, size int64) bool {
		if path == "" || mt.IsZero() {
			return true
		}
		st, err := os.Stat(path)
		return err == nil && st.ModTime().Equal(mt) && st.Size() == size
	}
	chainOK := e.ChainPath == "" || e.ChainPath == e.CertPath ||
		same(e.ChainPath, e.ChainMTime, e.ChainSize)
	return same(e.CertPath, e.CertMTime, e.CertSize) &&
		same(e.KeyPath, e.KeyMTime, e.KeySize) && chainOK
}

// payloadCountWidth is the room reserved for exact_n / wild_n in the header.
const payloadCountWidth = 10

// writePayload writes the collector's cert index as the /dumpall payload —
// the shape configs/lua/sslcollector.lua ingests, and the on-disk snapshot —
// to w, entry by entry. at is w's underlying file (offset 0 = the first
// byte written): the counts and `complete` sit in the header, ahead of the
// entries, so readSnapshotHeader can take them off the front of a ~110 MB
// file; they are written as padded placeholders and filled in through at
// once the entries are out. With at nil they stay 0 / false (a payload
// streamed to a worker). The edge reads no counts, but it does read
// `complete`: only a complete payload replaces a worker's cert store; any
// other is merged into it (configs/lua/sslcollector.lua ingest_dumpall), so a
// streamed payload never drops a stale name.
//
// The payload used to be built whole in memory (a map per entry, a buffer
// for the JSON and the encoder's own copy of it): about four times its size
// in heap, so ~450 MB per build on a 7 800-host node, and the daemon reached
// 1.2 GB during an AutoSSL run (earth, 2026-10-11). Now the heap holds the
// index copy, one PEM pair per fingerprint, and a write buffer.
//
// The header is {"version","generated_at","exact_n","wild_n","complete",
// "exact":[...],"wild":[...]}; whitespace pads the placeholders and follows
// each entry, which every JSON reader skips. The entries are written by hand
// (writeJSONString), with no per-entry allocation.
func (c *Collector) writePayload(w io.Writer, at io.WriterAt) (payloadResult, error) {
	return c.writePayloadBlob(w, at, nil)
}

// writePayloadBlob is writePayload that also hands every entry it writes,
// in the JSON's order, to blob (the snapshot's dump.blob; nil for none).
func (c *Collector) writePayloadBlob(w io.Writer, at io.WriterAt, blob *certBlob) (payloadResult, error) {
	return c.writePayloadKeep(w, at, blob, nil)
}

// writePayloadKeep is writePayloadBlob that also writes, for every name the
// index does not give a pair for, the pair keep still holds from the
// previous snapshot (snapshot_hold.go; nil for none). It needs at, to fill
// in the held version once the names are known.
func (c *Collector) writePayloadKeep(w io.Writer, at io.WriterAt, blob *certBlob, keep *snapshotKeep) (payloadResult, error) {
	st := c.Stats()
	res := payloadResult{Version: st.Version, index: st.Version}
	if dumpAllAfterStatsHook != nil {
		dumpAllAfterStatsHook()
	}

	c.mu.RLock()
	exact := make(map[string]*Entry, len(c.exact))
	for k, v := range c.exact {
		exact[k] = v
	}
	wild := make(map[string]*Entry, len(c.wildSuffix))
	for k, v := range c.wildSuffix {
		wild[k] = v
	}
	c.mu.RUnlock()

	exactKeys := make([]string, 0, len(exact))
	for k := range exact {
		exactKeys = append(exactKeys, k)
	}
	sort.Strings(exactKeys)

	wildKeys := make([]string, 0, len(wild))
	for k := range wild {
		wildKeys = append(wildKeys, k)
	}
	sort.Strings(wildKeys)
	indexExact, indexWild := len(exactKeys), len(wildKeys)
	if keep != nil {
		keep.wild = wild
		exactKeys = keep.union(exactKeys, exact, false)
		wildKeys = keep.union(wildKeys, wild, true)
	}

	// PEM bytes are read once per pair of files: one (cert,key) commonly
	// covers several names (domain, www., mail., …). Keyed by the files, not
	// the fingerprint alone: two entries with the same leaf can have other
	// files (another chain), and each must be read and checked as its own.
	// A pair left out is remembered too, so it is read, checked and counted
	// once.
	type pemPair struct {
		cert, key   string
		ok, changed bool
	}
	pemByFiles := map[[4]string]pemPair{}
	changedNames := 0
	getPEM := func(e *Entry) (string, string, bool) {
		if e == nil {
			return "", "", false
		}
		fk := [4]string{e.Fingerprint, e.CertPath, e.KeyPath, e.ChainPath}
		if pp, ok := pemByFiles[fk]; ok {
			if pp.changed {
				changedNames++
			}
			return pp.cert, pp.key, pp.ok
		}
		// assembleCertPEM reads CertPath and, when present, appends the
		// scrubbed ChainPath bytes so DA-style leaf-only certs reach
		// workers with their intermediate chain. LE (fullchain.pem) and
		// cPanel (apache_tls/<dir>/certificates) already embed the chain
		// in CertPath, so this is a no-op for them.
		certPEM, err := assembleCertPEM(e.CertPath, e.ChainPath)
		if err != nil {
			pemByFiles[fk] = pemPair{}
			return "", "", false
		}
		keyPEM, err := os.ReadFile(e.KeyPath)
		if err != nil {
			pemByFiles[fk] = pemPair{}
			return "", "", false
		}
		// A file that reads but holds no PEM (empty, or cut mid-rewrite: what
		// a carried entry's files look like, scan.go buildFailCarry) is
		// skipped like an unreadable one, so the payload is incomplete and
		// the edge merges it. Sent, an empty key in a complete payload left a
		// worker that had no older pair for the name (one just started) with
		// none.
		if !hasPEMBlock(certPEM) || !hasPEMBlock(keyPEM) {
			pemByFiles[fk] = pemPair{}
			return "", "", false
		}
		// The bytes must be the files the scan saw. The version hashes the
		// scan's fingerprints and mtimes, not the bytes, and this payload
		// reads the files again (so does each snapshot build): a renewal
		// between the scan and this read put the new pair under the old
		// version, and the /dumpall payload and dump.json could then carry
		// different PEMs under one version (the edge's phase 3a saw it; for
		// 3b, where the native store serves from dump.json, ROADMAP §4 of
		// cfm-edge, it would serve another pair than the Lua). A pair whose
		// files changed since the scan is left out like an unreadable one:
		// the payload is not complete, the edge merges it, and the stat loop
		// or the watcher rescans within seconds, and a rescan is asked for
		// here too (a chain file removed is not a change the stat loop sees),
		// under a new version.
		if !unchangedSinceScan(e) {
			res.Changed++
			changedNames++
			pemByFiles[fk] = pemPair{changed: true}
			return "", "", false
		}
		cert, key := string(certPEM), string(privateKeyBlocksOnly(keyPEM))
		if len(cert) > maxPairText || len(key) > maxPairText {
			// the scan refuses it (pairCost): not the files it saw
			pemByFiles[fk] = pemPair{}
			return "", "", false
		}
		pemByFiles[fk] = pemPair{cert: cert, key: key, ok: true}
		return cert, key, true
	}

	if keep != nil {
		keep.reads = func(e *Entry) bool {
			_, _, ok := getPEM(e)
			return ok
		}
	}

	ver, err := json.Marshal(st.Version)
	if err != nil {
		return res, fmt.Errorf("encode dumpall: %w", err)
	}
	gen, err := json.Marshal(st.GeneratedAt)
	if err != nil {
		return res, fmt.Errorf("encode dumpall: %w", err)
	}
	countSlot := fmt.Sprintf("%-*d", payloadCountWidth, 0)
	var head strings.Builder
	head.WriteString(`{"version":`)
	verAt := head.Len()
	head.Write(ver)
	if keep != nil {
		// room for the held version, filled in below
		head.WriteString(strings.Repeat(" ", max(0, heldVersionLen+2-len(ver))))
	}
	verSlot := head.Len() - verAt
	head.WriteString(`,"generated_at":`)
	head.Write(gen)
	head.WriteString(`,"exact_n":`)
	exactAt := head.Len()
	head.WriteString(countSlot)
	head.WriteString(`,"wild_n":`)
	wildAt := head.Len()
	head.WriteString(countSlot)
	head.WriteString(`,"complete":`)
	completeAt := head.Len()
	head.WriteString(`false`)
	head.WriteString(`,"exact":[`)

	// Errors are sticky in a bufio.Writer: the Flush below reports one.
	bw := bufio.NewWriterSize(w, 256<<10)
	var date []byte
	entry := func(nameKey, name string, e *Entry, certPEM, keyPEM string) {
		if blob != nil {
			// generated_at and not_after are short fixed formats: no
			// string limit to count for them
			blob.add(nameKey == "suffix", name, certPEM, keyPEM, e.Fingerprint)
		}
		// Keys in the order the earlier map encoding had them (sorted).
		bw.WriteString(`{"cert_pem":`)
		writeJSONString(bw, certPEM)
		bw.WriteString(`,"fingerprint":`)
		writeJSONString(bw, e.Fingerprint)
		if nameKey == "host" {
			bw.WriteString(`,"host":`)
			writeJSONString(bw, name)
		}
		bw.WriteString(`,"key_pem":`)
		writeJSONString(bw, keyPEM)
		bw.WriteString(`,"not_after":"`)
		date = e.NotAfter.AppendFormat(date[:0], time.RFC3339)
		bw.Write(date)
		bw.WriteByte('"')
		if nameKey == "suffix" {
			bw.WriteString(`,"suffix":`)
			writeJSONString(bw, name)
		}
		bw.WriteString("}\n")
	}
	if blob != nil {
		blob.setHeader(st.Version, "")
	}
	bw.WriteString(head.String())
	heldExact, heldWild := 0, 0
	for _, host := range exactKeys {
		e := exact[host]
		certPEM, keyPEM, ok := getPEM(e)
		if !ok {
			if e, certPEM, keyPEM, ok = keep.take(false, host); !ok {
				continue
			}
			res.Held++
			heldExact++
		}
		if res.ExactN > 0 {
			bw.WriteByte(',')
		}
		entry("host", host, e, certPEM, keyPEM)
		res.ExactN++
	}
	bw.WriteString(`],"wild":[`)
	for _, suf := range wildKeys {
		e := wild[suf]
		certPEM, keyPEM, ok := getPEM(e)
		if !ok {
			if e, certPEM, keyPEM, ok = keep.take(true, suf); !ok {
				continue
			}
			res.Held++
			heldWild++
		}
		if res.WildN > 0 {
			bw.WriteByte(',')
		}
		entry("suffix", suf, e, certPEM, keyPEM)
		res.WildN++
	}
	bw.WriteString("]}\n")
	if err := bw.Flush(); err != nil {
		return res, err
	}

	// The version was read before the maps were copied, and Refresh is not
	// serialised: a swap in between labels this content with a version it
	// does not have. Such a payload is not complete — a snapshot trusted as
	// current at that label would never be rewritten (an unchanged version
	// is skipped).
	sameIndex := c.Stats().Version == st.Version
	ownExact, ownWild := res.ExactN-heldExact, res.WildN-heldWild
	res.Complete = ownExact == indexExact && ownWild == indexWild && sameIndex
	res.onlyChanged = res.Changed > 0 && sameIndex &&
		ownExact+ownWild+changedNames == indexExact+indexWild
	// a build across an index swap needs no rescan: the index moved
	if res.Changed > 0 && sameIndex {
		c.askRescan(st.Version)
	}
	patches := []struct {
		off int
		b   string
	}{
		{exactAt, fmt.Sprintf("%-*d", payloadCountWidth, res.ExactN)},
		{wildAt, fmt.Sprintf("%-*d", payloadCountWidth, res.WildN)},
	}
	if res.Complete {
		patches = append(patches, struct {
			off int
			b   string
		}{completeAt, "true "})
	}
	if res.Held > 0 {
		res.Version = keep.version(st.Version)
		if blob != nil {
			blob.setHeader(res.Version, "")
		}
		// a held version is hex and a dash: nothing to escape
		patches = append(patches, struct {
			off int
			b   string
		}{verAt, fmt.Sprintf("%-*s", verSlot, `"`+res.Version+`"`)})
	}
	if at == nil {
		return res, nil // streamed: complete stays false, and the edge merges it
	}
	for _, p := range patches {
		if _, err := at.WriteAt([]byte(p.b), int64(p.off)); err != nil {
			return res, fmt.Errorf("dumpall header: %w", err)
		}
	}
	return res, nil
}

// writeJSONString writes s as a JSON string. encoding/json allocates a
// buffer per value (pooled, but the pool is not reliable: under the race
// detector it drops them), and the payload repeats each certificate's PEM
// for every name it covers. Invalid UTF-8 becomes U+FFFD, as encoding/json
// does; unlike it, <, > and & are not escaped (no HTML is involved).
func writeJSONString(w *bufio.Writer, s string) {
	if !utf8.ValidString(s) {
		// One U+FFFD per invalid byte, as encoding/json writes it.
		var b strings.Builder
		for i := 0; i < len(s); {
			r, n := utf8.DecodeRuneInString(s[i:])
			if r == utf8.RuneError && n == 1 {
				b.WriteRune(utf8.RuneError)
			} else {
				b.WriteString(s[i : i+n])
			}
			i += n
		}
		s = b.String()
	}
	const hex = "0123456789abcdef"
	w.WriteByte('"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' {
			continue
		}
		w.WriteString(s[start:i])
		switch c {
		case '"':
			w.WriteString(`\"`)
		case '\\':
			w.WriteString(`\\`)
		case '\n':
			w.WriteString(`\n`)
		case '\r':
			w.WriteString(`\r`)
		case '\t':
			w.WriteString(`\t`)
		default:
			w.WriteString(`\u00`)
			w.WriteByte(hex[c>>4])
			w.WriteByte(hex[c&0xf])
		}
		start = i + 1
	}
	w.WriteString(s[start:])
	w.WriteByte('"')
}

// dumpAllBuildTTL is how long a built /dumpall payload is reused for its
// version. A var for tests.
var dumpAllBuildTTL = 30 * time.Second

// dumpAllTempDir is where /dumpall builds its payload: next to the snapshot,
// on disk (/tmp may be a tmpfs, i.e. RAM). A var for tests.
var dumpAllTempDir = func() string { return filepath.Dir(snapshotPath()) }

// builtPayload is a /dumpall payload written to an unlinked temp file: read
// through ReadAt (concurrent readers share it), closed once it is neither
// current nor being read.
type builtPayload struct {
	f       *os.File
	size    int64
	ver     string
	at      time.Time
	refs    int
	retired bool
}

type dumpAllBuildState struct {
	mu  sync.Mutex
	cur *builtPayload
	// stream: one payload streamed to a worker at a time (no temp file
	// possible); each holds its own copy of the PEMs.
	stream sync.Mutex
}

// errSnapshotCurrent: the snapshot became the current version while the
// caller waited for the build lock; serve it instead.
var errSnapshotCurrent = errors.New("snapshot is current")

// dumpAllBuilt returns the /dumpall payload of the current version when the
// snapshot is not it — the window between a Refresh's swap and its
// WriteSnapshot, which is when the workers fetch, or a snapshot the
// regression guard holds back, an empty index, a failed write. It is built
// once per version (a concurrent caller waits for the build) into an
// unlinked temp file, never in memory, and reused for dumpAllBuildTTL when
// complete — as the in-memory payload of the earlier fallback was, at ~4x
// its size in heap. release must be called when done reading.
//
// The file is never reopened by name: the directory was group-writable by
// the edge's user before #2123 (0750 root:cfm at every start since), and a
// path could then be swapped for a symlink.
func (c *Collector) dumpAllBuilt(ctx context.Context) (*builtPayload, func(), error) {
	b := &c.built
	b.mu.Lock()
	defer b.mu.Unlock()
	ver := c.Stats().Version
	if cur := b.cur; cur != nil && cur.ver == ver && time.Since(cur.at) < dumpAllBuildTTL {
		cur.refs++
		return cur, b.releaser(cur), nil
	}
	// Waiting for the lock can take a build's time: the worker may be gone
	// (its socket timeout), or the snapshot written meanwhile.
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if f, _, ok := openCurrentSnapshot(ver); ok {
		_ = f.Close()
		return nil, nil, errSnapshotCurrent
	}
	f, err := os.CreateTemp(dumpAllTempDir(), ".dumpall-*")
	if err != nil {
		return nil, nil, err
	}
	_ = os.Remove(f.Name())
	res, err := c.writePayload(f, f)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	size, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	bp := &builtPayload{f: f, size: size, ver: res.Version, at: time.Now(), refs: 1}
	// Reused only when complete and under the version it was built for. A
	// payload built across an index swap carries the older label and is not
	// complete; one that lost an entry to a transient PEM read error is not
	// complete either. Not reused: shared with every worker, it would keep
	// them merging (the edge replaces its store only on a complete payload)
	// until the next version change. Except a build that lacks only pairs
	// changed since the scan: a rescan is already asked for (it moves the
	// version within seconds), and during an AutoSSL run every build would
	// otherwise be one per worker, ~110 MB each on the largest node.
	if (res.Complete || res.onlyChanged) && res.Version == ver {
		b.retire(b.cur)
		b.cur = bp
		time.AfterFunc(dumpAllBuildTTL, func() {
			b.mu.Lock()
			if b.cur == bp {
				b.cur = nil
				b.retire(bp)
			}
			b.mu.Unlock()
		})
	} else {
		bp.retired = true
	}
	return bp, b.releaser(bp), nil
}

// retire marks bp no longer current and closes it when nobody reads it.
// Called with b.mu held.
func (b *dumpAllBuildState) retire(bp *builtPayload) {
	if bp == nil {
		return
	}
	bp.retired = true
	if bp.refs == 0 {
		_ = bp.f.Close()
	}
}

func (b *dumpAllBuildState) releaser(bp *builtPayload) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			bp.refs--
			if bp.refs == 0 && bp.retired {
				_ = bp.f.Close()
			}
			b.mu.Unlock()
		})
	}
}
