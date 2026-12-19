package sslcollector

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// dump.manifest says which dump.blob goes with which dump.json (cfm-edge
// ROADMAP.md §4, phase 3c). It is bound to ONE dump.json by its device,
// inode and size: the daemon writes it before it renames the JSON in,
// naming the JSON's temp file (a rename keeps both), so when the edge sees
// a new dump.json its manifest is already there. A manifest that names
// another file (a crash between the renames, or a downgraded daemon that
// writes dump.json and knows nothing of the manifest) is simply not bound,
// and the edge reads the JSON as it always did. No sequence number: a
// downgraded daemon would leave the last one in place and the edge would
// never load again.
//
// Format, one field per line, in this order (the edge reads it with no
// JSON parser):
//
//	cfm-certs-manifest 1
//	version <the dump's version>
//	complete 0|1
//	ok <n>
//	fail <n>
//	json <dev> <inode> <size> <sha256>
//	blob <size> <sha256>          (absent: no blob for this dump)
//	made <unix seconds>           (log only)
const (
	manifestMagic = "cfm-certs-manifest 1"
	blobName      = "dump.blob"
	manifestName  = "dump.manifest"
)

// manifestPaths are the blob's and the manifest's paths: fixed names next
// to the snapshot, never read from the manifest.
func manifestPaths(snapshot string) (blob, manifest string) {
	d := filepath.Dir(snapshot)
	return filepath.Join(d, blobName), filepath.Join(d, manifestName)
}

type snapshotManifest struct {
	Version          string
	Complete         bool
	OK, Fail         int
	JSONDev, JSONIno uint64
	JSONSize         int64
	JSONSum          string
	HasBlob          bool
	BlobSize         int64
	BlobSum          string
	Made             int64
}

// manifestVersionOK: a version the manifest can carry on one line, as a
// single field (the daemon's versions are hex digests).
func manifestVersionOK(v string) bool {
	if v == "" || len(v) > 256 {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= ' ' || v[i] >= 0x7f {
			return false
		}
	}
	return true
}

func (m snapshotManifest) text() string {
	var b strings.Builder
	b.WriteString(manifestMagic + "\n")
	fmt.Fprintf(&b, "version %s\n", m.Version)
	c := 0
	if m.Complete {
		c = 1
	}
	fmt.Fprintf(&b, "complete %d\nok %d\nfail %d\n", c, m.OK, m.Fail)
	fmt.Fprintf(&b, "json %d %d %d %s\n", m.JSONDev, m.JSONIno, m.JSONSize, m.JSONSum)
	if m.HasBlob {
		fmt.Fprintf(&b, "blob %d %s\n", m.BlobSize, m.BlobSum)
	}
	fmt.Fprintf(&b, "made %d\n", m.Made)
	return b.String()
}

// parseManifest reads the format above strictly: any other line, order or
// value is an error (the caller then treats the manifest as absent).
func parseManifest(s string) (snapshotManifest, error) {
	var m snapshotManifest
	if len(s) > 4096 {
		return m, fmt.Errorf("too large")
	}
	lines := strings.Split(s, "\n")
	if len(lines) < 2 || lines[len(lines)-1] != "" {
		return m, fmt.Errorf("not newline-terminated")
	}
	lines = lines[:len(lines)-1]
	want := []string{"", "version", "complete", "ok", "fail", "json", "blob", "made"}
	i := 0
	for _, key := range want {
		if i >= len(lines) {
			return m, fmt.Errorf("missing %q", key)
		}
		l := lines[i]
		if key == "" {
			if l != manifestMagic {
				return m, fmt.Errorf("bad format line")
			}
			i++
			continue
		}
		f := strings.Split(l, " ")
		if f[0] != key {
			if key == "blob" {
				continue // optional
			}
			return m, fmt.Errorf("want %q, have %q", key, f[0])
		}
		i++
		num := func(s string) (uint64, error) {
			// canonical decimal only, as the writer writes it
			if s == "" || (len(s) > 1 && s[0] == '0') {
				return 0, fmt.Errorf("not canonical")
			}
			return strconv.ParseUint(s, 10, 64)
		}
		var err error
		var n uint64
		switch key {
		case "version":
			if len(f) != 2 || !manifestVersionOK(f[1]) {
				return m, fmt.Errorf("bad version")
			}
			m.Version = f[1]
		case "complete":
			if len(f) != 2 || (f[1] != "0" && f[1] != "1") {
				return m, fmt.Errorf("bad complete")
			}
			m.Complete = f[1] == "1"
		case "ok", "fail":
			if len(f) != 2 {
				return m, fmt.Errorf("bad %s", key)
			}
			if n, err = num(f[1]); err != nil || n > 1<<31 {
				return m, fmt.Errorf("bad %s", key)
			}
			if key == "ok" {
				m.OK = int(n)
			} else {
				m.Fail = int(n)
			}
		case "json":
			if len(f) != 5 || !isSHA256Hex(f[4]) {
				return m, fmt.Errorf("bad json")
			}
			if m.JSONDev, err = num(f[1]); err != nil {
				return m, fmt.Errorf("bad json dev")
			}
			if m.JSONIno, err = num(f[2]); err != nil {
				return m, fmt.Errorf("bad json inode")
			}
			if n, err = num(f[3]); err != nil || n > 1<<62 {
				return m, fmt.Errorf("bad json size")
			}
			m.JSONSize, m.JSONSum = int64(n), f[4]
		case "blob":
			if len(f) != 3 || !isSHA256Hex(f[2]) {
				return m, fmt.Errorf("bad blob")
			}
			if n, err = num(f[1]); err != nil || n > 1<<32-1 {
				return m, fmt.Errorf("bad blob size")
			}
			m.HasBlob, m.BlobSize, m.BlobSum = true, int64(n), f[2]
		case "made":
			if len(f) != 2 {
				return m, fmt.Errorf("bad made")
			}
			if n, err = num(f[1]); err != nil || n > 1<<62 {
				return m, fmt.Errorf("bad made")
			}
			m.Made = int64(n)
		}
	}
	if i != len(lines) {
		return m, fmt.Errorf("trailing lines")
	}
	return m, nil
}

func isSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func fileDevIno(f *os.File) (dev, ino uint64, size int64, ok bool) {
	st, err := f.Stat()
	if err != nil {
		return 0, 0, 0, false
	}
	sys, isSys := st.Sys().(*syscall.Stat_t)
	if !isSys {
		return 0, 0, 0, false
	}
	return uint64(sys.Dev), uint64(sys.Ino), st.Size(), true
}

// manifestBound says whether the manifest next to the open snapshot f is
// bound to it (its device, inode and size) at this version, and, when it
// names a blob, that the blob is there with its size and sha256. Skip-if-unchanged
// requires it, so the first write after the daemon's upgrade, or after a
// crash between the renames, makes all three.
func manifestBound(f *os.File, snapshot, version string) bool {
	blobPath, manPath := manifestPaths(snapshot)
	mf, err := openSnapshotFile(manPath)
	if err != nil {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(mf, 4097))
	_ = mf.Close()
	if err != nil {
		return false
	}
	m, err := parseManifest(string(body))
	if err != nil || m.Version != version {
		return false
	}
	dev, ino, size, ok := fileDevIno(f)
	if !ok || dev != m.JSONDev || ino != m.JSONIno || size != m.JSONSize {
		return false
	}
	if m.HasBlob {
		bf, err := openSnapshotFile(blobPath)
		if err != nil {
			return false
		}
		// the sha too, not the size alone: a renewal often keeps every
		// PEM's length (~25 ms for earth's blob, on the skip path only)
		h := sha256.New()
		n, err := io.Copy(h, io.LimitReader(bf, m.BlobSize+1))
		_ = bf.Close()
		if err != nil || n != m.BlobSize || hex.EncodeToString(h.Sum(nil)) != m.BlobSum {
			return false
		}
	}
	return true
}

// writeManifestFor writes dump.blob (when b makes one) and dump.manifest
// for the snapshot's temp file tmp, BEFORE tmp is renamed over snapshot:
// the manifest names tmp's device and inode, which the rename keeps.
// Best effort: a failure is logged, and the manifest it leaves (none, or
// one bound to the previous JSON) is not bound to the new JSON, so the
// edge reads the JSON. Returns a line for the log.
func writeManifestFor(tmp *os.File, snapshot string, b *certBlob, version string, complete bool) string {
	blobPath, manPath := manifestPaths(snapshot)
	if !manifestVersionOK(version) {
		_ = os.Remove(manPath)
		_ = os.Remove(blobPath)
		return "no manifest (version not one plain field)"
	}
	dev, ino, size, ok := fileDevIno(tmp)
	if !ok {
		_ = os.Remove(manPath)
		_ = os.Remove(blobPath)
		return "no manifest (cannot stat the snapshot)"
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		_ = os.Remove(manPath)
		_ = os.Remove(blobPath)
		return "no manifest (cannot re-read the snapshot)"
	}
	h := sha256.New()
	if n, err := io.Copy(h, tmp); err != nil || n != size {
		_ = os.Remove(manPath)
		_ = os.Remove(blobPath)
		return "no manifest (cannot re-read the snapshot)"
	}
	m := snapshotManifest{
		Version: version, Complete: complete, OK: b.ok, Fail: b.fail,
		JSONDev: dev, JSONIno: ino, JSONSize: size, JSONSum: hex.EncodeToString(h.Sum(nil)),
		Made: time.Now().Unix(),
	}
	note := "no blob (past the edge reader's limits)"
	blob, ok := b.encode()
	if !ok {
		// an older blob holds keys of pairs that may be gone: not kept
		_ = os.Remove(blobPath)
	} else {
		if err := writeSnapshotAtomic(blobPath, blob); err != nil {
			// no manifest at all, not one without a blob line: that would
			// be bound, and skip-if-unchanged would keep the edge on the
			// JSON until the next version; without one the next Refresh
			// writes all three again. While the failure lasts (ENOSPC, a
			// read-only or blocked path), each Refresh rebuilds the snapshot
			// (every 15 min or on a change, ~18 s on the largest node): a
			// trade-off kept on purpose, said in each write's log line. The
			// older blob goes too (keys of pairs that may be gone).
			_ = os.Remove(manPath)
			_ = os.Remove(blobPath)
			return fmt.Sprintf("no manifest (blob: %v)", err)
		} else {
			sum := sha256.Sum256(blob)
			m.HasBlob, m.BlobSize, m.BlobSum = true, int64(len(blob)), hex.EncodeToString(sum[:])
			note = fmt.Sprintf("blob %d bytes", len(blob))
		}
	}
	if err := writeSnapshotAtomic(manPath, []byte(m.text())); err != nil {
		return fmt.Sprintf("manifest not written (%v); %s", err, note)
	}
	return note
}

// syncDir makes the renames in dir durable (a power cut must not keep the
// manifest and lose a rename before it).
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
