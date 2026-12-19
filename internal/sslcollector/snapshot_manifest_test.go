package sslcollector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func manifestTestCollector(t *testing.T) (*Collector, string) {
	t.Helper()
	tmp := t.TempDir()
	certPath := filepath.Join(tmp, "cert.pem")
	keyPath := filepath.Join(tmp, "key.pem")
	if err := os.WriteFile(certPath, fakePEM("CERTIFICATE", 64), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, fakePEM("PRIVATE KEY", 64), 0o600); err != nil {
		t.Fatal(err)
	}
	col := New(Config{CacheDir: tmp})
	e := func(fp string) *Entry {
		return &Entry{Fingerprint: fp, CertPath: certPath, KeyPath: keyPath, NotAfter: time.Now().Add(24 * time.Hour)}
	}
	col.exact = map[string]*Entry{"a.example.com": e("fpA"), "www.example.com": e("fpA")}
	col.wildSuffix = map[string]*Entry{"example.com": e("fpW")}
	dir := filepath.Join(tmp, "sslcollector")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	orig := snapshotPathForTests
	snapshotPathForTests = filepath.Join(dir, "dump.json")
	t.Cleanup(func() { snapshotPathForTests = orig })
	return col, snapshotPathForTests
}

func readManifest(t *testing.T, path string) snapshotManifest {
	t.Helper()
	_, man := manifestPaths(path)
	b, err := os.ReadFile(man)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	m, err := parseManifest(string(b))
	if err != nil {
		t.Fatalf("manifest %q: %v", b, err)
	}
	return m
}

func sumOf(t *testing.T, p string) (int64, string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(b)
	return int64(len(b)), hex.EncodeToString(s[:])
}

// The snapshot writes dump.blob and a manifest bound to the dump.json it
// renamed in; the blob is the one dump.json's own entries make.
func TestWriteSnapshotWritesABoundManifestAndItsBlob(t *testing.T) {
	col, path := manifestTestCollector(t)
	col.WriteSnapshot()
	blobPath, manPath := manifestPaths(path)
	m := readManifest(t, path)

	size, sum := sumOf(t, path)
	if m.JSONSize != size || m.JSONSum != sum {
		t.Fatalf("manifest json %d %s, dump.json %d %s", m.JSONSize, m.JSONSum, size, sum)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	dev, ino, _, _ := fileDevIno(f)
	_ = f.Close()
	if dev != m.JSONDev || ino != m.JSONIno {
		t.Fatal("manifest does not name dump.json's device and inode")
	}
	bsize, bsum := sumOf(t, blobPath)
	if !m.HasBlob || m.BlobSize != bsize || m.BlobSum != bsum {
		t.Fatalf("manifest blob %v %d %s, dump.blob %d %s", m.HasBlob, m.BlobSize, m.BlobSum, bsize, bsum)
	}
	if !m.Complete || m.OK != 3 || m.Fail != 0 || m.Version != col.Stats().Version {
		t.Fatalf("manifest header %+v", m)
	}
	for _, p := range []string{blobPath, manPath} {
		st, err := os.Stat(p)
		if err != nil || st.Mode().Perm() != 0o640 {
			t.Fatalf("%s: mode %v (%v), want 0640 as dump.json", p, st.Mode().Perm(), err)
		}
	}

	// the blob is what dump.json's entries, as the edge reads them, make
	js, _ := os.ReadFile(path)
	var fx blobFixture
	if err := json.Unmarshal(js, &fx); err != nil {
		t.Fatal(err)
	}
	b := newCertBlob()
	b.setHeader(fx.Version, fx.GeneratedAt)
	for _, e := range fx.Exact {
		b.add(false, e.Host, e.CertPEM, e.KeyPEM)
	}
	for _, e := range fx.Wild {
		b.add(true, e.Suffix, e.CertPEM, e.KeyPEM)
	}
	want, _ := b.encode()
	got, _ := os.ReadFile(blobPath)
	if string(want) != string(got) {
		t.Fatal("dump.blob is not the blob dump.json's entries make")
	}
	v := blobView{got}
	if c, ok := v.lookup("x.example.com"); !ok || !strings.Contains(c, "CERTIFICATE") {
		t.Fatal("the blob does not answer the wildcard")
	}
}

// The real writer's names go through the edge's rules: case, a trailing
// dot, invalid UTF-8 (as U+FFFD, the JSON's), and the counts are the
// edge's.
func TestWriteSnapshotBlobFollowsTheEdgeRules(t *testing.T) {
	col, path := manifestTestCollector(t)
	e := col.exact["a.example.com"]
	col.exact = map[string]*Entry{"Upper.Example.COM.": e, "bad\xffname.gr": e, "upper.example.com": e}
	col.WriteSnapshot()
	blobPath, _ := manifestPaths(path)
	b, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	v := blobView{b}
	for _, sni := range []string{"upper.example.com", "UPPER.example.com.", "bad\uFFFDname.gr", "x.example.com"} {
		if _, ok := v.lookup(sni); !ok {
			t.Errorf("%q not answered", sni)
		}
	}
	if _, ok := v.lookup("bad\xffname.gr"); ok {
		t.Error("the raw invalid byte is in the blob: the JSON carries U+FFFD")
	}
	if m := readManifest(t, path); m.OK != 4 || m.Fail != 0 {
		t.Fatalf("ok=%d fail=%d, want 4 (two raw names for one) and 0", m.OK, m.Fail)
	}
}

// An unchanged index is skipped only while the manifest is bound and its
// blob there: the first write after an upgrade (no manifest), a removed
// blob, or a manifest naming another file make all three again.
func TestWriteSnapshotSkipNeedsABoundManifest(t *testing.T) {
	col, path := manifestTestCollector(t)
	blobPath, manPath := manifestPaths(path)

	// an older daemon's snapshot: dump.json alone
	col.WriteSnapshot()
	_ = os.Remove(manPath)
	_ = os.Remove(blobPath)
	col.WriteSnapshot()
	m1 := readManifest(t, path)
	if _, err := os.Stat(blobPath); err != nil {
		t.Fatal("no blob after the first write with the writer")
	}

	// unchanged and bound: skipped (same inode, same manifest)
	st1, _ := os.Stat(path)
	col.WriteSnapshot()
	st2, _ := os.Stat(path)
	if !os.SameFile(st1, st2) || readManifest(t, path) != m1 {
		t.Fatal("an unchanged, bound snapshot was rewritten")
	}

	// the blob replaced by another of the same size: rewritten
	old, _ := os.ReadFile(blobPath)
	other := append([]byte(nil), old...)
	other[len(other)-2] ^= 1
	if err := os.WriteFile(blobPath, other, 0o640); err != nil {
		t.Fatal(err)
	}
	col.WriteSnapshot()
	if now, _ := os.ReadFile(blobPath); string(now) != string(old) {
		t.Fatal("a same-size blob that is not the manifest's was kept")
	}

	// the blob gone: rewritten
	_ = os.Remove(blobPath)
	col.WriteSnapshot()
	if _, err := os.Stat(blobPath); err != nil {
		t.Fatal("a missing blob was not written again")
	}

	// dump.json replaced behind the manifest (a downgraded daemon's write):
	// not bound, so rewritten
	body, _ := os.ReadFile(path)
	if err := writeSnapshotAtomic(path, body); err != nil {
		t.Fatal(err)
	}
	st3, _ := os.Stat(path)
	col.WriteSnapshot()
	st4, _ := os.Stat(path)
	if os.SameFile(st3, st4) {
		t.Fatal("a snapshot the manifest does not name was kept")
	}
	m := readManifest(t, path)
	f, _ := os.Open(path)
	dev, ino, _, _ := fileDevIno(f)
	_ = f.Close()
	if m.JSONDev != dev || m.JSONIno != ino {
		t.Fatal("the rewrite's manifest is not bound to the new dump.json")
	}
}

// Past the edge reader's limits: a manifest without a blob line, and the
// older blob (keys of pairs that may be gone) removed.
func TestWriteSnapshotNoBlobPastTheLimits(t *testing.T) {
	col, path := manifestTestCollector(t)
	blobPath, _ := manifestPaths(path)
	if err := os.WriteFile(blobPath, []byte("an older blob"), 0o640); err != nil {
		t.Fatal(err)
	}
	col.exact["a.example.com"].Fingerprint = strings.Repeat("f", blobMaxString+1)
	col.WriteSnapshot()
	m := readManifest(t, path)
	if m.HasBlob {
		t.Fatal("a blob past the limits")
	}
	if _, err := os.Stat(blobPath); !os.IsNotExist(err) {
		t.Fatal("the older blob was kept")
	}
	if size, sum := sumOf(t, path); m.JSONSize != size || m.JSONSum != sum {
		t.Fatal("the manifest without a blob is not bound to dump.json")
	}
}

func TestParseManifestIsStrict(t *testing.T) {
	sum := strings.Repeat("a", 64)
	good := snapshotManifest{Version: "v1", Complete: true, OK: 2, Fail: 1, JSONDev: 3, JSONIno: 4,
		JSONSize: 5, JSONSum: sum, HasBlob: true, BlobSize: 6, BlobSum: sum, Made: 7}
	if m, err := parseManifest(good.text()); err != nil || m != good {
		t.Fatalf("round trip: %v %+v", err, m)
	}
	noBlob := good
	noBlob.HasBlob, noBlob.BlobSize, noBlob.BlobSum = false, 0, ""
	if m, err := parseManifest(noBlob.text()); err != nil || m != noBlob {
		t.Fatalf("no blob line: %v %+v", err, m)
	}
	txt := good.text()
	for name, bad := range map[string]string{
		"format":        strings.Replace(txt, "manifest 1", "manifest 2", 1),
		"no newline":    strings.TrimSuffix(txt, "\n"),
		"order":         strings.Replace(txt, "ok 2\nfail 1\n", "fail 1\nok 2\n", 1),
		"extra":         txt + "x 1\n",
		"complete 2":    strings.Replace(txt, "complete 1", "complete 2", 1),
		"short sum":     strings.Replace(txt, sum+"\nblob", sum[:63]+"\nblob", 1),
		"upper sum":     strings.Replace(txt, "blob 6 "+sum, "blob 6 "+strings.ToUpper(sum), 1),
		"version space": strings.Replace(txt, "version v1", "version v 1", 1),
		"negative":      strings.Replace(txt, "ok 2", "ok -2", 1),
		"crlf":          strings.ReplaceAll(txt, "\n", "\r\n"),
		"two blobs":     strings.Replace(txt, "made", "blob 6 "+sum+"\nmade", 1),
	} {
		if _, err := parseManifest(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A blob that cannot be written leaves no manifest (one without a blob line
// would be bound, and the skip would keep it until the next version): the
// next write tries again.
func TestWriteSnapshotBlobFailureLeavesNoManifest(t *testing.T) {
	col, path := manifestTestCollector(t)
	blobPath, manPath := manifestPaths(path)
	if err := os.Mkdir(blobPath, 0o750); err != nil { // a rename over it fails
		t.Fatal(err)
	}
	col.WriteSnapshot()
	if _, err := os.Stat(manPath); !os.IsNotExist(err) {
		t.Fatal("a manifest after a failed blob write")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal("dump.json not written")
	}
	_ = os.Remove(blobPath)
	col.WriteSnapshot()
	if m := readManifest(t, path); !m.HasBlob {
		t.Fatal("the next write did not make the blob")
	}
}

func TestParseManifestCanonicalNumbers(t *testing.T) {
	sum := strings.Repeat("a", 64)
	m := snapshotManifest{Version: "v1", JSONSum: sum, HasBlob: true, BlobSize: 1<<32 - 1, BlobSum: sum}
	txt := m.text()
	if _, err := parseManifest(txt); err != nil {
		t.Fatalf("4 GiB - 1: %v", err)
	}
	for name, bad := range map[string]string{
		"leading zero": strings.Replace(txt, "ok 0\n", "ok 00\n", 1),
		"4 GiB":        strings.Replace(txt, "blob 4294967295", "blob 4294967296", 1),
		"zero size":    strings.Replace(txt, "blob 4294967295", "blob 04294967295", 1),
		"zero json":    strings.Replace(txt, "json 0 0 0 ", "json 0 00 0 ", 1),
	} {
		if bad == txt {
			t.Fatalf("%s: the replacement did not apply", name)
		}
		if _, err := parseManifest(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The text the writer makes for the golden dump (device, inode and time
// fixed) is cfm-edge's golden manifest, byte for byte: the reader there
// (cfm_certs::parse_manifest) is tested on the same file.
func TestManifestTextIsCfmEdgesGolden(t *testing.T) {
	want, err := os.ReadFile("testdata/blob_parity.manifest")
	if err != nil {
		t.Fatal(err)
	}
	js, _ := os.ReadFile("testdata/blob_parity.json")
	bl, _ := os.ReadFile("testdata/blob_parity.blob")
	jsum, bsum := sha256.Sum256(js), sha256.Sum256(bl)
	m := snapshotManifest{
		Version: "v-blob-parity-1", Complete: true, OK: 19, Fail: 6,
		JSONDev: 2049, JSONIno: 131, JSONSize: int64(len(js)), JSONSum: hex.EncodeToString(jsum[:]),
		HasBlob: true, BlobSize: int64(len(bl)), BlobSum: hex.EncodeToString(bsum[:]),
		Made: 1766170000,
	}
	if got := m.text(); got != string(want) {
		t.Fatalf("the writer's manifest differs from cfm-edge's golden one:\n%s\nwant\n%s", got, want)
	}
	if p, err := parseManifest(string(want)); err != nil || p != m {
		t.Fatalf("the golden manifest does not parse back: %v", err)
	}
}
