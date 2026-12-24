package maxmindupdater

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeMMDB is enough of an .mmdb for detectSource: data, the metadata marker,
// then a description.
func fakeMMDB(desc string) []byte {
	return append(append([]byte("tree-and-data"), mmdbMetadataMarker...), []byte("description "+desc)...)
}

type fakeSources struct {
	mu   sync.Mutex
	gets map[string]int // path -> GET count
}

func (f *fakeSources) get(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gets[path]
}

func newFakeServer(t *testing.T) (*httptest.Server, *fakeSources) {
	t.Helper()
	fs := &fakeSources{gets: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// MaxMind answers 401 without credentials, as the real permalinks do.
		if strings.HasPrefix(r.URL.Path, "/maxmind/") {
			if u, p, ok := r.BasicAuth(); !ok || u != "acct" || p != "key" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		w.Header().Set("Last-Modified", time.Now().Add(-48*time.Hour).UTC().Format(http.TimeFormat))
		if r.Method == http.MethodHead {
			return
		}
		fs.mu.Lock()
		fs.gets[r.URL.Path]++
		fs.mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/maxmind/") {
			_, _ = w.Write(fakeMMDB("GeoLite2 ASN database"))
			return
		}
		_, _ = w.Write(fakeMMDB("iplocate ip-to-asn"))
	}))
	t.Cleanup(srv.Close)
	return srv, fs
}

func newTestUpdater(t *testing.T, srv *httptest.Server, dir string, withCreds bool) *Updater {
	t.Helper()
	cfg := Config{
		Enabled:         true,
		Editions:        []string{"GeoLite2-ASN"},
		Dir:             dir,
		MinAgeBetweenDL: 72 * time.Hour,
		Permalinks:      map[string]string{"GeoLite2-ASN": srv.URL + "/maxmind/asn"},
		IPLocateURLs:    map[string]string{"GeoLite2-ASN": srv.URL + "/iplocate/asn.mmdb"},
	}
	if withCreds {
		cfg.AccountID, cfg.LicenseKey = "acct", "key"
	}
	return New(cfg)
}

func writeState(t *testing.T, dir string, s state) {
	t.Helper()
	u := &Updater{cfg: Config{Dir: dir}}
	if err := u.saveState(&s); err != nil {
		t.Fatal(err)
	}
}

func readState(t *testing.T, dir string) *state {
	t.Helper()
	u := &Updater{cfg: Config{Dir: dir}}
	s, err := u.loadState()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func asnPath(dir string) string { return filepath.Join(dir, "GeoLite2-ASN.mmdb") }

func recent() map[string]time.Time {
	return map[string]time.Time{"GeoLite2-ASN": time.Now().Add(-time.Hour)}
}

func noLog(string, ...any) {}

// A removed file came back only after MinAgeBetweenDL (72 h), because the
// state still held the last download.
func TestCheckOnce_MissingFileIsDownloadedDespiteMinAge(t *testing.T) {
	srv, fs := newFakeServer(t)
	dir := t.TempDir()
	writeState(t, dir, state{LastDownloaded: recent(), Sources: map[string]string{"GeoLite2-ASN": sourceMaxMind}})
	// another edition's file keeps the dir from looking empty (no bootstrap)
	if err := os.WriteFile(filepath.Join(dir, "GeoLite2-City.mmdb"), fakeMMDB("GeoLite2 City database"), 0o644); err != nil {
		t.Fatal(err)
	}

	newTestUpdater(t, srv, dir, true).checkOnce(context.Background(), noLog)

	if fs.get("/maxmind/asn") != 1 {
		t.Fatalf("maxmind GETs = %d, want 1", fs.get("/maxmind/asn"))
	}
	if got := detectSource(asnPath(dir)); got != sourceMaxMind {
		t.Fatalf("installed source = %q, want maxmind", got)
	}
}

// A node that bootstrapped from IPLocate and was given MaxMind credentials
// later kept the IPLocate file until MinAgeBetweenDL passed.
func TestCheckOnce_SourceChangeIsDownloadedDespiteMinAge(t *testing.T) {
	for _, tc := range []struct {
		name    string
		sources map[string]string // nil: state written before Sources existed
	}{
		{"recorded", map[string]string{"GeoLite2-ASN": sourceIPLocate}},
		{"legacy state, read off the file", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, fs := newFakeServer(t)
			dir := t.TempDir()
			if err := os.WriteFile(asnPath(dir), fakeMMDB("iplocate ip-to-asn-20261206.mmdb"), 0o644); err != nil {
				t.Fatal(err)
			}
			writeState(t, dir, state{LastDownloaded: recent(), Sources: tc.sources})

			newTestUpdater(t, srv, dir, true).checkOnce(context.Background(), noLog)

			if fs.get("/maxmind/asn") != 1 {
				t.Fatalf("maxmind GETs = %d, want 1", fs.get("/maxmind/asn"))
			}
			if got := readState(t, dir).Sources["GeoLite2-ASN"]; got != sourceMaxMind {
				t.Fatalf("state source = %q, want maxmind", got)
			}
		})
	}
}

// The fix must not turn MinAgeBetweenDL off: a present file from the same
// source is left alone, also for a state written before Sources existed
// (every MaxMind node of the fleet shares one account's daily download quota).
func TestCheckOnce_SameSourceRespectsMinAge(t *testing.T) {
	for _, tc := range []struct {
		name    string
		creds   bool
		desc    string
		sources map[string]string
	}{
		{"maxmind recorded", true, "GeoLite2 ASN database", map[string]string{"GeoLite2-ASN": sourceMaxMind}},
		{"maxmind legacy state", true, "GeoLite2 ASN database", nil},
		{"iplocate legacy state", false, "iplocate ip-to-asn", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, fs := newFakeServer(t)
			dir := t.TempDir()
			if err := os.WriteFile(asnPath(dir), fakeMMDB(tc.desc), 0o644); err != nil {
				t.Fatal(err)
			}
			writeState(t, dir, state{LastDownloaded: recent(), Sources: tc.sources})

			newTestUpdater(t, srv, dir, tc.creds).checkOnce(context.Background(), noLog)

			if n := fs.get("/maxmind/asn") + fs.get("/iplocate/asn.mmdb"); n != 0 {
				t.Fatalf("GETs = %d, want 0 within MinAgeBetweenDL", n)
			}
			if got, want := readState(t, dir).Sources["GeoLite2-ASN"], map[bool]string{true: sourceMaxMind, false: sourceIPLocate}[tc.creds]; got != want {
				t.Fatalf("state source = %q, want %q (read off the file)", got, want)
			}
		})
	}
}

// With MaxMind refusing (bad key), an empty dir still bootstraps from IPLocate
// and records it, so the next check with working credentials replaces it.
func TestCheckOnce_BootstrapRecordsIPLocate(t *testing.T) {
	srv, fs := newFakeServer(t)
	dir := t.TempDir()
	u := newTestUpdater(t, srv, dir, true)
	u.cfg.LicenseKey = "wrong"

	u.checkOnce(context.Background(), noLog)

	if fs.get("/iplocate/asn.mmdb") != 1 {
		t.Fatalf("iplocate GETs = %d, want 1", fs.get("/iplocate/asn.mmdb"))
	}
	if got := readState(t, dir).Sources["GeoLite2-ASN"]; got != sourceIPLocate {
		t.Fatalf("state source = %q, want iplocate", got)
	}

	// Only the recorded source may trigger this download: the min age is
	// not yet over.
	st := readState(t, dir)
	st.LastDownloaded = recent()
	writeState(t, dir, *st)
	newTestUpdater(t, srv, dir, true).checkOnce(context.Background(), noLog)
	if fs.get("/maxmind/asn") != 1 {
		t.Fatalf("maxmind GETs = %d, want 1 once the key works", fs.get("/maxmind/asn"))
	}
}

// A removed file is bootstrapped from IPLocate while MaxMind refuses, even
// with another edition's file still in the directory.
func TestCheckOnce_MissingFileBootstrapsWithOtherFilesPresent(t *testing.T) {
	srv, fs := newFakeServer(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "GeoLite2-City.mmdb"), fakeMMDB("GeoLite2 City database"), 0o644); err != nil {
		t.Fatal(err)
	}
	u := newTestUpdater(t, srv, dir, true)
	u.cfg.LicenseKey = "revoked"

	u.checkOnce(context.Background(), noLog)

	if fs.get("/iplocate/asn.mmdb") != 1 {
		t.Fatalf("iplocate GETs = %d, want 1", fs.get("/iplocate/asn.mmdb"))
	}
	if !fileExists(asnPath(dir)) {
		t.Fatal("ASN file still missing")
	}
}

func TestDetectSource(t *testing.T) {
	dir := t.TempDir()
	for name, tc := range map[string]struct {
		body []byte
		want string
	}{
		"iplocate": {fakeMMDB("iplocate ip-to-country-20261206.mmdb"), sourceIPLocate},
		"maxmind":  {fakeMMDB("GeoLite2 City database"), sourceMaxMind},
		"no meta":  {[]byte("not an mmdb"), ""},
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, tc.body, 0o644); err != nil {
			t.Fatal(err)
		}
		if got := detectSource(p); got != tc.want {
			t.Errorf("%s: detectSource = %q, want %q", name, got, tc.want)
		}
	}
	if got := detectSource(filepath.Join(dir, "absent")); got != "" {
		t.Errorf("absent: detectSource = %q, want empty", got)
	}
}

func TestCheckOnce_RemovesOnlyOldLeftovers(t *testing.T) {
	srv, _ := newFakeServer(t)
	dir := t.TempDir()
	old := time.Now().Add(-48 * time.Hour)
	mk := func(name string, at time.Time) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
		return p
	}
	gone := []string{mk("GeoLite2-City.mmdb.tmp-352413617", old), mk("GeoLite2-ASN.mmdb.tmp-1", old)}
	keep := []string{
		mk("GeoLite2-City.mmdb.tmp-99", time.Now()), // may still be downloading
		mk("GeoLite2-City.mmdb.tmp-mine", old),
		mk("GeoLite2-City.mmdb.bak", old),
		mk("GeoIP2-ISP.mmdb", old),
	}
	target := mk("operator.mmdb", old)
	link := filepath.Join(dir, "x.mmdb.tmp-7")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	keep = append(keep, target, link)

	newTestUpdater(t, srv, dir, true).checkOnce(t.Context(), noLog)

	for _, p := range gone {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s is still there (err=%v)", filepath.Base(p), err)
		}
	}
	for _, p := range keep {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s was removed: %v", filepath.Base(p), err)
		}
	}
}
