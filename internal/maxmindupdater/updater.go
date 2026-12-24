package maxmindupdater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Config struct {
	Enabled         bool
	AccountID       string
	LicenseKey      string
	Editions        []string
	Dir             string
	CheckEvery      time.Duration
	MinAgeBetweenDL time.Duration
	HTTPTimeout     time.Duration
	Permalinks      map[string]string
	IPLocateURLs    map[string]string
	SourceMode      string // optional: "auto" (default), "maxmind", "iplocate"
}

// persisted state to avoid needless downloads
type state struct {
	LastChecked    time.Time            `json:"last_checked"`
	LastDownloaded map[string]time.Time `json:"last_downloaded"`
	LastRemoteDate map[string]time.Time `json:"last_remote_date"`
	ETags          map[string]string    `json:"etags,omitempty"`
	// Sources records where each edition's installed file came from
	// (sourceMaxMind / sourceIPLocate). A file from the other source is
	// replaced at the next check, whatever MinAgeBetweenDL says: a node that
	// bootstrapped from IPLocate and was given MaxMind credentials later used
	// to keep the IPLocate file (country-only) for up to 72 h.
	Sources map[string]string `json:"sources,omitempty"`
}

const (
	sourceMaxMind  = "maxmind"
	sourceIPLocate = "iplocate"
)

// mmdbMetadataMarker starts the metadata section of every .mmdb file.
var mmdbMetadataMarker = []byte("\xab\xcd\xefMaxMind.com")

var (
	dispDate = regexp.MustCompile(`_(\d{8})\.`) // e.g., GeoLite2-City_20250925.tar.gz
)

type Updater struct {
	cfg              Config
	httpc            *http.Client
	mu               sync.Mutex
	bootstrapTriedEd map[string]bool
}

func New(cfg Config) *Updater {
	if cfg.Dir == "" {
		cfg.Dir = "/var/lib/cfm/maxmind"
	}
	if cfg.CheckEvery == 0 {
		cfg.CheckEvery = 24 * time.Hour
	}
	if cfg.MinAgeBetweenDL == 0 {
		cfg.MinAgeBetweenDL = 72 * time.Hour
	}
	if cfg.HTTPTimeout == 0 {
		cfg.HTTPTimeout = 30 * time.Second
	}

	if cfg.Permalinks == nil {
		cfg.Permalinks = map[string]string{
			"GeoLite2-ASN":  "https://download.maxmind.com/geoip/databases/GeoLite2-ASN/download?suffix=tar.gz",
			"GeoLite2-City": "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz",
		}
	}
	if cfg.IPLocateURLs == nil {
		cfg.IPLocateURLs = map[string]string{
			"GeoLite2-ASN":     "https://github.com/iplocate/ip-address-databases/raw/refs/heads/main/ip-to-asn/ip-to-asn.mmdb",
			"GeoLite2-City":    "https://github.com/iplocate/ip-address-databases/raw/refs/heads/main/ip-to-country/ip-to-country.mmdb",
			"GeoLite2-Country": "https://github.com/iplocate/ip-address-databases/raw/refs/heads/main/ip-to-country/ip-to-country.mmdb",
		}
	}

	return &Updater{
		cfg: cfg,
		httpc: &http.Client{
			Timeout: cfg.HTTPTimeout,
			// Default CheckRedirect follows up to 10 redirects – good for R2
		},
		bootstrapTriedEd: map[string]bool{},
	}
}

func (u *Updater) useMaxMindSource() bool {
	switch strings.ToLower(strings.TrimSpace(u.cfg.SourceMode)) {
	case "maxmind":
		return true
	case "iplocate":
		return false
	default:
		return u.cfg.AccountID != "" && u.cfg.LicenseKey != ""
	}
}

// currentSource names the source sourceURL downloads from.
func (u *Updater) currentSource() string {
	if u.useMaxMindSource() {
		return sourceMaxMind
	}
	return sourceIPLocate
}

func (u *Updater) sourceURL(edition string) string {
	if u.useMaxMindSource() {
		return u.cfg.Permalinks[edition]
	}
	return u.cfg.IPLocateURLs[edition]
}

func (u *Updater) Run(ctx context.Context, logf func(string, ...any)) error {
	if !u.cfg.Enabled {
		return nil
	}
	if err := os.MkdirAll(u.cfg.Dir, 0o755); err != nil {
		return err
	}

	ticker := time.NewTicker(u.cfg.CheckEvery)
	defer ticker.Stop()

	// run once at start
	u.checkOnce(ctx, logf)

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			u.checkOnce(ctx, logf)
		}
	}
}

func (u *Updater) checkOnce(ctx context.Context, logf func(string, ...any)) {
	u.mu.Lock()
	defer u.mu.Unlock()

	u.removeStaleTemps(time.Now(), logf)

	st, _ := u.loadState()
	if st == nil {
		st = &state{
			LastDownloaded: map[string]time.Time{},
			LastRemoteDate: map[string]time.Time{},
			ETags:          map[string]string{},
		}
	}
	if st.Sources == nil {
		st.Sources = map[string]string{}
	}
	cur := u.currentSource()

	for _, ed := range u.cfg.Editions {
		path := filepath.Join(u.cfg.Dir, canonicalOutputName(ed))
		missing := !fileExists(path)
		// Bootstrap from IPLocate when THIS edition has no file: with the
		// whole-directory test, a removed City file stayed missing while the
		// MaxMind HEAD failed, because the ASN file was still there.
		bootstrapNeeded := missing
		url := u.sourceURL(ed)
		if url == "" {
			logf("[maxmind] no source URL for edition %s; skipping", ed)
			if u.tryBootstrapFromIPLocate(ctx, logf, ed, bootstrapNeeded, "no primary source URL configured") {
				st.Sources[ed] = sourceIPLocate
			}
			continue
		}

		remoteDate, etag, err := u.head(ctx, url)
		if err != nil {
			logf("[maxmind] HEAD %s failed for %s: %v", url, ed, err)
			if u.tryBootstrapFromIPLocate(ctx, logf, ed, bootstrapNeeded, "HEAD failed") {
				st.Sources[ed] = sourceIPLocate
			}
			continue
		}

		st.LastChecked = time.Now()
		if !remoteDate.IsZero() {
			st.LastRemoteDate[ed] = remoteDate
		}
		if etag != "" {
			st.ETags[ed] = etag
		}

		// decide if we should download
		lastDL := st.LastDownloaded[ed]
		minAgeOK := time.Since(lastDL) >= u.cfg.MinAgeBetweenDL
		newer := remoteDate.IsZero() || remoteDate.After(lastDL)

		// A missing file, or one from the other source, is replaced now:
		// MinAgeBetweenDL only spaces out refreshes of a file that is there
		// (it once left a node with no geo database for up to 72 h after its
		// files were removed, because the state still held the old lastDL).
		have := st.Sources[ed]
		if have == "" && !missing {
			// State written before Sources existed: read it off the file.
			if have = detectSource(path); have != "" {
				st.Sources[ed] = have
			}
		}
		reason := ""
		switch {
		case missing:
			reason = "file missing"
		case have != "" && have != cur:
			reason = "source changed " + have + " -> " + cur
		case !minAgeOK || !newer:
			// Nothing to do
			continue
		}

		if reason != "" {
			logf("[maxmind] updating %s now (%s; lastDL=%v)", ed, reason, lastDL)
		} else {
			logf("[maxmind] updating %s (lastDL=%v, remoteDate=%v)", ed, lastDL, remoteDate)
		}
		if err := u.downloadAndInstall(ctx, url, ed); err != nil {
			logf("[maxmind] download/install failed for %s: %v", ed, err)
			if u.tryBootstrapFromIPLocate(ctx, logf, ed, bootstrapNeeded, "download failed") {
				st.Sources[ed] = sourceIPLocate
			}
			continue
		}
		st.LastDownloaded[ed] = time.Now()
		st.Sources[ed] = cur
	}

	if err := u.saveState(st); err != nil {
		logf("[maxmind] save state error: %v", err)
	}
}

func (u *Updater) head(ctx context.Context, url string) (time.Time, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return time.Time{}, "", err
	}
	if u.useMaxMindSource() {
		req.SetBasicAuth(u.cfg.AccountID, u.cfg.LicenseKey)
	}
	resp, err := u.httpc.Do(req)
	if err != nil {
		return time.Time{}, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return time.Time{}, "", fmt.Errorf("status %d", resp.StatusCode)
	}

	// Prefer Last-Modified; fall back to filename date in Content-Disposition
	var remoteDate time.Time
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			remoteDate = t
		}
	}
	if remoteDate.IsZero() {
		if cd := resp.Header.Get("Content-Disposition"); cd != "" {
			if m := dispDate.FindStringSubmatch(cd); len(m) == 2 {
				if t, err := time.Parse("20060102", m[1]); err == nil {
					remoteDate = t
				}
			}
		}
	}

	etag := resp.Header.Get("ETag")
	return remoteDate, etag, nil
}

func (u *Updater) downloadAndInstall(ctx context.Context, url, edition string) error {
	return u.downloadAndInstallWithAuth(ctx, url, edition, u.useMaxMindSource())
}

func (u *Updater) downloadAndInstallWithAuth(ctx context.Context, url, edition string, useMaxMindAuth bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}

	if useMaxMindAuth {
		req.SetBasicAuth(u.cfg.AccountID, u.cfg.LicenseKey)
	}
	resp, err := u.httpc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}

	outBase := canonicalOutputName(edition)
	outPath := filepath.Join(u.cfg.Dir, outBase)

	if isTarGZResponse(resp, url) {
		return extractFromTarGZ(resp.Body, u.cfg.Dir, outBase, outPath, edition)
	}
	return streamToAtomicFile(resp.Body, u.cfg.Dir, outBase, outPath)
}

// tryBootstrapFromIPLocate reports whether it installed an IPLocate file.
func (u *Updater) tryBootstrapFromIPLocate(ctx context.Context, logf func(string, ...any), edition string, bootstrapNeeded bool, reason string) bool {
	if !bootstrapNeeded {
		return false
	}
	if u.useMaxMindSource() == false {
		return false
	}
	if u.bootstrapTriedEd[edition] {
		return false
	}
	fallbackURL := u.cfg.IPLocateURLs[edition]
	if fallbackURL == "" {
		return false
	}

	u.bootstrapTriedEd[edition] = true
	logf("[maxmind] bootstrap fallback to IPLocate for %s (%s): %s", edition, reason, fallbackURL)
	if err := u.downloadAndInstallWithAuth(ctx, fallbackURL, edition, false); err != nil {
		logf("[maxmind] bootstrap IPLocate download failed for %s: %v", edition, err)
		return false
	}
	logf("[maxmind] bootstrap IPLocate download succeeded for %s", edition)
	return true
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode().IsRegular()
}

// detectSource tells an IPLocate .mmdb from a MaxMind one by the metadata at
// the end of the file (IPLocate's description names it). "" when the file
// cannot be read or holds no metadata.
func detectSource(path string) string {
	f, err := os.Open(path) // #nosec G304 -- the updater's own output file
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return ""
	}
	const tail = 128 << 10 // the metadata section is at most 128 KiB
	off := fi.Size() - tail
	if off < 0 {
		off = 0
	}
	buf := make([]byte, fi.Size()-off)
	if _, err := f.ReadAt(buf, off); err != nil && !errors.Is(err, io.EOF) {
		return ""
	}
	i := bytes.LastIndex(buf, mmdbMetadataMarker)
	if i < 0 {
		return ""
	}
	if bytes.Contains(bytes.ToLower(buf[i:]), []byte("iplocate")) {
		return sourceIPLocate
	}
	return sourceMaxMind
}

func canonicalOutputName(edition string) string {
	switch edition {
	case "GeoLite2-ASN":
		return "GeoLite2-ASN.mmdb"
	case "GeoLite2-City", "GeoLite2-Country":
		return "GeoLite2-City.mmdb"
	default:
		return edition + ".mmdb"
	}
}

func isTarGZResponse(resp *http.Response, sourceURL string) bool {
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "gzip") {
		return true
	}
	if cd := strings.ToLower(resp.Header.Get("Content-Disposition")); strings.Contains(cd, ".tar.gz") {
		return true
	}
	return strings.Contains(strings.ToLower(sourceURL), ".tar.gz")
}

func extractFromTarGZ(r io.Reader, dir, outBase, outPath, edition string) error {
	gr, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.FileInfo().IsDir() || !strings.HasSuffix(hdr.Name, ".mmdb") {
			continue
		}
		return streamToAtomicFile(tr, dir, outBase, outPath)
	}
	return fmt.Errorf("no .mmdb found in archive for %s", edition)
}

// tempName matches what streamToAtomicFile's os.CreateTemp makes, nothing else.
var tempName = regexp.MustCompile(`\.mmdb\.tmp-[0-9]+$`)

// staleTempAge is far past any download that can still be running (each is
// bounded by HTTPTimeout).
const staleTempAge = time.Hour

// removeStaleTemps deletes the temporary files of downloads that a daemon
// stop cut short. Nothing else ever removed them: seven, about 270 MB, sat on
// four nodes in December 2026. Best effort.
func (u *Updater) removeStaleTemps(now time.Time, logf func(string, ...any)) {
	ents, err := os.ReadDir(u.cfg.Dir)
	if err != nil {
		return
	}
	age := max(staleTempAge, 2*u.cfg.HTTPTimeout)
	for _, ent := range ents {
		if !tempName.MatchString(ent.Name()) || !ent.Type().IsRegular() {
			continue
		}
		fi, err := ent.Info()
		if err != nil || now.Sub(fi.ModTime()) < age {
			continue
		}
		if err := os.Remove(filepath.Join(u.cfg.Dir, ent.Name())); err != nil {
			logf("[maxmind] cannot remove the leftover %s: %v", ent.Name(), err)
			continue
		}
		logf("[maxmind] removed the leftover of an interrupted download: %s (%d bytes, %s)",
			ent.Name(), fi.Size(), fi.ModTime().Format("2006-01-02"))
	}
}

func streamToAtomicFile(r io.Reader, dir, outBase, outPath string) error {
	tmp, err := os.CreateTemp(dir, outBase+".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := io.Copy(tmp, r); err != nil {
		cerr := tmp.Close()
		rerr := os.Remove(tmpPath)
		return errors.Join(err, cerr, rerr)
	}
	if err := tmp.Chmod(0o644); err != nil { /* non-fatal */
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		if rerr := os.Remove(tmpPath); rerr != nil {
			return errors.Join(err, rerr)
		}
		return err
	}
	return nil
}

func (u *Updater) statePath() string { return filepath.Join(u.cfg.Dir, ".state.json") }

func (u *Updater) loadState() (*state, error) {
	b, err := os.ReadFile(u.statePath())
	if err != nil {
		return nil, err
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if s.LastDownloaded == nil {
		s.LastDownloaded = map[string]time.Time{}
	}
	if s.LastRemoteDate == nil {
		s.LastRemoteDate = map[string]time.Time{}
	}
	if s.ETags == nil {
		s.ETags = map[string]string{}
	}
	return &s, nil
}

func (u *Updater) saveState(s *state) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := u.statePath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, u.statePath())
}
