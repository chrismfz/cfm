package acctforensics

// wporg.go — the wordpress.org checksum source with an on-disk cache. A
// release's checksums never change, so a fetched set is kept; "none
// published" is kept for an hour (a new release's checksums can appear
// minutes after it).

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// WPOrgSource fetches from api.wordpress.org (core) and
// downloads.wordpress.org (plugins).
type WPOrgSource struct {
	// CacheDir holds the fetched sets (root-owned, 0700); empty: no cache.
	CacheDir string
	// Client defaults to a client with a 5 s timeout that follows a
	// redirect only to https on wordpress.org.
	Client *http.Client
	// CoreURL and PluginURL default to wordpress.org's endpoints (tests
	// point them at a local server).
	CoreURL   string
	PluginURL string
	// ThemeURL defaults to wordpress.org's theme downloads (a zip per
	// release: wordpress.org publishes no theme checksums).
	ThemeURL string
	// NoneTTL is how long "none published" is cached (default 1 h).
	NoneTTL time.Duration
	// InfoURL defaults to wordpress.org's plugin information API.
	InfoURL string
	// MaxAge: cache files older than this are pruned (default 90 days; a
	// set still in use is fetched again).
	MaxAge time.Duration

	pruneMu   sync.Mutex
	lastPrune time.Time
}

const (
	defaultCoreURL   = "https://api.wordpress.org/core/checksums/1.0/"
	defaultPluginURL = "https://downloads.wordpress.org/plugin-checksums/"
	defaultInfoURL   = "https://api.wordpress.org/plugins/info/1.2/"
	maxChecksumBody  = 16 << 20
	defaultThemeURL  = "https://downloads.wordpress.org/theme/"
	// maxThemeZip, maxThemeUnzipped bound one theme release (the bundled
	// ones are a few MB; their fonts make the largest).
	maxThemeZip      = 32 << 20
	maxThemeUnzipped = 128 << 20
)

var md5HexRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

// cachedSet is the cache file: Files nil means none published.
type cachedSet struct {
	Fetched time.Time           `json:"fetched"`
	Files   map[string][]string `json:"files"`
}

func (s *WPOrgSource) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return &http.Client{Timeout: 5 * time.Second, CheckRedirect: wporgRedirect}
}

// wporgRedirect keeps a redirect on https wordpress.org hosts: the answer
// decides what reads as clean.
func wporgRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("too many redirects")
	}
	h := strings.ToLower(req.URL.Hostname())
	if req.URL.Scheme != "https" || (h != "wordpress.org" && !strings.HasSuffix(h, ".wordpress.org")) {
		return fmt.Errorf("redirect to %s refused", req.URL.Redacted())
	}
	return nil
}

// StatusError is an answer other than 200 or 404: the source was reached.
type StatusError struct {
	Host string
	Code int
}

func (e *StatusError) Error() string { return fmt.Sprintf("%s: http %d", e.Host, e.Code) }

func (s *WPOrgSource) noneTTL() time.Duration {
	if s.NoneTTL > 0 {
		return s.NoneTTL
	}
	return time.Hour
}

// Core implements ChecksumSource.
func (s *WPOrgSource) Core(ctx context.Context, version, locale string) (map[string][]string, error) {
	if !versionRe.MatchString(version) || !localeRe.MatchString(locale) {
		return nil, fmt.Errorf("bad version or locale")
	}
	base := s.CoreURL
	if base == "" {
		base = defaultCoreURL
	}
	u := base + "?" + url.Values{"version": {version}, "locale": {locale}}.Encode()
	return s.cached(ctx, filepath.Join("core", locale, version+".json"), u, maxChecksumBody, func(b []byte) (map[string][]string, error) {
		var r struct {
			Checksums json.RawMessage `json:"checksums"`
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, err
		}
		if string(bytes.TrimSpace(r.Checksums)) == "false" {
			// {"checksums": false}: no such release/locale.
			return nil, nil
		}
		var files map[string]string
		if err := json.Unmarshal(r.Checksums, &files); err != nil || files == nil {
			// Any other shape (an error object, a changed API) is not
			// "none published": it is not known, and not cached.
			return nil, fmt.Errorf("unexpected core checksums answer")
		}
		out := make(map[string][]string, len(files))
		for k, v := range files {
			out[k] = []string{v}
		}
		return out, nil
	})
}

// Plugin implements ChecksumSource.
func (s *WPOrgSource) Plugin(ctx context.Context, slug, version string) (map[string][]string, error) {
	if !slugRe.MatchString(slug) || !versionRe.MatchString(version) {
		return nil, fmt.Errorf("bad slug or version")
	}
	base := s.PluginURL
	if base == "" {
		base = defaultPluginURL
	}
	u := base + url.PathEscape(slug) + "/" + url.PathEscape(version) + ".json"
	return s.cached(ctx, filepath.Join("plugins", slug, version+".json"), u, maxChecksumBody, func(b []byte) (map[string][]string, error) {
		var r struct {
			Files map[string]struct {
				MD5 json.RawMessage `json:"md5"`
			} `json:"files"`
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, err
		}
		if len(r.Files) == 0 {
			return nil, nil
		}
		out := make(map[string][]string, len(r.Files))
		for k, v := range r.Files {
			// md5 is a string, or a list when the release was rebuilt.
			// Anything else (null, an object, empty) keeps the file with no
			// sum: it is the release's, not an extra, and compare reports
			// it as not hashed.
			sums := []string{}
			var one string
			var many []string
			switch {
			case json.Unmarshal(v.MD5, &one) == nil:
				many = []string{one}
			case json.Unmarshal(v.MD5, &many) == nil:
			}
			for _, m := range many {
				if md5HexRe.MatchString(m) {
					sums = append(sums, m)
				}
			}
			out[k] = sums
		}
		return out, nil
	})
}

// PluginKnown implements PluginDirectory: whether slug is a wordpress.org
// plugin (its information API answers 404 for one that is not).
func (s *WPOrgSource) PluginKnown(ctx context.Context, slug string) (bool, error) {
	if !slugRe.MatchString(slug) {
		return false, fmt.Errorf("bad slug")
	}
	base := s.InfoURL
	if base == "" {
		base = defaultInfoURL
	}
	q := url.Values{"action": {"plugin_information"}, "request[slug]": {slug}}
	for _, f := range []string{"sections", "description", "versions", "reviews", "screenshots", "banners", "contributors", "ratings"} {
		q.Set("request[fields]["+f+"]", "0")
	}
	m, err := s.cached(ctx, filepath.Join("plugins", slug, "_known.json"), base+"?"+q.Encode(), maxChecksumBody, func(b []byte) (map[string][]string, error) {
		var r struct {
			Slug  string `json:"slug"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, err
		}
		if r.Slug != slug {
			return nil, fmt.Errorf("unexpected plugin information answer")
		}
		return map[string][]string{"slug": {slug}}, nil
	})
	return m != nil, err
}

// Theme implements ThemeSource: the md5 of every file of a theme release,
// from its zip on downloads.wordpress.org (none: a 404).
func (s *WPOrgSource) Theme(ctx context.Context, slug, version string) (map[string][]string, error) {
	if !slugRe.MatchString(slug) || !versionRe.MatchString(version) {
		return nil, fmt.Errorf("bad slug or version")
	}
	base := s.ThemeURL
	if base == "" {
		base = defaultThemeURL
	}
	u := base + url.PathEscape(slug+"."+version) + ".zip"
	return s.cached(ctx, filepath.Join("themes", slug, version+".json"), u, maxThemeZip, func(b []byte) (map[string][]string, error) {
		return themeZipSums(b, slug)
	})
}

// themeZipSums hashes a theme zip's files under <slug>/, keyed by their
// path in the theme.
func themeZipSums(b []byte, slug string) (map[string][]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	var total int64
	for _, f := range zr.File {
		rel, ok := strings.CutPrefix(f.Name, slug+"/")
		if !ok || rel == "" || strings.HasSuffix(rel, "/") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		h := md5.New()
		n, err := io.Copy(h, io.LimitReader(rc, maxThemeUnzipped-total+1))
		rc.Close()
		if err != nil {
			return nil, err
		}
		if total += n; total > maxThemeUnzipped {
			return nil, fmt.Errorf("theme zip larger than %d MB unpacked", maxThemeUnzipped>>20)
		}
		out[rel] = []string{hex.EncodeToString(h.Sum(nil))}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("theme zip holds no %s/ files", slug)
	}
	return out, nil
}

func (s *WPOrgSource) cached(ctx context.Context, key, u string, limit int64, parse func([]byte) (map[string][]string, error)) (map[string][]string, error) {
	var path string
	if s.CacheDir != "" {
		path = filepath.Join(s.CacheDir, key)
		if b, err := os.ReadFile(path); err == nil {
			var c cachedSet
			if json.Unmarshal(b, &c) == nil && (c.Files != nil || time.Since(c.Fetched) < s.noneTTL()) {
				return c.Files, nil
			}
		}
	}
	files, err := s.fetch(ctx, u, limit, parse)
	if err != nil {
		return nil, err
	}
	if path != "" {
		s.prune()
		// A failed write costs only the next call a fetch.
		_ = writeCache(path, cachedSet{Fetched: time.Now().UTC(), Files: files})
	}
	return files, nil
}

func (s *WPOrgSource) fetch(ctx context.Context, u string, limit int64, parse func([]byte) (map[string][]string, error)) (map[string][]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "cfm-wp-checksums")
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &StatusError{Host: req.URL.Host, Code: resp.StatusCode}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: answer larger than %d MB", req.URL.Host, limit>>20)
	}
	files, err := parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", req.URL.Host, err)
	}
	return files, nil
}

// prune removes cache files older than MaxAge, and the directories left
// empty, at most once a day per source. Best effort: the cache only saves
// fetches (a directory removed under a concurrent write costs that write).
func (s *WPOrgSource) prune() {
	s.pruneMu.Lock()
	if time.Since(s.lastPrune) < 24*time.Hour {
		s.pruneMu.Unlock()
		return
	}
	s.lastPrune = time.Now()
	s.pruneMu.Unlock()
	maxAge := s.MaxAge
	if maxAge <= 0 {
		maxAge = 90 * 24 * time.Hour
	}
	cutoff := time.Now().Add(-maxAge)
	var dirs []string
	_ = filepath.WalkDir(s.CacheDir, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
		case d.IsDir():
			if p != s.CacheDir {
				dirs = append(dirs, p)
			}
		case d.Type().IsRegular():
			if info, err := d.Info(); err == nil && info.ModTime().Before(cutoff) {
				_ = os.Remove(p)
			}
		}
		return nil
	})
	// Deepest first; a directory that is not empty stays.
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Remove(dirs[i])
	}
}

func writeCache(path string, c cachedSet) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}
