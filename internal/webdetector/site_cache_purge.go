package webdetector

// Purging one path of a site's cache, or all that starts with one. As a purge of the
// whole site it is a new version in the cache's key (SiteCacheEntry.Generation), here
// for the paths alone: nothing is looked for on the disk, and the old copies age out.
//
// The edge takes, for a request, the greatest version of its site and of the purged
// paths it falls under (cfm_cache.lua gen_of; cfm-edge's cfm_cache version_of).
// Versions only go up, all sites' together, so the greatest is the last purge.

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// SiteCachePath is one purged path. Path is the decoded path of a request ($uri)
// with every byte but the plain ones as %XX; a * at its end: all that starts with it.
type SiteCachePath struct {
	Path       string `json:"path"`
	Generation int64  `json:"gen"`
}

const (
	// A purge is kept for as long as an old copy may be there: a static file's
	// stays 7 days after its last request (cfm_static's inactive), a page's one.
	siteCachePathKeep = 8 * 24 * time.Hour
	// With more, the next one purges the site.
	maxSiteCachePaths    = 64
	maxSiteCachePathSize = 1024
)

// siteCachePurgePath reads what an operator gives, a path or a URL of the site, in the
// form that is stored. The query does not count: a purge takes every query of the
// path. all: the whole site is meant.
func siteCachePurgePath(in string) (path string, all bool, err error) {
	s := strings.TrimSpace(in)
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			s = rest[j:]
		} else {
			s = "/"
		}
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	if !strings.HasPrefix(s, "/") {
		return "", false, errors.New("a path starts with /")
	}
	s, starts := strings.CutSuffix(s, "*")
	raw, err := url.PathUnescape(s)
	if err != nil {
		return "", false, fmt.Errorf("not a path: %w", err)
	}
	if strings.IndexByte(raw, 0) >= 0 {
		return "", false, errors.New("not a path: it holds a zero byte")
	}
	// as nginx reads a request's path: // is /, and . and .. are followed
	var parts []string
	seg := strings.Split(raw[1:], "/")
	for i, p := range seg {
		last := i == len(seg)-1
		switch {
		case p == "." || p == "..":
			if p == ".." {
				if len(parts) == 0 {
					return "", false, errors.New("the path leaves the site")
				}
				parts = parts[:len(parts)-1]
			}
			if last {
				parts = append(parts, "")
			}
		case p == "" && !last: // //
		default:
			parts = append(parts, p)
		}
	}
	raw = "/" + strings.Join(parts, "/")
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("/-_.~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	if b.Len() > maxSiteCachePathSize {
		return "", false, fmt.Errorf("longer than %d characters", maxSiteCachePathSize)
	}
	if starts {
		return b.String() + "*", b.String() == "/", nil
	}
	return b.String(), false, nil
}

// siteCachePathCovers: every request p takes, by takes.
func siteCachePathCovers(by, p string) bool {
	prefix, starts := strings.CutSuffix(by, "*")
	return by == p || starts && strings.HasPrefix(strings.TrimSuffix(p, "*"), prefix)
}

// liveSiteCachePaths are the purges an old copy may still be there for.
func liveSiteCachePaths(in []SiteCachePath, now time.Time) []SiteCachePath {
	var out []SiteCachePath
	for _, p := range in {
		if p.Generation > now.Add(-siteCachePathKeep).UnixMilli() {
			out = append(out, p)
		}
	}
	return out
}

// checkSiteCachePaths: a stored purge that cannot be read must not be lost; its site is
// purged whole then (the load issues a new generation for a 0).
func checkSiteCachePaths(e *SiteCacheEntry) {
	for _, p := range e.Purged {
		if path, _, err := siteCachePurgePath(p.Path); err != nil || path != p.Path || p.Generation <= 0 {
			e.Purged, e.Generation = nil, 0
			return
		}
	}
}

// PurgePath issues a new version for a path of host, in the form siteCachePurgePath
// gives. false: there is no such policy, or it could not be saved.
func (s *siteCacheStore) PurgePath(host, path string) (SiteCacheEntry, bool) {
	return s.purge(host, func(e *SiteCacheEntry, now time.Time) {
		var kept []SiteCachePath
		for _, p := range liveSiteCachePaths(e.Purged, now) {
			if !siteCachePathCovers(path, p.Path) {
				kept = append(kept, p)
			}
		}
		if len(kept) >= maxSiteCachePaths {
			e.Generation, e.Purged = s.nextGenerationLocked(), nil
			return
		}
		e.Purged = append(kept, SiteCachePath{Path: path, Generation: s.nextGenerationLocked()})
	})
}
