package blocklists

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"cfm/internal/logging"
	"cfm/internal/proxyipfilter"
)

// The last good copy of each NOBAN feed, on disk. An ALLOW feed's addresses
// survive a daemon restart in nft; a NOBAN feed lives in memory only, and an
// empty one protects nobody: with cfm-web unreachable at the restart, the
// customers and monitors on it could be banned until a later fetch works
// (the next try is one interval away).

// NoBanDir is where the daemon keeps them (systemd's StateDirectory).
const NoBanDir = "/var/lib/cfm"

type noBanCopy struct {
	Name string `json:"name"`
	// URLHash, not the URL: it may carry an API key. A copy of another source
	// is not this feed's.
	URLHash string    `json:"url_sha256"`
	SavedAt time.Time `json:"saved_at"`
	V4      []string  `json:"v4"`
	V6      []string  `json:"v6"`
}

// SetNoBanDir sets where the NOBAN feeds' copies are kept. Call before Start.
func (m *Manager) SetNoBanDir(dir string) {
	m.mu.Lock()
	m.noBanDir = dir
	m.mu.Unlock()
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// noBanPath names a feed's copy by a hash of its name: the name is the
// operator's free text.
func noBanPath(dir, name string) string {
	return filepath.Join(dir, "noban_"+sha256Hex(name)[:16]+".json")
}

// saveNoBanLocked writes f's copy. Under m.mu, so a Reload that removed the
// feed is not followed by a late write (the list is small).
func (m *Manager) saveNoBanLocked(f Feed, res *FetchResult) {
	if m.noBanDir == "" {
		return
	}
	b, err := json.Marshal(noBanCopy{Name: f.Name, URLHash: sha256Hex(f.URL), SavedAt: time.Now().UTC(), V4: res.V4, V6: res.V6})
	if err == nil {
		// No MkdirAll: the directory is the package's.
		path := noBanPath(m.noBanDir, f.Name)
		tmp := path + ".tmp"
		if err = os.WriteFile(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, path)
		}
	}
	if err != nil {
		logging.Logf("[feeds] NOBAN feed=%s: its copy was not saved: %v", f.Name, err)
	}
}

// readNoBan reads f's saved copy; false when there is none of the same source.
func readNoBan(dir string, f Feed) (noBanCopy, bool) {
	var c noBanCopy
	b, err := os.ReadFile(noBanPath(dir, f.Name)) // #nosec G304 -- our own state directory, hashed name
	if errors.Is(err, fs.ErrNotExist) {
		return c, false
	}
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if err != nil {
		logging.Logf("[feeds] NOBAN feed=%s: its copy is unreadable: %v", f.Name, err)
		return c, false
	}
	return c, c.Name == f.Name && c.URLHash == sha256Hex(f.URL)
}

// PreloadNoBan publishes the saved copies of the configured NOBAN feeds, and
// removes the copies of feeds no longer configured (a line removed while the
// daemon was down). For the start, before the detectors: the feeds' own first
// fetch comes after them.
func PreloadNoBan(dir string, feeds []Feed) {
	keep := map[string]bool{}
	for _, f := range feeds {
		if f.Type != TypeNoBan {
			continue
		}
		keep[noBanPath(dir, f.Name)] = true
		if c, ok := readNoBan(dir, f); ok {
			proxyipfilter.PrepareNoBanFeed(f.Name, c.V4, c.V6).Publish()
		}
	}
	old, _ := filepath.Glob(filepath.Join(dir, "noban_*.json"))
	for _, path := range old {
		if !keep[path] {
			_ = os.Remove(path)
		}
	}
}

// loadNoBan publishes r's saved copy, if there is one of the same source.
func (m *Manager) loadNoBan(ctx context.Context, r *runner) {
	m.mu.Lock()
	dir := m.noBanDir
	m.mu.Unlock()
	if dir == "" {
		return
	}
	c, ok := readNoBan(dir, r.feed)
	if !ok {
		return
	}
	prep := proxyipfilter.PrepareNoBanFeed(r.feed.Name, c.V4, c.V6)
	m.mu.Lock()
	defer m.mu.Unlock()
	if cur, ok := m.runs[r.feed.Name]; ok && cur == r && ctx.Err() == nil {
		prep.Publish()
		r.noBanN = len(c.V4) + len(c.V6)
		logging.Logf("[feeds] NOBAN feed=%s: %d addresses from the copy of %s, until the first fetch", r.feed.Name, r.noBanN, c.SavedAt.Format(time.RFC3339))
	}
}

// The widest network a NOBAN feed may list. A 0.0.0.0/0 line would end every
// automatic ban on every node that pulls the list.
const noBanMinBits4, noBanMinBits6 = 8, 16

// dropWide removes the networks wider than that from res, and says so.
func dropWide(name string, res *FetchResult) {
	drop := func(in []string, min int) []string {
		var out []string
		for _, s := range in {
			if p, err := netip.ParsePrefix(s); err == nil && p.Bits() < min {
				logging.Logf("[feeds] NOBAN feed=%s: %s is wider than /%d: skipped", name, s, min)
				continue
			}
			out = append(out, s)
		}
		return out
	}
	res.V4, res.V6 = drop(res.V4, noBanMinBits4), drop(res.V6, noBanMinBits6)
}

// dropNoBanLocked removes the copy of a feed the configuration dropped.
func (m *Manager) dropNoBanLocked(name string) {
	if m.noBanDir != "" {
		_ = os.Remove(noBanPath(m.noBanDir, name))
	}
}
