package webdetector

import (
	"sync"
	"time"

	"cfm/internal/logging"
)

// crawlerFileBudget bounds how many DISTINCT crawler-file paths one vhost may
// have lifted past its challenge in a window (isCrawlerFileRequest). The
// sitemap grammar is bounded in length, not in count: <type>-sitemap<N>.xml
// alone is an endless supply of names, and Yoast / WordPress core answer an
// unknown one with an uncached PHP 404 render. A real site exposes a few dozen
// sitemaps at most, so past crawlerFileBudgetPaths distinct names in
// crawlerFileBudgetWindow a NEW name is challenged again (names already lifted
// in the window keep passing). One line per vhost per window says so.
//
// The fixed names (robots.txt, ads.txt, llms.txt, humans.txt and the root
// sitemap.xml / sitemap_index.xml / wp-sitemap.xml) never count and never
// stop: they are finite, so one client spraying invented names cannot get
// robots.txt challenged for the rest of the window. The budget bounds the
// distinct names, not the request volume: a name already lifted keeps passing,
// and the volume is the per-IP rules' job (they still count these paths).
const (
	crawlerFileBudgetPaths  = 64
	crawlerFileBudgetWindow = 10 * time.Minute
	crawlerFileBudgetHosts  = 8192
)

// crawlerFileBudgetFree is the finite set of names the budget never counts.
var crawlerFileBudgetFree = map[string]bool{
	"/robots.txt": true, "/llms.txt": true, "/llms-full.txt": true, "/ads.txt": true,
	"/app-ads.txt": true, "/humans.txt": true, "/sitemap.xml": true, "/sitemap_index.xml": true,
	"/sitemap-index.xml": true, "/sitemaps.xml": true, "/wp-sitemap.xml": true,
}

type crawlerFileBudget struct {
	mu         sync.Mutex
	hosts      map[string]*crawlerFileWindow
	fullLogged time.Time // the last "host table full" line (one per window)
}

type crawlerFileWindow struct {
	start  time.Time
	paths  map[string]struct{}
	logged bool
}

// allow reports whether path may be lifted on host now, recording it. Fails
// closed: a full host table (crawlerFileBudgetHosts live windows) lifts
// nothing for a host it does not hold yet.
func (c *crawlerFileBudget) allow(host, path string, now time.Time) bool {
	if crawlerFileBudgetFree[path] {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hosts == nil {
		c.hosts = make(map[string]*crawlerFileWindow)
	}
	w := c.hosts[host]
	if w != nil && now.Sub(w.start) >= crawlerFileBudgetWindow {
		w = nil
	}
	if w == nil {
		if _, held := c.hosts[host]; !held && len(c.hosts) >= crawlerFileBudgetHosts {
			for h, old := range c.hosts {
				if now.Sub(old.start) >= crawlerFileBudgetWindow {
					delete(c.hosts, h)
				}
			}
			if len(c.hosts) >= crawlerFileBudgetHosts {
				if now.Sub(c.fullLogged) >= crawlerFileBudgetWindow {
					c.fullLogged = now
					logging.LogfCHALLENGES("[challenge][vhost] crawler_files_budget hosts=%d full: new hosts' sitemap names are challenged until a window ends",
						len(c.hosts))
				}
				return false
			}
		}
		w = &crawlerFileWindow{start: now, paths: make(map[string]struct{})}
		c.hosts[host] = w
	}
	if _, seen := w.paths[path]; seen {
		return true
	}
	if len(w.paths) >= crawlerFileBudgetPaths {
		if !w.logged {
			w.logged = true
			logging.LogfCHALLENGES("[challenge][vhost] crawler_files_budget host=%s paths=%d window=%s: new crawler-file names are challenged until the window ends",
				host, len(w.paths), crawlerFileBudgetWindow)
		}
		return false
	}
	w.paths[path] = struct{}{}
	return true
}
