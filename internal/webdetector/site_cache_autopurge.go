package webdetector

// A site's pages go when its owner saves a change (cfm-edge NATIVE-CACHE.md, S4).
//
// cfm-edge says of each request whether it changed its site ($cfm_cache_wrote, in the
// ingest line's "cw"): 1 a save through WordPress' admin or REST API, or WooCommerce's
// API; 2 an order. It does not see a change by cron, by the command line, straight in the
// database, or through admin-ajax.php: the lifetime stays the limit for those.
//
// Pages only: a save changes no static file, whose copies are most of what the cache gives.

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

const (
	siteCacheAutoSaves  = "saves"
	siteCacheAutoOrders = "orders"
	// At most one purge of a site in this time; one asked for sooner is done at
	// its end, so the last save always counts.
	siteCacheAutoEvery = 10 * time.Second
)

func siteCacheAutoPurge(v string) (string, error) {
	switch v = strings.ToLower(strings.TrimSpace(v)); v {
	case "", "off":
		return "", nil
	case siteCacheAutoSaves, siteCacheAutoOrders:
		return v, nil
	}
	return "", fmt.Errorf("unknown auto_purge %q: off, saves or orders", v)
}

// siteCachePresets: a page tier's settings by name. The admin page has the same
// (site-cache-model.js; TestSiteCachePresetsAreThePage).
var siteCachePresets = map[string]struct{ TTL, Stale, AutoPurge string }{
	"safe":   {"60s", "", ""},
	"normal": {"5m", "1h", siteCacheAutoSaves},
	"shop":   {"5m", "1h", siteCacheAutoOrders},
	"long":   {"1h", "6h", siteCacheAutoSaves},
}

func applySiteCachePreset(e *SiteCacheEntry, name string) error {
	if name == "" {
		return nil
	}
	p, ok := siteCachePresets[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return fmt.Errorf("unknown preset %q: %s", siteCacheAuditClip(name, 40), strings.Join(slices.Sorted(maps.Keys(siteCachePresets)), ", "))
	}
	e.Micro = SiteCacheTier{Enabled: true, Recipe: "micro_custom", TTL: p.TTL, Stale: p.Stale}
	e.AutoPurge = p.AutoPurge
	if strings.HasPrefix(e.Host, "*.") {
		e.AutoPurge = "" // not for a wildcard
	}
	return nil
}

// PurgePages gives the site's pages a new version, and leaves its static files. The
// policy was not edited: its UpdatedAt stays.
func (s *siteCacheStore) PurgePages(host string) (int64, bool) {
	e, ok := s.purge(host, func(e *SiteCacheEntry, _ time.Time) {
		e.PageGeneration, e.UpdatedAt = s.nextGenerationLocked(), s.entries[e.Host].UpdatedAt
	})
	return e.PageGeneration, ok
}

type siteCacheAutoPurger struct {
	mu sync.Mutex
	// store is the newest Engine's (a config reload makes a new one, with a store
	// of its own over the same file): a purge that waits must not write what an older
	// one still holds.
	store *siteCacheStore
	sites map[string]*siteCacheAutoSite
}

type siteCacheAutoSite struct {
	last    time.Time // the last purge
	waiting bool      // one is due at last + siteCacheAutoEvery
}

// noteWrote: a request to host changed its site (kind 1 a save, 2 an order).
func (e *Engine) noteWrote(host string, kind int8) {
	if e == nil || e.siteCache == nil || kind <= 0 {
		return
	}
	_, p, ok := e.siteCache.PolicyFor(host)
	if !ok || !p.Micro.Enabled || p.AutoPurge == "" || kind == 2 && p.AutoPurge != siteCacheAutoOrders {
		return
	}
	siteCacheAuto.want(p.Host, time.Now())
}

// (package state: a rebuilt Engine goes on with it)
var siteCacheAuto = siteCacheAutoPurger{sites: map[string]*siteCacheAutoSite{}}

func (a *siteCacheAutoPurger) want(site string, now time.Time) {
	a.mu.Lock()
	st := a.sites[site]
	if st == nil {
		for h, o := range a.sites { // only what still counts
			if !o.waiting && now.Sub(o.last) >= siteCacheAutoEvery {
				delete(a.sites, h)
			}
		}
		st = &siteCacheAutoSite{}
		a.sites[site] = st
	}
	if st.waiting {
		a.mu.Unlock()
		return
	}
	wait := siteCacheAutoEvery - now.Sub(st.last)
	if wait > 0 && !st.last.IsZero() {
		st.waiting = true
		time.AfterFunc(wait, func() { a.purge(site) })
		a.mu.Unlock()
		return
	}
	st.waiting = true
	a.mu.Unlock()
	go a.purge(site) // the store's write is not the log reader's to wait for
}

func (a *siteCacheAutoPurger) purge(site string) {
	a.mu.Lock()
	st, store := a.sites[site], a.store
	if st == nil || !st.waiting || store == nil { // done meanwhile (flush)
		a.mu.Unlock()
		return
	}
	st.last, st.waiting = time.Now(), false // before the purge: a save from here on asks for the next
	a.mu.Unlock()
	if _, ok := store.PurgePages(site); !ok {
		logging.Logf("[webdetector][site-cache] auto-purge of %q failed; its pages stay until their time ends", site)
		return
	}
	siteCacheHist.notePurge(site, time.Now())
}

// use names the store that purges go to from now on.
func (a *siteCacheAutoPurger) use(s *siteCacheStore) {
	a.mu.Lock()
	a.store = s
	a.mu.Unlock()
}

// FlushSiteCacheAutoPurges does the purges that wait, when the daemon stops.
func FlushSiteCacheAutoPurges() {
	a := &siteCacheAuto
	a.mu.Lock()
	var sites []string
	for h, st := range a.sites {
		if st.waiting {
			sites = append(sites, h)
		}
	}
	a.mu.Unlock()
	for _, h := range sites {
		a.purge(h)
	}
}
