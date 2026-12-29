// internal/webdetector/site_cache_stats.go
//
// Site Cache — per-vhost stats, both tiers (design §11.2): the cache's word on
// each answered request (HIT/MISS/BYPASS/…) per armed vhost, counted from the
// edge's log lines (noteSiteCache; the edge counted them itself until 2026-12-29).
// The /api/v1/site-cache/stats endpoint + the MCP site_cache_stats tool read it.
//
// A live view: totals since the daemon started, in memory (an Engine rebuild
// keeps them). By the hour and across restarts: site_cache_history.go.

package webdetector

import (
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// siteCacheStatsStore maps a policy's host -> cache status -> count.
type siteCacheStatsStore struct {
	mu        sync.RWMutex
	hosts     map[string]map[string]int
	lastPrune time.Time
}

func newSiteCacheStatsStore() *siteCacheStatsStore {
	return &siteCacheStatsStore{hosts: make(map[string]map[string]int)}
}

// siteCacheStatsAll is the daemon's: an Engine rebuild keeps it.
var siteCacheStatsAll = newSiteCacheStatsStore()

const (
	maxSiteCacheStatsHosts = maxSiteCacheEntries // only armed policies are counted
	siteCacheStatsPruneGap = 5 * time.Minute
)

// siteCacheStatuses: the log line's letters (configs/lua/log-cfm.lua CACHE_STATUS).
var siteCacheStatuses = map[byte]string{
	'h': "HIT", 'm': "MISS", 'b': "BYPASS", 'e': "EXPIRED", 's': "STALE", 'u': "UPDATING", 'r': "REVALIDATED",
}

// count books one answered request of an armed policy; false when there is no
// room for its host.
func (s *siteCacheStatsStore) count(host string, status byte) bool {
	name, ok := siteCacheStatuses[status]
	if !ok {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.hosts[host]
	if c == nil {
		if len(s.hosts) >= maxSiteCacheStatsHosts {
			return false
		}
		c = map[string]int{}
		s.hosts[host] = c
	}
	c[name]++
	return true
}

// maybePrune drops, at most once per siteCacheStatsPruneGap, the rows of keys
// armed() no longer holds (the read paths hide them already). armed is called
// only when a prune is due.
func (s *siteCacheStatsStore) maybePrune(now time.Time, armed func() map[string]struct{}) int {
	s.mu.Lock()
	if now.Sub(s.lastPrune) < siteCacheStatsPruneGap {
		s.mu.Unlock()
		return 0
	}
	s.lastPrune = now
	s.mu.Unlock()
	keep := armed() // outside s.mu: it takes the policy store's lock
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for h := range s.hosts {
		if _, ok := keep[h]; !ok {
			delete(s.hosts, h)
			n++
		}
	}
	return n
}

// Get returns a copy of one host's counts (nil if never seen).
func (s *siteCacheStatsStore) Get(host string) map[string]int {
	host = strings.ToLower(strings.TrimSpace(host))
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.hosts[host]
	if c == nil {
		return nil
	}
	cp := make(map[string]int, len(c))
	for k, v := range c {
		cp[k] = v
	}
	return cp
}

// Hosts returns a copy of every host's counts.
func (s *siteCacheStatsStore) Hosts() map[string]map[string]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]map[string]int, len(s.hosts))
	for h, c := range s.hosts {
		cp := make(map[string]int, len(c))
		for k, v := range c {
			cp[k] = v
		}
		out[h] = cp
	}
	return out
}

// SiteCacheStatsRow is one vhost's cache effectiveness (counts since the daemon
// started). hit_ratio_pct is a STRICT hit ratio —
// hit / cacheable_total, cacheable_total = hit+miss+expired+stale+updating+
// revalidated (BYPASS excluded: a bypassed request never had a chance to hit) —
// Note STALE / UPDATING /
// REVALIDATED are ALSO served from cache but sit in the denominator only, so on
// a vhost that leans on stale-while-revalidate the strict ratio understates the
// real cache benefit; read the full HIT/MISS/EXPIRED/STALE/UPDATING breakdown,
// not just the one number.
type SiteCacheStatsRow struct {
	Host           string  `json:"host"`
	Total          int     `json:"total"`
	Hit            int     `json:"hit"`
	Miss           int     `json:"miss"`
	Bypass         int     `json:"bypass"`
	Expired        int     `json:"expired"`
	Stale          int     `json:"stale"`
	Updating       int     `json:"updating"`
	Revalidated    int     `json:"revalidated"`
	CacheableTotal int     `json:"cacheable_total"`
	HitRatioPct    float64 `json:"hit_ratio_pct"`
}

func siteCacheStatsRow(host string, c map[string]int) SiteCacheStatsRow {
	g := func(k string) int {
		if v, ok := c[k]; ok && v > 0 {
			return v
		}
		return 0
	}
	hit, miss, bypass := g("HIT"), g("MISS"), g("BYPASS")
	expired, stale, updating, reval := g("EXPIRED"), g("STALE"), g("UPDATING"), g("REVALIDATED")
	cacheable := hit + miss + expired + stale + updating + reval
	ratio := 0.0
	if cacheable > 0 {
		ratio = math.Round(float64(hit)/float64(cacheable)*1000) / 10
	}
	total := cacheable + bypass
	return SiteCacheStatsRow{
		Host: host, Total: total, Hit: hit, Miss: miss, Bypass: bypass,
		Expired: expired, Stale: stale, Updating: updating, Revalidated: reval,
		CacheableTotal: cacheable, HitRatioPct: ratio,
	}
}

// armedCacheKeys is the set of currently-armed policy keys (exact hosts +
// "*.suffix" patterns with at least one ENABLED tier) — the same keys the
// stats are counted under. The stats read paths filter on it because the counts of a
// vhost stay for a while after it is unarmed: the policy store says what is still live.
// A stored but all-off policy (an opt-out) is NOT armed: it used to count, so
// a vhost turned off kept showing its old counts as live.
func (e *Engine) armedCacheKeys() map[string]struct{} {
	if e == nil || e.siteCache == nil {
		return nil
	}
	list := e.siteCache.List()
	out := make(map[string]struct{}, len(list))
	for _, ent := range list {
		if !ent.Static.Enabled && !ent.Micro.Enabled {
			continue
		}
		out[strings.ToLower(ent.Host)] = struct{}{}
		if t := siteCacheTwin(ent.Host); t != "" && e.siteCache.Owner(t) == ent.Host {
			out[t] = struct{}{}
		}
	}
	return out
}

// SiteCacheStatsHost returns one vhost's cache stats row. `host` may be a
// concrete sub-host of a wildcard-armed vhost — it resolves to the policy key
// the edge counts it under (siteCacheStore.StatsKeyFor, the Go mirror of
// policy_key_for: its exact policy, else the most specific wildcard in the
// feed — nothing when that one, or the exact policy, is an opt-out).
// ok=false if the edge counts nothing for it (unarmed, an opt-out, out of the
// caller's scope) or has not reported counts yet. It used to walk every
// covering key until one held counts, which could hand back a broader
// wildcard's — or, for an exact host with no counts yet, its wildcard's —
// numbers as this host's.
//
// scope is the caller's vhost allowlist (nil = admin/loopback): a scoped
// caller resolves only to a policy key inside it. A "*.suffix" key aggregates
// EVERY sub-host under the pattern — other tenants' vhosts included — so a
// tenant asking about its own a.example.com must not be handed the counts of
// an admin's *.example.com (it used to be). The scope match is literal, as on
// every site-cache endpoint: a token whose scope holds "*.example.com" itself
// (a cPanel wildcard subdomain the account owns) does see that key.
func (e *Engine) SiteCacheStatsHost(host string, scope map[string]struct{}) (SiteCacheStatsRow, bool) {
	if e == nil || e.siteCacheStats == nil || e.siteCache == nil {
		return SiteCacheStatsRow{}, false
	}
	key, ok := e.siteCache.StatsKeyFor(host)
	if !ok || !vhostAllowed(key, scope) {
		return SiteCacheStatsRow{}, false
	}
	key = e.siteCache.Owner(key)
	if !vhostAllowed(key, scope) { // the site's other name has the row
		return SiteCacheStatsRow{}, false
	}
	for _, row := range e.SiteCacheStatsAll() {
		if row.Host == key {
			return row, true
		}
	}
	return SiteCacheStatsRow{}, false
}

// SiteCacheStatsAll returns the stats row for every CURRENTLY-ARMED vhost the
// edge has reported, sorted by host. Rows for vhosts unarmed since their last
// push are dropped (see armedCacheKeys) so the view never shows a stale vhost
// as still cached.
func (e *Engine) SiteCacheStatsAll() []SiteCacheStatsRow {
	if e == nil || e.siteCacheStats == nil {
		return nil
	}
	e.siteCacheStats.maybePrune(time.Now(), e.armedCacheKeys)
	armed := e.armedCacheKeys()
	hosts := map[string]map[string]int{}
	for h, c := range e.siteCacheStats.Hosts() { // a site's two names are one row
		o := e.siteCache.Owner(h)
		if hosts[o] == nil {
			hosts[o] = c
			continue
		}
		for k, n := range c {
			hosts[o][k] += n
		}
	}
	out := make([]SiteCacheStatsRow, 0, len(hosts))
	for h, c := range hosts {
		if _, ok := armed[h]; !ok {
			continue // unarmed → the edge's lingering counts are stale; hide it
		}
		out = append(out, siteCacheStatsRow(h, c))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

type siteCacheStatsResponse struct {
	Rows  []SiteCacheStatsRow `json:"rows"`
	Error string              `json:"error,omitempty"`
}

// GET /api/v1/site-cache/stats[?host=<host>]
//
// Scope model identical to the other site-cache handlers: admin/loopback sees
// all; a scoped (cPanel) token sees only its own vhosts (a ?host= outside the
// allowlist is 403, a ?host= drill-down resolves only to policy keys in the
// token's scope — so not to a wildcard the scope does not literally hold — and
// the unfiltered list is filtered to the caller's hosts).
func (e *Engine) handleSiteCacheStats(w http.ResponseWriter, r *http.Request) {
	if e == nil {
		writeJSON(w, http.StatusOK, siteCacheStatsResponse{Rows: nil})
		return
	}
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	if host := strings.TrimSpace(r.URL.Query().Get("host")); host != "" {
		if !scopeAllowsVhosts(r, []string{host}) {
			writeJSON(w, http.StatusForbidden, siteCacheStatsResponse{Error: "host not in scope"})
			return
		}
		row, ok := e.SiteCacheStatsHost(host, vhostScopeFromContext(r.Context()))
		if !ok {
			writeJSON(w, http.StatusOK, siteCacheStatsResponse{Rows: nil})
			return
		}
		writeJSON(w, http.StatusOK, siteCacheStatsResponse{Rows: []SiteCacheStatsRow{row}})
		return
	}
	rows := e.SiteCacheStatsAll()
	if scope := vhostScopeFromContext(r.Context()); scope != nil {
		filtered := make([]SiteCacheStatsRow, 0, len(rows))
		for _, row := range rows {
			if vhostAllowed(strings.ToLower(row.Host), scope) {
				filtered = append(filtered, row)
			}
		}
		rows = filtered
	}
	writeJSON(w, http.StatusOK, siteCacheStatsResponse{Rows: rows})
}
