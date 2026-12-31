// internal/webdetector/site_cache.go
//
// Site Cache — per-vhost edge caching policy store.
// Design / plan of record: docs/site-cache-design.md.
//
// The daemon-side store: an operator's per-vhost cache INTENT, written for
// cfm-edge (PolicyFeed, edge_cache.go), whose own rules decide each request by it.
//
// Semantics (opt-in, like http3OverrideStore — NOT like the exclude stores):
//   - The global default for every vhost is "NO caching".
//   - A host appears here when an operator (or a scoped cPanel user, for their
//     own domain) configured it: with at least one tier on, or with both tiers
//     off — an explicit opt-out, which matters when a broader armed "*.suffix"
//     wildcard covers the entry (the more specific entry wins at the edge, so
//     everything it matches caches nothing). A host with NO entry follows the
//     most specific covering armed wildcard, if any.
//   - Two INDEPENDENT tiers per host — a static-asset cache and a micro-cache
//     of HTML — each with its own recipe + TTL, so a vhost can run one or both.
//   - Exact host by default (e.g. "myip.gr" and "www.myip.gr" are two entries);
//     a "*.suffix" wildcard is the only pattern class allowed, mirroring
//     http3OverrideStore, so the edge matcher (cfm_hostmatch.lua) can always
//     match what is stored.
//
// SAFETY: enabling a tier here records INTENT only. The absolute never-cache
// rails (auth cookies, Set-Cookie responses, redirects, panel/webmail hosts,
// /.well-known, …) live at the EDGE (docs/site-cache-design.md §4) and are
// neither expressible nor disableable here. This store can only ever say
// "vhost X opted into tier Y with recipe R / ttl T".
//
// Storage: JSON array of SiteCacheEntry on disk at
// /var/lib/cfm/webdetector_site_cache.json (SITE_CACHE_STORE_PATH), atomic
// write, root:cfm-safe 0600. Same store mechanics as http3_overrides_store.go.

package webdetector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"cfm/internal/logging"
)

// maxSiteCacheEntries caps the store so a runaway API caller cannot grow the
// on-disk file without bound. One entry per vhost, so this is generous.
const maxSiteCacheEntries = 5000

// maxSiteCacheAuthCookies caps the per-vhost extra auth-cookie-name list.
const maxSiteCacheAuthCookies = 32

// maxSiteCacheTrackingCookies caps the per-vhost extra tracking-cookie list.
const maxSiteCacheTrackingCookies = 32

// maxSiteCacheHostLen is the DNS name limit a policy host (and a stats key)
// must fit.
const maxSiteCacheHostLen = 253

// cacheTierKind selects which recipe vocabulary a tier validates against.
type cacheTierKind int

const (
	cacheTierStatic cacheTierKind = iota
	cacheTierMicro
)

// Recipe vocabularies (docs §8). This list is the source of truth for the
// recipe names; the edge uses a recipe name only as a label in the debug stamp
// — for the micro tier it reads the TTL, for the static tier neither (Tier A
// follows the origin's cache headers, 1h fallback).
var staticCacheRecipes = map[string]struct{}{
	"static_lean":       {},
	"static_aggressive": {},
}

var microCacheRecipes = map[string]struct{}{
	"micro_safe":        {},
	"micro_aggressive":  {},
	"micro_custom":      {},
	"fullpage_advanced": {},
}

func cacheRecipeAllowed(recipe string, kind cacheTierKind) bool {
	switch kind {
	case cacheTierStatic:
		_, ok := staticCacheRecipes[recipe]
		return ok
	case cacheTierMicro:
		_, ok := microCacheRecipes[recipe]
		return ok
	}
	return false
}

// SiteCacheTier is one caching tier's per-vhost policy. A disabled tier keeps
// its recipe/ttl, so it can be re-armed as it was. An entry with BOTH tiers
// off is an explicit opt-out (see the file header), so a new entry may be
// created all-off only on purpose (Apply). As on SiteCacheEntry, a NEW field
// must be `omitempty` with its zero value meaning the old behaviour (an
// unknown nested field freezes the whole row on an older build).
type SiteCacheTier struct {
	Enabled bool   `json:"enabled"`
	Recipe  string `json:"recipe,omitempty"` // one of the tier's recipe vocabulary
	TTL     string `json:"ttl,omitempty"`    // e.g. "30s", "1h", "7d"; a page's runs as 5 s to 24 h
	// Stale (pages only): how long after its lifetime an old copy may still be
	// given, at once, while a new one is fetched behind it; "" = it is not.
	Stale string `json:"stale,omitempty"`
}

// siteCacheArmed reports whether an entry has at least one tier on.
func siteCacheArmed(e SiteCacheEntry) bool { return e.Static.Enabled || e.Micro.Enabled }

// siteCacheSaid reports whether the edge is told of an entry for its own sake: a tier is on, or its pages
// are on trial.
func siteCacheSaid(e SiteCacheEntry) bool { return siteCacheArmed(e) || e.TrialSince != nil }

// siteCacheMinGeneration / siteCacheMaxGeneration bound a generation. Below
// the floor (1e12 ms = 2001-09-09) is a LEGACY value: stores written before
// generations were wall-clock ms counted every policy from 0, so an exact host
// and its covering wildcard could share one (the same key space for that
// host), and a retired value could come back. At or past the ceiling the edge
// cannot render it exactly (Lua tostring is %.14g) — only a hand edit gets
// there. Load reissues both.
const (
	siteCacheMinGeneration = int64(1e12)
	siteCacheMaxGeneration = int64(1e14)
)

// SiteCacheEntry is one vhost's cache policy: independent static + micro tiers,
// a purge generation, and the cookie-handling advanced knobs (docs §4.1, §6).
type SiteCacheEntry struct {
	Host string `json:"host"`
	// ScopeHosts records that a scoped (tenant) token FIRST enabled caching for
	// this vhost (audit trail): exactly [Host] when a scoped token created it,
	// empty when an admin did. It is PRESERVED across later edits (an admin
	// tweak does not erase the tenant that opted in). It used to hold the
	// creating token's WHOLE vhost allowlist, which leaked a tenant's full
	// domain list to any other tenant whose scope overlapped this host (and
	// grew the store quadratically); legacy entries are trimmed to [Host] on
	// load. It does not gate access — that is the live token scope at the API.
	ScopeHosts []string `json:"scope_hosts,omitempty"`
	// Generation is folded into the edge cache key; a Purge replaces it so old
	// keys become unreachable and age out. A config change keeps it, EXCEPT
	// re-arming — the static tier going from off to on, or the micro tier
	// going from off to on with the recipe it kept while off — which also
	// issues a new one: a tier is often turned off BECAUSE something wrong got
	// cached (a per-user asset or page, design §14), and its zone may still
	// hold — and, through use_stale, serve — those objects, so turning it back
	// on must not reach them. (Both tiers share the generation, so re-arming
	// one also starts the other from an empty cache — a refill, never a wrong
	// answer. A FIRST micro enable, with no stored recipe, has no old micro
	// objects to hide, so it keeps the static cache.) A new micro TTL issues
	// one for the pages (PageGeneration): each keeps the one it was stored with.
	// A value must NEVER be issued twice: a remove + re-add that reused an old
	// value (it used to restart at 0) made that value's still-on-disk objects
	// (static entries live 7 days, and may carry a year of origin max-age) HITs
	// again, undoing an earlier purge. So a new or purged generation is the
	// wall clock in MILLISECONDS, bumped past every generation the store has
	// issued or loaded (nextGenerationLocked) — unique across the whole store,
	// so an exact host's fresh policy never lands on its covering wildcard's
	// key space either. Milliseconds, not nanoseconds: the edge renders it with
	// Lua tostring (%.14g), exact only below 1e14 — ms stays there until the
	// year 5138; ns would render as "1.7e+18" and collide.
	//
	// A purge covers ONE policy key. The edge keys a request on the generation
	// of the policy that MATCHED it, so a host that moves back under a covering
	// "*.suffix" wildcard (its exact policy removed, a narrower wildcard
	// removed) finds that wildcard's own cached objects for it again — served
	// within the wildcard's TTL, like any object of that policy, and cleared
	// only by purging the wildcard. A purge of the host's former exact policy
	// never reached them.
	Generation int64         `json:"generation"`
	Static     SiteCacheTier `json:"static"`
	Micro      SiteCacheTier `json:"micro"`
	// StrictCookies inverts the cookie-bypass logic to "bypass on ANY cookie not
	// on the ignore-list" (docs §4.1) — max safety, less cache. Default false
	// (the named-auth-cookie allowlist).
	StrictCookies bool `json:"strict_cookies,omitempty"`
	// AuthCookies are extra app-session cookie NAMES (beyond the built-in
	// allowlist) that force a bypass for this vhost (docs §4.1).
	AuthCookies []string `json:"auth_cookies,omitempty"`
	// TrackingCookies are extra response-side tracking cookie NAMES (beyond
	// the edge's built-in list: Meta, Google, TikTok, Pinterest, Microsoft
	// UET) whose Set-Cookie does not stop the micro tier from storing a page:
	// the edge strips them from every micro response (cfm-edge's
	// cfm_cache, tracking). Exact, case-sensitive names of [A-Za-z0-9_-],
	// or "prefix*" (a prefix of at least 3). A change (or an AuthCookies
	// change while it is set) issues a new generation when micro stays on: a
	// stored copy keeps the origin's tracking line, which a shorter list
	// would no longer strip on a HIT.
	TrackingCookies []string `json:"tracking_cookies,omitempty"`
	// IgnoreViewed: WooCommerce's woocommerce_recently_viewed keeps no page out of the page cache. The edge never
	// sends it to the site for a page that is stored, and takes it out of the answer, so the widget
	// "Recently viewed products" stays empty for whoever gets such pages. One site's decision: not for a wildcard.
	IgnoreViewed bool `json:"ignore_recently_viewed,omitempty"`
	// PageGeneration: the version of the site's pages, when they were purged
	// without its static files (an auto-purge); 0 or below Generation: that one.
	PageGeneration int64 `json:"page_generation,omitempty"`
	// AutoPurge empties the site's pages when its owner saves a change
	// ("saves"), or an order comes in too ("orders"); "" = never
	// (site_cache_autopurge.go). Not for a wildcard: one site's save would
	// empty them all.
	AutoPurge string `json:"auto_purge,omitempty"`
	// Purged: the paths purged apart from the site, with their versions
	// (site_cache_purge.go).
	Purged []SiteCachePath `json:"purged,omitempty"`
	// TrialSince: the site's pages are on trial since then (site_cache_gain.go): the edge judges them as if
	// the page cache were on and stores none. Never with Micro on. An entry made for a trial alone has it
	// equal to CreatedAt, and goes with it.
	TrialSince *time.Time `json:"trial_since,omitempty"`
	// PagesTried: the page cache is off, and was on before or had a trial of at least siteCacheScopedTrial. So a
	// scoped token may turn it on (siteCacheScopedPages). Set by the store alone (setLocked), never with Micro on, so
	// that a downgrade stops caching no page that is cached now.
	PagesTried bool      `json:"pages_tried,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	// A NEW field must be `omitempty`, with its zero value meaning the old
	// behaviour: load freezes any row with a field it does not know (see
	// siteCacheStore.frozen), so a field an older build would see on every
	// row makes a downgrade fail EVERY vhost closed (uncached).
}

type siteCacheStore struct {
	mu      sync.RWMutex
	path    string
	entries map[string]SiteCacheEntry // key = normalized host
	// genHWM is the highest generation this store issued or loaded, for ANY
	// host (nextGenerationLocked issues past it). It survives a Remove, so a
	// host removed and re-added within one millisecond still gets a new value.
	// In memory only: after a restart it is rebuilt from the stored entries,
	// so a REMOVED host's last value is forgotten. That can repeat only if the
	// clock stepped back (a VM restore, a boot before NTP sync) past a value
	// issued before the restart AND a new generation then lands on exactly
	// that millisecond.
	genHWM int64
	// frozen holds the stored rows this build could not load — a recipe or a
	// field from a newer build (a downgrade), a malformed hand edit — as
	// stored. saveLocked writes them back (re-indented), so neither a
	// normalizing rewrite at load nor a later change deletes another build's
	// policy. This build does not serve them: a frozen row whose host it can
	// read FAILS CLOSED — the feed treats that host as an opt-out, never as
	// "no entry", which would let a covering wildcard cache it. Remove deletes
	// the frozen rows of its host; purges do not reach them.
	frozen []siteCacheFrozenRow

	// decided: policyOf's answers of this second.
	decidedMu sync.Mutex
	decidedAt int64
	decided   map[string]siteCacheDecided
	asks      map[string]int64 // firstAsk's
}

type siteCacheDecided struct {
	host          string // of the row; "" none
	static, micro bool
	trial         int64 // since when, Unix ms; 0: none
}

// siteCacheFrozenRow is one stored row this build could not load; host is its
// canonical host (siteCacheCanonHost — possibly one this build considers
// invalid), "" when the row has none.
type siteCacheFrozenRow struct {
	host string
	raw  json.RawMessage
}

// SiteCacheTierPatch and SiteCachePatch are the MERGE form of a set request
// (POST /api/v1/site-cache/set): a nil field keeps what is stored, so a client
// that changes one knob — a TTL — cannot silently reset the others (the cookie
// safety settings, the other tier). The set used to REPLACE the whole policy
// with what the request carried, and the CLI built that from the flags given,
// so `set X --micro micro_safe --micro-ttl 30s` disabled the static tier and
// dropped strict_cookies / auth_cookies. An explicit value is applied:
// enabled=false, strict_cookies=false, ttl="", and an EMPTY auth_cookies list
// (which clears it; JSON null keeps it). A recipe cannot be cleared (see
// Apply).
type SiteCacheTierPatch struct {
	Enabled *bool   `json:"enabled,omitempty"`
	Recipe  *string `json:"recipe,omitempty"`
	TTL     *string `json:"ttl,omitempty"`
	Stale   *string `json:"stale,omitempty"`
}

type SiteCachePatch struct {
	Host          string              `json:"host"`
	Static        *SiteCacheTierPatch `json:"static,omitempty"`
	Micro         *SiteCacheTierPatch `json:"micro,omitempty"`
	StrictCookies *bool               `json:"strict_cookies,omitempty"`
	AuthCookies   *[]string           `json:"auth_cookies,omitempty"`
	// TrackingCookies: nil keeps the stored list, an empty list clears it.
	TrackingCookies *[]string `json:"tracking_cookies,omitempty"`
	IgnoreViewed    *bool     `json:"ignore_recently_viewed,omitempty"`
	// AutoPurge: "off", "saves" or "orders" ("" is "off").
	AutoPurge *string `json:"auto_purge,omitempty"`
	// Preset sets the page tier, its times and AutoPurge at once
	// (siteCachePresets); what else the patch says wins.
	Preset string `json:"preset,omitempty"`
	// Trial starts or ends a trial of the site's pages (SiteCacheEntry.TrialSince).
	Trial *bool `json:"trial,omitempty"`
}

func applySiteCacheTierPatch(t *SiteCacheTier, p *SiteCacheTierPatch) {
	if p == nil {
		return
	}
	if p.Enabled != nil {
		t.Enabled = *p.Enabled
	}
	if p.Recipe != nil {
		t.Recipe = *p.Recipe
	}
	if p.TTL != nil {
		t.TTL = *p.TTL
	}
	if p.Stale != nil {
		t.Stale = *p.Stale
	}
}

func newSiteCacheStore(path string) *siteCacheStore {
	s := &siteCacheStore{
		path:    strings.TrimSpace(path),
		entries: make(map[string]SiteCacheEntry),
	}
	s.load()
	return s
}

// siteCacheCanonHost is the canonical key form of a host: lowercased and
// trimmed, a ":port" and every trailing dot stripped — the same key the edge
// computes (cfm_hostmatch.lua normalize_host strips the port too: a stored
// "a.com:443" always acted as "a.com" there). Port first, then the dots, so
// "a.com.:443" and "a.com.." both give "a.com". No validation: normalize adds
// it. (A stored row this build cannot load is keyed on this, so `remove` can
// still find it even when its host no longer validates.)
func siteCacheCanonHost(host string) string {
	// ASCII-only case fold, as nginx and the edge: a Unicode fold would turn
	// "\u212a.example.com" (Kelvin sign) into "k.example.com" and slip past
	// the validator's punycode rule; unfolded, it fails closed.
	h := siteCacheASCIILower(strings.TrimSpace(host))
	if i := strings.IndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	// Until stable, so it is a fixed point for any input ("a.com ." → "a.com").
	for {
		t := strings.TrimSpace(strings.TrimRight(h, "."))
		if t == h {
			return h
		}
		h = t
	}
}

// siteCacheASCIILower lowercases A-Z only, like Lua string.lower (the edge
// compares cookie names that way).
func siteCacheASCIILower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// normalize returns host's canonical key when it is a valid host or
// "*.suffix" pattern (siteCacheHostError), else "", false. It is a fixed point
// — normalizing its result changes nothing — which the Apply lookup and the
// setLocked store rely on to hit the same key. (A NEW policy with a port is
// rejected in Apply; the strip keeps loading, and every lookup, edge-faithful.)
func (s *siteCacheStore) normalize(host string) (string, bool) {
	h := siteCacheCanonHost(host)
	if siteCacheHostError(h) != nil {
		return "", false
	}
	return h, true
}

// siteCacheHostError validates a canonical host: an exact DNS-style name or a
// single leading "*." wildcard over one. Labels are 1-63 characters of
// [a-z0-9_-], not starting or ending with "-"; the whole name is at most 253.
// An internationalized name must be given in punycode (xn--), as the Host
// header carries it. A wildcard needs at least two labels after "*." — "*.com"
// would arm every .com vhost on the node. Whitespace, control characters,
// "?", "[" and a second "*" are all invalid characters here (the edge matcher
// supports nothing richer, and an IPv6 literal is not a vhost).
func siteCacheHostError(h string) error {
	if h == "" {
		return errors.New("empty host")
	}
	if len(h) > maxSiteCacheHostLen {
		return fmt.Errorf("longer than %d characters", maxSiteCacheHostLen)
	}
	name := h
	if strings.HasPrefix(h, "*.") {
		name = h[2:]
		if !strings.Contains(name, ".") {
			return errors.New(`a wildcard needs at least two labels after "*." (e.g. *.example.com, not *.com)`)
		}
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" {
			return errors.New(`empty label (".." or a leading dot)`)
		}
		if len(label) > 63 {
			return errors.New("a label is longer than 63 characters")
		}
		for _, r := range label {
			switch {
			case r >= 0x80:
				return errors.New("not ASCII: give an internationalized name in its punycode (xn--) form")
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			default:
				return fmt.Errorf("invalid character %q", r)
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New(`a label cannot start or end with "-"`)
		}
	}
	return nil
}

// parseCacheTTL accepts "<n><unit>" with unit s/m/h/d (time.ParseDuration does
// not understand "d", which the static tier uses). Returns a positive duration.
func parseCacheTTL(v string) (time.Duration, error) {
	v = strings.ToLower(strings.TrimSpace(v))
	if len(v) < 2 {
		return 0, errors.New("too short")
	}
	unit := v[len(v)-1]
	n, err := strconv.Atoi(v[:len(v)-1])
	if err != nil || n <= 0 {
		return 0, errors.New("bad quantity")
	}
	switch unit {
	case 's':
		return time.Duration(n) * time.Second, nil
	case 'm':
		return time.Duration(n) * time.Minute, nil
	case 'h':
		return time.Duration(n) * time.Hour, nil
	case 'd':
		return time.Duration(n) * 24 * time.Hour, nil
	default:
		return 0, fmt.Errorf("bad unit %q", string(unit))
	}
}

// siteCachePageMax is how old a page may get, its lifetime and the time an old
// copy may be given for: the zones keep nothing longer (cfm-edge.conf).
const siteCachePageMax = 24 * time.Hour

// siteCachePageLife is a page's lifetime as the edge has it (cfm-edge's
// cfm_cache, lifetime).
func siteCachePageLife(t SiteCacheTier) time.Duration {
	d, _ := parseCacheTTL(t.TTL)
	return min(max(d, 5*time.Second), 24*time.Hour)
}

func normalizeCacheTier(t SiteCacheTier, kind cacheTierKind) (SiteCacheTier, error) {
	out := SiteCacheTier{Enabled: t.Enabled}
	if r := strings.ToLower(strings.TrimSpace(t.Recipe)); r != "" {
		if !cacheRecipeAllowed(r, kind) {
			return SiteCacheTier{}, fmt.Errorf("unknown recipe %q", t.Recipe)
		}
		out.Recipe = r
	}
	if ttl := strings.ToLower(strings.TrimSpace(t.TTL)); ttl != "" {
		if _, err := parseCacheTTL(ttl); err != nil {
			return SiteCacheTier{}, fmt.Errorf("invalid ttl %q: %w", t.TTL, err)
		}
		out.TTL = ttl
	}
	if stale := strings.ToLower(strings.TrimSpace(t.Stale)); stale != "" && stale != "off" && stale != "0" {
		if kind != cacheTierMicro {
			return SiteCacheTier{}, errors.New("stale is for the micro tier (static files have it always)")
		}
		d, err := parseCacheTTL(stale)
		if err != nil {
			return SiteCacheTier{}, fmt.Errorf("invalid stale %q: %w", t.Stale, err)
		}
		ttl, _ := parseCacheTTL(out.TTL)
		if d < 5*time.Second || d > siteCachePageMax || ttl+d > siteCachePageMax {
			return SiteCacheTier{}, fmt.Errorf("invalid stale %q: from 5s, and at most 24h together with the ttl", t.Stale)
		}
		out.Stale = stale
	}
	// An enabled tier must say what to cache with: require a recipe.
	if out.Enabled && out.Recipe == "" {
		return SiteCacheTier{}, errors.New("enabled tier needs a recipe")
	}
	return out, nil
}

// normalizeCookieNames trims and de-duplicates (case-insensitively) the list
// and validates it: at most maxSiteCacheAuthCookies names, none the edge can
// never match (siteCacheCookieNameError). Such a name must be an error, not
// stored: a configured bypass that silently never fires is exactly the
// per-user leak the list exists to prevent. Over-long lists used to be
// truncated silently for the same effect. Names keep their original case
// (the edge compares case-insensitively; dedup is case-insensitive too).
func normalizeCookieNames(in []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, c := range in {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if err := siteCacheCookieNameError(c); err != nil {
			return nil, fmt.Errorf("auth cookie %q: %v", c, err)
		}
		key := siteCacheASCIILower(c) // as the edge's string.lower: a Unicode fold would dedup names the edge tells apart
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, c)
	}
	if len(out) > maxSiteCacheAuthCookies {
		return nil, fmt.Errorf("too many auth cookies (%d, max %d)", len(out), maxSiteCacheAuthCookies)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// siteCacheCookieNameError rejects a cookie name the edge can never match, or
// that is not a real cookie name: the edge splits the Cookie
// header on ";" and takes each name up to "=" (outer whitespace trimmed), so
// "=" and ";" can never be part of one; whitespace and control characters are
// never part of a real cookie name. The edge then compares names the way the
// app reads them (cfm-edge's cfm_cache, key: "a[b]" is a, a __Host- /
// __Secure- prefix is stripped, …), so a name that is nothing but such a
// prefix, or starts with "[", normalises to nothing and is rejected too.
// Anything else is matchable — ",", quotes, brackets (PHP array cookies:
// cart[id]) — and accepted, even though RFC 6265 would not call it a token.
// At most 256 bytes.
func siteCacheCookieNameError(c string) error {
	if len(c) > 256 {
		return errors.New("longer than 256 bytes")
	}
	for _, r := range c {
		if r <= ' ' || r == 0x7f || unicode.IsSpace(r) || r == '=' || r == ';' {
			return fmt.Errorf("invalid character %q (a cookie name never holds whitespace, \"=\", \";\" or a control character)", r)
		}
	}
	if l := strings.ToLower(c); l == "__host-" || l == "__secure-" {
		return errors.New("only a __Host- / __Secure- prefix (the edge strips it, leaving no name)")
	}
	if strings.HasPrefix(c, "[") {
		return errors.New(`starts with "[" (read as an array with no name)`)
	}
	return nil
}

// normalizeTrackingCookieNames trims, de-duplicates and validates a vhost's
// tracking-cookie list: at most maxSiteCacheTrackingCookies entries, each an
// exact cookie name of [A-Za-z0-9_-] (at most 128 bytes, as the edge reads a
// Set-Cookie name) or "prefix*" with a prefix of at least 3. Names are
// case-sensitive (the browser stores them so), so the dedup is too.
//
// A name that looks like a session, login, cart or CSRF cookie is refused
// (siteCacheTrackingNameError): stripping it would log every visitor out, and
// storing the page would hand one visitor's session to the next. The edge
// enforces the real rule on its own (cfm-edge's cfm_cache, tracking:
// it ignores any name its request-side auth rails or the vhost's auth_cookies
// would call a session, and every cfm_* cookie); this check only tells the
// operator up front, with a conservative word list of its own.
func normalizeTrackingCookieNames(in []string, auth []string) ([]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	authSet := make(map[string]struct{}, len(auth))
	for _, a := range auth {
		authSet[siteCacheASCIILower(a)] = struct{}{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, c := range in {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if err := siteCacheTrackingNameError(c); err != nil {
			return nil, fmt.Errorf("tracking cookie %q: %v", siteCacheAuditClip(c, 64), err)
		}
		if _, isAuth := authSet[siteCacheASCIILower(strings.TrimSuffix(c, "*"))]; isAuth {
			return nil, fmt.Errorf("tracking cookie %q is also on this vhost's auth cookies", c)
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	if len(out) > maxSiteCacheTrackingCookies {
		return nil, fmt.Errorf("too many tracking cookies (%d, max %d)", len(out), maxSiteCacheTrackingCookies)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// The edge checks every NAME a vhost entry matches against these same lists
// (cfm-edge's cfm_cache, NEVER_*; TestSiteCacheTrackingNamesAreTheEdges): here only the entry as
// written is checked, so "_app*" is accepted and "_app_login" is refused there.
//
// siteCacheTrackingSessionWords: a tracking-cookie entry containing one of
// these (case-insensitively) is refused, and so is one starting with a
// siteCacheTrackingSessionPrefixes entry, one in siteCacheTrackingSessionExact,
// or one ending in "_session" / "_sid" (the edge's own session shapes). Over-inclusive on purpose — a refused analytics name costs the
// operator a support question, an accepted session name every visitor their
// login (the edge ignores such names anyway, by its own rules). Not plain
// "session": Hotjar's _hjSession_<id> / _hjSessionUser_<id> are analytics.
var siteCacheTrackingSessionWords = []string{
	"sessid", "auth", "login", "logged", "token", "csrf", "xsrf", "cart",
	"wordpress", "woocommerce", "cfm_", "nonce", "remember",
}

// siteCacheTrackingSessionPrefixes and siteCacheTrackingSessionExact cover the
// rest of the edge's request-side session names (cfm-edge's cfm_cache, AUTH_*,
// consent and currency cookies included): TestSiteCacheTrackingNamesAreTheEdges
// fails until every name its cases have is refused here too.
var siteCacheTrackingSessionPrefixes = []string{
	"sess", "ssess", "wp_", "wp-", "age_gate", "cmplz_", "horde", "mage-", "prestashop-", "whmcs",
}

var siteCacheTrackingSessionExact = map[string]struct{}{
	"sid": {}, "frontend": {}, "private_content_version": {}, "cpsession": {}, "whmsession": {},
	"moodlesession": {}, "jsessionid": {}, "cookie_notice_accepted": {}, "hu-consent": {},
	"viewed_cookie_policy": {}, "moove_gdpr_popup": {}, "_icl_current_language": {},
	"wmc_current_currency": {}, "woocs_current_currency": {}, "aelia_cs_selected_currency": {},
	"pys_advanced_form_data": {}, // PixelYourSite: the visitor's name, email and phone
}

// siteCacheConsentPrefix: Complianz' cookies, the one consent family a vhost may
// list (as the plugin spells it). By default a visitor who answered its banner
// passes by the page cache; listed, the edge lets those request cookies by
// (cfm-edge's cfm_cache, consent). A Set-Cookie of one still stops the store. The
// other consent plugins print different HTML by the answer: never listable.
const siteCacheConsentPrefix = "cmplz_"

// siteCacheTracksWHMCS: a tracking-cookie entry that takes in a WHMCS cookie, by its name or by a prefix
// (whm*; also one too short to be an entry, which only a hand-edited store has).
func siteCacheTracksWHMCS(c string) bool {
	head, prefix := strings.CutSuffix(siteCacheASCIILower(strings.TrimSpace(c)), "*")
	return strings.HasPrefix(head, "whmcs") || prefix && strings.HasPrefix("whmcs", head)
}

// siteCacheTrackingNameError rejects a tracking-cookie entry the edge can
// never match or that looks like a session cookie.
func siteCacheTrackingNameError(c string) error {
	name := c
	if strings.HasSuffix(c, "*") {
		name = strings.TrimSuffix(c, "*")
		if len(name) < 3 {
			return errors.New("a prefix entry needs at least 3 characters before the *")
		}
	}
	if len(name) > 128 {
		return errors.New("longer than 128 bytes")
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return fmt.Errorf("invalid character %q (letters, digits, _ and - only; a trailing * for a prefix)", r)
		}
	}
	l := strings.ToLower(name)
	if strings.HasPrefix(l, "__host-") || strings.HasPrefix(l, "__secure-") {
		return errors.New("leave out the __Host- / __Secure- prefix (the edge strips it before matching)")
	}
	for _, w := range siteCacheTrackingSessionWords {
		if strings.Contains(l, w) {
			return fmt.Errorf("looks like a session / login / cart cookie (contains %q); only analytics identifiers belong here", w)
		}
	}
	if strings.HasPrefix(l, "cmplz") && !strings.HasPrefix(name, siteCacheConsentPrefix) {
		return errors.New("Complianz' cookies are listed as cmplz_* (or a whole name), in lower case")
	}
	for _, p := range siteCacheTrackingSessionPrefixes {
		if strings.HasPrefix(l, p) && !strings.HasPrefix(name, siteCacheConsentPrefix) {
			return fmt.Errorf("looks like a session, login or consent cookie (starts with %q); only analytics identifiers belong here", p)
		}
	}
	if siteCacheTracksWHMCS(c) { // (a shorter prefix that covers them too)
		return errors.New("covers WHMCS' session cookie (WHMCS…)")
	}
	if _, ok := siteCacheTrackingSessionExact[l]; ok && !strings.HasSuffix(c, "*") {
		return errors.New("a session, consent or currency cookie the edge reads per visitor; only analytics identifiers belong here")
	}
	if !strings.HasSuffix(c, "*") {
		for _, sfx := range []string{"_session", "_sid"} {
			if strings.HasSuffix(l, sfx) {
				return fmt.Errorf("looks like a session cookie (ends with %q); only analytics identifiers belong here", sfx)
			}
		}
	}
	return nil
}

// sameStringSlice reports whether a and b hold the same strings in order (nil
// and empty are equal).
func sameStringSlice(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *siteCacheStore) normalizeEntry(in SiteCacheEntry) (SiteCacheEntry, error) {
	h := siteCacheCanonHost(in.Host)
	if err := siteCacheHostError(h); err != nil {
		return SiteCacheEntry{}, fmt.Errorf("invalid host %q: %v", siteCacheAuditClip(in.Host, 256), err)
	}
	r := in
	r.Host = h
	// A scoped creator is recorded as exactly [Host] (never the token's whole
	// allowlist — see SiteCacheEntry.ScopeHosts); an admin creator as nothing.
	if len(normalizeScopeHosts(r.ScopeHosts)) > 0 {
		r.ScopeHosts = []string{h}
	} else {
		r.ScopeHosts = nil
	}

	st, err := normalizeCacheTier(r.Static, cacheTierStatic)
	if err != nil {
		return SiteCacheEntry{}, fmt.Errorf("static: %w", err)
	}
	r.Static = st

	mi, err := normalizeCacheTier(r.Micro, cacheTierMicro)
	if err != nil {
		return SiteCacheEntry{}, fmt.Errorf("micro: %w", err)
	}
	r.Micro = mi

	ac, err := normalizeCookieNames(r.AuthCookies)
	if err != nil {
		return SiteCacheEntry{}, err
	}
	r.AuthCookies = ac
	tc, err := normalizeTrackingCookieNames(r.TrackingCookies, r.AuthCookies)
	if err != nil {
		return SiteCacheEntry{}, err
	}
	r.TrackingCookies = tc
	if r.Generation < 0 {
		r.Generation = 0
	}
	checkSiteCachePaths(&r)
	if r.PageGeneration <= r.Generation || r.PageGeneration >= siteCacheMaxGeneration {
		r.PageGeneration = 0
	}
	if r.AutoPurge, err = siteCacheAutoPurge(r.AutoPurge); err != nil {
		return SiteCacheEntry{}, err
	}
	if r.Micro.Enabled { // the real thing ends it
		r.TrialSince, r.PagesTried = nil, false
	} else if r.TrialSince != nil && strings.HasPrefix(h, "*.") {
		return SiteCacheEntry{}, errors.New("a trial is of one site, not of a wildcard")
	}
	if r.AutoPurge != "" && strings.HasPrefix(h, "*.") {
		return SiteCacheEntry{}, errors.New("auto_purge is not for a wildcard: a change of one site would empty them all")
	}
	if r.IgnoreViewed && strings.HasPrefix(h, "*.") {
		return SiteCacheEntry{}, errors.New("ignore_recently_viewed is a site's own decision, not a wildcard's")
	}
	if r.IgnoreViewed && siteCacheAuthHas(r.AuthCookies, siteCacheViewedCookie) {
		return SiteCacheEntry{}, errors.New(siteCacheViewedCookie + " is on the auth cookies: take it off them to ignore it")
	}
	return r, nil
}

// Set upserts a vhost's WHOLE cache policy (a full replace of the tiers and
// cookie settings). TESTS ONLY: the API uses the merging Apply, and Set skips
// Apply's input rules (no :port, no implicit all-off new entry, no arming a
// host whose only stored row this build cannot load). CreatedAt is
// preserved on an existing host, and so is Generation, except that re-arming a
// tier issues a new one (see SiteCacheEntry.Generation). Returns the stored
// entry.
//
// On save failure the in-memory map is rolled back so the daemon's view matches
// disk (a restart must not silently gain or lose a policy).
func (s *siteCacheStore) Set(in SiteCacheEntry) (SiteCacheEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setLocked(in)
}

// Apply merges a patch onto the stored policy for p.Host (a new host starts
// from an empty, all-off policy) and stores the result, all under one lock so
// two concurrent edits cannot lose each other. scoped marks a scoped (tenant)
// caller: on a NEW entry it records the opt-in attribution (ScopeHosts =
// [Host]); an existing entry keeps its original attribution either way.
//
// A NEW entry that would end up all-off is created only when the patch turns
// BOTH tiers off explicitly: it is an opt-out, which silently stops a covering
// armed wildcard from caching the host, so it must never be a side effect of
// staging a TTL or a cookie setting for a host not configured yet.
func (s *siteCacheStore) Apply(p SiteCachePatch, scoped bool) (SiteCacheEntry, error) {
	if strings.Contains(p.Host, ":") {
		return SiteCacheEntry{}, errors.New("host must not include a port (the edge keys policies on the bare host)")
	}
	h := siteCacheCanonHost(p.Host)
	if err := siteCacheHostError(h); err != nil {
		return SiteCacheEntry{}, fmt.Errorf("invalid host %q: %v", siteCacheAuditClip(p.Host, 256), err)
	}
	for _, tp := range []*SiteCacheTierPatch{p.Static, p.Micro} {
		if tp != nil && tp.Recipe != nil && strings.TrimSpace(*tp.Recipe) == "" {
			// A disabled tier keeps its recipe on purpose: it is how a later
			// re-enable knows the tier may have cached something (and must
			// start from a fresh generation — see SiteCacheEntry.Generation).
			return SiteCacheEntry{}, errors.New("a tier's recipe cannot be empty (to turn a tier off, set enabled=false; its recipe is kept)")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	merged, existed := s.entries[h]
	if !existed {
		merged = SiteCacheEntry{Host: h}
		if s.hasFrozenLocked(h) && ((p.Static != nil && p.Static.Enabled != nil && *p.Static.Enabled) ||
			(p.Micro != nil && p.Micro.Enabled != nil && *p.Micro.Enabled) || p.Preset != "" || p.Trial != nil && *p.Trial) {
			// The host has a stored policy this build cannot load: merging onto
			// an empty one would silently drop that policy's settings (its
			// cookie rails first). Only an explicit off is allowed — it
			// replaces that policy (setLocked), which the caller asked for.
			return SiteCacheEntry{}, errors.New(siteCacheUnloadableMsg + "; turning caching on for it is refused — remove it first (or turn it off, which replaces it), or, if a newer version wrote it, upgrade")
		}
	}
	if err := applySiteCachePreset(&merged, p.Preset); err != nil {
		return SiteCacheEntry{}, err
	}
	applySiteCacheTierPatch(&merged.Static, p.Static)
	applySiteCacheTierPatch(&merged.Micro, p.Micro)
	if p.StrictCookies != nil {
		merged.StrictCookies = *p.StrictCookies
	}
	if p.AuthCookies != nil {
		merged.AuthCookies = append([]string(nil), (*p.AuthCookies)...)
	}
	if p.TrackingCookies != nil {
		merged.TrackingCookies = append([]string(nil), (*p.TrackingCookies)...)
	}
	if p.IgnoreViewed != nil {
		merged.IgnoreViewed = *p.IgnoreViewed
	}
	if p.AutoPurge != nil {
		merged.AutoPurge = *p.AutoPurge
	} else if !existed && p.Preset == "" && merged.Micro.Enabled && !strings.HasPrefix(h, "*.") {
		// A new site with a lifetime a person would notice (operator, 2026-12-29).
		if ttl, _ := parseCacheTTL(merged.Micro.TTL); ttl > time.Minute {
			merged.AutoPurge = siteCacheAutoSaves
		}
	}
	ended, err := s.trialLocked(&merged, p, existed)
	if err != nil {
		return SiteCacheEntry{}, err
	} else if ended && merged.CreatedAt.Equal(*s.entries[h].TrialSince) && !siteCacheArmed(merged) {
		return s.dropTrialLocked(merged)
	}
	if !existed && !siteCacheSaid(merged) &&
		!(siteCacheTierPatchOff(p.Static) && siteCacheTierPatchOff(p.Micro)) {
		if p.Trial != nil {
			if o := s.ownerLocked(s.feedEntriesLocked(), h); o != h {
				return SiteCacheEntry{}, fmt.Errorf("no trial goes by this name: the site's policy is that of %s", o)
			}
			return SiteCacheEntry{}, errors.New("there is no trial of this host")
		}
		return SiteCacheEntry{}, errors.New("new policy enables no tier: enable static and/or micro with a recipe, or set BOTH tiers off explicitly for an opt-out")
	}
	if scoped && merged.Micro.Enabled {
		if err := siteCacheScopedPages(s.entries[h], h, time.Now()); err != nil {
			return SiteCacheEntry{}, err
		}
	}
	if !existed && scoped {
		merged.ScopeHosts = []string{h}
	}
	return s.setLocked(merged)
}

// siteCacheScopedTrial: how long a site's pages must have been on trial before a scoped token (a site's owner, a
// reseller) may turn the page cache on (operator, 2026-12-31). Static files need none, and an admin none at all.
const siteCacheScopedTrial = 24 * time.Hour

// siteCacheTriedLongEnough: e's trial that runs is as long as that.
func siteCacheTriedLongEnough(e SiteCacheEntry, now time.Time) bool {
	return e.TrialSince != nil && now.Sub(*e.TrialSince) >= siteCacheScopedTrial
}

// siteCacheScopedPages: may a scoped token have the page cache of h on? prev is the stored policy, zero for none.
func siteCacheScopedPages(prev SiteCacheEntry, h string, now time.Time) error {
	switch {
	case prev.Micro.Enabled || prev.PagesTried || siteCacheTriedLongEnough(prev, now):
		return nil
	case strings.HasPrefix(h, "*."):
		return errors.New("the page cache of a wildcard is the server operator's to turn on: a site is tried by its own name")
	case prev.TrialSince != nil:
		return fmt.Errorf("the page cache can be turned on after a trial of one day: this one began %s, wait until %s",
			prev.TrialSince.Format("2006-01-02 15:04 UTC"), prev.TrialSince.Add(siteCacheScopedTrial).Format("2006-01-02 15:04 UTC"))
	}
	return errors.New("the page cache can be turned on after a trial of one day: start one (it stores nothing and changes nothing for visitors)")
}

// trialLocked starts or ends a trial in e as p says; ended: one that ran is over, and p says nothing of the
// tiers. Caller holds s.mu.
func (s *siteCacheStore) trialLocked(e *SiteCacheEntry, p SiteCachePatch, existed bool) (ended bool, err error) {
	optOut := siteCacheTierPatchOff(p.Static) && siteCacheTierPatchOff(p.Micro)
	switch {
	case p.Trial != nil && *p.Trial:
		if e.Micro.Enabled {
			return false, errors.New("its page cache is on: there is nothing to try")
		}
		if !existed {
			if o := s.ownerLocked(s.feedEntriesLocked(), e.Host); o != e.Host {
				return false, fmt.Errorf("the policy of %s covers this host, and one of its own would replace it: try %s", o, o)
			}
			for h, w := range s.entries {
				if strings.HasPrefix(h, "*.") && strings.HasSuffix(e.Host, h[1:]) && siteCacheArmed(w) {
					return false, fmt.Errorf("the policy of %s covers this host, and one of its own would replace it: give it that first", h)
				}
			}
		}
		if e.TrialSince == nil {
			now := time.Now().UTC()
			e.TrialSince = &now
		}
	case e.TrialSince != nil && (p.Trial != nil || optOut):
		e.TrialSince = nil
		return !optOut, nil
	}
	return false, nil
}

// dropTrialLocked removes an entry that was made for a trial alone: left behind it would be an opt-out nobody
// asked for. Returns it as it was, off. Caller holds s.mu.
func (s *siteCacheStore) dropTrialLocked(e SiteCacheEntry) (SiteCacheEntry, error) {
	prev := s.entries[e.Host]
	delete(s.entries, e.Host)
	if err := s.saveLocked(); err != nil {
		s.entries[e.Host] = prev
		return SiteCacheEntry{}, err
	}
	return e, nil
}

// siteCacheTierPatchOff reports whether a tier patch explicitly turns the tier
// off.
func siteCacheTierPatchOff(t *SiteCacheTierPatch) bool {
	return t != nil && t.Enabled != nil && !*t.Enabled
}

func (s *siteCacheStore) setLocked(in SiteCacheEntry) (SiteCacheEntry, error) {
	norm, err := s.normalizeEntry(in)
	if err != nil {
		return SiteCacheEntry{}, err
	}
	now := time.Now().UTC()
	prev, existed := s.entries[norm.Host]
	if existed {
		norm.CreatedAt = prev.CreatedAt
		norm.Generation, norm.PageGeneration, norm.Purged = prev.Generation, prev.PageGeneration, prev.Purged
		if (!prev.Static.Enabled && norm.Static.Enabled) ||
			(!prev.Micro.Enabled && norm.Micro.Enabled && prev.Micro.Recipe != "") {
			// A tier re-armed: start from a fresh key space (see Generation).
			s.renewLocked(&norm)
		} else if norm.Micro.Enabled &&
			(!sameStringSlice(prev.TrackingCookies, norm.TrackingCookies) ||
				(len(norm.TrackingCookies) > 0 && !sameStringSlice(prev.AuthCookies, norm.AuthCookies))) {
			// What the edge treats as a tracking cookie changed: the list
			// itself, or the auth cookies, which the edge never strips even
			// when a tracking prefix covers them. A micro copy stored under
			// the old rules keeps the origin's line, which the edge strips
			// only while it still counts as tracking — drop those copies (see
			// TrackingCookies). Not when micro ends up off: its copies are no
			// longer served, and re-enabling it starts a new generation
			// anyway, so a bump would only empty the static tier's cache.
			s.renewLocked(&norm)
		} else if norm.Micro.Enabled && prev.Micro.Enabled &&
			(siteCachePageLife(prev.Micro) != siteCachePageLife(norm.Micro) || prev.Micro.Stale != norm.Micro.Stale ||
				prev.IgnoreViewed != norm.IgnoreViewed) {
			// A stored page keeps the times it was stored with: a shorter one must
			// count for the pages that are there, and those from before must not
			// come back when it is made long again. And one stored while the "recently viewed"
			// cookie was ignored has no such widget.
			norm.PageGeneration = s.nextGenerationLocked()
		}
		// Preserve the original opt-in attribution: an admin edit (nil scope →
		// empty ScopeHosts) must not erase which tenant first enabled caching.
		norm.ScopeHosts = prev.ScopeHosts
		norm.PagesTried = !norm.Micro.Enabled && (prev.PagesTried || prev.Micro.Enabled || norm.TrialSince == nil && siteCacheTriedLongEnough(prev, now))
	} else {
		if len(s.entries) >= maxSiteCacheEntries {
			return SiteCacheEntry{}, fmt.Errorf("too many site-cache entries (max %d)", maxSiteCacheEntries)
		}
		// Generation is purge-managed ONLY and CreatedAt is stamped server-side.
		// Neither is client-settable — a caller cannot seed a generation (which is
		// folded into the edge cache key) or forge the audit creation time. A new
		// policy gets a generation this host has never used (a remove + re-add
		// must not bring the old one's cached objects back).
		norm.CreatedAt = now
		if norm.TrialSince != nil {
			norm.TrialSince = &now
		}
		s.renewLocked(&norm)
	}
	norm.UpdatedAt = now
	s.entries[norm.Host] = norm
	// A set (Apply/Set) REPLACES any stored row of this host this build could
	// not load (see frozen), so after it the host has only this row and what
	// the feed serves, what list shows and what the next build loads agree.
	// (Apply lets only an explicit off reach here for a host whose only row is
	// such a one. A purge keeps them: it does not come through here.)
	prevFrozen := s.frozen
	s.frozen = s.frozenWithoutLocked(norm.Host)
	if err := s.saveLocked(); err != nil {
		if existed {
			s.entries[norm.Host] = prev
		} else {
			delete(s.entries, norm.Host)
		}
		s.frozen = prevFrozen
		logging.Logf("[webdetector][site-cache] failed to persist policy for %q (rollback): %v (path=%s)", norm.Host, err, s.path)
		return SiteCacheEntry{}, err
	}
	if len(s.frozen) != len(prevFrozen) {
		logging.Logf("[webdetector][site-cache] the new policy for %q replaced a stored policy this build could not load (path=%s)", norm.Host, s.path)
	}
	return norm, nil
}

// frozenWithoutLocked returns s.frozen minus the rows of host h (a new slice
// when any is dropped, so a caller can roll back to the old one). Caller holds
// s.mu.
func (s *siteCacheStore) frozenWithoutLocked(h string) []siteCacheFrozenRow {
	if !s.hasFrozenLocked(h) {
		return s.frozen
	}
	kept := make([]siteCacheFrozenRow, 0, len(s.frozen))
	for _, f := range s.frozen {
		if f.host != h {
			kept = append(kept, f)
		}
	}
	return kept
}

// Remove deletes a vhost's policy — and any stored row for that host this
// build could not load (see frozen). Returns true if a row was removed. The
// host is then uncached unless an armed "*.suffix" wildcard covers it — use an
// all-off entry (an opt-out, what the CLI's `off` sets) to keep it uncached
// there too.
func (s *siteCacheStore) Remove(host string) bool {
	// Canonical form, not normalize: a host this build considers invalid can
	// still name a stored row it could not load (an older build accepted the
	// host). A loaded entry always has a valid host, so this changes nothing
	// for those.
	h := siteCacheCanonHost(host)
	if h == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, existed := s.entries[h]
	prevFrozen := s.frozen
	kept := s.frozenWithoutLocked(h)
	if !existed && len(kept) == len(s.frozen) {
		return false
	}
	delete(s.entries, h)
	s.frozen = kept
	if err := s.saveLocked(); err != nil {
		if existed {
			s.entries[h] = prev
		}
		s.frozen = prevFrozen
		logging.Logf("[webdetector][site-cache] failed to persist removal of %q (rollback): %v (path=%s)", h, err, s.path)
		return false
	}
	return true
}

// Purge gives a vhost a new generation, so every object cached under the old
// one becomes unreachable at the edge (and ages out). Returns the updated entry.
func (s *siteCacheStore) Purge(host string) (SiteCacheEntry, bool) {
	return s.purge(host, func(e *SiteCacheEntry, _ time.Time) {
		s.renewLocked(e)
	})
}

// purge changes host's versions with bump, which runs under the lock.
func (s *siteCacheStore) purge(host string, bump func(*SiteCacheEntry, time.Time)) (SiteCacheEntry, bool) {
	h, ok := s.normalize(host)
	if !ok {
		return SiteCacheEntry{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, existed := s.entries[h]
	if !existed {
		return SiteCacheEntry{}, false
	}
	prev := e
	now := time.Now().UTC()
	e.UpdatedAt = now
	bump(&e, now)
	s.entries[h] = e
	if err := s.saveLocked(); err != nil {
		s.entries[h] = prev
		logging.Logf("[webdetector][site-cache] failed to persist purge of %q (rollback): %v (path=%s)", h, err, s.path)
		return SiteCacheEntry{}, false
	}
	return e, true
}

// PurgeAll gives every vhost a new generation. Returns the number purged.
func (s *siteCacheStore) PurgeAll() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) == 0 {
		return 0
	}
	prev := make(map[string]SiteCacheEntry, len(s.entries))
	now := time.Now().UTC()
	for h, e := range s.entries {
		prev[h] = e
		s.renewLocked(&e)
		e.UpdatedAt = now
		s.entries[h] = e
	}
	if err := s.saveLocked(); err != nil {
		for h, e := range prev {
			s.entries[h] = e
		}
		logging.Logf("[webdetector][site-cache] failed to persist purge-all (rollback): %v (path=%s)", err, s.path)
		return 0
	}
	return len(prev)
}

// renewLocked gives a site a new generation. The versions of its paths and its
// pages are all older ones then, and go: one that stayed would name this policy, with
// its present cookie lists, for copies stored under earlier ones.
func (s *siteCacheStore) renewLocked(e *SiteCacheEntry) {
	e.Generation, e.PageGeneration, e.Purged = s.nextGenerationLocked(), 0, nil
}

// nextGenerationLocked returns a generation the store has never issued or
// loaded: the wall clock in milliseconds, bumped past genHWM (so values are
// unique store-wide and strictly increasing; a purge-all of N hosts within one
// millisecond runs up to N ms ahead of the clock, which is harmless). Caller
// holds s.mu.
func (s *siteCacheStore) nextGenerationLocked() int64 {
	g := time.Now().UnixMilli()
	if g <= s.genHWM {
		g = s.genHWM + 1
	}
	s.genHWM = g
	return g
}

func (s *siteCacheStore) Get(host string) (SiteCacheEntry, bool) {
	h, ok := s.normalize(host)
	if !ok {
		return SiteCacheEntry{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[h]
	return e, ok
}

// List returns all policies sorted by host. Caller MUST treat the slice as
// read-only.
func (s *siteCacheStore) List() []SiteCacheEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SiteCacheEntry, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// CacheTierRow is one tier of a CachePolicyRow.
type CacheTierRow struct {
	On     bool
	Recipe string
	TTL    string
	Stale  string
}

// CachePolicyRow is one vhost's policy for the edge (edge_cache.go writes it). A
// disabled tier is a nil pointer, so the edge sees only what is armed. A row with NO tier is an opt-out:
// an all-off entry (exact host or narrower wildcard), emitted only when a
// broader armed wildcard covers it (see PolicyFeed). Deliberately omits created_at/updated_at/
// scope_hosts — the edge does not need them.
type CachePolicyRow struct {
	Host          string
	Generation    int64
	Static        *CacheTierRow
	Micro         *CacheTierRow
	Trial         bool // the pages are judged, none is stored; never with Micro
	StrictCookies bool
	AuthCookies   []string
	// TrackingCookies: the vhost's own tracking cookie names; only with the micro tier on.
	TrackingCookies []string
	IgnoreViewed    bool // (SiteCacheEntry's); with Micro or Trial
	// PageGeneration: the pages' version, when it is not the site's.
	PageGeneration int64
	// Purged: paths with a version of their own (site_cache_purge.go).
	Purged []SiteCachePath
}

// PolicyFeed returns the compact per-vhost feed for the edge: every vhost with
// at least one ENABLED tier, plus an opt-out row (no tier) for each all-off
// entry that a broader armed "*.suffix" wildcard covers — an exact host, or a
// narrower wildcard. The edge takes the exact match, else the most specific
// wildcard, so everything the opt-out matches caches nothing (a tenant can opt
// its own vhost out of an admin wildcard). An all-off entry nothing armed
// covers is left out: it changes nothing. Order: exact hosts, then wildcards
// MOST SPECIFIC (longest) first, so an edge that takes the first matching
// wildcard applies *.shop.example.com, not *.example.com, to x.shop.example.com
// (the edge sorts too; this keeps the wire deterministic). Read-only snapshot
// (the returned AuthCookies slices alias stored slices, which the store never
// mutates in place — it replaces entries wholesale).
func (s *siteCacheStore) PolicyFeed() []CachePolicyRow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	entries := s.feedEntriesLocked()
	var armedWild []string
	for _, e := range entries {
		if strings.HasPrefix(e.Host, "*.") && (e.Static.Enabled || e.Micro.Enabled) {
			armedWild = append(armedWild, e.Host)
		}
	}
	out := make([]CachePolicyRow, 0, len(entries))
	for _, e := range entries {
		if !siteCacheSaid(e) && !siteCacheWildcardCovers(armedWild, e.Host) {
			continue
		}
		row := CachePolicyRow{
			Host:          e.Host,
			Generation:    e.Generation,
			StrictCookies: e.StrictCookies,
			AuthCookies:   e.AuthCookies,
		}
		if e.Static.Enabled {
			row.Static = &CacheTierRow{On: true, Recipe: e.Static.Recipe, TTL: e.Static.TTL}
		}
		if e.Micro.Enabled {
			row.Micro = &CacheTierRow{On: true, Recipe: e.Micro.Recipe, TTL: e.Micro.TTL, Stale: e.Micro.Stale}
			row.PageGeneration = e.PageGeneration
			row.TrackingCookies = e.TrackingCookies
		} else if e.TrialSince != nil {
			row.Trial, row.TrackingCookies = true, e.TrackingCookies
		}
		row.IgnoreViewed = e.IgnoreViewed && (row.Micro != nil || row.Trial)
		if siteCacheArmed(e) {
			row.Purged = e.Purged
		}
		out = append(out, row)
		// www.x and x are one site: a row of either is the other's too.
		if twin := s.twinLocked(entries, e); twin != "" {
			row.Host = twin
			out = append(out, row)
		}
	}
	sort.Slice(out, func(i, j int) bool { return siteCacheFeedLess(out[i].Host, out[j].Host) })
	return out
}

// siteCacheTwin is the other of a site's two names, "" for a wildcard.
func siteCacheTwin(h string) string {
	if strings.HasPrefix(h, "*.") {
		return ""
	}
	if bare, ok := strings.CutPrefix(h, "www."); ok {
		if !strings.Contains(bare, ".") || net.ParseIP(bare) != nil {
			return ""
		}
		return bare
	}
	if net.ParseIP(h) != nil || !strings.Contains(h, ".") || len(h)+4 > maxSiteCacheHostLen {
		return ""
	}
	return "www." + h
}

// twinLocked is the other name e covers: that of an armed exact host, when
// nothing stored says anything of that name (a row of its own, one this build
// cannot load, or a wildcard over it). Caller holds s.mu; entries is
// feedEntriesLocked's.
func (s *siteCacheStore) twinLocked(entries map[string]SiteCacheEntry, e SiteCacheEntry) string {
	t := siteCacheTwin(e.Host)
	if t == "" || !siteCacheSaid(e) {
		return ""
	}
	if _, own := entries[t]; own || s.hasFrozenLocked(t) {
		return ""
	}
	for h := range entries {
		if strings.HasPrefix(h, "*.") && strings.HasSuffix(t, h[1:]) {
			return ""
		}
	}
	return t
}

// Owner is the stored host whose row decides an edge key: itself, or the other
// name of its site.
func (s *siteCacheStore) Owner(key string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ownerLocked(s.feedEntriesLocked(), key)
}

func (s *siteCacheStore) ownerLocked(entries map[string]SiteCacheEntry, key string) string {
	if _, own := entries[key]; !own {
		if e, ok := entries[siteCacheTwin(key)]; ok && s.twinLocked(entries, e) == key {
			return e.Host
		}
	}
	return key
}

// hasFrozenLocked reports whether a frozen row has host h. Caller holds s.mu.
func (s *siteCacheStore) hasFrozenLocked(h string) bool {
	for _, f := range s.frozen {
		if f.host == h {
			return true
		}
	}
	return false
}

// FrozenHosts returns the sorted, de-duplicated hosts of the stored rows this
// build cannot load (see frozen) and that have no loaded entry — each treated
// as an opt-out at the edge when the edge can match it (siteCacheEdgeMatchable;
// a host it cannot match never reaches it anyway). (A host with both exists only after a hand edit,
// until its next set; its loaded entry is what the edge uses.)
func (s *siteCacheStore) FrozenHosts() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := map[string]struct{}{}
	var out []string
	for _, f := range s.frozen {
		_, live := s.entries[f.host] // a loaded row of the host wins (feedEntriesLocked)
		if _, dup := seen[f.host]; f.host != "" && !dup && !live {
			seen[f.host] = struct{}{}
			out = append(out, f.host)
		}
	}
	sort.Strings(out)
	return out
}

// siteCacheUnloadableMsg is the API's explanation for a host whose stored
// policy this build cannot load.
const siteCacheUnloadableMsg = "this host has a stored policy this build cannot load (e.g. from a newer version, or a host this version no longer accepts; the node's daemon log has the details): it is treated as opted out, never cached"

// feedEntriesLocked is what the feed (and StatsKeyFor) is computed over: the
// loaded entries, plus an all-off stand-in for the (edge-matchable) host of
// each frozen row that has no loaded entry — a row this build cannot read
// fails closed, as an opt-out, instead of vanishing and leaving the host to a
// covering wildcard.
// A loaded entry of the same host wins. Caller holds s.mu; the result is
// READ-ONLY (with nothing frozen it is s.entries itself).
func (s *siteCacheStore) feedEntriesLocked() map[string]SiteCacheEntry {
	if len(s.frozen) == 0 {
		return s.entries
	}
	out := make(map[string]SiteCacheEntry, len(s.entries)+len(s.frozen))
	for h, e := range s.entries {
		out[h] = e
	}
	for _, f := range s.frozen {
		if _, live := out[f.host]; !live && siteCacheEdgeMatchable(f.host) {
			out[f.host] = SiteCacheEntry{Host: f.host}
		}
	}
	return out
}

// siteCacheEdgeNormalizeHost is cfm-edge's normal_host (its cfm_cache crate),
// which it applies to the request Host: ASCII lowercase, ONE trailing
// dot stripped, then a ":port" (an IPv6 literal keeps its brackets). It also
// trims surrounding whitespace, which the edge does not: nginx never hands it
// a Host with any, but a host typed into the API may carry some. For any
// valid policy host it returns the same key as siteCacheCanonHost (TestEdgeCacheFixture
// and cfm-edge's crate read the same hosts).
func siteCacheEdgeNormalizeHost(raw string) string {
	h := siteCacheASCIILower(strings.TrimSpace(raw))
	if h == "" {
		return ""
	}
	h = strings.TrimSuffix(h, ".")
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i >= 0 {
			return h[:i+1]
		}
		return h
	}
	if i := strings.IndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	return h
}

// siteCacheEdgeMatchable reports whether the edge can match h as a policy key
// (cfm_hostmatch.lua is_supported_pattern; a stand-in nginx would never route
// a request to — "/" or ".." in it — is merely a dead opt-out):
// non-empty, no whitespace or control character, no "?" or "[", and "*" only
// as a leading "*.". Looser than siteCacheHostError ON PURPOSE: an older build
// accepted hosts this one rejects (a label ending in "-", say), and nginx can
// still serve such a host — its frozen row must keep opting it out, or a
// covering admin wildcard would start caching it. (An all-off stand-in is
// emitted only under a covering armed wildcard, so this never widens caching.)
func siteCacheEdgeMatchable(h string) bool {
	if h == "" || strings.ContainsAny(h, "?[") {
		return false
	}
	if strings.IndexFunc(h, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
		return false // the bytes nginx refuses in a Host; a Unicode space it passes
	}
	if i := strings.IndexByte(h, '*'); i >= 0 {
		return strings.HasPrefix(h, "*.") && !strings.Contains(h[2:], "*")
	}
	return true
}

// siteCacheWildcardCovers reports whether any "*.suffix" pattern matches host
// (a proper sub-host: *.example.com covers a.example.com, not example.com —
// the same rule as the edge glob and StatsKeyFor). host may itself be a
// narrower pattern: *.example.com covers *.shop.example.com.
func siteCacheWildcardCovers(wilds []string, host string) bool {
	for _, w := range wilds {
		if strings.HasSuffix(host, w[1:]) {
			return true
		}
	}
	return false
}

// siteCacheFeedLess orders the edge feed: exact hosts first (alphabetical),
// then wildcards most specific (longest) first, alphabetical on a tie.
func siteCacheFeedLess(a, b string) bool {
	aw, bw := strings.HasPrefix(a, "*."), strings.HasPrefix(b, "*.")
	if aw != bw {
		return !aw
	}
	if aw && len(a) != len(b) {
		return len(a) > len(b)
	}
	return a < b
}

// StatsKeyFor picks over the PolicyFeed rows as the edge does: the policy key
// host's cache statuses are counted under,
// or ok=false when it counts nothing for host. An exact entry wins even when
// it is all-off (an opt-out, or one nothing armed covers): the edge never
// counts that host under a wildcard. Otherwise the most specific (longest)
// wildcard IN THE FEED that covers host — an armed one (its key), or an
// all-off one a broader armed wildcard covers (an opt-out: nothing).
func (s *siteCacheStore) StatsKeyFor(host string) (string, bool) {
	key, e, ok := s.PolicyFor(host)
	if !ok || !siteCacheArmed(e) {
		return "", false
	}
	return key, true
}

// PolicyFor is the feed row that decides host at the edge:
// the exact entry when there is one (armed or all-off), else the most
// specific wildcard in the feed that covers host (armed, or an all-off
// opt-out a broader armed wildcard covers). ok=false: no row decides host,
// so the edge caches nothing for it. A row this build cannot load is an
// all-off stand-in here, as in the feed.
func (s *siteCacheStore) PolicyFor(host string) (string, SiteCacheEntry, bool) {
	// The QUERIED host is a request host, not a policy: resolve it exactly as
	// the edge does (siteCacheEdgeNormalizeHost), not with the strict
	// create-time validator — the edge counts any host nginx passes it.
	h := siteCacheEdgeNormalizeHost(host)
	if h == "" {
		return "", SiteCacheEntry{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	entries := s.feedEntriesLocked()
	if e, exact := entries[h]; exact {
		return h, e, true
	}
	if o := s.ownerLocked(entries, h); o != h {
		return h, entries[o], true
	}
	var armedWild []string
	for k, e := range entries {
		if strings.HasPrefix(k, "*.") && siteCacheArmed(e) {
			armedWild = append(armedWild, k)
		}
	}
	best := ""
	for k, e := range entries {
		if !strings.HasPrefix(k, "*.") || !strings.HasSuffix(h, k[1:]) {
			continue
		}
		if !siteCacheArmed(e) && !siteCacheWildcardCovers(armedWild, k) {
			continue // not in the feed
		}
		if best == "" || siteCacheFeedLess(k, best) {
			best = k
		}
	}
	if best == "" {
		return "", SiteCacheEntry{}, false
	}
	return best, entries[best], true
}

// policyOf is PolicyFor's row in short, for each request the log reader books: at most
// a second old, since with a row this build cannot load PolicyFor copies all of them.
func (s *siteCacheStore) policyOf(host string, now time.Time) siteCacheDecided {
	s.decidedMu.Lock()
	defer s.decidedMu.Unlock()
	if sec := now.Unix(); s.decided == nil || sec != s.decidedAt || len(s.decided) >= 10000 {
		s.decidedAt, s.decided = sec, map[string]siteCacheDecided{}
	}
	d, ok := s.decided[host]
	if !ok {
		if _, e, found := s.PolicyFor(host); found {
			d = siteCacheDecided{host: e.Host, static: e.Static.Enabled, micro: e.Micro.Enabled}
			if e.TrialSince != nil {
				d.trial = e.TrialSince.UnixMilli()
			}
		}
		s.decided[strings.Clone(host)] = d // (a key must not pin the log line)
	}
	return d
}

// firstAsk: the first request for the host in this hour.
func (s *siteCacheStore) firstAsk(host string, hour int64) bool {
	s.decidedMu.Lock()
	defer s.decidedMu.Unlock()
	if s.asks[host] == hour {
		return false
	}
	if s.asks == nil || len(s.asks) >= 10000 {
		s.asks = map[string]int64{}
	}
	s.asks[strings.Clone(host)] = hour
	return true
}

func (s *siteCacheStore) load() {
	if s == nil || s.path == "" {
		return
	}
	b, err := os.ReadFile(s.path)
	if err != nil || len(b) == 0 {
		return
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(b, &raws); err != nil {
		// Loud, not silent: a corrupt/truncated store must not vanish quietly
		// (the next write would overwrite it, making the loss permanent). We
		// still start empty — there is nothing safe to recover — but the
		// operator sees why in the log.
		logging.Logf("[webdetector][site-cache] store %s is not valid JSON (%v); starting with no policies — the next write will overwrite it", s.path, err)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// rewrite: the file holds something the store now normalizes away — a
	// legacy scope_hosts allowlist (trimmed to [host]; rewritten at once so
	// the other tenants' domains do not linger on disk until an unrelated
	// write), a non-normalized host (a :port, a trailing dot, upper case), a
	// duplicate host, or a generation reissued below. Rows this build cannot
	// load are kept as stored (s.frozen), so the rewrite never loses one.
	rewrite := false
	renew := map[string]bool{}
	for _, raw := range raws {
		var e SiteCacheEntry
		err := json.Unmarshal(raw, &e)
		if err == nil {
			// A field this build does not know (a newer build's, e.g. a safety
			// setting) freezes the row: loading it without the field would
			// serve a policy that build never meant, and the next save would
			// drop the field.
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			var strict SiteCacheEntry
			err = dec.Decode(&strict)
		}
		var norm SiteCacheEntry
		if err == nil {
			// WHMCS' names were accepted until 2026-12-29: one there must not switch the site's caching off. The
			// copies stored with it hold a visitor's Set-Cookie, which a cfm-edge from before that day takes out of a HIT
			// only while the name is listed: they go (a new generation, below).
			kept := slices.DeleteFunc(slices.Clone(e.TrackingCookies), siteCacheTracksWHMCS)
			dropped := len(kept) != len(e.TrackingCookies)
			e.TrackingCookies = kept
			if norm, err = s.normalizeEntry(e); err == nil && dropped {
				logging.Logf("[webdetector][site-cache] policy for %q: WHMCS cookies taken off its tracking cookies, the edge keeps them as a session's; its cache starts over (path=%s)", norm.Host, s.path)
				renew[norm.Host] = true
			}
		}
		if err != nil {
			// Loud, not silent — and kept (as stored, re-indented by the next
			// save): a newer build's policy (a downgrade) or a hand-edit typo
			// must not be deleted by this build.
			fh := siteCacheCanonHost(e.Host)
			logging.Logf("[webdetector][site-cache] cannot load stored policy for %q: %v — kept in the file, not served; unless the host also has a readable row, it is treated as opted out (path=%s)", siteCacheAuditClip(e.Host, 256), err, s.path)
			s.frozen = append(s.frozen, siteCacheFrozenRow{host: fh, raw: append(json.RawMessage(nil), raw...)})
			if e.Generation > s.genHWM && e.Generation < siteCacheMaxGeneration {
				s.genHWM = e.Generation
			}
			continue
		}
		if norm.Host != e.Host || !sameStrings(norm.ScopeHosts, e.ScopeHosts) {
			rewrite = true
		}
		if norm.CreatedAt.IsZero() {
			norm.CreatedAt = time.Now().UTC()
		}
		if norm.UpdatedAt.IsZero() {
			norm.UpdatedAt = norm.CreatedAt
		}
		if norm.Generation > s.genHWM && norm.Generation < siteCacheMaxGeneration {
			s.genHWM = norm.Generation
		}
		if norm.PageGeneration > s.genHWM {
			s.genHWM = norm.PageGeneration
		}
		for _, p := range norm.Purged {
			if p.Generation > s.genHWM && p.Generation < siteCacheMaxGeneration {
				s.genHWM = p.Generation
			}
		}
		if prev, dup := s.entries[norm.Host]; dup {
			// Two stored rows for one host (a hand edit, "A.com" + "a.com", or
			// a host with and without a port). Keep the one with the higher
			// generation: serving the lower one would bring back objects a
			// purge had retired.
			rewrite = true
			logging.Logf("[webdetector][site-cache] duplicate stored policy for %q on load; keeping the one with the higher generation (path=%s)", norm.Host, s.path)
			if prev.Generation >= norm.Generation {
				continue
			}
		}
		s.entries[norm.Host] = norm
	}

	// Reissue every generation outside [siteCacheMinGeneration,
	// siteCacheMaxGeneration): a legacy per-policy counter (an exact host and
	// its wildcard may both sit at 0 — one key space for that host — and an
	// earlier value may be one a purge retired), or one the edge cannot render
	// exactly. All of them, not one side of a collision: the objects under
	// such a key can belong to either policy. It costs each such policy one
	// cache refill, once (the file is rewritten).
	for h, e := range s.entries {
		if e.Generation >= siteCacheMinGeneration && e.Generation < siteCacheMaxGeneration && !renew[h] {
			continue
		}
		old := e.Generation
		s.renewLocked(&e)
		s.entries[h] = e
		rewrite = true
		logging.Logf("[webdetector][site-cache] reissued generation %d for %q on load (a legacy or out-of-range value, or a cookie taken off its list) (path=%s)", old, h, s.path)
	}
	if rewrite {
		if err := s.saveLocked(); err != nil {
			logging.Logf("[webdetector][site-cache] failed to rewrite the normalized store on load: %v (path=%s)", err, s.path)
		}
	}
}

// sameStrings reports whether two string lists are equal (nil and empty are).
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *siteCacheStore) saveLocked() error {
	if s == nil || s.path == "" {
		return nil
	}
	arr := make([]SiteCacheEntry, 0, len(s.entries))
	for _, e := range s.entries {
		arr = append(arr, e)
	}
	sort.Slice(arr, func(i, j int) bool { return arr[i].Host < arr[j].Host })
	rows := make([]any, 0, len(arr)+len(s.frozen))
	for _, e := range arr {
		rows = append(rows, e)
	}
	for _, f := range s.frozen {
		rows = append(rows, f.raw) // rows this build cannot load, as stored (see frozen)
	}
	b, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	return os.Chmod(s.path, 0o600)
}
