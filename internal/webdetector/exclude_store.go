package webdetector

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cfm/internal/logging"
)

type excludeEntry struct {
	Type       string   `json:"type"` // host | path
	Value      string   `json:"value"`
	ScopeHosts []string `json:"scope_hosts,omitempty"` // nil/empty => admin-global
	// RuleIDs limits this exclude to specific WAF rule IDs. nil/empty means
	// "whole-WAF skip" (back-compat). When set, the WAF still runs but any
	// hit whose waf_rule_id is in this set is suppressed. Two entries with
	// the same (type, value, scope) but different RuleIDs are distinct.
	RuleIDs   []int     `json:"rule_ids,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// By names who wrote the entry when it was not the operator: "scoped" for
	// a scoped (cPanel) token. Empty = the operator, and every entry written
	// before 2026-11-26. It decides what a scoped caller may list and remove
	// among the WAF path entries (only its own kind), never what matches.
	By string `json:"by,omitempty"`
	// KeepCritical (WAF store, whole-WAF entries): the entry switches the WAF
	// off EXCEPT the rules of wafTenantKeptFamilies (named CVEs, webshells),
	// which keep running. Set on every whole-WAF entry a scoped token writes:
	// a tenant may turn the WAF off for its own site, but not those rules.
	// cfm-edge reads it as `critical` (edge_excludes.go).
	KeepCritical bool `json:"keep_critical,omitempty"`
	// ExpiresUnix > 0: the entry stops matching at that time and is deleted
	// by the next PurgeExpired. Zero = no expiry.
	ExpiresUnix int64 `json:"expires_unix,omitempty"`
	// CountryIn / ASNIn (WAF store, entries with RuleIDs): the entry is for
	// these clients only. See exclude_client.go.
	CountryIn []string `json:"country_in,omitempty"`
	ASNIn     []uint32 `json:"asn_in,omitempty"`
	// Mode (WAF store): what the rules do there instead of being switched off
	// ("logonly", "challenge_v2", "challenge_click", "block"); "" = an exclude.
	// Without RuleIDs only "logonly". See waf_site_mode.go.
	Mode string `json:"mode,omitempty"`
}

// expired reports an entry past its expiry at now (unix seconds).
func (e excludeEntry) expired(now int64) bool {
	return e.ExpiresUnix > 0 && now >= e.ExpiresUnix
}

// excludeOpts are the optional fields of a new entry (AddEntry).
type excludeOpts struct {
	By           string
	KeepCritical bool
	ExpiresUnix  int64
	CountryIn    []string
	ASNIn        []uint32
	Mode         string
	// Change: the add says what the rules do (mode=, also "off"), so it may
	// change an entry that has another mode.
	Change bool
	// ChangeOnly: never a new entry (the API's check, wafExcludeWritable).
	ChangeOnly bool
}

type excludeStore struct {
	mu               sync.RWMutex
	path             string
	entries          map[string]excludeEntry // key = type:value
	challengeEntries []compiledExcludeEntry
	wafEntries       []compiledExcludeEntry
	pathEntries      []compiledExcludeEntry
	// Lock-free count of challengeEntries, so the hot MatchChallenge path (called
	// for every host every reconcile) can short-circuit the common zero-excludes
	// case without taking mu / normalising the host. Written under mu in
	// rebuildCompiledLocked, read atomically. Int64 so the len(int)->count store
	// is a safe widening conversion (no gosec G115 narrowing); the count is tiny.
	challengeCount atomic.Int64
	// Lock-free count of the SCOPED path entries (MatchChallengePath's fast
	// path: it runs for every malpath hit under the engine lock).
	pathCount atomic.Int64
	// nextExpiry is the earliest ExpiresUnix among the entries (0 = none
	// expires): the lock-free fast path of PurgeExpired and of the matchers'
	// "is anything expired" test. Written under mu in rebuildCompiledLocked.
	nextExpiry atomic.Int64
	// waf: the WAF's store (newWAFExcludeStore). Its list goes to cfm-edge, so it has limits
	// (wafExcludeProblem, wafExcludeMax), and one it cannot read is never taken for an empty one.
	waf bool
	// unread: why the file that is there could not be read. Nothing is saved over it.
	unread error
	// pending: a change is not in the file yet; unsaved: why it could not be saved (SaveAgain).
	pending bool
	unsaved error
	saver   *excludeSaver
	// version is another number after every change, and of every store (the WAF's).
	version atomic.Uint64
}

var excludeVersions atomic.Uint64

// excludeSaver is held for a write of a store's file, and the store's mu never is: an older edge's Lua decides by a list
// it asks for under mu, and forgets it after some seconds without an answer. The next engine's store of the file takes
// it over (owner), so that a write of the last one that still waits for the disk does not undo a newer one.
type excludeSaver struct {
	sync.Mutex
	owner atomic.Pointer[excludeStore]
}

func (s *excludeStore) ownSaver(v *excludeSaver) *excludeStore {
	s.saver = v
	v.owner.Store(s)
	return s
}

type compiledExcludeEntry struct {
	Type    string
	Scope   compiledScopeMatcher
	Value   compiledValueMatcher
	RuleIDs []int  // nil/empty => whole-WAF skip
	Raw     string // the stored value, for log lines
	Scoped  bool   // ScopeHosts non-empty
	Entry   excludeEntry
	waf     wafExcludeMatcher // how the WAF reads the value and the scope
}

// expired: see excludeEntry.expired. now is excludeStore.expiryClock().
func (e compiledExcludeEntry) expired(now int64) bool { return e.Entry.expired(now) }

type compiledScopeMatcher struct {
	// scoped: the entry named scope hosts. Without it the matcher takes every
	// host; with it, only the hosts below, so a scope whose every glob failed
	// to compile takes no host (it once read as "no scope" = every host).
	scoped bool
	exact  map[string]struct{}
	wild   []*regexp.Regexp
}

type compiledValueMatcher struct {
	literal string // non-glob literal, matched at a domain/path boundary (NOT substring)
	kind    string // "host" or "path" — boundary semantics for a literal
	wild    *regexp.Regexp
}

func newExcludeStore(path string) *excludeStore {
	s := &excludeStore{
		path:    strings.TrimSpace(path),
		entries: make(map[string]excludeEntry),
	}
	s.load()
	return s.ownSaver(new(excludeSaver))
}

// newWAFExcludeStore is the WAF's store.
func newWAFExcludeStore(path string) *excludeStore { return nextWAFExcludeStore(path, nil) }

// nextWAFExcludeStore is the store of a new engine. A change that is not in the file of prev, the last engine's, is
// taken over from it, or a config reload would undo it; SaveAgain saves it.
func nextWAFExcludeStore(path string, prev *excludeStore) *excludeStore {
	s := &excludeStore{path: strings.TrimSpace(path), entries: make(map[string]excludeEntry), waf: true}
	saver := new(excludeSaver)
	if prev != nil && prev.path == s.path {
		saver = prev.saver
		prev.mu.RLock()
		if prev.pending && prev.unread == nil {
			s.pending, s.unsaved, s.entries = true, prev.unsaved, maps.Clone(prev.entries)
		}
		prev.mu.RUnlock()
	}
	if s.pending {
		s.rebuildCompiledLocked()
	} else {
		s.load()
	}
	if s.version.Load() == 0 { // no file yet: an empty list is one too
		s.version.Store(excludeVersions.Add(1))
	}
	return s.ownSaver(saver)
}

// SaveAgain saves what is not saved yet.
func (s *excludeStore) SaveAgain() {
	s.mu.RLock()
	pending, failed := s.pending, s.unsaved != nil
	s.mu.RUnlock()
	if pending && s.save() == nil && failed {
		logging.Logf("[exclude] %s is saved again", s.path)
	}
}

// unlockAndSave ends a change: *changed says whether there was one.
func (s *excludeStore) unlockAndSave(changed *bool) {
	s.pending = s.pending || *changed
	s.mu.Unlock()
	if *changed {
		_ = s.save()
	}
}

// Version: another number means that the list may be another one. It takes the expired entries out first.
func (s *excludeStore) Version() uint64 {
	s.PurgeExpired()
	return s.version.Load()
}

// Trouble says why the list on disk is not the one in force: it could not be read, or the last change
// could not be saved. nil: it is.
func (s *excludeStore) Trouble() error {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.unread != nil {
		return fmt.Errorf("%s cannot be read, and is left as it is: %w", s.path, s.unread)
	}
	if s.unsaved != nil {
		return fmt.Errorf("the last change is not saved: %w", s.unsaved)
	}
	return nil
}

// Unread: the file is there, and what is in it is not known.
func (s *excludeStore) Unread() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.unread != nil
}

func (s *excludeStore) normalize(t, v string) (string, string, bool) {
	t = strings.ToLower(strings.TrimSpace(t))
	v = strings.ToLower(strings.TrimSpace(v))
	if t != "host" && t != "path" {
		return "", "", false
	}
	if v == "" {
		return "", "", false
	}
	if t == "path" && !strings.HasPrefix(v, "/") {
		v = "/" + v
	}
	return t, v, true
}

func (s *excludeStore) key(t, v string, scopeHosts []string, ruleIDs []int) string {
	scope := strings.Join(scopeHosts, ",")
	return t + ":" + v + "|" + scope + "|" + ruleIDsKey(ruleIDs)
}

func normalizeScopeHosts(scopeHosts []string) []string {
	if len(scopeHosts) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(scopeHosts))
	out := make([]string, 0, len(scopeHosts))
	for _, h := range scopeHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, exists := set[h]; exists {
			continue
		}
		set[h] = struct{}{}
		out = append(out, h)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func scopeMapToHosts(scope map[string]struct{}) []string {
	if len(scope) == 0 {
		return nil
	}
	out := make([]string, 0, len(scope))
	for h := range scope {
		out = append(out, h)
	}
	return normalizeScopeHosts(out)
}

// clipHosts keeps a log line readable when a token holds many hosts (a
// reseller's holds hundreds): the first five, and how many more.
func clipHosts(hosts []string) []string {
	if len(hosts) <= 5 {
		return hosts
	}
	return append(slices.Clone(hosts[:5]), fmt.Sprintf("…(+%d)", len(hosts)-5))
}

func (s *excludeStore) Add(t, v string, scope map[string]struct{}) bool {
	return s.AddWithRuleIDs(t, v, scope, nil)
}

// AddWithRuleIDs is the rule-scoped variant of Add. ruleIDs is normalized
// (sorted, deduplicated, clipped to 100..999 and the CVE band); empty/nil means whole-WAF
// skip (legacy semantics, identical to Add). Two entries on the same
// (type, value, scope) tuple but with different RuleIDs are independent.
func (s *excludeStore) AddWithRuleIDs(t, v string, scope map[string]struct{}, ruleIDs []int) bool {
	return s.AddEntry(t, v, scope, ruleIDs, excludeOpts{})
}

// AddEntry is AddWithRuleIDs with the optional fields. An entry already on
// the same (type, value, scope, rule ids) is kept and the add refused, with
// two exceptions: an expired one is replaced, and an entry that expires is
// RENEWED by an add that expires too (same writer kind), so "let it through
// for another 24 h" works without a remove. A permanent entry is never turned
// into an expiring one, nor the reverse, by an add. The operator's add with
// another mode changes the mode of the operator's entry that is there, and only
// that: it keeps its age, and its expiry unless the add brings one. Only an add
// that names a mode does (Change): a plain one, as the vhost controls' switch sends,
// is refused, or it would drop what the operator set there without a word.
func (s *excludeStore) AddEntry(t, v string, scope map[string]struct{}, ruleIDs []int, opt excludeOpts) bool {
	t, v, ok := s.normalize(t, v)
	if !ok {
		return false
	}
	asGiven := scopeMapToHosts(scope)
	scopeHosts := asGiven
	if t == "host" {
		scopeHosts = scopeHostsForValue(v, scopeHosts)
	}
	ruleIDs = normalizeRuleIDs(ruleIDs)
	countries, asns, err := normalizeExcludeClient(opt.CountryIn, opt.ASNIn)
	if err != nil || clientExcludeProblem(t, v, ruleIDs, len(countries)+len(asns) > 0) != nil {
		return false
	}
	if s.waf && wafExcludeProblem(excludeEntry{Type: t, Value: v, ScopeHosts: scopeHosts, RuleIDs: ruleIDs, By: opt.By, KeepCritical: opt.KeepCritical, Mode: opt.Mode}) != nil {
		return false
	}
	if opt.Mode != "" && (!s.waf || siteModeOffRule(excludeEntry{RuleIDs: ruleIDs, Mode: opt.Mode}) != nil) {
		return false
	}
	changed := false
	if s.waf && s.modeProblem(excludeEntry{Type: t, Value: v, ScopeHosts: asGiven, RuleIDs: ruleIDs, By: opt.By, CountryIn: countries, ASNIn: asns, Mode: opt.Mode, ExpiresUnix: opt.ExpiresUnix}, opt.Change) != nil {
		return false
	}
	s.mu.Lock()
	defer s.unlockAndSave(&changed)
	if s.unread != nil {
		return false
	}
	k := s.key(t, v, scopeHosts, ruleIDs) + excludeClientKey(countries, asns)
	if opt.Change {
		// a listed entry is changed where it is, with the scope that it has: an older one may be wider
		if at := s.key(t, v, asGiven, ruleIDs) + excludeClientKey(countries, asns); s.entries[at].Type != "" {
			k, scopeHosts = at, asGiven
		}
	}
	now := time.Now()
	if s.waf && s.roomLocked(excludeEntry{Type: t, Value: v, ScopeHosts: scopeHosts, RuleIDs: ruleIDs, By: opt.By, CountryIn: countries, ASNIn: asns}) != nil {
		return false
	}
	if old, exists := s.entries[k]; exists && !old.expired(now.Unix()) {
		renew := old.Mode == opt.Mode && old.ExpiresUnix > 0 && opt.ExpiresUnix > 0 && old.By == opt.By && old.KeepCritical == opt.KeepCritical
		if !renew && (old.Mode == opt.Mode || old.By != opt.By || !opt.Change) {
			changed = s.unsaved != nil // asked again because it could not be saved: this tries it
			return changed
		}
	}
	created := now
	if old, exists := s.entries[k]; exists && !old.expired(now.Unix()) && old.Mode != opt.Mode {
		created = old.CreatedAt
		if opt.ExpiresUnix == 0 {
			opt.ExpiresUnix = old.ExpiresUnix
		}
	}
	s.entries[k] = excludeEntry{
		Type: t, Value: v, ScopeHosts: scopeHosts, RuleIDs: ruleIDs,
		CreatedAt: created, By: opt.By, KeepCritical: opt.KeepCritical, ExpiresUnix: opt.ExpiresUnix,
		CountryIn: countries, ASNIn: asns, Mode: opt.Mode,
	}
	s.rebuildCompiledLocked()
	changed = true
	return true
}

// Room says why one more entry like e does not fit; nil: it does, or it is there already. The operator always has
// some room that site owners cannot take.
func (s *excludeStore) Room(e excludeEntry) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.roomLocked(e)
}

// sameLocked: the entries that e names, by its scope as given (one of before 2026-12-30
// may be stored with a wider scope than its host needs) and as AddEntry stores it.
func (s *excludeStore) sameLocked(e excludeEntry) []excludeEntry {
	ck := excludeClientKey(e.CountryIn, e.ASNIn)
	given := s.key(e.Type, e.Value, e.ScopeHosts, e.RuleIDs) + ck
	keys := []string{given}
	if e.Type == "host" {
		if k := s.key(e.Type, e.Value, scopeHostsForValue(e.Value, e.ScopeHosts), e.RuleIDs) + ck; k != given {
			keys = append(keys, k)
		}
	}
	var out []excludeEntry
	for _, k := range keys {
		if old, ok := s.entries[k]; ok {
			out = append(out, old)
		}
	}
	return out
}

func (s *excludeStore) roomLocked(e excludeEntry) error {
	if len(s.sameLocked(e)) > 0 {
		return nil
	}
	if e.Type == "host" {
		e.ScopeHosts = scopeHostsForValue(e.Value, e.ScopeHosts) // as AddEntry stores it
	}
	most, bytes := wafExcludeMax, edgeExcludesMaxBytes
	if e.By != "" {
		most, bytes = wafExcludeOwnersMax, edgeExcludesMaxBytes/4*3
	}
	n, size := 1, len(edgeExcludesRow(e))
	for _, o := range s.entries {
		if e.By == "" || o.By != "" {
			n++
		}
		size += len(edgeExcludesRow(o))
	}
	if n <= most && size <= bytes {
		return nil
	}
	if e.By != "" {
		return errors.New("no more WAF excludes fit on this server; remove one of yours, or ask the administrator")
	}
	return fmt.Errorf("this server takes %d WAF excludes, and %d KB of them for the edge; remove some first", wafExcludeMax, edgeExcludesMaxBytes>>10)
}

// scopeHostsForValue keeps the scope hosts a host entry on v can apply to. An
// entry covers a host its scope takes AND its value matches, so the rest change
// nothing; with a reseller's token they were every host of every account, in
// every entry and in the edge's feed. A scope is never emptied: none = global.
func scopeHostsForValue(v string, scopeHosts []string) []string {
	m := compileValueMatcher("host", v)
	var out []string
	for _, h := range scopeHosts {
		// "www."+h: a literal scope host also takes its www. alias (scopeTakes).
		if strings.ContainsAny(h, "*?[") || m.Match(h) || m.Match("www."+h) {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return scopeHosts
	}
	return out
}

func (s *excludeStore) Remove(t, v string, scope map[string]struct{}) bool {
	return s.RemoveWithRuleIDs(t, v, scope, nil)
}

// RemoveWithRuleIDs targets the entry with the matching (type, value, scope,
// rule-id-set) tuple. nil/empty ruleIDs targets the legacy whole-WAF entry.
func (s *excludeStore) RemoveWithRuleIDs(t, v string, scope map[string]struct{}, ruleIDs []int) bool {
	return s.RemoveEntry(t, v, scope, ruleIDs, nil, nil)
}

// RemoveEntry is RemoveWithRuleIDs for the entry on exactly these countries
// and ASNs (none = the entry on every client).
func (s *excludeStore) RemoveEntry(t, v string, scope map[string]struct{}, ruleIDs []int, countries []string, asns []uint32) bool {
	countries, asns, err := normalizeExcludeClient(countries, asns)
	if err != nil {
		return false
	}
	t, v, ok := s.normalize(t, v)
	if !ok {
		return false
	}
	scopeHosts := scopeMapToHosts(scope)
	ruleIDs = normalizeRuleIDs(ruleIDs)
	changed := false
	s.mu.Lock()
	defer s.unlockAndSave(&changed)
	ck := excludeClientKey(countries, asns)
	k := s.key(t, v, scopeHosts, ruleIDs) + ck
	if _, exists := s.entries[k]; !exists && t == "host" {
		k = s.key(t, v, scopeHostsForValue(v, scopeHosts), ruleIDs) + ck // as AddEntry stores it
	}
	if _, exists := s.entries[k]; exists {
		delete(s.entries, k)
	} else if ck != "" || !s.removeHostAnyScopeLocked(t, v, scope, ruleIDs) {
		return false
	}
	s.rebuildCompiledLocked()
	changed = true
	return true
}

// removeHostAnyScopeLocked removes every TENANT-written host exclude on
// (value, ruleIDs), whatever scope_hosts it was written with. An entry the
// operator wrote (no scope_hosts) is never removed this way: on the ClamAV
// stores a host entry turns scanning on for that host, which its owner must
// not be able to undo. A host exclude acts on its own
// host only, and its scope_hosts is the writer's vhost set at the time, so an
// exact-scope match fails once that set changes (a domain moved to another
// account, or the writer's account gained one): the entry kept applying and
// nobody could remove it. The caller has already checked that it may manage
// this host (validateScopedExcludeWrite). A scoped caller (non-nil scope)
// must also hold the host itself, not only a wildcard alias that matches it:
// another account may own that name. Path excludes keep the exact match:
// their scope_hosts is the set of sites the exclude applies to.
func (s *excludeStore) removeHostAnyScopeLocked(t, v string, scope map[string]struct{}, ruleIDs []int) bool {
	if t != "host" {
		return false
	}
	if scope != nil {
		if _, own := scope[v]; !own {
			return false
		}
	}
	want := ruleIDsKey(ruleIDs)
	removed := false
	for k, e := range s.entries {
		if e.Type == "host" && e.Value == v && len(e.ScopeHosts) > 0 && !e.forSomeClients() && e.Mode == "" && ruleIDsKey(e.RuleIDs) == want {
			delete(s.entries, k)
			removed = true
		}
	}
	return removed
}

// RemovePathHosts takes the hosts in strip out of every path entry on value
// that names at least one of them: an entry left with no host is deleted, the
// others keep applying to their remaining hosts. A scoped caller's remove: it
// acts on its own hosts only, so an entry shared with another tenant (or one a
// domain move left behind) stops applying to the caller's sites without
// touching anyone else's. An unscoped entry is never changed this way.
// Returns whether anything changed.
func (s *excludeStore) RemovePathHosts(v string, strip map[string]struct{}) bool {
	t, v, ok := s.normalize("path", v)
	if !ok || len(strip) == 0 {
		return false
	}
	drop := make(map[string]struct{}, len(strip))
	for h := range strip {
		drop[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	changed := false
	s.mu.Lock()
	defer s.unlockAndSave(&changed)
	for k, e := range s.entries {
		if e.Type != t || e.Value != v || len(e.ScopeHosts) == 0 {
			continue
		}
		keep := make([]string, 0, len(e.ScopeHosts))
		for _, h := range e.ScopeHosts {
			if _, gone := drop[h]; !gone {
				keep = append(keep, h)
			}
		}
		if len(keep) == len(e.ScopeHosts) {
			continue
		}
		delete(s.entries, k)
		changed = true
		if len(keep) == 0 {
			continue
		}
		e.ScopeHosts = keep
		nk := s.key(e.Type, e.Value, e.ScopeHosts, e.RuleIDs)
		if _, dup := s.entries[nk]; !dup {
			s.entries[nk] = e
		}
	}
	if changed {
		s.rebuildCompiledLocked()
	}
	return changed
}

// RemoveTenantPathHosts is RemovePathHosts for the WAF store's path entries a
// scoped token wrote: only entries with By == excludeByScoped on (value, rule
// ids) are touched, so an exclude the operator narrowed to a tenant's site
// (also a path entry with scope_hosts) stays the operator's. The hosts in
// strip come out of each such entry; one left with none is deleted. Returns
// the entries as they were before the change (nil when nothing matched).
func (s *excludeStore) RemoveTenantPathHosts(v string, strip map[string]struct{}, ruleIDs []int) []excludeEntry {
	t, v, ok := s.normalize("path", v)
	if !ok || len(strip) == 0 {
		return nil
	}
	want := ruleIDsKey(normalizeRuleIDs(ruleIDs))
	changed := false
	s.mu.Lock()
	defer s.unlockAndSave(&changed)
	var touched []excludeEntry
	for k, e := range s.entries {
		if e.Type != t || e.Value != v || e.By != excludeByScoped || len(e.ScopeHosts) == 0 || ruleIDsKey(e.RuleIDs) != want {
			continue
		}
		keep := make([]string, 0, len(e.ScopeHosts))
		for _, h := range e.ScopeHosts {
			if _, gone := strip[h]; !gone {
				keep = append(keep, h)
			}
		}
		if len(keep) == len(e.ScopeHosts) {
			continue
		}
		touched = append(touched, e)
		delete(s.entries, k)
		if len(keep) == 0 {
			continue
		}
		e.ScopeHosts = keep
		if nk := s.key(e.Type, e.Value, e.ScopeHosts, e.RuleIDs); s.entries[nk].Type == "" {
			s.entries[nk] = e
		}
	}
	if len(touched) > 0 {
		s.rebuildCompiledLocked()
		changed = true
	}
	return touched
}

// Get returns the live (not expired) entry on exactly (type, value, scope,
// rule ids), as Add keys it.
func (s *excludeStore) Get(t, v string, scope map[string]struct{}, ruleIDs []int) (excludeEntry, bool) {
	t, v, ok := s.normalize(t, v)
	if !ok {
		return excludeEntry{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.sameLocked(excludeEntry{Type: t, Value: v, ScopeHosts: scopeMapToHosts(scope), RuleIDs: normalizeRuleIDs(ruleIDs)}) {
		if !e.expired(time.Now().Unix()) {
			return e, true
		}
	}
	return excludeEntry{}, false
}

// modeProblem says why this add cannot change the mode of the entry that is there. It
// would have to name one; and an entry without an end gets none with it: when it ends the
// entry is gone, and with it what it was before.
func (s *excludeStore) modeProblem(e excludeEntry, change bool) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i, old := range s.sameLocked(e) {
		if change && i > 0 {
			break // the first is the one that is changed
		}
		if err := modeProblemWith(old, e, change); err != nil {
			return err
		}
	}
	return nil
}

func modeProblemWith(old, e excludeEntry, change bool) error {
	switch {
	case old.Mode == e.Mode || old.expired(time.Now().Unix()):
		return nil
	case e.By != "":
		return errSiteModeAdmin
	case old.By != "":
		return errors.New("the site's owner has this exclude: remove it first")
	case !change:
		return fmt.Errorf("the rules are set to %q there already, not switched off: change or remove that entry (Exceptions; --mode off)", old.Mode)
	case old.ExpiresUnix == 0 && e.ExpiresUnix > 0:
		return errors.New("this entry is there already and does not expire: at the end of the time given it would be gone, not as it was. Change its mode without a time, and change it back")
	}
	return nil
}

// there: an entry on exactly this (type, value, scope, rules, clients) is in force.
func (s *excludeStore) there(e excludeEntry) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	same := s.sameLocked(e)
	return len(same) > 0 && !same[0].expired(time.Now().Unix()) // the first is the one that is changed
}

// modeStands: removing (type, value, scope, rules) would take an entry with a mode.
func (s *excludeStore) modeStands(t, v string, scope map[string]struct{}, ruleIDs []int) bool {
	t, v, ok := s.normalize(t, v)
	if !ok {
		return false
	}
	hosts, ids := scopeMapToHosts(scope), normalizeRuleIDs(ruleIDs)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.entries[s.key(t, v, hosts, ids)].Mode != "" || s.entries[s.key(t, v, scopeHostsForValue(v, hosts), ids)].Mode != ""
}

func (s *excludeStore) List() []excludeEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]excludeEntry, 0, len(s.entries))
	now := s.expiryClock()
	for _, e := range s.entries {
		if e.expired(now) {
			continue
		}
		out = append(out, e)
	}
	sortExcludeEntries(out)
	return out
}

// expiryClock is the time the matchers compare expiries against: now when an
// entry can have expired, else 0 (which no expiry is below), so a store
// without expiring entries pays no clock read per match.
func (s *excludeStore) expiryClock() int64 {
	next := s.nextExpiry.Load()
	if next == 0 {
		return 0
	}
	if now := time.Now().Unix(); now >= next {
		return now
	}
	return 0
}

// PurgeExpired deletes the entries past their expiry and saves; it reports
// whether any went. Cheap when nothing is due (one atomic load), so the
// callers run it on every list read: the edge polls the WAF list every few
// seconds, which makes it the sweeper. An expired entry has already stopped
// matching (the matchers and List skip it); this only removes it from the
// file.
func (s *excludeStore) PurgeExpired() bool {
	if s == nil {
		return false
	}
	next := s.nextExpiry.Load()
	now := time.Now().Unix()
	if next == 0 || now < next {
		return false
	}
	gone, save := false, false
	s.mu.Lock()
	defer s.unlockAndSave(&save)
	for k, e := range s.entries {
		if e.expired(now) {
			delete(s.entries, k)
			gone = true
		}
	}
	// Rebuild even when nothing went (nextExpiry was stale after a remove).
	s.rebuildCompiledLocked()
	s.pending = s.pending || gone
	save = gone && !s.waf // the WAF's list is read by the edge, which waits for no disk: SaveAgain does it
	return gone
}

// sortExcludeEntries is List's order: type, scope, value, rule ids.
func sortExcludeEntries(out []excludeEntry) {
	sort.Slice(out, func(i, j int) bool { return excludeEntryLess(out[i], out[j]) })
}

func excludeEntryLess(a, b excludeEntry) bool {
	if a.Type != b.Type {
		return a.Type < b.Type
	}
	if sa, sb := strings.Join(a.ScopeHosts, ","), strings.Join(b.ScopeHosts, ","); sa != sb {
		return sa < sb
	}
	if a.Value != b.Value {
		return a.Value < b.Value
	}
	if ra, rb := ruleIDsKey(a.RuleIDs), ruleIDsKey(b.RuleIDs); ra != rb {
		return ra < rb
	}
	return excludeClientKey(a.CountryIn, a.ASNIn) < excludeClientKey(b.CountryIn, b.ASNIn)
}

func compileScopeMatcher(scopeHosts []string) compiledScopeMatcher {
	if len(scopeHosts) == 0 {
		return compiledScopeMatcher{}
	}
	m := compiledScopeMatcher{
		scoped: true,
		exact:  make(map[string]struct{}),
		wild:   make([]*regexp.Regexp, 0),
	}
	for _, scopeHost := range scopeHosts {
		if strings.ContainsAny(scopeHost, "*?[]") {
			if re := compileGlob(scopeHost); re != nil {
				m.wild = append(m.wild, re)
			}
			continue
		}
		m.exact[scopeHost] = struct{}{}
	}
	return m
}

// Match reports whether this scope names host (lowercased by the caller):
// an exact literal or an anchored glob, WITHOUT the www. alias. An exclude
// matcher calls scopeTakes (Match plus the alias). The WAF's own reading is
// waf_exclude_match.go; both run scripts/tests/fixtures/waf_exclude_scope.txt.
func (m compiledScopeMatcher) Match(host string) bool {
	if !m.scoped {
		return true
	}
	if _, ok := m.exact[host]; ok {
		return true
	}
	for _, re := range m.wild {
		if re.MatchString(host) {
			return true
		}
	}
	return false
}

// compileValueMatcher builds a matcher for one exclude value. kind is the
// entry Type ("host"/"path") and selects the boundary semantics for a non-glob
// (literal) value:
//
//   - host: exact host, or a dot-boundary subdomain suffix — `shop.gr` matches
//     `shop.gr` and `www.shop.gr`, NOT `myshop.gr` / `shop.gr.evil.com`. (The
//     vhost controls' old reporting-side matcher used these semantics while
//     the old enforcement matcher silently disagreed; both now use this one.)
//   - path: exact path, or a path-segment prefix — `/admin` matches `/admin`
//     and `/admin/x`, NOT `/administrator`. Path values carry a leading `/`
//     (added at store time by normalize).
//
// A glob value (`* ? [ ]`) keeps anchored wildcard matching for both kinds.
// Previously a non-glob value was matched with strings.Contains — a plain
// SUBSTRING — so a `shop.gr` host exclude also disabled the WAF (or challenge)
// on `myshop.gr` / `shop.gr.evil.com`, and a `/api` path exclude on `/therapy`:
// an unbounded, silent widening of an exclude across unintended vhosts/paths.
func compileValueMatcher(kind, rule string) compiledValueMatcher {
	if strings.ContainsAny(rule, "*?[]") {
		return compiledValueMatcher{kind: kind, wild: compileGlob(rule)}
	}
	return compiledValueMatcher{kind: kind, literal: rule}
}

func (m compiledValueMatcher) Match(value string) bool {
	if m.wild != nil && m.wild.MatchString(value) {
		return true
	}
	if m.literal == "" {
		return false
	}
	if value == m.literal {
		return true
	}
	switch m.kind {
	case "host":
		// exact (above) or dot-boundary subdomain suffix.
		return strings.HasSuffix(value, "."+m.literal)
	case "path":
		// exact (above) or path-segment prefix. A literal ending in `/` is a
		// pure prefix; otherwise require the next byte to be a `/` boundary.
		if strings.HasSuffix(m.literal, "/") {
			return strings.HasPrefix(value, m.literal)
		}
		return strings.HasPrefix(value, m.literal+"/")
	default:
		// Unknown kind: exact-only (already handled above).
		return false
	}
}

func (s *excludeStore) MatchChallenge(host string) bool {
	// Fast path: no challenge excludes configured (the common case) — skip the
	// profiler, host normalisation, and RLock entirely.
	if s.challengeCount.Load() == 0 {
		return false
	}
	start, profEnabled := globalExcludeProfiler.start()
	defer globalExcludeProfiler.end("match_challenge", start, profEnabled)
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.challengeEntries {
		if e.challengeHostCovers(host) {
			return true
		}
	}
	return false
}

// challengeHostCovers is MatchChallenge's per-entry test (and so
// FirstChallengeHostMatch's and ChallengeEntriesForHost's): the entry's scope
// takes host (scopeTakes: a literal scope host also takes its www. alias) and
// its value matches host. A tenant's exclude on example.com, written with
// scope_hosts=[example.com], so covers www.example.com, never
// shop.example.com (the value matches it, the scope does not).
func (e compiledExcludeEntry) challengeHostCovers(host string) bool {
	return e.scopeTakes(host) && e.Value.Match(host)
}

// MatchWAF reports whether the (host, path) request should skip the WAF
// entirely. Only whole-WAF entries (RuleIDs empty) count — rule-scoped
// entries don't trigger this, since their semantics is "skip these rules"
// rather than "skip the WAF". Callers that need the full picture should use
// MatchWAFRules.
func (s *excludeStore) MatchWAF(host, path string) bool {
	skipAll, _ := s.MatchWAFRules(host, path)
	return skipAll
}

// MatchWAFRules returns the WAF-skip decision for (host, path):
//
//   - skipAll=true  the whole WAF is excluded (legacy semantics; one or more
//     matching entries had RuleIDs empty)
//   - skipIDs       set of waf_rule_id values to suppress when WAF runs
//     (union of RuleIDs from matching rule-scoped entries)
//
// When skipAll is true skipIDs is irrelevant. host and path are lower-cased
// before matching. A nil/empty skipIDs and skipAll=false means "no exclude
// applies".
func (s *excludeStore) MatchWAFRules(host, path string) (skipAll bool, skipIDs map[int]struct{}) {
	skipAll, skipIDs, _ = s.MatchWAFDecision(host, path)
	return skipAll, skipIDs
}

// MatchWAFDecision is MatchWAFRules plus criticalOnly: a whole-WAF entry with
// KeepCritical covers the request and no plain whole-WAF entry does. The WAF
// then runs, and only the rules of wafTenantKeptFamilies count (the edge:
// cfm_waf_excluded_v1's `critical`, cfm_waf.lua ctx.critical_only).
// skipAll wins over it: an operator's whole-WAF exclude switches everything
// off, whatever a tenant also wrote. An expired entry matches nothing, and nor
// does one for some clients: MatchWAFClient is told who asks.
func (s *excludeStore) MatchWAFDecision(host, path string) (skipAll bool, skipIDs map[int]struct{}, criticalOnly bool) {
	return s.MatchWAFClient(host, path, "", 0)
}

// MatchWAFClient is MatchWAFDecision for a client of this country ("" =
// unknown) and ASN (0 = unknown).
func (s *excludeStore) MatchWAFClient(host, path, country string, asn uint32) (skipAll bool, skipIDs map[int]struct{}, criticalOnly bool) {
	skipAll, rules, criticalOnly := s.MatchWAFModes(host, path, country, asn)
	for id, mode := range rules {
		if mode != "" {
			continue
		}
		if skipIDs == nil {
			skipIDs = make(map[int]struct{}, len(rules))
		}
		skipIDs[id] = struct{}{}
	}
	return skipAll, skipIDs, criticalOnly
}

// MatchWAFModes says what each named rule does for the request: "" = it is
// excluded, else its mode there (waf_site_mode.go). The number 0 is for every
// rule that is not named. Where two entries say another thing of a rule, the one on
// a path counts before the one on a host, and of two of the same kind the one that
// does less; one for all rules says nothing of a named one, unless it alone is on a
// path. cfm-edge's excludes.rs (`ask`) is the twin, and decides.
func (s *excludeStore) MatchWAFModes(host, path, country string, asn uint32) (skipAll bool, rules map[int]string, criticalOnly bool) {
	start, profEnabled := globalExcludeProfiler.start()
	defer globalExcludeProfiler.end("match_waf", start, profEnabled)
	host, path = lowerKeep(host), lowerKeep(path)
	if host == "" || path == "" {
		return false, nil, false
	}
	now := s.expiryClock()
	var onPath map[int]bool
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.wafEntries {
		if e.expired(now) || !e.wafCovers(host, path) || !e.Entry.coversClient(country, asn) {
			continue
		}
		ids := e.RuleIDs
		if len(ids) == 0 && e.Entry.Mode != "" {
			ids = []int{0}
		}
		if len(ids) == 0 {
			if e.Entry.KeepCritical {
				criticalOnly = true
				continue
			}
			// Whole-WAF skip: short-circuit. A rule-scoped exclude can never
			// "un-skip" what a whole-WAF exclude already covers.
			return true, nil, false
		}
		if rules == nil {
			rules, onPath = make(map[int]string, len(ids)), make(map[int]bool, len(ids))
		}
		for _, id := range ids {
			had, there := rules[id]
			switch p := e.Type == "path"; {
			case !there || (p && !onPath[id]):
				rules[id], onPath[id] = e.Entry.Mode, p
			case p == onPath[id] && siteModeRank[e.Entry.Mode] < siteModeRank[had]:
				rules[id] = e.Entry.Mode
			}
		}
	}
	if onPath[0] {
		for id := range rules {
			if !onPath[id] {
				delete(rules, id)
			}
		}
	}
	return false, rules, criticalOnly
}

// MatchChallengePath reports whether a request on host under path is carved
// out of the log-driven malpath checks (CHALLENGE_PATHS and the MALPATH flood
// counter) by a path entry of this store, and returns the entry's value for
// the log line. Only SCOPED path entries count: a path entry without
// scope_hosts would exempt that path on every site, which is the same as
// deleting the malpath list entry silently, so the API refuses to write one
// and an unscoped entry left in an older store stays inert here (the WAF
// store's own path entries are a different store and keep their meaning).
// path is the ingest-normalised path (query cut); both sides are lower-cased.
func (s *excludeStore) MatchChallengePath(host, path string) (string, bool) {
	if s == nil || s.pathCount.Load() == 0 {
		return "", false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	path = strings.ToLower(strings.TrimSpace(path))
	if host == "" || path == "" {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, e := range s.pathEntries {
		if !e.challengePathScopeCovers(host) {
			continue
		}
		if e.Value.Match(path) {
			return e.Raw, true
		}
	}
	return "", false
}

// scopeTakes is the ONE scope test of every exclude matcher: WAF excludes
// (MatchWAFRules, the vhost controls' WAF column, the vhost profile; the
// edge's is cfm-edge's excludes.rs), challenge host excludes
// (challengeHostCovers) and challenge path excludes (challengePathScopeCovers,
// which also requires a scoped entry). The scope takes host, or host is the
// www. alias of a LITERAL scope host (a glob gets no alias): cPanel lists a
// domain without its www. name, so a tenant's token cannot name it, nginx
// serves both, and a tenant's exclude written before the token's vhosts
// carried web aliases (2026-11-19) holds only the bare domain. Only "www."
// plus a host the scope names literally, so the alias never reaches a host the
// tenant does not own.
func (e compiledExcludeEntry) scopeTakes(host string) bool {
	if e.Scope.Match(host) {
		return true
	}
	apex, ok := strings.CutPrefix(host, "www.")
	return ok && apex != "" && e.Scope.matchExact(apex)
}

// wafCovers is MatchWAFRules' per-entry test: the entry's scope takes host,
// and its value matches host (a host entry) or path (a path entry).
func (e compiledExcludeEntry) wafCovers(host, path string) bool { return e.waf.covers(host, path) }

// challengePathScopeCovers is MatchChallengePath's scope test: only a SCOPED
// path entry counts, and a literal scope host also covers its www. alias
// (cPanel lists a domain without it, a tenant's token cannot name it, and
// nginx serves both).
func (e compiledExcludeEntry) challengePathScopeCovers(host string) bool {
	return e.Scoped && e.scopeTakes(host)
}

// WAFEntriesForHost lists the WAF excludes the in-path WAF applies to a
// request on host: every entry whose scope_hosts take host (empty = every
// vhost) and whose value covers it (a host entry) or that can cover one of its
// paths (a path entry). The scope test is MatchWAFRules' and the edge's
// (cfm-edge's excludes.rs), so the profile lists what both apply.
// Read-only, for the vhost profile.
func (s *excludeStore) WAFEntriesForHost(host string) []excludeEntry {
	host = strings.ToLower(strings.TrimSpace(host))
	if s == nil || host == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []excludeEntry
	now := s.expiryClock()
	for _, e := range s.wafEntries {
		if e.expired(now) || !e.waf.scopeTakes(host) {
			continue
		}
		if e.Type == "path" || e.waf.covers(host, "") {
			out = append(out, e.Entry)
		}
	}
	sortExcludeEntries(out)
	return out
}

// ChallengeEntriesForHost lists the challenge excludes that can apply on
// host: the host entries MatchChallenge would match, and the scoped path
// entries MatchChallengePath would consider for it.
func (s *excludeStore) ChallengeEntriesForHost(host string) []excludeEntry {
	host = strings.ToLower(strings.TrimSpace(host))
	if s == nil || host == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []excludeEntry
	for _, e := range s.challengeEntries {
		if e.challengeHostCovers(host) {
			out = append(out, e.Entry)
		}
	}
	for _, e := range s.pathEntries {
		if e.challengePathScopeCovers(host) {
			out = append(out, e.Entry)
		}
	}
	sortExcludeEntries(out)
	return out
}

// FirstChallengeHostMatch is the host entry MatchChallenge excludes host by
// (the first in List order when several do); ok=false when none does.
func (s *excludeStore) FirstChallengeHostMatch(host string) (excludeEntry, bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	if s == nil || host == "" {
		return excludeEntry{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var best excludeEntry
	found := false
	for _, e := range s.challengeEntries {
		if e.challengeHostCovers(host) && (!found || excludeEntryLess(e.Entry, best)) {
			best, found = e.Entry, true
		}
	}
	return best, found
}

// FirstWAFHostMatch is the vhost controls' WAF column test: the first
// (List order) WHOLE-WAF host entry that MatchWAFRules would apply on host,
// scope_hosts included. Rule-scoped entries leave the WAF on, and so does one
// that has all rules only log: they do not count.
func (s *excludeStore) FirstWAFHostMatch(host string) (excludeEntry, bool) {
	host = strings.ToLower(strings.TrimSpace(host))
	if s == nil || host == "" {
		return excludeEntry{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var best excludeEntry
	found := false
	now := s.expiryClock()
	for _, e := range s.wafEntries {
		if e.expired(now) || e.Type != "host" || len(e.RuleIDs) > 0 || e.Entry.Mode != "" || !e.waf.covers(host, "") {
			continue
		}
		if !found || excludeEntryLess(e.Entry, best) {
			best, found = e.Entry, true
		}
	}
	return best, found
}

// matchExact reports host among the literal (non-glob) scope hosts.
func (m compiledScopeMatcher) matchExact(host string) bool {
	_, ok := m.exact[host]
	return ok
}

func (s *excludeStore) load() {
	if s == nil || s.path == "" {
		return
	}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var arr []json.RawMessage
	if err == nil {
		err = json.Unmarshal(b, &arr) // (an empty file is none of ours: no list is "[]")
	}
	if err != nil {
		logging.Logf("[exclude] %s is not readable, no exclude loaded: %v", s.path, err)
		if s.waf {
			s.unread = err
		}
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, raw := range arr {
		var e excludeEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			logging.Logf("[exclude] %s: entry %d left out, not readable: %v", s.path, i+1, err)
			continue
		}
		e, known := e.loaded()
		if !known {
			logging.Logf("[exclude] entry for some clients, or with a mode, left out, not applied: type=%s value=%q rule_ids=%s", e.Type, e.Value, ruleIDsKey(e.RuleIDs))
			continue
		}
		t, v, ok := s.normalize(e.Type, e.Value)
		if !ok {
			continue
		}
		if e.CreatedAt.IsZero() {
			e.CreatedAt = time.Now()
		}
		e.Type, e.Value = t, v
		e.ScopeHosts = normalizeScopeHosts(e.ScopeHosts)
		ruled := len(e.RuleIDs) > 0
		e.RuleIDs = normalizeRuleIDs(e.RuleIDs)
		if ruled && len(e.RuleIDs) == 0 {
			// without its rules it would switch the whole WAF off
			logging.Logf("[exclude] %s: entry %d left out, none of its rule ids is one: type=%s value=%q", s.path, i+1, t, v)
			continue
		}
		s.entries[s.key(t, v, e.ScopeHosts, e.RuleIDs)+excludeClientKey(e.CountryIn, e.ASNIn)] = e
	}
	s.rebuildCompiledLocked()
}

func (s *excludeStore) rebuildCompiledLocked() {
	s.version.Store(excludeVersions.Add(1))
	challenge := make([]compiledExcludeEntry, 0, len(s.entries))
	waf := make([]compiledExcludeEntry, 0, len(s.entries))
	pathEntries := make([]compiledExcludeEntry, 0, len(s.entries))
	for _, e := range s.entries {
		compiled := compiledExcludeEntry{
			Type:    e.Type,
			Scope:   compileScopeMatcher(e.ScopeHosts),
			Value:   compileValueMatcher(e.Type, e.Value),
			RuleIDs: append([]int(nil), e.RuleIDs...),
			Raw:     e.Value,
			Scoped:  len(e.ScopeHosts) > 0,
			Entry:   e,
			waf:     newWAFExcludeMatcher(e),
		}
		switch e.Type {
		case "host":
			challenge = append(challenge, compiled)
			waf = append(waf, compiled)
		case "path":
			pathEntries = append(pathEntries, compiled)
			waf = append(waf, compiled)
		}
	}
	s.challengeEntries = challenge
	s.wafEntries = waf
	s.pathEntries = pathEntries
	s.challengeCount.Store(int64(len(challenge)))
	scoped := int64(0)
	for _, e := range pathEntries {
		if e.Scoped {
			scoped++
		}
	}
	s.pathCount.Store(scoped)
	next := int64(0)
	for _, e := range s.entries {
		if e.ExpiresUnix > 0 && (next == 0 || e.ExpiresUnix < next) {
			next = e.ExpiresUnix
		}
	}
	s.nextExpiry.Store(next)
}

func compileGlob(pattern string) *regexp.Regexp {
	reStr, ok := globToRegex(pattern)
	if !ok {
		return nil
	}
	re, err := regexp.Compile(reStr)
	if err != nil {
		return nil
	}
	return re
}

func globToRegex(pattern string) (string, bool) {
	var b strings.Builder
	b.WriteString("^")
	inClass := false
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		if inClass {
			switch c {
			case ']':
				inClass = false
				b.WriteByte(']')
			case '\\':
				if i+1 >= len(pattern) {
					return "", false
				}
				i++
				b.WriteString(regexp.QuoteMeta(string(pattern[i])))
			default:
				if c == '^' {
					b.WriteString(`\\^`)
				} else {
					b.WriteByte(c)
				}
			}
			continue
		}
		switch c {
		case '*':
			b.WriteString(`[^/]*`)
		case '?':
			b.WriteString(`[^/]`)
		case '[':
			inClass = true
			b.WriteByte('[')
			if i+1 < len(pattern) && (pattern[i+1] == '!' || pattern[i+1] == '^') {
				i++
				b.WriteByte('^')
			}
			if i+1 < len(pattern) && pattern[i+1] == ']' {
				i++
				b.WriteString(`\\]`)
			}
		case '\\':
			if i+1 >= len(pattern) {
				return "", false
			}
			i++
			b.WriteString(regexp.QuoteMeta(string(pattern[i])))
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	if inClass {
		return "", false
	}
	b.WriteString("$")
	return b.String(), true
}

// save writes the list as it is now; not under mu.
func (s *excludeStore) save() error {
	if s == nil || s.path == "" {
		return nil
	}
	s.saver.Lock()
	defer s.saver.Unlock()
	if s.saver.owner.Load() != s {
		return nil // the next engine's store has what was not saved
	}
	s.mu.RLock()
	unread, version := s.unread, s.version.Load()
	arr := make([]excludeEntry, 0, len(s.entries))
	for _, e := range s.entries {
		arr = append(arr, e.stored())
	}
	s.mu.RUnlock()
	if unread != nil {
		return unread
	}
	err := writeExcludes(s.path, arr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil && (s.unsaved == nil || s.unsaved.Error() != err.Error()) {
		logging.Logf("[exclude] %s could not be saved, the last change holds until the daemon ends: %v", s.path, err)
	}
	s.unsaved = err
	if err == nil && version == s.version.Load() {
		s.pending = false
	}
	return err
}

func writeExcludes(path string, arr []excludeEntry) error {
	sort.Slice(arr, func(i, j int) bool {
		if arr[i].Type != arr[j].Type {
			return arr[i].Type < arr[j].Type
		}
		if arr[i].Value != arr[j].Value {
			return arr[i].Value < arr[j].Value
		}
		if a, b := ruleIDsKey(arr[i].RuleIDs), ruleIDsKey(arr[j].RuleIDs); a != b {
			return a < b
		}
		return excludeClientKey(arr[i].CountryIn, arr[i].ASNIn) < excludeClientKey(arr[j].CountryIn, arr[j].ASNIn)
	})
	b, err := json.MarshalIndent(arr, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync() // or a power cut leaves an empty file, which is no list
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}
