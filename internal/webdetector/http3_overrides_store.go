// internal/webdetector/http3_overrides_store.go
//
// HTTP/3 (QUIC) per-vhost opt-in store.
//
// Semantics — IMPORTANT, opposite of excludeStore:
//
//   * Global default for every vhost is "HTTP/3 DISABLED" — i.e. nginx does
//     NOT advertise the Alt-Svc header (so browsers stay on HTTP/2 over TCP).
//   * This store keeps the OPT-IN list. A host present here gets Alt-Svc.
//   * For excludeStore the convention is opposite: default ON, list is the
//     set of OFFs. Keep the difference in mind when reading this file.
//
// Why opt-in (not opt-out): HTTP/3 over UDP/443 has been observed to fail
// silently on mobile/CGNAT paths (server sees status=200 rt=0.003 while
// the client browser hangs for minutes on small assets). Until that path
// is reliable end-to-end for all customer profiles, the safe default is to
// stay on HTTP/2 and let owners opt-in per vhost.
//
// Storage format: JSON array of http3OverrideEntry objects on disk at
// /var/lib/cfm/webdetector_http3_overrides.json (configurable). Wildcard
// hosts (e.g. "*.cdn.example.com") match via filepath.Match the same way
// excludeStore's host matching works in the UI helpers.
//
// Scope model (matches exclude_api_handlers.go):
//   * admin tokens: can opt-in any vhost.
//   * scoped tokens: can only opt-in vhosts inside their token scope.
//   * ScopeHosts on each entry records WHO added it (audit trail). It does
//     not gate reads — gating happens at the API layer via
//     filterHTTP3ListForScope() + validateScopedHTTP3Write().
//
// cfm-edge reads the opt-in set from a file that edge_http3.go writes, and adds
// the header itself. A change is in force within about two seconds.

package webdetector

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
)

// http3OverrideEntry is one opt-in row. A host with a wildcard ("*",
// "?", "[abc]") is matched via path/filepath.Match in IsEnabled().
type http3OverrideEntry struct {
	Host       string    `json:"host"`
	ScopeHosts []string  `json:"scope_hosts,omitempty"` // who added it
	CreatedAt  time.Time `json:"created_at"`
}

type http3OverrideStore struct {
	mu      sync.RWMutex
	path    string
	entries map[string]http3OverrideEntry // key = host (already normalized)
	// unread: the file is there and could not be read. Which sites have HTTP/3 is not known then: none is
	// told to the edge (Known), and nothing is written over the file.
	unread error
}

func newHTTP3OverrideStore(path string) *http3OverrideStore {
	s := &http3OverrideStore{
		path:    strings.TrimSpace(path),
		entries: make(map[string]http3OverrideEntry),
	}
	s.load()
	return s
}

// normalize lowercases the host, strips trailing dot, rejects empties,
// and rejects glob patterns cfm-edge does not match.
//
// Supported patterns: exact hosts (e.g. `example.com`) and `*.suffix`
// wildcards (e.g. `*.cdn.example.com`). Anything else — `?`, `[abc]`,
// mid-pattern `*` like `cdn.*.example.com` — is rejected here so the
// store can never hold a pattern that cfm-edge would leave out. This
// guarantees UI / API / CLI / edge all agree on which hosts get Alt-Svc.
//
// Keep these rules in step with cfm-edge's modules/cfm_cache/src/hosts.rs:
// both run edge_http3.policy and edge_http3.asks (scripts/tests/fixtures).
func (s *http3OverrideStore) normalize(host string) (string, bool) {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if name, port, ok := strings.Cut(h, ":"); ok { // a browser's Host may have one, a site has none
		if strings.Trim(port, "0123456789") != "" {
			return "", false
		}
		h = strings.TrimSuffix(name, ".")
	}
	// (a name that is not ASCII comes as xn--…)
	if h == "" || strings.ContainsFunc(h, func(c rune) bool { return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789.-_*", c) }) {
		return "", false
	}
	// Reject unsupported pattern classes. Exact (no glob chars) and
	// `*.suffix` only.
	if strings.ContainsAny(h, "?[") {
		return "", false
	}
	if strings.Contains(h, "*") {
		// Must be exactly "*." followed by a literal suffix.
		if !strings.HasPrefix(h, "*.") || strings.Contains(h[2:], "*") {
			return "", false
		}
	}
	return h, true
}

// Add records an opt-in for host (admin or scoped). scope is the token's
// allowed-vhost set; nil/empty means admin. Returns true on a real insert,
// false if the host was already present.
//
// Persistence: if saveLocked fails (disk full, permission, read-only mount)
// the in-memory entry is rolled back so the daemon's view matches what's on
// disk — otherwise a restart would silently lose the opt-in while the API
// reported success. The error is also logged loudly via logging.Logf.
func (s *http3OverrideStore) Add(host string, scope map[string]struct{}) bool {
	h, ok := s.normalize(host)
	if !ok {
		return false
	}
	scopeHosts := scopeHostsForValue(h, scopeMapToHosts(scope))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unread != nil {
		logging.Logf("[webdetector][http3] %q not added: %s cannot be read (%v); repair it (or [] for none) and restart the daemon", h, s.path, s.unread)
		return false
	}
	if _, exists := s.entries[h]; exists {
		return false
	}
	s.entries[h] = http3OverrideEntry{
		Host:       h,
		ScopeHosts: scopeHosts,
		CreatedAt:  time.Now(),
	}
	if err := s.saveLocked(); err != nil {
		delete(s.entries, h)
		logging.Logf("[webdetector][http3] failed to persist opt-in for %q (rollback): %v (path=%s)", h, err, s.path)
		return false
	}
	return true
}

// Remove deletes an opt-in. Returns true if a row was actually removed.
// scope is enforced at the API layer (scoped tokens can only target hosts
// inside their scope); the store does not re-validate.
//
// Persistence: on save failure the in-memory entry is restored so the
// daemon's view matches disk. Error logged loudly via logging.Logf.
func (s *http3OverrideStore) Remove(host string, _ map[string]struct{}) bool {
	h, ok := s.normalize(host)
	if !ok {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, exists := s.entries[h]
	if !exists {
		return false
	}
	delete(s.entries, h)
	if err := s.saveLocked(); err != nil {
		s.entries[h] = prev
		logging.Logf("[webdetector][http3] failed to persist removal of %q (rollback): %v (path=%s)", h, err, s.path)
		return false
	}
	return true
}

// List returns all opt-in rows, sorted by host. Caller MUST treat the
// returned slice as read-only.
func (s *http3OverrideStore) List() []http3OverrideEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]http3OverrideEntry, 0, len(s.entries))
	for _, e := range s.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// Known: the list is what the file says, or there is no file.
func (s *http3OverrideStore) Known() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.unread
}

// Hosts returns just the host strings (exact + wildcard) for cheap export
// to the edge. Sorted, so the same list is the same file.
func (s *http3OverrideStore) Hosts() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.entries))
	for h := range s.entries {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// IsEnabled reports whether HTTP/3 should be advertised for this host.
// Matches exact entries first, then wildcard entries via filepath.Match.
// Used only by Go-side callers (cfm-edge looks into its own copy).
func (s *http3OverrideStore) IsEnabled(host string) bool {
	matched, _, _ := s.MatchInfo(host)
	return matched
}

// MatchInfo returns the same decision as IsEnabled plus the matching
// pattern and whether it was an exact match (vs. wildcard). Used by the
// cfm-admin UI to render the toggle row correctly:
//
//   * exact match  → row is toggleable (operator can flip it off here)
//   * wildcard hit → row is enabled but NOT toggleable (the wildcard
//                    must be edited via CLI; flipping this single host
//                    would be confusing).
//
// CRITICAL: this is the ONLY function the UI should use for deciding
// "is this host opted in?". Earlier versions reused the exclude host matcher
// (since removed), which expanded `cdn.example.com` into a suffix match against every
// subdomain — the edge never honored that, so the UI lied. The
// matching rules here (exact + filepath.Match wildcards) MUST stay in
// step with cfm-edge's (TestEdgeHTTP3Fixture).
func (s *http3OverrideStore) MatchInfo(host string) (matched bool, pattern string, exact bool) {
	h, ok := s.normalize(host)
	if !ok {
		return false, "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ex := s.entries[h]; ex {
		return true, h, true
	}
	for p := range s.entries {
		if !strings.ContainsAny(p, "*?[") {
			continue
		}
		if m, err := filepath.Match(p, h); err == nil && m {
			return true, p, false
		}
	}
	return false, "", false
}

// HasAny: is any vhost opted in?
func (s *http3OverrideStore) HasAny() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries) > 0
}

func (s *http3OverrideStore) load() {
	if s == nil || s.path == "" {
		return
	}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var arr []http3OverrideEntry
	if err == nil {
		err = json.Unmarshal(b, &arr)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unread = err; err != nil {
		logging.Logf("[webdetector][http3] %s cannot be read: %v; the edge goes on with the sites it has, and none is added or taken off", s.path, err)
		return
	}
	for _, e := range arr {
		h, ok := s.normalize(e.Host)
		if !ok {
			logging.Logf("[webdetector][http3] %s: %q is no name of a site, and offers no HTTP/3", s.path, e.Host)
			continue
		}
		if e.CreatedAt.IsZero() {
			e.CreatedAt = time.Now()
		}
		e.Host = h
		e.ScopeHosts = normalizeScopeHosts(e.ScopeHosts)
		s.entries[h] = e
	}
}

func (s *http3OverrideStore) saveLocked() error {
	if s == nil || s.path == "" {
		return nil
	}
	arr := make([]http3OverrideEntry, 0, len(s.entries))
	for _, e := range s.entries {
		arr = append(arr, e)
	}
	sort.Slice(arr, func(i, j int) bool { return arr[i].Host < arr[j].Host })
	b, err := json.MarshalIndent(arr, "", "  ")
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
