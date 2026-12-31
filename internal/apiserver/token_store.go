// internal/apiserver/token_store.go
//
// Scoped token store for the cfm apiserver.
//
// Tokens are issued to panel plugins (cPanel, DirectAdmin, etc.) via
// POST /api/v1/auth/token. They carry a vhost allowlist and a role,
// enforced by the middleware via CtxScopeKey{} in vhost_filter.go.
//
// Tokens survive daemon restarts via tokens.json (cfgDir).
// The admin AUTH_TOKEN from cfm.conf is NEVER stored here — it is
// validated directly in the middleware and does not appear in the list.
//
// Expired tokens are purged every 10 minutes by StartPurger().
package apiserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"cfm/internal/logging"
	webdet "cfm/internal/webdetector"
)

// ── Scoped token ─────────────────────────────────────────────────────────────

// ScopedToken is the in-memory record for an issued scoped token.
type ScopedToken struct {
	ID        string              // stable identifier, e.g. "tok_a1b2c3d4e5f6"
	Token     string              // the secret value sent in Authorization: Bearer
	Label     string              // human-readable name, e.g. "cpanel-user-foo"
	Vhosts    map[string]struct{} // allowed vhosts (lowercase); nil = unrestricted
	DBUsers   map[string]struct{} // allowed db users (lowercase); nil = owner-derived fallback
	Databases map[string]struct{} // allowed databases (lowercase); nil = owner-derived fallback
	Role      string              // "viewer" | "admin"
	Accounts  int                 // hosting accounts the scope covers, as the issuer said; 0 = not said
	CreatedAt time.Time
	Expiry    time.Time
}

// ── Token store ───────────────────────────────────────────────────────────────

// TokenStore holds all active scoped tokens.
type TokenStore struct {
	mu       sync.RWMutex
	tokens   map[string]*ScopedToken // keyed by token value
	byID     map[string]*ScopedToken // keyed by ID
	savePath string                  // "" = no persistence
}

// NewTokenStore creates an empty store.
func NewTokenStore() *TokenStore {
	return &TokenStore{
		tokens: make(map[string]*ScopedToken),
		byID:   make(map[string]*ScopedToken),
	}
}

func newTokenID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "tok_" + hex.EncodeToString(b)
}

// Issue creates and stores a new scoped token.
// vhosts: list of allowed hostnames; nil/empty = unrestricted.
// role:   "viewer" | "admin" (defaults to "viewer").
// label:  human-readable name for display in token list.
// ttl:    must be positive; max 8760h (1 year).
func (s *TokenStore) Issue(vhosts, dbUsers, databases []string, role, label string, ttl time.Duration) *ScopedToken {
	return s.issue(vhosts, dbUsers, databases, role, label, ttl, 0)
}

func (s *TokenStore) issue(vhosts, dbUsers, databases []string, role, label string, ttl time.Duration, accounts int) *ScopedToken {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		logging.Logf("[token_store] rand.Read failed: %v", err)
	}
	tok := hex.EncodeToString(raw)

	var vhostSet map[string]struct{}
	if len(vhosts) > 0 {
		vhostSet = make(map[string]struct{}, len(vhosts))
		for _, v := range vhosts {
			v = strings.ToLower(strings.TrimSpace(v))
			if v != "" {
				vhostSet[v] = struct{}{}
			}
		}
	}
	dbUserSet := sanitizeScopeList(dbUsers)
	databaseSet := sanitizeScopeList(databases)
	if role == "" {
		role = "viewer"
	}
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}

	// Fail closed: a non-admin (scoped) token MUST carry some scope. A scoped
	// token with no vhosts, db-users, or databases has no meaningful boundary
	// and must never be minted — otherwise scope-derivation downstream has
	// nothing to constrain it. Admin-role tokens are intentionally unscoped.
	if role != "admin" && len(vhostSet) == 0 && len(dbUserSet) == 0 && len(databaseSet) == 0 {
		logging.Logf("[token_store] refused to issue scoped token with empty scope (label=%q role=%s)", label, role)
		return nil
	}

	st := &ScopedToken{
		ID:        newTokenID(),
		Token:     tok,
		Label:     label,
		Vhosts:    vhostSet,
		DBUsers:   dbUserSet,
		Databases: databaseSet,
		Role:      role,
		Accounts:  max(0, min(accounts, len(vhostSet))), // every account counted has a site
		CreatedAt: time.Now().UTC(),
		Expiry:    time.Now().Add(ttl),
	}

	s.mu.Lock()
	s.tokens[tok] = st
	s.byID[st.ID] = st
	s.mu.Unlock()

	logging.Logf("[token_store] issued id=%s label=%q role=%s vhosts=%d db_users=%d databases=%d ttl=%s expires=%s",
		st.ID, label, role, len(vhostSet), len(dbUserSet), len(databaseSet), ttl, st.Expiry.Format(time.RFC3339))

	_ = s.save()
	return st
}

// Lookup returns the ScopedToken for the given token string.
// Returns false if the token is unknown or expired.
func (s *TokenStore) Lookup(tok string) (*ScopedToken, bool) {
	s.mu.RLock()
	st, ok := s.tokens[tok]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if time.Now().After(st.Expiry) {
		return nil, false
	}
	return st, true
}

// LookupByID returns the ScopedToken for the given token ID.
// Returns false if unknown or expired.
func (s *TokenStore) LookupByID(id string) (*ScopedToken, bool) {
	s.mu.RLock()
	st, ok := s.byID[id]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if time.Now().After(st.Expiry) {
		return nil, false
	}
	return st, true
}

// Revoke removes a token by ID. Returns false if not found.
func (s *TokenStore) Revoke(id string) bool {
	s.mu.Lock()
	st, ok := s.byID[id]
	if ok {
		delete(s.tokens, st.Token)
		delete(s.byID, id)
	}
	s.mu.Unlock()
	if ok {
		logging.Logf("[token_store] revoked id=%s label=%q", id, st.Label)
		_ = s.save()
	}
	return ok
}

// TokenInfo is the safe (no token value) view returned by List.
type TokenInfo struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	Vhosts    []string  `json:"vhosts"`
	DBUsers   []string  `json:"db_users,omitempty"`
	Databases []string  `json:"databases,omitempty"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Expired   bool      `json:"expired,omitempty"`
}

// List returns a safe view of all tokens, newest first.
// Expired tokens are included (flagged) — purger removes them separately.
func (s *TokenStore) List() []TokenInfo {
	now := time.Now()
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]TokenInfo, 0, len(s.byID))
	for _, st := range s.byID {
		vhosts := make([]string, 0, len(st.Vhosts))
		for v := range st.Vhosts {
			vhosts = append(vhosts, v)
		}
		sort.Strings(vhosts)
		dbUsers := sortedScopeKeys(st.DBUsers)
		databases := sortedScopeKeys(st.Databases)
		out = append(out, TokenInfo{
			ID:        st.ID,
			Label:     st.Label,
			Vhosts:    vhosts,
			DBUsers:   dbUsers,
			Databases: databases,
			Role:      st.Role,
			CreatedAt: st.CreatedAt,
			ExpiresAt: st.Expiry,
			Expired:   now.After(st.Expiry),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// trimLabel drops the oldest viewer tokens with this label until keep are left.
// The caller's Issue saves the file.
func (s *TokenStore) trimLabel(label string, keep int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var have []*ScopedToken
	for _, st := range s.tokens {
		if st.Label == label && st.Role != "admin" {
			have = append(have, st)
		}
	}
	if len(have) <= keep {
		return
	}
	sort.Slice(have, func(i, j int) bool { return have[i].CreatedAt.After(have[j].CreatedAt) })
	for _, st := range have[keep:] {
		delete(s.byID, st.ID)
		delete(s.tokens, st.Token)
	}
}

// PurgeExpired removes all expired tokens from the store.
func (s *TokenStore) PurgeExpired() int {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, st := range s.tokens {
		if now.After(st.Expiry) {
			delete(s.byID, st.ID)
			delete(s.tokens, k)
			n++
		}
	}
	return n
}

// StartPurger runs a background goroutine that purges expired tokens every 10 minutes.
func (s *TokenStore) StartPurger(ctx context.Context) {
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if n := s.PurgeExpired(); n > 0 {
					logging.Logf("[token_store] purged %d expired token(s)", n)
					_ = s.save()
				}
			}
		}
	}()
}

// ── Persistence ───────────────────────────────────────────────────────────────

type persistedToken struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	Label     string    `json:"label"`
	Vhosts    []string  `json:"vhosts"`
	DBUsers   []string  `json:"db_users,omitempty"`
	Databases []string  `json:"databases,omitempty"`
	Role      string    `json:"role"`
	Accounts  int       `json:"accounts,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	Expiry    time.Time `json:"expiry"`
}

// save writes all non-expired tokens to disk atomically.
// Called without holding the lock — acquires read lock internally.
func (s *TokenStore) save() error {
	s.mu.RLock()
	path := s.savePath
	if path == "" {
		s.mu.RUnlock()
		return nil
	}
	now := time.Now()
	var rows []persistedToken
	for _, st := range s.byID {
		if now.After(st.Expiry) {
			continue
		}
		vhosts := make([]string, 0, len(st.Vhosts))
		for v := range st.Vhosts {
			vhosts = append(vhosts, v)
		}
		sort.Strings(vhosts)
		dbUsers := sortedScopeKeys(st.DBUsers)
		databases := sortedScopeKeys(st.Databases)
		rows = append(rows, persistedToken{
			ID:        st.ID,
			Token:     st.Token,
			Label:     st.Label,
			Vhosts:    vhosts,
			DBUsers:   dbUsers,
			Databases: databases,
			Role:      st.Role,
			Accounts:  st.Accounts,
			CreatedAt: st.CreatedAt,
			Expiry:    st.Expiry,
		})
	}
	s.mu.RUnlock()

	data, err := json.MarshalIndent(rows, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads persisted tokens from path, skipping expired ones.
// Sets the save path so subsequent Issue/Revoke calls persist automatically.
// Call once at startup before StartPurger.
func (s *TokenStore) Load(path string) error {
	s.mu.Lock()
	s.savePath = path
	s.mu.Unlock()

	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil // first run — no tokens yet
	}
	if err != nil {
		return err
	}
	var rows []persistedToken
	if err := json.Unmarshal(data, &rows); err != nil {
		logging.Logf("[token_store] load %s: parse error: %v — starting fresh", path, err)
		return err
	}
	now := time.Now()
	n := 0
	s.mu.Lock()
	for _, row := range rows {
		if now.After(row.Expiry) {
			continue
		}
		vhostSet := make(map[string]struct{}, len(row.Vhosts))
		for _, v := range row.Vhosts {
			vhostSet[v] = struct{}{}
		}
		dbUserSet := sanitizeScopeList(row.DBUsers)
		databaseSet := sanitizeScopeList(row.Databases)
		st := &ScopedToken{
			ID:        row.ID,
			Token:     row.Token,
			Label:     row.Label,
			Vhosts:    vhostSet,
			DBUsers:   dbUserSet,
			Databases: databaseSet,
			Role:      row.Role,
			Accounts:  row.Accounts,
			CreatedAt: row.CreatedAt,
			Expiry:    row.Expiry,
		}
		s.tokens[row.Token] = st
		s.byID[row.ID] = st
		n++
	}
	s.mu.Unlock()
	logging.Logf("[token_store] loaded %d active token(s) from %s", n, path)
	return nil
}

// ── Issue endpoint (POST /api/v1/auth/token) ──────────────────────────────────

type tokenIssueRequest struct {
	Vhosts    []string `json:"vhosts"`
	DBUsers   []string `json:"db_users"`
	Databases []string `json:"databases"`
	Role      string   `json:"role"`
	TTL       string   `json:"ttl"`   // Go duration string, e.g. "2h", "8760h"
	Label     string   `json:"label"` // human-readable name
	// MaxLive > 0 keeps the label's newest MaxLive tokens, this one included,
	// and drops the older. The panel broker sets it: every page load mints one.
	MaxLive int `json:"max_live"`
	// Accounts is how many hosting accounts the scope covers: a panel other
	// than cPanel (NGM) says it for a reseller's token, whose accounts CFM
	// cannot count itself (webdetector.ScopeAccounts).
	Accounts int `json:"accounts"`
}

type tokenIssueResponse struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	Label     string    `json:"label"`
	Role      string    `json:"role"`
	Vhosts    []string  `json:"vhosts"`
	DBUsers   []string  `json:"db_users,omitempty"`
	Databases []string  `json:"databases,omitempty"`
	ExpiresAt time.Time `json:"expires_at"`
}

// RegisterTokenEndpoint adds POST /api/v1/auth/token to the mux.
// Protected by the middleware (admin Bearer or session required).
func RegisterTokenEndpoint(m *http.ServeMux, store *TokenStore) {
	m.HandleFunc("/api/v1/auth/token", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if !webdet.RequireAdmin(w, r) {
			return
		}
		var req tokenIssueRequest
		// A reseller's token names every host of every account they own (hundreds).
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512<<10)).Decode(&req); err != nil {
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
			return
		}
		if req.Role != "viewer" && req.Role != "admin" {
			req.Role = "viewer"
		}
		ttl := 2 * time.Hour
		if req.TTL != "" {
			if d, err := time.ParseDuration(req.TTL); err == nil && d > 0 && d <= 8760*time.Hour {
				ttl = d
			} else {
				w.Header().Set("Content-Type", "application/json")
				http.Error(w, `{"error":"invalid ttl — use Go duration format, max 8760h"}`, http.StatusBadRequest)
				return
			}
		}
		if len(req.Vhosts) == 0 {
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, `{"error":"vhosts is required"}`, http.StatusBadRequest)
			return
		}
		if req.MaxLive > 0 && req.Label != "" {
			store.trimLabel(req.Label, req.MaxLive-1)
		}
		st := store.issue(req.Vhosts, req.DBUsers, req.Databases, req.Role, req.Label, ttl, req.Accounts)
		if st == nil {
			w.Header().Set("Content-Type", "application/json")
			http.Error(w, `{"error":"a scoped token requires a non-empty scope (vhosts, db_users, or databases)"}`, http.StatusBadRequest)
			return
		}
		vhostList := make([]string, 0, len(st.Vhosts))
		for v := range st.Vhosts {
			vhostList = append(vhostList, v)
		}
		sort.Strings(vhostList)
		dbUsers := sortedScopeKeys(st.DBUsers)
		databases := sortedScopeKeys(st.Databases)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(tokenIssueResponse{
			ID:        st.ID,
			Token:     st.Token,
			Label:     st.Label,
			Role:      st.Role,
			Vhosts:    vhostList,
			DBUsers:   dbUsers,
			Databases: databases,
			ExpiresAt: st.Expiry,
		})
	})
}

func sanitizeScopeList(items []string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(items))
	for _, item := range items {
		v := strings.ToLower(strings.TrimSpace(item))
		if v == "" {
			continue
		}
		out[v] = struct{}{}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sortedScopeKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
