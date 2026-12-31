// internal/webdetector/exclude_api_handlers.go
//
// Challenge and WAF exclude endpoints.
//
// A "host" exclude suppresses challenge/WAF for that hostname across all
// requests. A WAF "path" exclude suppresses the WAF (or some of its rules) for a
// URL path, on every vhost or only on its scope_hosts. A challenge "path"
// exclude is always host-scoped and only stops the malpath checks (below).
//
// Scope model:
//   - list endpoints: admin + scoped tokens can read.
//   - add/remove endpoints:
//       * admin: unrestricted global management.
//       * scoped: host excludes only, and value must stay within token scope.
//   - a scoped token's WAF writes (scopedWAFExcludeAdd, waf_exclude_tenant.go)
//     are narrower than "host excludes": the site's WAF switch keeps the CVE
//     and webshell rules on, and a rule exclude (on a host, or on a path of
//     its own vhosts) is one rule, never of those families, with an expiry.
//   - challenge PATH excludes (challengePathExcludeWrite) are the exception:
//     they carve a path out of the log-driven malpath checks on named hosts
//     only, so they always carry scope_hosts (an admin must name them; a
//     scoped token names a subset of its own vhosts or gets its whole set),
//     and a scoped token may manage them on its own vhosts.

package webdetector

import (
	"errors"
	"net/http"
	"time"

	"golang.org/x/net/publicsuffix"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"cfm/internal/logging"
)

func readExcludeParams(r *http.Request) (string, string) {
	typ := strings.TrimSpace(r.URL.Query().Get("type"))
	if typ == "" {
		typ = "host"
	}
	value := strings.TrimSpace(r.URL.Query().Get("value"))
	return typ, value
}

// readWAFRuleIDsParam parses the rule_ids query parameter. The parameter
// accepts a comma-separated list of: bare ints (320), group prefixes (3xx),
// and inclusive ranges (310-317). An absent or empty parameter returns
// (nil, nil) meaning "no rule scoping" — falls through to legacy whole-WAF
// exclude semantics.
func readWAFRuleIDsParam(r *http.Request) ([]int, error) {
	return parseRuleIDs(r.URL.Query().Get("rule_ids"))
}

func containsWildcard(s string) bool {
	return strings.ContainsAny(s, "*?")
}

func scopedExcludeHostAllowed(value string, scope map[string]struct{}) bool {
	v := normalizeControlHost(value)
	if v == "" {
		return false
	}
	vWildcard := containsWildcard(v)

	for allowed := range scope {
		a := normalizeControlHost(allowed)
		if a == "" {
			continue
		}
		aWildcard := containsWildcard(a)
		if v == a {
			return true
		}
		// Exact host exclude may target a host matched by scoped wildcard entries.
		if !vWildcard && aWildcard {
			if ok, err := filepath.Match(a, v); err == nil && ok {
				return true
			}
		}
	}
	return false
}

func validateScopedExcludeWrite(r *http.Request, typ, value string) bool {
	// The unscoped-write role must be the EXPLICIT admin role, never merely a
	// nil/empty vhost scope. A scoped token with no vhosts (e.g. a DB-only
	// viewer token) also has a nil context scope, so keying on `scope == nil`
	// misclassified it as admin and let it create global / out-of-scope
	// excludes (and, via the shared clam override/mode handlers, flip global
	// scan state). Key on IsAdminRequest and fail closed for everyone else —
	// same posture as waf_hit_rates / scopedMySQLFilterHandler (audit F02).
	if IsAdminRequest(r) {
		return true
	}
	scope := vhostScopeFromContext(r.Context())
	if len(scope) == 0 {
		// Non-admin with no vhost scope: nothing is in scope, so deny.
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(typ), "host") {
		return false
	}
	return scopedExcludeHostAllowed(value, scope)
}

// effectiveExcludeScope resolves the ScopeHosts qualifier an exclude write
// should carry. This is a HARD tenant boundary:
//
//   - A scoped caller is ALWAYS pinned to its own context vhost set. The
//     request cannot widen it, narrow it, or point it elsewhere — any
//     `scope_hosts` query param from a non-admin caller is ignored — so a
//     cPanel tenant can never author an exclude that reaches another tenant's
//     vhost. (A vhost-less scoped token gets a nil scope here, but
//     validateScopedExcludeWrite already rejected its write before this value
//     is used.)
//   - Only an EXPLICIT admin (IsAdminRequest — not merely a nil context scope)
//     may pass a `scope_hosts` qualifier, used to NARROW an otherwise
//     admin-global entry to specific vhosts (e.g. suppress one WAF rule on
//     /wp-admin/admin-ajax.php for a single site). Absent/empty => nil =>
//     admin-global, identical to the behaviour before this param existed.
//
// Because the param can only ever add a host filter, it never broadens an
// exclude beyond what the caller could already create without it.
func effectiveExcludeScope(r *http.Request) map[string]struct{} {
	if !IsAdminRequest(r) {
		return vhostScopeFromContext(r.Context())
	}
	return parseQueryVhostSet(r, "scope_hosts")
}

// scopeHostsSeenBy narrows an entry's scope_hosts (the writing token's whole
// vhost set) to the caller's own vhosts: a scoped caller must not see the
// other domains of whichever account wrote the entry. A new slice; the
// store's copy is untouched.
func scopeHostsSeenBy(hosts []string, scope map[string]struct{}) []string {
	if scope == nil || len(hosts) == 0 {
		return hosts
	}
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if vhostAllowed(strings.ToLower(h), scope) {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func filterExcludeListForScope(entries []excludeEntry, scope map[string]struct{}) []excludeEntry {
	if len(entries) == 0 || scope == nil {
		return entries
	}
	out := make([]excludeEntry, 0, len(entries))
	for _, entry := range entries {
		if !strings.EqualFold(strings.TrimSpace(entry.Type), "host") {
			// Scoped users can only manage host excludes; hide global/path entries.
			continue
		}
		if entry.forSomeClients() || entry.Mode != "" { // the operator's
			continue
		}
		if !scopedExcludeHostAllowed(entry.Value, scope) {
			continue
		}
		entry.ScopeHosts = scopeHostsSeenBy(entry.ScopeHosts, scope)
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if strings.Join(out[i].ScopeHosts, ",") != strings.Join(out[j].ScopeHosts, ",") {
			return strings.Join(out[i].ScopeHosts, ",") < strings.Join(out[j].ScopeHosts, ",")
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// GET /api/v1/challenge/exclude/list
//
// A scoped caller sees its in-scope host entries (filterExcludeListForScope)
// and every path entry with at least one scope host it holds, with
// scope_hosts cut to its own vhosts (filterChallengePathExcludesForScope).
func (e *Engine) handleChallengeExcludeList(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	if e == nil {
		writeJSON(w, http.StatusOK, []excludeEntry{})
		return
	}
	scope := vhostScopeFromContext(r.Context())
	all := e.ChallengeExcludeList()
	if scope == nil {
		writeJSON(w, http.StatusOK, all)
		return
	}
	out := append(filterExcludeListForScope(all, scope), filterChallengePathExcludesForScope(all, scope)...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	writeJSON(w, http.StatusOK, out)
}

// filterChallengePathExcludesForScope returns the challenge path entries a
// scoped caller may see: those with at least one scope host the caller holds
// literally, with scope_hosts cut to those hosts (the writer's other domains
// are not the caller's to see). A path entry without scope_hosts is inert
// (MatchChallengePath) and hidden; so is a glob scope host, which only an admin
// can write: an admin `*.example.gr` entry covering a tenant's
// shop.example.gr is managed by the admin, not listed to the tenant.
func filterChallengePathExcludesForScope(entries []excludeEntry, scope map[string]struct{}) []excludeEntry {
	var out []excludeEntry
	for _, entry := range entries {
		if !strings.EqualFold(strings.TrimSpace(entry.Type), "path") || len(entry.ScopeHosts) == 0 {
			continue
		}
		// Literal hosts only, like the writes: a glob scope host (an admin's
		// `*.example.gr`) is never the tenant's to see or remove, even when
		// the tenant's token holds the same glob string.
		var seen []string
		for _, h := range scopeHostsSeenBy(entry.ScopeHosts, scope) {
			if !strings.ContainsAny(h, "*?[]") {
				seen = append(seen, h)
			}
		}
		if len(seen) == 0 {
			continue
		}
		entry.ScopeHosts = seen
		out = append(out, entry)
	}
	return out
}

// challengePathExcludeScope resolves the scope_hosts of a challenge path
// exclude write. The entry is ALWAYS host-scoped, and a literal scope host also
// covers its www. alias (MatchChallengePath):
//
//   - admin: `scope_hosts` is required to add (400 without it). A glob scope
//     host must be `*.<domain>` with a dot in the domain (`*.example.gr`);
//     `*`, `*.*`, `*-*`, `*.gr` are refused. A remove without it targets an
//     unscoped entry left by an older version (inert, but listed).
//   - scoped: its literal vhosts (403 when it has none); a `scope_hosts` param
//     may only NARROW them to vhosts the token holds literally (403
//     otherwise); a glob is never a tenant's scope (another account may own a
//     name under it). A token over several accounts (a WHM reseller's) must
//     name them to add (400): "all of mine" would be every customer's site.
func challengePathExcludeScope(r *http.Request, add bool) (map[string]struct{}, int, string) {
	asked := parseQueryVhostSet(r, "scope_hosts")
	if IsAdminRequest(r) {
		if h, wide := wideScopeHost(asked); wide {
			return nil, http.StatusBadRequest, "scope_hosts must name hosts or *.<domain>, not match (nearly) every host: " + h
		}
		if len(asked) == 0 && add {
			return nil, http.StatusBadRequest, "a path exclude needs scope_hosts (--scope <host>): without it the path would be exempt on every site"
		}
		return asked, 0, ""
	}
	scope := vhostScopeFromContext(r.Context())
	literal := make(map[string]struct{}, len(scope))
	for h := range scope {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" && !strings.ContainsAny(h, "*?[]") {
			literal[h] = struct{}{}
		}
	}
	if len(literal) == 0 {
		return nil, http.StatusForbidden, "exclude value outside token scope"
	}
	if len(asked) == 0 {
		if add && ScopeAccounts(r.Context(), literal) > 1 {
			return nil, http.StatusBadRequest, "name the sites this is for (scope_hosts): your login covers several accounts"
		}
		return literal, 0, ""
	}
	for h := range asked {
		if _, held := literal[h]; !held {
			return nil, http.StatusForbidden, "scope_hosts outside token scope"
		}
	}
	return asked, 0, ""
}

// wideScopeHost reports a glob scope host other than `*.<domain>` where
// <domain> is literal, has a dot and is not a public suffix: anything else
// (`*`, `*.*`, `*-*`, `*a*`, `*.gr`, `*.com.gr`, a character class) matches far
// more hosts than one site's.
func wideScopeHost(hosts map[string]struct{}) (string, bool) {
	for h := range hosts {
		if !strings.ContainsAny(h, "*?[]") {
			continue
		}
		rest, ok := strings.CutPrefix(h, "*.")
		if !ok || rest == "" || strings.ContainsAny(rest, "*?[]") || !strings.Contains(rest, ".") {
			return h, true
		}
		// `*.com.gr` / `*.co.uk` reach every tenant under a public suffix.
		if ps, _ := publicsuffix.PublicSuffix(rest); ps == rest {
			return h, true
		}
	}
	return "", false
}

// validChallengePathExcludeValue requires the first path segment to be a
// literal name (no `* ? [ ]`): an exclude then covers one named file or folder
// of the site at most. `/`, `/*`, `/*.php`, `/[!/]*` would carve out (nearly)
// every path, which is a host exclude and says so. Below the first segment
// globs are anchored and stay within a segment (compileValueMatcher), e.g.
// `/images/.tmb/` or `/images/*/.tmb/*` (a glob is anchored at both ends).
func validChallengePathExcludeValue(value string) bool {
	v := strings.TrimLeft(strings.TrimSpace(value), "/")
	first, _, _ := strings.Cut(v, "/")
	return first != "" && !strings.ContainsAny(first, "*?[]")
}

// POST /api/v1/challenge/exclude/add|remove?type=path&value=/images/.tmb/[&scope_hosts=a.gr,b.gr]
//
// A host-scoped path carve-out of the log-driven malpath checks
// (CHALLENGE_PATHS and the MALPATH flood counter): a request on one of the
// scope hosts whose path is under value is not counted. The same path on any
// other host, and every other path on these hosts, still is. Scope rules:
// challengePathExcludeScope. An admin remove targets the entry written with
// exactly that scope. A scoped remove takes the caller's hosts (or the subset
// it names) out of every entry on value, deleting an entry left with none, so
// an entry shared with another tenant, or left behind by a domain move, stops
// applying to the caller's sites only (removing a carve-out only restores
// protection).
func (e *Engine) challengePathExcludeWrite(w http.ResponseWriter, r *http.Request, add bool, value string) {
	if strings.TrimSpace(value) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing value"})
		return
	}
	if add && !validChallengePathExcludeValue(value) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a path exclude must name a path below the site root (use a host exclude for the whole site)"})
		return
	}
	if add && strings.ContainsAny(value, "*?[]") {
		// A glob that does not compile would be stored and match nothing.
		norm := strings.ToLower(strings.TrimSpace(value))
		if !strings.HasPrefix(norm, "/") {
			norm = "/" + norm
		}
		if compileGlob(norm) == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid glob in path exclude value"})
			return
		}
	}
	scope, code, msg := challengePathExcludeScope(r, add)
	if code != 0 {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	if e == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "engine not ready"})
		return
	}
	if add {
		if !e.ChallengeExcludeAdd("path", value, scope) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to add exclude (invalid or exists)"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	var ok bool
	if IsAdminRequest(r) {
		ok = e.ChallengeExcludeRemove("path", value, scope)
	} else {
		// The caller's hosts (or the subset it named) come out of every entry
		// on value; another tenant's hosts stay covered.
		ok = e.ChallengePathExcludeRemoveHosts(value, scope)
	}
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to remove exclude (invalid or not found)"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// POST /api/v1/challenge/exclude/add?type=host&value=example.com
func (e *Engine) handleChallengeExcludeAdd(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	typ, value := readExcludeParams(r)
	if strings.EqualFold(typ, "path") {
		e.challengePathExcludeWrite(w, r, true, value)
		return
	}
	scope := vhostScopeFromContext(r.Context())
	if !validateScopedExcludeWrite(r, typ, value) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "exclude value outside token scope"})
		return
	}
	if strings.TrimSpace(value) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing value"})
		return
	}
	if ok := e.ChallengeExcludeAdd(typ, value, scope); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to add exclude (invalid or exists)"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// POST /api/v1/challenge/exclude/remove?type=host&value=example.com
func (e *Engine) handleChallengeExcludeRemove(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	typ, value := readExcludeParams(r)
	if strings.EqualFold(typ, "path") {
		e.challengePathExcludeWrite(w, r, false, value)
		return
	}
	scope := vhostScopeFromContext(r.Context())
	if !validateScopedExcludeWrite(r, typ, value) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "exclude value outside token scope"})
		return
	}
	if strings.TrimSpace(value) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing value"})
		return
	}
	if ok := e.ChallengeExcludeRemove(typ, value, scope); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to remove exclude (invalid or not found)"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// GET /api/v1/waf/exclude/list
//
// A scoped caller sees the host entries on its own vhosts
// (filterExcludeListForScope) and the path entries a scoped token wrote that
// name a vhost it holds literally (filterTenantWAFPathExcludes). The
// operator's path entries stay hidden, narrowed to the caller's site or not.
func (e *Engine) handleWAFExcludeList(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	if e == nil {
		writeJSON(w, http.StatusOK, []excludeEntry{})
		return
	}
	scope := vhostScopeFromContext(r.Context())
	all := e.WAFExcludeList()
	if scope == nil {
		writeJSON(w, http.StatusOK, all)
		return
	}
	out := append(filterExcludeListForScope(all, scope), filterTenantWAFPathExcludes(all, scope)...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	writeJSON(w, http.StatusOK, out)
}

// filterTenantWAFPathExcludes: the WAF path entries a scoped caller may see
// and remove. Those a scoped token wrote (By), with at least one scope host
// the caller holds literally, scope_hosts cut to those hosts.
func filterTenantWAFPathExcludes(entries []excludeEntry, scope map[string]struct{}) []excludeEntry {
	var own []excludeEntry
	for _, e := range entries {
		if e.By == excludeByScoped {
			own = append(own, e)
		}
	}
	return filterChallengePathExcludesForScope(own, scope)
}

// wafExcludeTTL reads the ttl= of a WAF exclude add and answers 400 itself on
// a bad one (ok=false).
func wafExcludeTTL(w http.ResponseWriter, r *http.Request) (time.Duration, bool) {
	ttl, err := parseExcludeTTL(r.URL.Query().Get("ttl"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error() + " (use e.g. 24h or 7d)"})
		return 0, false
	}
	return ttl, true
}

func expiryFromTTL(ttl time.Duration) int64 {
	if ttl <= 0 {
		return 0
	}
	return time.Now().Add(ttl).Unix()
}

// POST /api/v1/waf/exclude/add?type=host&value=example.com[&rule_ids=320,3xx,310-317][&scope_hosts=a.gr][&ttl=24h]
//
// rule_ids is optional. When absent/empty the legacy whole-WAF exclude is
// added. When present the entry only suppresses hits whose waf_rule_id is in
// the expanded set; the WAF still runs and other rules can still fire. ttl is
// optional for the operator (the entry then expires by itself).
// country_in / asn_in (admin only, with rule_ids): for these clients only
// (exclude_client.go).
// mode (admin only, with type=mode-host / mode-path): what the rules do there
// instead of being switched off: logonly, challenge, challenge_click, block;
// without rule_ids only logonly, for all of them (waf_site_mode.go). On an entry
// that is there it changes the mode; mode=off, with the plain type, makes it an exclude.
// change_only=1: only if the entry is there (404 else), as for a change in a listed row.
//
// A SCOPED caller's add is scopedWAFExcludeAdd: see waf_exclude_tenant.go.
func (e *Engine) handleWAFExcludeAdd(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	typ, value := readExcludeParams(r)
	if !IsAdminRequest(r) {
		if asksForClients(r, typ) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the administrator can write an exclude for a country or an ASN"})
			return
		}
		if asksForMode(r, typ) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": errSiteModeAdmin.Error()})
			return
		}
		e.scopedWAFExcludeAdd(w, r, typ, value)
		return
	}
	typ, mode, err := readSiteMode(r, typ, false)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	typ, countries, asns, err := readExcludeClient(r, typ)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	scope := effectiveExcludeScope(r)
	if strings.TrimSpace(value) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing value"})
		return
	}
	ruleIDs, err := readWAFRuleIDsParam(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid rule_ids: " + err.Error()})
		return
	}
	ttl, ok := wafExcludeTTL(w, r)
	if !ok {
		return
	}
	if ttl > adminWAFExcludeMaxTTL {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ttl too long (leave it out for an exclude that does not expire)"})
		return
	}
	if err := clientExcludeProblem(typ, value, ruleIDs, len(countries)+len(asns) > 0); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	opt := excludeOpts{ExpiresUnix: expiryFromTTL(ttl), CountryIn: countries, ASNIn: asns, Mode: mode, Change: r.URL.Query().Has("mode"), ChangeOnly: r.URL.Query().Get("change_only") == "1"}
	if !e.wafExcludeWritable(w, typ, value, scope, ruleIDs, opt) {
		return
	}
	if ok := e.WAFExcludeAddEntry(typ, value, scope, ruleIDs, opt); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to add exclude (invalid or exists)"})
		return
	}
	if !e.wafExcludeSaved(w, true) {
		return
	}
	resp := map[string]string{"status": "ok"}
	notes := []string{clientExcludeNote(len(countries) + len(asns)), siteModeNote(excludeEntry{RuleIDs: normalizeRuleIDs(ruleIDs), Mode: mode})}
	if note := strings.Join(slices.DeleteFunc(notes, func(s string) bool { return s == "" }), "; "); note != "" {
		resp["note"] = note
	}
	writeJSON(w, http.StatusOK, resp)
}

// wafExcludeWritable answers itself, and false, where the WAF's list takes no such entry.
func (e *Engine) wafExcludeWritable(w http.ResponseWriter, typ, value string, scope map[string]struct{}, ruleIDs []int, opt excludeOpts) bool {
	if e == nil || e.wafExcludes == nil {
		return true // the add says it
	}
	if !e.wafExcludesKnown(w) {
		return false
	}
	typ, value, _ = e.wafExcludes.normalize(typ, value)
	countries, asns, _ := normalizeExcludeClient(opt.CountryIn, opt.ASNIn)
	x := excludeEntry{Type: typ, Value: value, ScopeHosts: scopeMapToHosts(scope), RuleIDs: normalizeRuleIDs(ruleIDs), By: opt.By, KeepCritical: opt.KeepCritical, CountryIn: countries, ASNIn: asns, Mode: opt.Mode, ExpiresUnix: opt.ExpiresUnix}
	if err := wafExcludeProblem(x); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return false
	}
	if err := siteModeOffRule(x); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return false
	}
	if opt.ChangeOnly && !e.wafExcludes.there(x) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "this entry is no longer there (it ran out, or was removed)"})
		return false
	}
	if err := e.wafExcludes.modeProblem(x, opt.Change); err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, errSiteModeAdmin) {
			code = http.StatusForbidden
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
		return false
	}
	if err := e.wafExcludes.Room(x); err != nil {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": err.Error()})
		return false
	}
	return true
}

// wafExcludesKnown answers itself, and false, where the daemon could not read its list.
func (e *Engine) wafExcludesKnown(w http.ResponseWriter) bool {
	if !e.wafExcludes.Unread() {
		return true
	}
	writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the list of WAF excludes on this server cannot be read, and is not changed until it is repaired"})
	return false
}

// wafExcludeSaved answers itself, and false, where the change just made is not in the file.
func (e *Engine) wafExcludeSaved(w http.ResponseWriter, admin bool) bool {
	err := e.wafExcludes.Trouble()
	if err == nil {
		return true
	}
	msg := "done, but it could not be saved yet: it is tried again, and lost if the server's daemon ends before that"
	if admin {
		msg += " (" + err.Error() + ")"
	}
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": msg})
	return false
}

// scopedWAFExcludeAdd is a scoped token's WAF exclude add: the switch, one
// rule on a host, or one rule on a path (waf_exclude_tenant.go has the
// rules). Fail-closed: anything else is 403. Every accepted write is recorded
// and published (recordTenantWAFExclude).
func (e *Engine) scopedWAFExcludeAdd(w http.ResponseWriter, r *http.Request, typ, value string) {
	typ = strings.ToLower(strings.TrimSpace(typ))
	ctxScope := vhostScopeFromContext(r.Context())
	if len(ctxScope) == 0 || (typ != "host" && typ != "path") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "exclude value outside token scope"})
		return
	}
	if typ == "host" && (!scopedWAFHostValue(value) || !validateScopedExcludeWrite(r, typ, value)) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "exclude value outside token scope"})
		return
	}
	if strings.TrimSpace(value) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing value"})
		return
	}
	ruleIDs, err := readWAFRuleIDsParam(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid rule_ids: " + err.Error()})
		return
	}
	ttl, ok := wafExcludeTTL(w, r)
	if !ok {
		return
	}
	scope := ctxScope
	opt := excludeOpts{By: excludeByScoped}
	switch {
	case typ == "host" && len(ruleIDs) == 0:
		// The switch: the site's WAF off, the kept families still on. It has
		// no expiry of its own; a ttl is honoured within the scoped maximum.
		if ttl != 0 && (ttl < scopedWAFExcludeMinTTL || ttl > scopedWAFExcludeMaxTTL) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ttl must be between 1h and 7d"})
			return
		}
		opt.KeepCritical = true
	case typ == "host":
		// A rule exclude names a vhost the token holds itself: a name that
		// only a glob of its scope matches may be another account's site
		// (the path branch drops globs for the same reason).
		if !scopedHoldsLiterally(ctxScope, value) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "exclude value outside token scope: name one of your own sites"})
			return
		}
		if code, msg := scopedWAFRuleExclude(ruleIDs, ttl); code != 0 {
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
	default: // path
		if len(ruleIDs) == 0 {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "exclude value outside token scope: a site owner's path exclude must name one rule (rule_ids=<id>)"})
			return
		}
		if code, msg := scopedWAFRuleExclude(ruleIDs, ttl); code != 0 {
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		if !validChallengePathExcludeValue(value) || !plainExcludeValue(value) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "a path exclude must name a path below the site root, without wildcards"})
			return
		}
		pathScope, code, msg := challengePathExcludeScope(r, true)
		if code != 0 {
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		scope = pathScope
	}
	opt.ExpiresUnix = expiryFromTTL(ttl)
	if e == nil || e.wafExcludes == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "engine not ready"})
		return
	}
	tenantWAFAddMu.Lock()
	defer tenantWAFAddMu.Unlock()
	old, exists := e.wafExcludes.Get(typ, value, scope, ruleIDs)
	if exists && old.By == excludeByScoped && old.ExpiresUnix > 0 &&
		opt.ExpiresUnix > 0 && opt.ExpiresUnix-old.ExpiresUnix < int64(scopedWAFRenewMinGain/time.Second) {
		// The same exclude again, with (nearly) the expiry it already has.
		if !e.wafExcludeSaved(w, false) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "unchanged": true, "expires_unix": old.ExpiresUnix})
		return
	}
	if !exists {
		// A new entry (the exact key: another scope_hosts subset is another
		// entry) needs room. A renewal of an existing one does not.
		rules, total := scopedWAFEntryCounts(e.WAFExcludeList(), ctxScope)
		accounts := ScopeAccounts(r.Context(), ctxScope)
		if total >= accounts*scopedWAFEntryMax || (len(ruleIDs) > 0 && rules >= accounts*scopedWAFRuleExcludeMax) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many WAF excludes on your sites; remove one first, or ask the administrator"})
			return
		}
		if scopedWAFEntryBytes(e.WAFExcludeList(), ctxScope, excludeEntry{Type: typ, Value: value, ScopeHosts: scopeMapToHosts(scope), RuleIDs: ruleIDs}) > accounts*scopedWAFBytesMax {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "the WAF excludes on your sites name too many sites in all; name fewer in this one (scope_hosts), or remove one first"})
			return
		}
	}
	if !e.wafExcludeWritable(w, typ, value, scope, ruleIDs, opt) {
		return
	}
	if ok := e.WAFExcludeAddEntry(typ, value, scope, ruleIDs, opt); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to add exclude (invalid or exists)"})
		return
	}
	hosts := scopeMapToHosts(scope)
	if typ == "host" {
		hosts = []string{normalizeControlHost(value)}
	}
	e.recordTenantWAFExclude(TenantPolicyEvent{
		Action: "add", Hosts: hosts, Type: typ, Value: strings.ToLower(strings.TrimSpace(value)),
		RuleIDs: normalizeRuleIDs(ruleIDs), KeepCritical: opt.KeepCritical, ExpiresUnix: opt.ExpiresUnix,
		Remote: r.RemoteAddr,
	})
	if !e.wafExcludeSaved(w, false) {
		return
	}
	resp := map[string]interface{}{"status": "ok"}
	if opt.ExpiresUnix > 0 {
		resp["expires_unix"] = opt.ExpiresUnix
	}
	if opt.KeepCritical {
		resp["keep_critical"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

// POST /api/v1/waf/exclude/remove?type=host&value=example.com[&rule_ids=320][&scope_hosts=a.gr]
//
// rule_ids must match the entry being removed exactly. Absent/empty targets
// the legacy whole-WAF entry; present targets the rule-scoped entry whose
// expanded rule-id set equals this one; country_in / asn_in (admin) likewise.
// A scoped caller removes host entries
// on its own vhosts, and takes its own hosts out of the path entries a scoped
// token wrote (RemoveTenantPathHosts); removing only restores protection.
func (e *Engine) handleWAFExcludeRemove(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	typ, value := readExcludeParams(r)
	admin := IsAdminRequest(r)
	if !admin && asksForClients(r, typ) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "only the administrator can remove an exclude for a country or an ASN"})
		return
	}
	if !admin && asksForMode(r, typ) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": errSiteModeAdmin.Error()})
		return
	}
	typ, _, err := readSiteMode(r, typ, true)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	typ, countries, asns, err := readExcludeClient(r, typ)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	path := strings.EqualFold(strings.TrimSpace(typ), "path")
	if !admin && path {
		if len(vhostScopeFromContext(r.Context())) == 0 {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "exclude value outside token scope"})
			return
		}
	} else if !validateScopedExcludeWrite(r, typ, value) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "exclude value outside token scope"})
		return
	}
	if strings.TrimSpace(value) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing value"})
		return
	}
	ruleIDs, err := readWAFRuleIDsParam(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid rule_ids: " + err.Error()})
		return
	}
	if e == nil || e.wafExcludes == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to remove exclude (invalid or not found)"})
		return
	}
	if !e.wafExcludesKnown(w) {
		return
	}
	if !admin && path {
		strip, code, msg := challengePathExcludeScope(r, false)
		if code != 0 {
			writeJSON(w, code, map[string]string{"error": msg})
			return
		}
		gone := e.wafExcludes.RemoveTenantPathHosts(value, strip, ruleIDs)
		logExcludeChange("waf", "remove", "path", value, strip, ruleIDs, len(gone) > 0)
		if len(gone) == 0 {
			if !e.wafExcludeSaved(w, false) { // asked again, perhaps because it could not be saved
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to remove exclude (invalid or not found)"})
			return
		}
		var hosts []string
		for _, g := range gone {
			for _, h := range g.ScopeHosts {
				if _, mine := strip[h]; mine {
					hosts = append(hosts, h)
				}
			}
		}
		e.recordTenantWAFExclude(TenantPolicyEvent{
			Action: "remove", Hosts: normalizeScopeHosts(hosts), Type: "path", Value: gone[0].Value,
			RuleIDs: gone[0].RuleIDs, Remote: r.RemoteAddr,
		})
		if !e.wafExcludeSaved(w, false) {
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	scope := effectiveExcludeScope(r)
	if !admin && e.wafExcludes.modeStands(typ, value, scope, ruleIDs) {
		// taking an exclude back only restores protection; taking this may lower it
		writeJSON(w, http.StatusForbidden, map[string]string{"error": errSiteModeAdmin.Error()})
		return
	}
	if ok := e.WAFExcludeRemoveEntry(typ, value, scope, ruleIDs, countries, asns); !ok {
		if !e.wafExcludeSaved(w, admin) {
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to remove exclude (invalid or not found)"})
		return
	}
	if !admin {
		ids := normalizeRuleIDs(ruleIDs)
		e.recordTenantWAFExclude(TenantPolicyEvent{
			Action: "remove", Hosts: []string{normalizeControlHost(value)}, Type: "host",
			Value: strings.ToLower(strings.TrimSpace(value)), RuleIDs: ids,
			Remote: r.RemoteAddr,
		})
	}
	if !e.wafExcludeSaved(w, admin) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// Per-vhost ClamAV upload-scan override. A listed host is FLIPPED relative to
// the global CLAM_SCAN_DEFAULT (opt-out when the default is ON, opt-in when it
// is OFF) — the XOR is applied at the edge; these handlers just edit the raw
// override set. They reuse the identical scoped-vs-admin auth as the
// WAF/Challenge handlers above (RequireScopedOrAdmin + validateScopedExcludeWrite
// + filterExcludeListForScope), so a scoped cPanel token can toggle only its own
// vhost. HOST type only — upload scanning is a whole-vhost on/off, there is no
// per-path/per-rule clam override.

// logClamHostAudit writes the per-vhost clam change trail to the CLAM log:
// who (admin or the token's vhost scope) flipped which host, from where, and
// whether it took. Both the scan override (tag clam_override) and the mode
// override (tag clam_mode) are protection knobs a scoped token may flip for
// its own vhost, so every flip (and every out-of-scope attempt) must be
// reconstructable from cfm.clam.log after the fact.
func logClamHostAudit(r *http.Request, tag, action, value, result string) {
	actor := "admin"
	if scope := vhostScopeFromContext(r.Context()); scope != nil {
		actor = "scoped:" + strings.Join(clipHosts(scopeMapToHosts(scope)), ",")
	}
	logging.LogfCLAM("[%s] action=%s host=%q result=%s actor=%s remote=%s",
		tag, action, value, result, actor, r.RemoteAddr)
}

func logClamOverrideAudit(r *http.Request, action, value, result string) {
	logClamHostAudit(r, "clam_override", action, value, result)
}

// GET /api/v1/clam/override/list
func (e *Engine) handleClamOverrideList(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	if e == nil {
		writeJSON(w, http.StatusOK, []excludeEntry{})
		return
	}
	scope := vhostScopeFromContext(r.Context())
	writeJSON(w, http.StatusOK, filterExcludeListForScope(e.ClamOverrideList(), scope))
}

// POST /api/v1/clam/override/add?type=host&value=example.com
func (e *Engine) handleClamOverrideAdd(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	typ, value := readExcludeParams(r)
	if typ != "host" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "clam override supports type=host only"})
		return
	}
	scope := vhostScopeFromContext(r.Context())
	if !validateScopedExcludeWrite(r, typ, value) {
		logClamOverrideAudit(r, "add", value, "denied_out_of_scope")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "exclude value outside token scope"})
		return
	}
	if strings.TrimSpace(value) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing value"})
		return
	}
	if ok := e.ClamOverrideAdd(typ, value, scope); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to add exclude (invalid or exists)"})
		return
	}
	logClamOverrideAudit(r, "add", value, "ok")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// POST /api/v1/clam/override/remove?type=host&value=example.com
func (e *Engine) handleClamOverrideRemove(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	typ, value := readExcludeParams(r)
	if typ != "host" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "clam override supports type=host only"})
		return
	}
	scope := vhostScopeFromContext(r.Context())
	if !validateScopedExcludeWrite(r, typ, value) {
		logClamOverrideAudit(r, "remove", value, "denied_out_of_scope")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "exclude value outside token scope"})
		return
	}
	if strings.TrimSpace(value) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing value"})
		return
	}
	if ok := e.ClamOverrideRemove(typ, value, scope); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to remove exclude (invalid or not found)"})
		return
	}
	logClamOverrideAudit(r, "remove", value, "ok")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// Per-vhost ClamAV scan-MODE override (async vs inline). Same scoped-auth and
// XOR-flip shape as the scan override above, against the SEPARATE mode store:
// a listed host is flipped relative to the global CLAM_SCAN_MODE. A scoped
// token flipping its own vhost to inline blocks only that vhost's uploads —
// self-inflicted and self-serviceable, same trust model as the scan toggle.

// GET /api/v1/clam/mode/list
func (e *Engine) handleClamModeList(w http.ResponseWriter, r *http.Request) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	if e == nil {
		writeJSON(w, http.StatusOK, []excludeEntry{})
		return
	}
	scope := vhostScopeFromContext(r.Context())
	writeJSON(w, http.StatusOK, filterExcludeListForScope(e.ClamModeOverrideList(), scope))
}

// POST /api/v1/clam/mode/add?type=host&value=example.com
func (e *Engine) handleClamModeAdd(w http.ResponseWriter, r *http.Request) {
	e.handleClamModeWrite(w, r, "add", e.ClamModeOverrideAdd)
}

// POST /api/v1/clam/mode/remove?type=host&value=example.com
func (e *Engine) handleClamModeRemove(w http.ResponseWriter, r *http.Request) {
	e.handleClamModeWrite(w, r, "remove", e.ClamModeOverrideRemove)
}

func (e *Engine) handleClamModeWrite(w http.ResponseWriter, r *http.Request, action string, op func(string, string, map[string]struct{}) bool) {
	if !RequireScopedOrAdmin(w, r) {
		return
	}
	typ, value := readExcludeParams(r)
	if typ != "host" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "clam mode override supports type=host only"})
		return
	}
	scope := vhostScopeFromContext(r.Context())
	if !validateScopedExcludeWrite(r, typ, value) {
		logClamHostAudit(r, "clam_mode", action, value, "denied_out_of_scope")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "value outside token scope"})
		return
	}
	if strings.TrimSpace(value) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing value"})
		return
	}
	if ok := op(typ, value, scope); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to " + action + " mode override"})
		return
	}
	logClamHostAudit(r, "clam_mode", action, value, "ok")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
