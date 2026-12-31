package webdetector

// waf_exclude_match.go: how a WAF exclude's value and its scope hosts are read, the one reading that
// cfm-edge has too (its NATIVE-WAF-EXCLUDES.md; modules/cfm_waf/src/excludes.rs). Both run
// scripts/tests/fixtures/waf_exclude_value.txt and waf_exclude_scope.txt.
//
//   - Lower case letter by letter. Bytes that are no letter of UTF-8 are compared as they are, and
//     what is compared is never trimmed.
//   - `*` is any run without a "/", `?` one character that is none. `[`, `]` and `\` are plain text.
//   - A plain host takes itself and what is under it, a plain path itself and what is under it.
//   - A plain scope host takes itself and its www. alias.
//
// The other exclude stores (challenge, ClamAV) keep compileValueMatcher.

import (
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// What a WAF exclude may have. The daemon hands the whole list to cfm-edge (edge_excludes.go), and
// site owners write into it.
const (
	wafExcludeMax         = 2000 // on a server
	wafExcludeOwnersMax   = 1500 // of them the site owners', so that the operator has room
	wafExcludeValueMax    = 1024
	wafExcludeScopeMax    = 1000 // hosts in one
	wafExcludeHostNameMax = 255
)

// lowerKeep is s in lower case, with bytes that are no UTF-8 as they are (strings.ToLower makes
// U+FFFD of each, and then one stands for another).
func lowerKeep(s string) string {
	for i := 0; ; i++ {
		if i == len(s) {
			return s
		}
		if c := s[i]; c >= utf8.RuneSelf || 'A' <= c && c <= 'Z' {
			break
		}
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			b = append(b, s[i])
		} else {
			b = utf8.AppendRune(b, unicode.ToLower(r))
		}
		i += n
	}
	return string(b)
}

// wafPattern is a value or a scope host as it is matched.
type wafPattern struct {
	text string
	wild bool
}

func newWAFPattern(v string) wafPattern {
	v = lowerKeep(v)
	return wafPattern{text: v, wild: strings.ContainsAny(v, "*?")}
}

// match: the whole of s, in lower case, is this pattern.
func (p wafPattern) match(s string) bool {
	if !p.wild {
		return s == p.text
	}
	pat := p.text
	for {
		pi, si := strings.IndexByte(pat, '/'), strings.IndexByte(s, '/')
		if pi < 0 || si < 0 {
			return pi < 0 && si < 0 && wildMatch(pat, s)
		}
		if !wildMatch(pat[:pi], s[:si]) {
			return false
		}
		pat, s = pat[pi+1:], s[si+1:]
	}
}

// wildMatch is match for one folder: after a `*` that took too little, it takes one character more.
func wildMatch(pat, s string) bool {
	p, i, star, from := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pat) && pat[p] == '*':
			star, from = p, i
			p++
		case p < len(pat) && pat[p] == '?':
			_, n := utf8.DecodeRuneInString(s[i:])
			p, i = p+1, i+n
		case p < len(pat) && pat[p] == s[i]:
			p, i = p+1, i+1
		case star >= 0:
			_, n := utf8.DecodeRuneInString(s[from:])
			from += n
			p, i = star+1, from
		default:
			return false
		}
	}
	return strings.Trim(pat[p:], "*") == ""
}

// takes: an exclude of kind on this value takes s (a host or a path, in lower case).
func (p wafPattern) takes(kind, s string) bool {
	if p.wild || s == p.text {
		return p.match(s)
	}
	switch kind {
	case "host":
		return strings.HasSuffix(s, "."+p.text)
	case "path":
		return strings.HasPrefix(s, p.text) && (strings.HasSuffix(p.text, "/") || s[len(p.text)] == '/')
	}
	return false
}

// wafExcludeMatcher is a WAF exclude's value and scope, ready to compare.
type wafExcludeMatcher struct {
	kind   string
	value  wafPattern
	scoped bool // with it only the hosts below: a scope of none that can be read takes no host
	exact  map[string]struct{}
	wild   []wafPattern
}

func newWAFExcludeMatcher(e excludeEntry) wafExcludeMatcher {
	m := wafExcludeMatcher{kind: e.Type, value: newWAFPattern(e.Value), scoped: len(e.ScopeHosts) > 0, exact: map[string]struct{}{}}
	for _, h := range e.ScopeHosts {
		if p := newWAFPattern(h); p.wild {
			m.wild = append(m.wild, p)
		} else {
			m.exact[p.text] = struct{}{}
		}
	}
	return m
}

// scopeTakes: see compiledExcludeEntry.scopeTakes, whose reading this is but for the patterns'.
func (m wafExcludeMatcher) scopeTakes(host string) bool {
	if !m.scoped {
		return true
	}
	if _, ok := m.exact[host]; ok {
		return true
	}
	if apex, ok := strings.CutPrefix(host, "www."); ok && apex != "" {
		if _, ok := m.exact[apex]; ok {
			return true
		}
	}
	for _, p := range m.wild {
		if p.match(host) {
			return true
		}
	}
	return false
}

func (m wafExcludeMatcher) covers(host, path string) bool {
	s := path
	if m.kind == "host" {
		s = host
	}
	return m.value.takes(m.kind, s) && m.scopeTakes(host)
}

// scopeThatCounts is a host entry's scope without the hosts its value cannot take: a site owner's entry
// names every site of the account. A path entry's is as it is.
func scopeThatCounts(e excludeEntry) []string {
	if e.Type != "host" || len(e.ScopeHosts) == 0 {
		return e.ScopeHosts
	}
	v := newWAFPattern(e.Value)
	var out []string
	for _, h := range e.ScopeHosts {
		if p := newWAFPattern(h); p.wild || v.takes("host", p.text) || v.takes("host", "www."+p.text) {
			out = append(out, h)
		}
	}
	if len(out) == 0 { // it takes no host, and must not become an entry for all
		return e.ScopeHosts[:1]
	}
	return out
}

// wafExcludeProblem says why a WAF exclude cannot be one.
func wafExcludeProblem(e excludeEntry) error {
	switch {
	case len(e.Value) > wafExcludeValueMax:
		return fmt.Errorf("the value is longer than %d bytes", wafExcludeValueMax)
	case !utf8.ValidString(e.Value) || strings.ContainsRune(e.Value, utf8.RuneError):
		return errors.New("the value is not valid UTF-8")
	}
	if err := siteModeProblem(e); err != nil {
		return err
	}
	scope := scopeThatCounts(e)
	if len(scope) > wafExcludeScopeMax {
		return fmt.Errorf("it covers %d sites, more than the %d that one exclude may: name some of them (scope_hosts)", len(scope), wafExcludeScopeMax)
	}
	for _, h := range scope {
		if len(h) > wafExcludeHostNameMax || strings.ContainsAny(h, "/[]\\ \t\r\n") || !utf8.ValidString(h) || strings.ContainsRune(h, utf8.RuneError) {
			return fmt.Errorf("%q in its scope is no host", h)
		}
	}
	return nil
}

// wafExcludesNow is the store of the engine that serves, for WAFExcludesTrouble.
var wafExcludesNow atomic.Pointer[excludeStore]

// WAFExcludesTrouble says why the WAF's excludes on disk are not those in force (excludeStore.Trouble);
// unread: they could not be read, so what they are is not known.
func WAFExcludesTrouble() (unread bool, err error) {
	s := wafExcludesNow.Load()
	return s.Unread(), s.Trouble()
}
