package webdetector

import (
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// The form_abuse signal's endpoints (docs/form-abuse.md §3, P9 F0, shadow).
//
// An endpoint is keyed on its own key, never familyOf (which folds
// /el/contact/ into /el/.., every wc-ajax action into one): the decoded,
// normalised full path plus the values of a short allowlist of routing query
// keys (formRoutingKeys). Its kind comes from the known table
// (formEndpointTable, generated from scripts/tests/fixtures/form_endpoints.txt,
// whose "recipe" lines are the cfm-admin form_abuse_challenge recipe's own
// FORM_PLATFORMS: rules-model.test.js pins them), matched with the traffic
// rules' matcher (normalizeMatch + ruleMatchFilters, what a rule built from
// the recipe would enforce). A POST no known line names may be a learned
// endpoint (form_abuse.go): a reading, never an arm.

// formRoutingKeys are the query keys whose VALUES name the endpoint (PHP
// apps route on them). Every other query key is dropped from the key.
var formRoutingKeys = [...]string{"action", "na", "wc-ajax", "route", "rest_route", "option", "task", "controller"}

const (
	formKeyMaxPath  = 160
	formKeyMaxValue = 64
)

// formEndpointKey is the endpoint key of a logged request URI (the edge's
// request_uri, lowercased by the parser) and its decoded path. The path is
// decoded once (as Apache does), "//" runs collapse and a trailing "/" is
// dropped (/register/ and /register are one form); a routing key keeps its
// LAST value (PHP's), decoded.
func formEndpointKey(uri string) (key, path, rawQuery string) {
	p, q, _ := strings.Cut(uri, "?")
	if i := strings.IndexByte(q, '#'); i >= 0 {
		q = q[:i]
	}
	p = formNormPath(p)
	path = p
	var parts []string
	if q != "" {
		vals := map[string]string{}
		for _, kv := range strings.Split(q, "&") {
			k, v, _ := strings.Cut(kv, "=")
			if dk, err := url.QueryUnescape(k); err == nil {
				k = dk
			}
			k = strings.ToLower(k)
			for _, rk := range formRoutingKeys {
				if k == rk {
					if dv, err := url.QueryUnescape(v); err == nil {
						v = dv
					}
					v = strings.ToLower(v)
					if len(v) > formKeyMaxValue {
						v = v[:formKeyMaxValue]
					}
					vals[k] = v
				}
			}
		}
		for k, v := range vals {
			parts = append(parts, k+"="+v)
		}
		sort.Strings(parts)
	}
	key = p
	if len(parts) > 0 {
		key += "?" + strings.Join(parts, "&")
	}
	return key, path, q
}

// formKeyHasAction reports an endpoint key whose routing query carries an
// `action` (any value, an empty one included).
func formKeyHasAction(key string) bool {
	_, q, ok := strings.Cut(key, "?")
	if !ok {
		return false
	}
	for _, kv := range strings.Split(q, "&") {
		if strings.HasPrefix(kv, "action=") {
			return true
		}
	}
	return false
}

// formNormPath is a logged path (no query) as the endpoint key reads it:
// decoded once (as Apache does), lowercased, "//" runs collapsed, a trailing
// "/" dropped (/register/ and /register are one form), cut at formKeyMaxPath.
// The document GETs and a POST's Referer are read the same way, so a POST is
// matched to the page it was sent from (form_abuse.go).
func formNormPath(p string) string {
	if strings.IndexByte(p, '%') >= 0 {
		if d, err := url.PathUnescape(p); err == nil {
			p = d
		}
	}
	p = strings.ToLower(p)
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if p == "" {
		p = "/"
	}
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	if len(p) > formKeyMaxPath {
		p = p[:formKeyMaxPath]
	}
	return p
}

// formTableLine is one line of the known table.
type formTableLine struct {
	Kind    string // register / reset / contact / newsletter; comment / checkout for an exclude
	Pattern string
	Exclude bool
	Source  string // "recipe" or "cfm"; empty for an exclude
}

// formAccountPage reports whether a pattern is the WooCommerce account page,
// which carries the login form too: a POST there counts as a registration
// only when the edge's form facts do not say it is a login (form_abuse.go).
func formAccountPage(pattern string) bool {
	for _, p := range formAccountPagePatterns {
		if p == pattern {
			return true
		}
	}
	return false
}

var formAccountPagePatterns = [...]string{"/my-account", "/*/my-account", "/*/my-account/*"}

// formResetTwoStep reports the reset lines whose endpoint also takes the
// flow's second step, the new password from the mailed link: WooCommerce's
// lost-password page (the request carries user_login and
// woocommerce-lost-password-nonce) and WordPress's wp-login.php
// ?action=rp / resetpass (its form has no named user_login field, while a
// lostpassword or register POST must send one to mail anyone). The edge's
// form facts tell the steps apart.
func formResetTwoStep(pattern string) bool {
	return strings.Contains(pattern, "my-account/lost-password") ||
		strings.HasSuffix(pattern, "wp-login.php?action=rp") ||
		strings.HasSuffix(pattern, "wp-login.php?action=resetpass")
}

type formMatcher struct {
	line formTableLine
	m    TrafficRuleMatch
}

var (
	formMatchersOnce sync.Once
	formMatchers     []formMatcher
)

func loadFormMatchers() []formMatcher {
	formMatchersOnce.Do(func() {
		for _, l := range formEndpointTable {
			m, err := normalizeMatch(TrafficRuleMatch{PathAny: []string{l.Pattern}})
			if err != nil {
				continue // TestFormEndpointTable fails on it
			}
			formMatchers = append(formMatchers, formMatcher{line: l, m: m})
		}
	})
	return formMatchers
}

// formClassify is the known table's answer for a POST's decoded path and raw
// query: the first matching line (an exclude, or a kind), ok=false when none
// matches.
func formClassify(path, rawQuery string) (formTableLine, bool) {
	for _, fm := range loadFormMatchers() {
		if ruleMatchFilters(fm.m, netip.Addr{}, false, "", "Mozilla/5.0", path, "POST", rawQuery, "") {
			return fm.line, true
		}
	}
	return formTableLine{}, false
}
