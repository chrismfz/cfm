package webdetector

// Which cookies keep a site's pages out of the page cache (site_cache_history.go counts them; log-cfm.lua "cn").
// Names only, never a value. A client chooses the names it sends, so a bucket keeps few of them and a random part
// of a name is left out. Counts only: the operator decides, with the site's tracking-cookie list.

import (
	"cmp"
	"slices"
	"strings"
)

const (
	siteCacheHistCookies = 24 // names an hour or a day keeps; the rest are siteCacheCookieOther
	siteCacheTopCookies  = 12 // names a site's row gives
	siteCacheCookieOther = "other"

	// WooCommerce's list for its "Recently viewed products" widget (SiteCacheEntry.IgnoreViewed).
	siteCacheViewedCookie = "woocommerce_recently_viewed"

	// How a cookie keeps a page out.
	siteCacheCookieAuth   = "auth"   // sent by the visitor: a session's, a login's, a cart's or one that changes the page
	siteCacheCookieStrict = "strict" // sent by the visitor, on a site with strict cookies
	siteCacheCookieSet    = "set"    // set by the page
)

// SiteCacheCookieRow is one cookie of a site.
type SiteCacheCookieRow struct {
	Cookie string `json:"cookie"` // its name; a random part is "*"
	How    string `json:"how"`    // auth, strict, set
	Pages  int    `json:"pages"`  // the pages it kept out, of people and bots
	// Ignore: the entry for the site's tracking_cookies that lets such pages in; "": there is none,
	// and WhyNot says why. Listed: the site has it already (the pages are from before).
	Ignore string `json:"ignore,omitempty"`
	Listed bool   `json:"listed,omitempty"`
	WhyNot string `json:"why_not,omitempty"`
	// Setting: the switch of the site's policy that lets such pages in instead (ignore_recently_viewed); WhyNot has its price.
	Setting string `json:"setting,omitempty"`
}

// siteCacheCookieKey is rec's cookie as a bucket counts it ("" for none): how, ":" and the name. cut: the edge
// had no room for the whole name (cfm_cache.lua mark_value).
func siteCacheCookieKey(rec *LogRec) (key string, cut bool) {
	name := rec.CacheCookie
	if name == "" {
		return "", false
	}
	how := siteCacheCookieSet
	switch {
	case rec.CacheStatus != 0 || rec.CacheWhy == "uncacheable/setcookie":
		// (a name that a site sets has no "." when it is here: cfm-edge set_cookie)
		name, cut = strings.CutSuffix(name, ".")
	case rec.CacheWhy == siteCacheCookieAuth, rec.CacheWhy == siteCacheCookieStrict:
		how = rec.CacheWhy
	default:
		return "", false
	}
	fold := siteCacheCookieFold(name)
	return how + ":" + fold, cut && !strings.HasSuffix(fold, "*")
}

// siteCacheCookieFolds: names that go on with something random, or are one family.
var siteCacheCookieFolds = []string{
	"wordpress_logged_in_", "wordpress_sec_", "wp-postpass_", "comment_author_email_", "comment_author_url_",
	"comment_author_", "wp_woocommerce_session_", "wp_edd_session_", "prestashop-", "whmcs",
}

// siteCacheCookieFold is a name without its random part: wordpress_logged_in_<hash> is wordpress_logged_in_*.
func siteCacheCookieFold(name string) string {
	l := siteCacheASCIILower(name)
	for _, p := range siteCacheCookieFolds {
		if len(l) > len(p) && strings.HasPrefix(l, p) {
			return name[:len(p)] + "*"
		}
	}
	if strings.HasPrefix(name, siteCacheConsentPrefix) && siteCacheTrackingNameError(name) == nil {
		return siteCacheConsentPrefix + "*" // one answer of the visitor's, in several cookies
	}
	// what looks random: 5 digits in a row, 12 hex digits with a digit in them, or a part of 10 letters and digits
	// with 2 digits
	digits, hex, hexDigits, part, partDigits := 0, 0, 0, 0, 0
	cut := len(name)
	for i := 0; i < len(l); i++ {
		c := l[i]
		digit := c >= '0' && c <= '9'
		if digit {
			digits++
			partDigits++
		} else {
			digits = 0
		}
		if digit || c >= 'a' && c <= 'f' {
			hex++
			if digit {
				hexDigits++
			}
		} else {
			hex, hexDigits = 0, 0
		}
		if digit || c >= 'a' && c <= 'z' {
			part++
		} else {
			part, partDigits = 0, 0
		}
		if digits == 5 {
			cut = min(cut, i-4)
		}
		if hex >= 12 && hexDigits > 0 {
			cut = min(cut, i+1-hex)
		}
		if part >= 10 && partDigits >= 2 && partDigits < part {
			cut = min(cut, i+1-part)
		}
	}
	if cut < len(name) {
		for _, p := range []string{"sess", "ssess"} { // Drupal's: SESS<hash>
			if strings.HasPrefix(l, p) {
				cut = max(cut, len(p))
			}
		}
		return name[:cut] + "*"
	}
	return name
}

// bookSiteCacheCookie books one page in m, which keeps the most names. With no room the name seen least makes some: its count goes to "other", so all of them
// together stay what they were, and names a client makes up push each other out, not the ones that are there often.
func bookSiteCacheCookie(m map[string]int, key string, cut bool, most int) map[string]int {
	if cut {
		key = wholeSiteCacheCookie(m, key)
	}
	if m == nil {
		m = map[string]int{}
	}
	if _, ok := m[key]; !ok && len(m) >= most {
		least := ""
		for k, n := range m {
			if k != siteCacheCookieOther && (least == "" || n < m[least]) {
				least = k
			}
		}
		m[siteCacheCookieOther] += m[least]
		delete(m, least)
	}
	m[key]++
	return m
}

// wholeSiteCacheCookie: the name a cut one is the start of. The answer that set it was booked whole, up to a minute before.
func wholeSiteCacheCookie(m map[string]int, key string) string {
	whole, folded := []string{}, []string{}
	for k := range m {
		if strings.HasPrefix(k, key) {
			whole = append(whole, k)
		} else if head, ok := strings.CutSuffix(k, "*"); ok && !strings.HasSuffix(head, ":") && strings.HasPrefix(key, head) {
			folded = append(folded, k)
		}
	}
	for _, found := range [][]string{whole, folded} {
		if len(found) == 1 {
			return found[0]
		} else if len(found) > 1 {
			break // it may be either
		}
	}
	return siteCacheCookieOther
}

// siteCacheCookieRows: the most first; other: the pages of the rest.
func siteCacheCookieRows(m map[string]int) (rows []SiteCacheCookieRow, other int) {
	for k, n := range m {
		how, name, ok := strings.Cut(k, ":")
		if !ok {
			other += n
			continue
		}
		rows = append(rows, SiteCacheCookieRow{Cookie: name, How: how, Pages: n})
	}
	slices.SortFunc(rows, func(a, b SiteCacheCookieRow) int {
		return cmp.Or(b.Pages-a.Pages, strings.Compare(a.Cookie, b.Cookie), strings.Compare(a.How, b.How))
	})
	if len(rows) > siteCacheTopCookies {
		for _, r := range rows[siteCacheTopCookies:] {
			other += r.Pages
		}
		rows = rows[:siteCacheTopCookies]
	}
	return rows, other
}

// ignorable says what the site's tracking-cookie list can do about the cookie, by the policy it has now. The entry
// is one that saving the list takes (normalizeTrackingCookieNames) and the edge acts on (cfm-edge's cfm_cache).
func (r *SiteCacheCookieRow) ignorable(e SiteCacheEntry) {
	r.Ignore, r.Listed, r.WhyNot, r.Setting = "", false, "", ""
	entry := r.Cookie
	for _, p := range []string{"__host-", "__secure-"} { // (the edge strips it)
		if r.How != siteCacheCookieAuth && strings.HasPrefix(siteCacheASCIILower(entry), p) {
			entry = entry[len(p):]
			break
		}
	}
	consent := entry == siteCacheConsentPrefix+"*"
	switch {
	case !e.Micro.Enabled:
		r.WhyNot = "the site's page cache is off"
	case r.Cookie == siteCacheViewedCookie && e.IgnoreViewed:
		r.WhyNot = "the site ignores it now"
	case r.Cookie == siteCacheViewedCookie && siteCacheAuthHas(e.AuthCookies, siteCacheViewedCookie):
		r.WhyNot = "it is on the site's auth cookies"
	case r.Cookie == siteCacheViewedCookie && !strings.HasPrefix(e.Host, "*."):
		r.Setting = "ignore_recently_viewed"
		r.WhyNot = "WooCommerce's \"Recently viewed\" widget: the site can ignore it (--ignore-recently-viewed), and the widget is then empty in stored pages"
	case r.How == siteCacheCookieStrict && !e.StrictCookies:
		r.WhyNot = "strict cookies are off now: it keeps no page out any more"
	case r.How == siteCacheCookieSet && strings.HasPrefix(entry, siteCacheConsentPrefix):
		r.WhyNot = "the page itself sets this visitor's answer: it is never stored, listed or not"
	case consent && !slices.ContainsFunc(e.AuthCookies, func(a string) bool {
		return strings.HasPrefix(siteCacheEdgeCookieName(a), siteCacheConsentPrefix)
	}):
		r.WhyNot = "it keeps no page out any more" // (cfm_cache_hide_consent)
	case r.How == siteCacheCookieAuth && !consent:
		r.WhyNot = "a login, a session, a cart, or what changes the page for its visitor"
	case siteCacheTrackingNameError(entry) != nil:
		r.WhyNot = "a session's, a login's or a cart's by its name, or one the edge cannot match"
	case slices.ContainsFunc(e.AuthCookies, func(a string) bool {
		k := siteCacheEdgeCookieName(a)
		return k == siteCacheEdgeCookieName(entry) || consent && strings.HasPrefix(k, siteCacheConsentPrefix)
	}):
		r.WhyNot = "it is on the site's auth cookies"
	case siteCacheTracks(e.TrackingCookies, entry):
		r.Listed = true
	case !siteCacheTracks(siteCacheKnownTracking, entry):
		r.WhyNot = "CFM does not know it: a login may have any name. If it is of ads or statistics, list it by hand"
	default:
		if _, err := normalizeTrackingCookieNames(append(slices.Clone(e.TrackingCookies), entry), e.AuthCookies); err != nil {
			r.WhyNot = err.Error() // no room on the list
		} else {
			r.Ignore = entry
		}
	}
}

// siteCacheKnownTracking: cookies of ads and statistics that scripts in the browser read, beyond the edge's built-in
// ones. Not __utmz either: sites' PHP reads the visit's source from it. Only these are offered: no list of words tells every app's session (TYPO3's is
// fe_typo_user, osCommerce's osCsid), and ignoring one would show a visitor's page to another. The operator can
// still list any other name that siteCacheTrackingNameError takes.
var siteCacheKnownTracking = []string{
	"_clck", "_clsk", // Microsoft Clarity
	"_hjSessionUser_*", "_hjSession_*", // Hotjar
	"__gads", "__gpi", // Google
	"__hstc", "__hssc", "__hssrc", // HubSpot (not hubspotutk: a site's forms read it)
	"_ym_uid", "_ym_d", "_ym_isad", // Yandex Metrica
	"_scid", "_rdt_uuid", "li_fat_id", "_tt_enable_cookie", // Snapchat, Reddit, LinkedIn, TikTok
}

// siteCacheEdgeCookieName is a listed name as the edge compares it (cfm-edge's cfm_cache, key).
func siteCacheEdgeCookieName(s string) string {
	s = strings.ReplaceAll(siteCacheASCIILower(s), ".", "_")
	for _, p := range []string{"__host-", "__secure-"} {
		if rest, ok := strings.CutPrefix(s, p); ok {
			return rest
		}
	}
	return s
}

// siteCacheAuthHas: whether a site's auth cookies hold name, as the edge compares them.
func siteCacheAuthHas(auth []string, name string) bool {
	return slices.ContainsFunc(auth, func(a string) bool { return siteCacheEdgeCookieName(a) == name })
}

// siteCacheTracks: whether list has name, itself or by a prefix.
func siteCacheTracks(list []string, name string) bool {
	return slices.ContainsFunc(list, func(t string) bool {
		head, prefix := strings.CutSuffix(t, "*")
		consent := strings.HasPrefix(name, siteCacheConsentPrefix) // let by only by an entry of its own (cfm_cache, consent)
		return t == name || prefix && strings.HasPrefix(name, head) && (!consent || strings.HasPrefix(head, siteCacheConsentPrefix))
	})
}

// siteCacheCookieToken: a name as log-cfm.lua sends it.
func siteCacheCookieToken(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
	}
	return true
}
