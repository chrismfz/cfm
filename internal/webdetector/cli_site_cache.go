// internal/webdetector/cli_site_cache.go
//
// `cfm webtop site-cache ...` — per-vhost edge caching (see site_cache.go and
// docs/site-cache-design.md). Default for every vhost is OFF. Two independent
// tiers: static-asset cache and micro-cache of HTML.
//
// Subcommands:
//   list                                     — show configured vhosts
//   get     <vhost>                          — one vhost's policy (JSON)
//   set     <vhost> [--static R|off] [--micro R|off] — create/update a policy;
//               [--static-ttl D] [--micro-ttl D]      changes ONLY the flags
//               [--strict-cookies|--no-strict-cookies] given (merge)
//               [--auth-cookies a,b,c|--no-auth-cookies]
//               [--tracking-cookies a,b*|--no-tracking-cookies]
//               [--ignore-recently-viewed|--no-ignore-recently-viewed]
//   off     <vhost>                          — caching OFF: both tiers off, kept as an
//                                              opt-out that also overrides a broader
//                                              armed *.suffix wildcard (alias: disable)
//   remove  <vhost>                          — DELETE the policy: the host then follows a
//                                              covering *.suffix wildcard (alias: rm)
//   purge   <vhost> [/path | /start/*] | --all — bump generation (--all is admin-only)
//   stats   [vhost]                          — per-vhost cache verdict counts
//   candidates                               — sites without a page cache that would gain, and the trials
//   trial   <vhost> [on|off]                 — judge a site's pages, store none
//
// HTTP goes through internal/clihttp (the sanctioned CLI transport, CLAUDE.md §5).

package webdetector

import (
	"bytes"
	"cfm/internal/clihelp"
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	"cfm/internal/clihttp"
)

func runSiteCacheWebTop(baseURL string, args []string) error {
	// A help word right after the subcommand gets that subcommand's usage
	// line; anywhere else it is the site-cache usage, never a run
	// (`site-cache purge example.com --help` purged).
	if clihelp.Sub(args) && !(len(args) > 1 && isCLIHelpArg(args[1])) {
		printSiteCacheHelp()
		return nil
	}
	if len(args) == 0 || args[0] == "list" {
		return runSiteCacheList(baseURL)
	}
	switch args[0] {
	case "help", "-h", "--help":
		printSiteCacheHelp()
		return nil
	case "get":
		if len(args) < 2 {
			return fmt.Errorf("usage: cfm webtop site-cache get <vhost>")
		}
		host, ok, err := cliExistingHostArg(args[1], "usage: cfm webtop site-cache get <vhost>")
		if !ok {
			return err
		}
		return runSiteCacheGet(baseURL, host)
	case "set":
		if len(args) < 2 {
			return fmt.Errorf("usage: cfm webtop site-cache set <vhost> [--preset NAME] [--static RECIPE|off] [--micro RECIPE|off] [--static-ttl D] [--micro-ttl D] [--micro-stale D|off] [--auto-purge off|saves|orders] [--strict-cookies|--no-strict-cookies] [--auth-cookies a,b,c|--no-auth-cookies] [--tracking-cookies a,b*|--no-tracking-cookies] [--ignore-recently-viewed|--no-ignore-recently-viewed]")
		}
		host, ok, err := cliHostArg(args[1], "usage: cfm webtop site-cache set <vhost> [--preset NAME] [--static RECIPE|off] [--micro RECIPE|off] [--static-ttl D] [--micro-ttl D] [--micro-stale D|off] [--auto-purge off|saves|orders] [--strict-cookies|--no-strict-cookies] [--auth-cookies a,b,c|--no-auth-cookies] [--tracking-cookies a,b*|--no-tracking-cookies] [--ignore-recently-viewed|--no-ignore-recently-viewed]")
		if !ok {
			return err
		}
		return runSiteCacheSet(baseURL, host, args[2:])
	case "off", "disable":
		if len(args) < 2 {
			return fmt.Errorf("usage: cfm webtop site-cache off <vhost>")
		}
		host, ok, err := cliExistingHostArg(args[1], "usage: cfm webtop site-cache off <vhost>")
		if !ok {
			return err
		}
		return runSiteCacheOff(baseURL, host)
	case "remove", "rm":
		if len(args) < 2 {
			return fmt.Errorf("usage: cfm webtop site-cache remove <vhost>")
		}
		host, ok, err := cliExistingHostArg(args[1], "usage: cfm webtop site-cache remove <vhost>")
		if !ok {
			return err
		}
		return runSiteCacheRemove(baseURL, host)
	case "purge":
		return runSiteCachePurge(baseURL, args[1:])
	case "stats":
		return runSiteCacheStats(baseURL, args[1:])
	case "history":
		return runSiteCacheHistory(baseURL, args[1:])
	case "candidates":
		return runSiteCacheCandidates(baseURL, args[1:])
	case "trial":
		return runSiteCacheTrial(baseURL, args[1:])
	default:
		printSiteCacheHelp()
		return fmt.Errorf("unknown site-cache subcommand %q (use list|get|set|off|remove|purge|stats|history|candidates|trial)", args[0])
	}
}

func printSiteCacheHelp() {
	fmt.Println(`
cfm webtop site-cache — per-vhost edge caching (default: every vhost OFF)

  Two independent tiers per vhost:
    static — cache static assets (css/js/img/…). Recipes: static_lean, static_aggressive
    micro  — short micro-cache of anonymous HTML.  Recipes: micro_safe, micro_aggressive,
             micro_custom, fullpage_advanced

Usage:
  cfm webtop site-cache list                          list configured vhosts
  cfm webtop site-cache get <vhost>                   show one vhost's policy (JSON)
  cfm webtop site-cache set <vhost> [flags]           create/update a policy
  cfm webtop site-cache off <vhost>                   turn caching OFF (both tiers off; this
                                                      also opts the vhost — or a narrower
                                                      *.suffix — out of a broader armed
                                                      wildcard; re-arming starts a fresh cache)
  cfm webtop site-cache remove <vhost>                delete the vhost's policy (it then
                                                      follows a covering *.suffix wildcard)
  cfm webtop site-cache purge <vhost>                 invalidate a vhost's cache
  cfm webtop site-cache purge <vhost> /a/page         one path of it, with any query ('/a/*': all below)
  cfm webtop site-cache purge --all                   invalidate ALL vhosts (admin only)
  cfm webtop site-cache stats [vhost]                 per-vhost HIT/MISS/hit-ratio since the edge started
  cfm webtop site-cache history [vhost] [--hours N]   what the cache gave: people and bots, what it
                                                      saved, why not (24 h; up to 720 = 30 days); of
                                                      one vhost the cookies that kept pages out, too
  cfm webtop site-cache candidates                    the sites without a page cache that would gain
                                                      most, and what the trials say
  cfm webtop site-cache trial <vhost> [on|off]        judge a site's pages as if its page cache were on;
                                                      nothing is stored (off: end it)

set flags (set changes ONLY the flags you pass; the rest of the policy is kept;
turning static on, or re-enabling micro, starts the vhost from an empty cache):
  --static RECIPE        enable the static tier with RECIPE
  --static off           disable the static tier (its recipe/TTL are kept)
  --micro  RECIPE        enable the micro tier with RECIPE
  --micro off            disable the micro tier (its recipe/TTL are kept)
  --static-ttl D         stored with the static tier (a label: the edge honours
                         the origin's Cache-Control/Expires, 1h fallback)
  --micro-ttl  D         micro TTL (s/m/h/d), any from 5s to 24h; empty = 5s (the recipe
                         name does not set it)
  --micro-stale D        for this long after the TTL a visitor gets the old copy at once, and
                         a new one is fetched behind it (off: none; at most 24h with the TTL)
  --auto-purge WHEN      empty the site's pages when its owner saves a change (saves), or an
                         order comes in too (orders), or never (off). WordPress and WooCommerce;
                         a new site with a TTL over 1 minute has saves. Not for a wildcard
  --preset NAME          the micro tier, its times and the auto-purge at once: safe (60s),
                         normal (5m, old copy 1h, saves), shop (the same, orders),
                         long (1h, old copy 6h, saves). Other flags win over it
  --strict-cookies       micro: bypass on ANY cookie not on the ignore list
                         (analytics / consent / cfm_*) — max safety, less cache
  --no-strict-cookies    back to the named auth-cookie allowlist (the default)
  --auth-cookies a,b,c   extra app-session cookie names that force a bypass
                         (replaces the stored list); 'cmplz_*' where the pages
                         must differ by the answer to Complianz' banner
  --no-auth-cookies      clear the extra auth-cookie list
  --tracking-cookies a,b*  micro: extra tracking cookies (beyond the built-in
                         Meta / Google / TikTok / Pinterest / Microsoft list)
                         whose Set-Cookie does not stop a page from being
                         stored; the edge strips them from every micro
                         response. Exact names, or name* for a prefix;
                         session-looking names are refused (replaces the list).
  --no-tracking-cookies  clear the extra tracking-cookie list
  --ignore-recently-viewed  micro: WooCommerce's woocommerce_recently_viewed (its "Recently viewed
                         products" widget sets it on every product page) keeps no page out. The price:
                         the widget is empty in stored pages, and what a visitor sees on
                         them does not go on their list. Not for a wildcard
  --no-ignore-recently-viewed  back to the default: such a page is each visitor's own

Scope: admin tokens manage any host; scoped (cPanel) tokens manage only their
own vhosts. purge --all is admin only.`)
}

func runSiteCacheList(baseURL string) error {
	u := strings.TrimRight(baseURL, "/") + "/api/v1/site-cache/list"
	resp, err := clihttp.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("site-cache list HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload siteCacheListResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("site-cache list: server returned non-JSON (%d bytes): %q", len(body), strings.TrimSpace(string(body)))
	}
	if line := siteCacheSwitchesLine(payload.Switches); line != "" {
		fmt.Println(line)
	}
	if len(payload.Unloadable) > 0 {
		fmt.Printf("! stored policies this build cannot load (a newer version's, or with a host or cookie name this version rejects; see the daemon log) — treated as OPTED OUT, never cached; 'remove' deletes one, 'off' replaces one whose host is still valid, an upgrade reads a newer version's: %s\n",
			strings.Join(payload.Unloadable, ", "))
	}
	if len(payload.Rows) == 0 {
		if len(payload.Unloadable) > 0 {
			fmt.Println("No other vhosts configured for caching.")
		} else {
			fmt.Println("No vhosts configured for caching. Default is OFF.")
		}
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "VHOST\tSTATIC\tMICRO\tGEN\tUPDATED")
	for _, e := range payload.Rows {
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n",
			e.Host, siteCacheTierCLI(e.Static), siteCacheMicroCLI(e), e.Generation,
			e.UpdatedAt.Format("2006-01-02 15:04"))
	}
	return w.Flush()
}

// siteCacheSwitchesLine is the node-switch line `list` prints first: the
// switches override every row. "" when the daemon did not report them.
func siteCacheSwitchesLine(sw *SiteCacheSwitches) string {
	switch {
	case sw == nil:
		return ""
	case !sw.SiteCache:
		return "! SITE_CACHE = 0 on this node: nothing is cached; the stored policies resume as they are when it is back on."
	case !sw.MicroCacheEnforce:
		return "Node: MICRO_CACHE_ENFORCE = 0, the micro tier is a dry run (nothing is stored)."
	default:
		return "Node: MICRO_CACHE_ENFORCE = 1, the micro tier of an armed vhost is enforced."
	}
}

func siteCacheMicroCLI(e SiteCacheEntry) string {
	if e.TrialSince != nil {
		return "on trial"
	}
	return siteCacheTierCLI(e.Micro)
}

func runSiteCacheTrial(baseURL string, args []string) error {
	const usage = "usage: cfm webtop site-cache trial <vhost> [on|off]"
	if len(args) == 0 || len(args) > 2 || len(args) == 2 && args[1] != "on" && args[1] != "off" {
		return fmt.Errorf(usage)
	}
	on := len(args) == 1 || args[1] == "on"
	host, ok, err := cliHostArg(args[0], usage)
	if !ok {
		return err
	}
	e, err := postSiteCachePatch(baseURL, SiteCachePatch{Host: host, Trial: &on}, "site-cache trial")
	if err != nil {
		return err
	}
	if on {
		fmt.Printf("✓ %s is on trial: its pages are judged, none is stored. See: cfm webtop site-cache candidates\n", e.Host)
	} else {
		fmt.Printf("✓ the trial of %s is over\n", e.Host)
	}
	return nil
}

func runSiteCacheCandidates(baseURL string, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("usage: cfm webtop site-cache candidates")
	}
	resp, err := clihttp.Get(strings.TrimRight(baseURL, "/") + "/api/v1/site-cache/candidates")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("site-cache candidates HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		Hours int                  `json:"hours"`
		Rows  []SiteCacheCandidate `json:"rows"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("site-cache candidates: server returned non-JSON (%d bytes)", len(body))
	}
	pct := func(n, all int) string {
		if all == 0 {
			return "-"
		}
		return fmt.Sprintf("%.0f%%", 100*float64(n)/float64(all))
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Printf("Sites without a page cache, the last %d hours. Could: an upper bound, copies up to 1 h old.\n", payload.Hours)
	fmt.Fprintln(w, "VHOST\tPEOPLE\tCOULD\tBOTS\tCOULD\tLOGGED IN\tA PAGE TAKES\tTIME SAVED")
	for _, r := range payload.Rows {
		if r.Trial == nil {
			fmt.Fprintf(w, "%s\t%d\t%s\t%d\t%s\t%s\t%.1fs\t%.0fs\n", r.Host, r.People, pct(r.PeopleCould, r.People), r.Bots, pct(r.BotsCould, r.Bots),
				pct(r.LoggedIn, r.People), float64(r.AvgMS)/1000, r.SavedSeconds)
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, r := range payload.Rows {
		t := r.Trial
		if t == nil {
			continue
		}
		all := t.Copies + t.First + t.Cookie + t.Other
		fmt.Printf("\n%s, on trial since %s: of %d pages of people %s a copy, %s the first request, %s kept out by a cookie, %s by another reason. %.0fs saved. If the site stopped giving everyone a session, or a cookie it can do without: up to %s a copy.\n",
			r.Host, t.Since.Local().Format("2006-01-02 15:04"), all, pct(t.Copies, all), pct(t.First, all), pct(t.Cookie, all), pct(t.Other, all), t.SavedSeconds, pct(t.Copies+t.Freed, all))
		for _, c := range t.Cookies {
			fmt.Printf("  %s (%s): %d pages\n", c.Cookie, c.How, c.Pages)
		}
	}
	return nil
}

func siteCacheTierCLI(t SiteCacheTier) string {
	if !t.Enabled {
		return "-"
	}
	s := t.Recipe
	if s == "" {
		s = "on"
	}
	if t.TTL != "" {
		s += "/" + t.TTL
	}
	if t.Stale != "" {
		s += "+" + t.Stale + " old"
	}
	return s
}

func runSiteCacheHistory(baseURL string, args []string) error {
	const usage = "usage: cfm webtop site-cache history [vhost] [--hours N]"
	q := url.Values{}
	for i := 0; i < len(args); i++ {
		if v, ok := strings.CutPrefix(args[i], "--hours"); ok {
			if v = strings.TrimPrefix(v, "="); v == "" && i+1 < len(args) {
				i++
				v = args[i]
			}
			q.Set("hours", v)
			continue
		}
		host, ok, err := cliExistingHostArg(args[i], usage)
		if !ok {
			return err
		}
		q.Set("host", host)
	}
	resp, err := clihttp.Get(strings.TrimRight(baseURL, "/") + "/api/v1/site-cache/history?" + q.Encode())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("site-cache history HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		Hours int                   `json:"hours"`
		Rows  []SiteCacheHistoryRow `json:"rows"`
		Sites []SiteCacheAdvice     `json:"sites"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("site-cache history: server returned non-JSON (%d bytes)", len(body))
	}
	fmt.Printf("The last %d hours. Copies of all the pages asked for:\n", payload.Hours)
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "VHOST\tPEOPLE\t%\tBOTS\tSTATIC\tMB\tSITE TIME\tAUTO-PURGES\tWHY NOT")
	for _, r := range payload.Rows {
		of := func(c SiteCacheCounts) string {
			return fmt.Sprintf("%d/%d", c.Copy+c.Old, c.Copy+c.Old+c.Fetched+c.Passed)
		}
		pct, saved := "-", "-"
		if r.Pages.CopyPct != nil {
			pct = fmt.Sprintf("%.1f", *r.Pages.CopyPct)
		}
		if r.Pages.SavedSeconds != nil {
			saved = fmt.Sprintf("%.0fs", *r.Pages.SavedSeconds)
		}
		whys := slices.SortedFunc(maps.Keys(r.Pages.Why), func(a, b string) int {
			return cmp.Or(r.Pages.Why[b]-r.Pages.Why[a], strings.Compare(a, b))
		})
		for i, y := range whys {
			whys[i] = fmt.Sprintf("%s:%d", y, r.Pages.Why[y])
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%d\t%s\t%d\t%s\n", r.Host, of(r.Pages.People), pct, of(r.Pages.Bots),
			r.Static.copies(), (r.Pages.Bytes+r.Static.Bytes)/1e6, saved, r.Purges, strings.Join(whys[:min(3, len(whys))], " "))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(payload.Sites) > 0 {
		fmt.Println("\nSites with the page cache, and what could be done next:")
		for _, a := range payload.Sites {
			fmt.Fprintf(w, "%s\t%s\t%s\n", a.Host, siteCacheStateText[a.State], a.Say)
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	if q.Get("host") == "" {
		return nil
	}
	for _, a := range payload.Sites {
		if a.Pages == 0 {
			continue
		}
		fmt.Printf("\nThe %d pages people opened on %s in the last %d hours: %d were copies. The others:\n", a.Pages, a.Host, a.Hours, a.Copies)
		for _, c := range a.Causes {
			why := c.Why
			if c.Cookie != "" {
				why = "cookie " + c.Cookie
			}
			fmt.Fprintf(w, "%d\t%.1f%%\t%s\t%s\n", c.Pages, 100*float64(c.Pages)/float64(a.Pages), why, c.Say)
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	for _, r := range payload.Rows {
		if len(r.Cookies) == 0 && r.CookiesOther == 0 {
			fmt.Println("\nNo cookie kept a page out of the cache.")
			continue
		}
		fmt.Printf("\nCookies that kept pages of %s out of the cache:\n", r.Host)
		fmt.Fprintln(w, "COOKIE\tHOW\tPAGES\tTRACKING COOKIE?")
		for _, c := range r.Cookies {
			may := "no: " + c.WhyNot
			if c.Setting != "" {
				may = c.WhyNot
			} else if c.Listed {
				may = "listed now"
			} else if c.Ignore != "" {
				may = c.Ignore + ", if it is of ads or statistics"
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", c.Cookie, map[string]string{siteCacheCookieSet: "the page set it", siteCacheCookieAuth: "sent",
				siteCacheCookieStrict: "sent (strict)"}[c.How], c.Pages, may)
		}
		if r.CookiesOther > 0 {
			fmt.Fprintf(w, "other\t\t%d\t\n", r.CookiesOther)
		}
	}
	return w.Flush()
}

func runSiteCacheStats(baseURL string, args []string) error {
	u := strings.TrimRight(baseURL, "/") + "/api/v1/site-cache/stats"
	if len(args) > 0 {
		host, ok, err := cliExistingHostArg(args[0], "usage: cfm webtop site-cache stats [vhost]")
		if !ok {
			return err
		}
		u += "?host=" + url.QueryEscape(host)
	}
	resp, err := clihttp.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("site-cache stats HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload siteCacheStatsResponse
	if err := json.Unmarshal(body, &payload); err != nil {
		return fmt.Errorf("site-cache stats: server returned non-JSON (%d bytes): %q", len(body), strings.TrimSpace(string(body)))
	}
	if len(payload.Rows) == 0 {
		fmt.Println("No cache stats yet. The edge reports per-vhost HIT/MISS only for ARMED vhosts once they serve traffic.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "VHOST\tHIT\tMISS\tEXPIRED\tSTALE\tBYPASS\tHIT%\tCACHEABLE")
	for _, r := range payload.Rows {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%.1f\t%d\n",
			r.Host, r.Hit, r.Miss, r.Expired, r.Stale, r.Bypass, r.HitRatioPct, r.CacheableTotal)
	}
	return w.Flush()
}

func runSiteCacheGet(baseURL, host string) error {
	u := strings.TrimRight(baseURL, "/") + "/api/v1/site-cache/get?host=" + url.QueryEscape(host)
	resp, err := clihttp.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("site-cache get HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out bytes.Buffer
	if err := json.Indent(&out, body, "", "  "); err != nil {
		fmt.Println(string(body))
		return nil
	}
	fmt.Println(out.String())
	return nil
}

func runSiteCacheSet(baseURL, host string, flags []string) error {
	patch, err := parseSiteCacheSetFlags(host, flags)
	if err != nil {
		return err
	}
	e, err := postSiteCachePatch(baseURL, patch, "site-cache set")
	if err != nil {
		return err
	}
	fmt.Printf("✓ cache policy set for %s (static=%s micro=%s)\n",
		e.Host, siteCacheTierCLI(e.Static), siteCacheTierCLI(e.Micro))
	return nil
}

// runSiteCacheOff turns BOTH tiers off and KEEPS the entry: an explicit
// opt-out (for an exact host, or a narrower wildcard under a broader armed
// one). Deleting the entry (what `off` used to do) left a host under an
// admin's armed *.suffix wildcard cached by that wildcard — and deleted an
// opt-out, turning caching back ON.
func runSiteCacheOff(baseURL, host string) error {
	off := false
	e, err := postSiteCachePatch(baseURL, SiteCachePatch{
		Host:   host,
		Static: &SiteCacheTierPatch{Enabled: &off},
		Micro:  &SiteCacheTierPatch{Enabled: &off},
	}, "site-cache off")
	if err != nil {
		return err
	}
	what := "it"
	if strings.HasPrefix(e.Host, "*.") {
		what = "its sub-hosts"
	}
	note := ""
	if e.CreatedAt.Equal(e.UpdatedAt) {
		// A brand-new entry: `off` used to 404 on a host with no policy, so
		// say what happened — a typo would otherwise pass unnoticed.
		note = " It had no policy this build can read; an opt-out was stored (replacing any stored policy this build could not load)."
	}
	fmt.Printf("✓ caching OFF for %s: both tiers off, and a broader armed *.suffix wildcard no longer caches %s either ('remove' deletes the policy instead).%s\n", e.Host, what, note)
	return nil
}

func postSiteCachePatch(baseURL string, patch SiteCachePatch, label string) (*SiteCacheEntry, error) {
	b, _ := json.Marshal(patch)
	u := strings.TrimRight(baseURL, "/") + "/api/v1/site-cache/set"
	resp, err := clihttp.Post(u, "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s HTTP %d: %s", label, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var result siteCacheResultResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("%s: server returned non-JSON (%d bytes): %q", label, len(body), strings.TrimSpace(string(body)))
	}
	if result.Error != "" {
		return nil, fmt.Errorf("%s error: %s", label, result.Error)
	}
	if result.Entry == nil {
		return nil, fmt.Errorf("%s: server returned no entry", label)
	}
	return result.Entry, nil
}

// parseSiteCacheSetFlags turns `set` flags into a merge patch: only the flags
// given are sent, so the server keeps every other stored field (the set used
// to send a whole policy built from the flags alone, which reset the omitted
// tier and the cookie settings on every retune).
func parseSiteCacheSetFlags(host string, flags []string) (SiteCachePatch, error) {
	p := SiteCachePatch{Host: host}
	tier := func(t **SiteCacheTierPatch) *SiteCacheTierPatch {
		if *t == nil {
			*t = &SiteCacheTierPatch{}
		}
		return *t
	}
	setRecipe := func(t **SiteCacheTierPatch, v string) {
		tp := tier(t)
		if strings.EqualFold(strings.TrimSpace(v), "off") {
			tp.Enabled = boolPtrCLI(false)
			return
		}
		tp.Enabled = boolPtrCLI(true)
		tp.Recipe = &v
	}
	for i := 0; i < len(flags); i++ {
		a := flags[i]
		name, val, hasEq := strings.Cut(a, "=")
		takeVal := func() (string, error) {
			if hasEq {
				return val, nil
			}
			if i+1 >= len(flags) || flags[i+1] == "" || strings.HasPrefix(flags[i+1], "--") {
				return "", fmt.Errorf("missing value for %s", a)
			}
			i++
			return flags[i], nil
		}
		noValue := func() error {
			if hasEq {
				return fmt.Errorf("%s takes no value", name)
			}
			return nil
		}
		switch name {
		case "--static", "--micro", "--static-ttl", "--micro-ttl", "--micro-stale", "--auto-purge", "--preset":
			v, err := takeVal()
			if err != nil {
				return SiteCachePatch{}, err
			}
			if strings.TrimSpace(v) == "" {
				return SiteCachePatch{}, fmt.Errorf("empty value for %s", name)
			}
			switch name {
			case "--static":
				setRecipe(&p.Static, v)
			case "--micro":
				setRecipe(&p.Micro, v)
			case "--static-ttl":
				tier(&p.Static).TTL = &v
			case "--micro-ttl":
				tier(&p.Micro).TTL = &v
			case "--micro-stale":
				tier(&p.Micro).Stale = &v // ("off": none)
			case "--auto-purge":
				p.AutoPurge = &v
			case "--preset":
				p.Preset = v
			}
		case "--strict-cookies", "--no-strict-cookies":
			if err := noValue(); err != nil {
				return SiteCachePatch{}, err
			}
			p.StrictCookies = boolPtrCLI(name == "--strict-cookies")
		case "--ignore-recently-viewed", "--no-ignore-recently-viewed":
			if err := noValue(); err != nil {
				return SiteCachePatch{}, err
			}
			p.IgnoreViewed = boolPtrCLI(name == "--ignore-recently-viewed")
		case "--auth-cookies":
			v, err := takeVal()
			if err != nil {
				return SiteCachePatch{}, err
			}
			list := splitCSVCLI(v)
			if len(list) == 0 {
				return SiteCachePatch{}, fmt.Errorf("empty --auth-cookies (use --no-auth-cookies to clear the list)")
			}
			p.AuthCookies = &list
		case "--no-auth-cookies":
			if err := noValue(); err != nil {
				return SiteCachePatch{}, err
			}
			empty := []string{}
			p.AuthCookies = &empty
		case "--tracking-cookies":
			v, err := takeVal()
			if err != nil {
				return SiteCachePatch{}, err
			}
			list := splitCSVCLI(v)
			if len(list) == 0 {
				return SiteCachePatch{}, fmt.Errorf("empty --tracking-cookies (use --no-tracking-cookies to clear the list)")
			}
			p.TrackingCookies = &list
		case "--no-tracking-cookies":
			if err := noValue(); err != nil {
				return SiteCachePatch{}, err
			}
			empty := []string{}
			p.TrackingCookies = &empty
		default:
			return SiteCachePatch{}, fmt.Errorf("unknown flag %q (see: cfm webtop site-cache help)", a)
		}
	}
	if len(flags) == 0 { // (every flag read above changes something)
		return SiteCachePatch{}, fmt.Errorf("nothing to change: pass --preset NAME, --static RECIPE and/or --micro RECIPE, or another set flag ('off' turns caching off)")
	}
	return p, nil
}

func boolPtrCLI(b bool) *bool { return &b }

func runSiteCacheRemove(baseURL, host string) error {
	u := strings.TrimRight(baseURL, "/") + "/api/v1/site-cache/remove?host=" + url.QueryEscape(host)
	return siteCachePostStatus(u, fmt.Sprintf("✓ policy removed for %s — it now follows the most specific *.suffix wildcard covering it, if any: when that one is armed, its policy (and its cache) applies; with none, it is uncached. Use 'off' to keep it uncached.\n", host), "site-cache remove")
}

func runSiteCachePurge(baseURL string, args []string) error {
	q := url.Values{}
	msg := ""
	switch {
	case len(args) == 0:
		return fmt.Errorf("usage: cfm webtop site-cache purge <vhost> [/path | /start/*] | --all")
	case args[0] == "--all":
		q.Set("all", "1")
		msg = "✓ purged ALL vhost caches\n"
	default:
		host, ok, err := cliExistingHostArg(args[0], "usage: cfm webtop site-cache purge <vhost> [/path | /start/*] | --all")
		if !ok {
			return err
		}
		q.Set("host", host)
		msg = fmt.Sprintf("✓ purged cache for %s\n", host)
		if len(args) > 1 { // (a shell may have made several of a *)
			if len(args) > 2 {
				return fmt.Errorf("one path at a time; quote one with a *: '/shop/*'")
			}
			path, _, err := siteCachePurgePath(host, args[1])
			if err != nil {
				return fmt.Errorf("path %q: %w", args[1], err)
			}
			q.Set("path", path)
			msg = fmt.Sprintf("✓ purged %s of %s\n", path, host)
		}
	}
	u := strings.TrimRight(baseURL, "/") + "/api/v1/site-cache/purge?" + q.Encode()
	return siteCachePostStatus(u, msg, "site-cache purge")
}

// siteCachePostStatus POSTs an empty body and prints okMsg on a 2xx {status:ok}.
func siteCachePostStatus(u, okMsg, label string) error {
	resp, err := clihttp.Post(u, "application/json", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%s HTTP %d: %s", label, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		return fmt.Errorf("%s: server returned non-JSON (%d bytes): %q", label, len(body), strings.TrimSpace(string(body)))
	}
	if errMsg, ok := result["error"].(string); ok {
		return fmt.Errorf("%s error: %s", label, errMsg)
	}
	if p, ok := result["path"]; ok && p == "" {
		okMsg = "✓ purged the whole site: it had too many paths purged apart\n"
	}
	fmt.Print(okMsg)
	return nil
}

func splitCSVCLI(v string) []string {
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
