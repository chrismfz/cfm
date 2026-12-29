# Traffic rules

Per-vhost rules the edge applies to every request that reaches rule
evaluation (`cfm.lua` Step 3): `block`, `challenge`, `challenge_v2`,
`throttle` (with a `throttle_profile`), `throttle_total` (one budget for all
matching clients, see [Emergency rules](#emergency-rules-expiry-and-a-total-throttle))
or `allow`. Managed from cfm-admin
(Traffic rules, with its Recipes tab), `cfm webtop rules …` or the API. The
engine is `internal/webdetector/traffic_rules.go`; the cfm-admin model is
`rules-model.js`, kept in step with it. UX review and the remaining
proposals: `docs/traffic-rules-ux-proposal.md`.

## Ready-made rules

See ready-to-use files under `docs/examples/`:

- `traffic-rule-allow-verified-crawler.json` (`verified_bot`)
- `traffic-rule-allow-office-ips.json` (`ip_any`)
- `traffic-rule-block-country.json` (`country_in`)
- `traffic-rule-block-outside-countries.json` (`country_not_in` geo-fence)
- `traffic-rule-block-geedo.json` (`ua_any` — block the Geedo shop scraper; also the one-click "Block the Geedo shop scraper" recipe in cfm-admin)
- `traffic-rule-block-probe-paths.json` (`path_any` — block `/.env`, `/.git/`, phpinfo, `*.php.bak`, `*.sql` probes; the "Block secret / dev-file probes" recipe. `*` also matches `/`, so `/*phpinfo.php` covers any directory)
- `traffic-rule-bots-read-only.json` (`ua_any` + `methods` — social crawlers never POST/PUT/PATCH/DELETE; one rule of the "Crawlers are read-only" recipe — deliberately with no `verified_bot` allow in front, since Meta's crawler is FCrDNS-verified too)
- `traffic-rule-challenge-login.json`
- `traffic-rule-throttle-meta.json`

The cfm-admin **Recipes** tab (Traffic rules → Recipes) builds these and the
other multi-rule bundles (geo-fence, geo-challenge, tame bots, bots off facet
URLs, panel-subdomain lock, dev-site lock, xmlrpc lockdown, expensive-endpoint
throttle, form abuse challenge) with the right relative priorities; each created rule carries a
`recipe:<key>` note so the group can be found again. Source of truth:
`internal/webui/static/assets/webdet/rules-model.js` (`RECIPES`, `BOT_GROUPS`).

**Form abuse challenge** (`form_abuse_challenge`): challenge (v2 by
default) the forms bots abuse to make a site send mail, on WordPress,
WooCommerce, Drupal, Joomla, OpenCart, PrestaShop, CS-Cart, Magento, WHMCS,
phpBB, Moodle and the usual `/register`, `/signup`, `/create-account`,
`/contact`, `/epikoinonia`, `/επικοινωνία` slugs. The endpoint table is
`FORM_PLATFORMS`, one list per kind of form:

- **signup** and **password reset**: on by default;
- **contact**: the contact form PAGE, opt-in. A visitor solves once there and
  submits with clearance; a bot that loads the page before posting is stopped
  there;
- **submit**: a contact form's own endpoint (Contact Form 7's REST route,
  OpenCart's `information/contact.send`), for bots that post blind (Joomla's
  form posts `task` in the body, so only its page is covered). Opt-in, and only with the contact pages: a form shown
  on another page (a footer) posts there without clearance and fails.

The patterns are packed into rules of at most 20 (priorities 220+, after
`protect_login`, before the other challenge recipes), created disabled. Every
pattern matches any method, so a visitor is challenged on the form page, not
on the submit (a challenged POST loses what they typed). WooCommerce registers
on `/my-account/` next to its login form: that page is an opt-in. The slug
patterns are wide: a root slug is a prefix (`/contact` also takes
`/contact-lenses/`) and the others match any path ending in `/register`,
`/contact`…, an app's API route included (a JSON client cannot solve a
challenge): check the site's paths first. The edge sends the decoded path, so
a Greek slug is written as text. Not covered: a form POSTed to a path no
pattern names (CS-Cart posts `dispatch` in the body; Elementor, WPForms, Fluent
Forms and Forminator post to `admin-ajax.php`, as do some themes' signup popups, so only their page is covered,
and a form on every page is not), CF7's `?rest_route=` form, a form page a CDN
serves from cache, translated slugs (Extra paths). Both the page's matcher and
the daemon's run `scripts/tests/fixtures/form_abuse_challenge.txt`. Built on
2026-12-09 after a datacenter farm created 53 WooCommerce accounts on one shop
in a day (each a plain GET of `/register/` and a POST a second later, no
browser), and a fleet read found one contact page taking 586 submissions in
3 hours from 3 addresses (a GET of the page, then a POST).

A query value in a pattern is matched **exactly** (case-insensitive, after
URL-decoding), never as a glob: `?rp=/password/reset*` matches only the
literal value `/password/reset*`. Use a bare key (`?rp`) for any value.

## Match fields

All optional; set fields are AND'd, values inside a list are OR'd;
an empty `match` matches every request on the scoped vhosts):

| Field | Matches when… | Notes |
|---|---|---|
| `country_in` | the client's country is one of the codes | ISO 3166-1 alpha-2, ≤64 |
| `country_not_in` | the client's country is known and **not** one of the codes | mutually exclusive with `country_in`; an unknown country (`""` — geo not resolved / geo module down / panel requests) does **not** match, so a geo hiccup never turns the fence into a block of everyone |
| `ip_any` | the client IP is inside one of the IPv4/IPv6 CIDRs | ≤500 (a scraper's top IPs); a bare address is `/32` / `/128`; stored masked+canonical (v4-mapped v6 becomes plain v4); no/invalid client IP never matches |
| `verified_bot` | the client IP is an **FCrDNS-verified crawler** (Googlebot, Bingbot, Yahoo, Applebot, Yandex, Meta — `goodBotPTRSuffixes` minus the generic `google` verdict, Google's special-case crawlers such as AdsBot (`rate-limited-proxy-*`); Google's user-triggered fetchers, `google-proxy-*`, verify as nothing since 2026-11-24) | the PTR must forward-confirm to the IP; a User-Agent string earns nothing. On the decision path the verdict is cache-only and consulted only for hosts an enabled `verified_bot` rule covers: a first-seen crawler IP (and every crawler IP after a daemon restart — the verdict cache is in-memory) matches from about its third request (request 1 fetches the PTR, request 2 kicks the forward-confirm), then an expired verdict is served stale while it re-verifies (dropped at once if the PTR no longer looks like a crawler). A cached PTR *failure* (resolver timeout / SERVFAIL, not a definitive "no PTR") is retried every 5 min rather than pinned for the 24 h geo TTL. The simulate API resolves it inline (its own small slot bound, direct reverse DNS — never the shared enrich cache), honours a caller-supplied `verified_bot` name as an override, and echoes the verdict (`verified_bot`; `verified_bot_excluded` for the generic google verdict; `verified_bot_inconclusive` = `timeout` / `transient` / `no_resolver` / `no_bridge` / `not_checked` when it could not tell — never a silent negative; alongside a name it flags a stale verdict) in the result |
| `ua_any` | the User-Agent matches a case-insensitive `*`-glob, or contains the value when it has no wildcard | a lone `-` means "no User-Agent header" |
| `path_any` | the decoded path has the value as a prefix (or matches the glob); a `?k=v` suffix matches per query parameter | |
| `methods` | the HTTP method is listed | |
| `has_qs` / `qs_not_rx` | a query string is present / the query does **not** match the RE2 regex | `qs_not_rx` applies whenever a query is present, independently of `has_qs` |
| `until` | (not a condition) the rule matches **nothing** from this RFC3339 time on | the rule's expiry, see [Emergency rules](#emergency-rules-expiry-and-a-total-throttle) |

A rule whose `match` or `scope` carries a key the running binary does not know
— or whose `action.type` is a value it does not know — (written by a newer
cfm) is listed disabled + `unsupported`, never evaluated, refused by update,
and written back to disk **verbatim** (its original bytes, including
`enabled`), so nothing is widened or lost until the upgrade; conversely a cfm
older than 2026-09 drops `country_not_in` / `ip_any` silently, and one older
than 2026-09-22 **deletes** a `challenge_v2` rule from disk on its next save
(the action-value freeze shipped together with the action) — disable such
rules before downgrading below those versions.

## Emergency rules: expiry and a total throttle

For an incident (a crawler on hundreds of IPs loading a node) a rule can end by
itself and can cap the matching traffic as a whole. cfm-admin's Web Traffic
page makes these from a client row ("Deny…" / "Throttle…",
`webdet/emergency-model.js`): note `emergency: <reason>`, priority 1–9 (so they
run before the operator's own rules, allows included), a UA family as
`*<family>*` or the client's top IPs, and lists the live ones with +1 h /
End now. Like every rule, it never
sees a client that leaves `cfm.lua` earlier: an address in
`challenge_waf_bypass.conf` (Google, Bing and the other listed crawler and CDN
ranges, Step 0) or a client holding a valid clearance cookie (Step 2b). A
throttle on `*Googlebot*` therefore does nothing; Meta's crawlers are not on
that list, so a Meta throttle bites.

- **`match.until`** (RFC3339, stored UTC): past it the rule matches nothing,
  with no restart or save needed (`ruleMatchFilters`; a Challenge Access entry
  refuses an `until`). An add, an import or an update that sets a past `until`
  is refused; an update that keeps the rule's own past `until` (disabling an
  expired rule) is not. The
  expired rule stays listed (cfm-admin shows `expired`) and is deleted by the
  first rule write a day after it expired. The expiry is a **match** key on
  purpose: a cfm older than this one freezes a rule carrying it (listed
  `unsupported`, never enforced), so a downgrade leaves an emergency rule
  inert, never permanent.
- **`throttle_total`** (`action.rate_rps` 0.1–10000, `action.per` `vhost` |
  `node`): one budget for every client the rule matches, per vhost or for the
  whole node (all the vhosts the rule covers together), counted over 10 s
  windows by cfm-edge (`cfm_throttle`, asked by `cfm_rules.lua` `total_hit`, whose own counter is the fallback;
  the limit is `rate × 10` requests a window, and above 359 requests a second it is counted in shorter windows). Over it a request gets `429` + `Retry-After`, whatever IP it came
  from. It is a fixed window: a window's whole budget can pass at once, and up
  to twice the rate in the second around a window edge. Per vhost is keyed on
  the request's Host, so on a `*` scope a client that reaches rule evaluation
  with Host values of its own choosing gets a budget per value: use `node`
  there. A per-client throttle does not stop a crawler spread over hundreds of
  IPs: on titan (2026-11-24) a per-IP or per-vhost limit cut 0–4% of Meta's
  origin load, a node total of 5 r/s cut 65%. Match it narrowly (a User-Agent):
  legitimate clients that match share the budget. It ends evaluation like a
  `throttle` (a later rule never runs for what it matches) and sits in the same
  priority band. On the wire it is `rule_action: "throttle"` plus
  `throttle_rate`, `throttle_per` and `rule_id`; an older edge ignores those
  and applies the per-client `soft_bot` throttle. A cfm older than this one
  freezes a `throttle_total` rule (unknown action type), and this one freezes a
  rule whose `action` carries a key it does not know.

```bash
UNTIL=$(date -u -d '+6 hours' +%Y-%m-%dT%H:%M:%SZ)
curl -sS -X POST "$CFM_API/api/v1/webdet/rules/add" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"enabled":true,"priority":5,"scope":{"vhosts":["*"]},
  "match":{"ua_any":["*meta-externalagent*"],"until":"'"$UNTIL"'"},
  "action":{"type":"throttle_total","rate_rps":5,"per":"node"},"note":"incident: Meta load"}' | jq
```

## Rules the node writes itself

One kind today: **`auto:form_abuse`** (the automatic form arm,
[`form-abuse.md`](form-abuse.md) §5 F2). When a form endpoint reads
`would_arm=1`, the node adds a rule with priority 9000, one vhost,
`path_any` = the endpoint, `methods` POST, action `challenge_v2` and a
24 h `until`. It is an ordinary rule: it is listed and simulated like
yours, and any of your rules on the same request wins (lower priority
number). To keep one off, **disable** it: a disabled automatic rule is
never re-enabled. Deleting it stops the node from re-arming that endpoint
for 7 days (until the next restart). `CHALLENGE_V2_AUTO_FORM = 0` removes
the live ones. The `auto:form_abuse` note prefix is reserved: adding a rule
with it is refused, an import rewrites it to `imported auto:form_abuse …`,
and an edit that changes the rule's action, methods, priority, scope or
path makes it your rule (the node stops refreshing it and will not re-arm
that endpoint for 7 days).

## API

Endpoints (admin, or scoped to the token's vhosts): `GET /api/v1/webdet/rules`,
`rules/get?id=`, `POST rules/add`, `rules/update?id=`, `rules/remove?id=`,
`rules/simulate`, `GET rules/export[?vhost=]`, `POST rules/import[?dry_run=1][&disabled=1]`
(export/import: a portable document without ids or timestamps; import is
all-or-nothing, duplicates skipped).

```bash
CFM_API=http://127.0.0.1:6060
TOKEN=$(awk -F' *= *' '$1=="AUTH_TOKEN"{gsub(/"/,"",$2);print $2}' /etc/cfm/cfm.conf)

curl -sS -X POST "$CFM_API/api/v1/webdet/rules/add" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data-binary @docs/examples/traffic-rule-throttle-meta.json | jq
curl -sS "$CFM_API/api/v1/webdet/rules" -H "Authorization: Bearer $TOKEN" | jq
curl -sS -X POST "$CFM_API/api/v1/webdet/rules/simulate" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"host":"example.com","ua":"facebookexternalhit/1.1","path":"/","method":"GET","country":"US"}' | jq
```

CLI: `cfm webtop rules list|get|add|update|remove|simulate|export|import`
(`docs/cli.md`).

## How rules are applied

> **Semantics (verified against `cfm.lua` Step 3):** rules are evaluated in
> priority order (lowest first) and the **first match wins**; **only enabled
> rules are enforced**. In the in-path request path (cfm-edge) the
> edge enforces `block`, `challenge` and `throttle` (with `throttle_profile`).
> `challenge_v2` stores/simulates as itself but rides the wire as plain
> `challenge` (identical page; the daemon records the v2 intent per (ip, host)
> so the SOLVE must also pass the passive humanity check — see ChallengeV2).
> **`allow` is NOT an exemption** — it only stops the remaining rules from being
> evaluated; it does not bypass the WAF, a vhost-wide challenge or a per-IP
> block (use challenge/WAF excludes for that). Clients holding a valid clearance
> cookie never reach the rule evaluation. The edge's short-TTL decision cache is keyed on ip/host/path (+query)
> but deliberately NOT on User-Agent, so a UA-keyed rule can be masked for up to
> one cache TTL by a clean-allow the same IP just earned with a different UA.
> `simulate` runs the exact enforcement evaluation and additionally
> returns `disabled_match` — the highest-priority *disabled* rule that would
> have matched had it been enabled — so a rule can be saved disabled, tested,
> then enabled from the cfm-admin table.
