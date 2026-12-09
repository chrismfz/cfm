# Form abuse (plan)

**Status: PLAN** (2026-12-09). Nothing below is built yet except the manual
recipe (#1998). This doc is the plan of record for the form-abuse signal and
its path-scoped arm. In [`challenge-arming.md`](challenge-arming.md) it is P9.

Bots fill a site's registration, contact or newsletter form with someone
else's email address. The site's own mail then goes to that victim: an
"account created", a "message received" or a "please confirm" mail. The
site's reputation pays for it, and so does the node's mail queue.

The WAF has nothing to key on. These are plain POSTs with a normal UA and
valid fields. Two defences fit:
- **A challenge on the form**, which is what reCAPTCHA / Turnstile do, with
  no third party.
- **Seeing it early.**

Today the defence is manual (the "Challenge registration and password-reset
forms" recipe, #1998), and the warning comes late and only sometimes (the
Mail Monitor's `mail_script_spike`).

## 1. What the fleet showed (read-only, 8 nodes, 2026-12-09)

Edge access logs (retained 12-02 / 12-07 → 12-09 by node), exim mainlogs
(~11-22 → 12-09), and the `mail_script_spike` findings.

| Site (node) | Form | Endpoint | Who | What it cost | Seen by the mail alert? |
|---|---|---|---|---|---|
| mrrizos.gr (earth) | registration (WooCommerce) | `POST /register/` | 5 IPs, one /24 (Eternity, NL), one UA | 56 "account created" mails, 1:1 with the 302s, in the same second | yes, 93 min after the burst began |
| freedivegear.gr (titan) | registration | `POST /my-account/` | 76 IPs, 41 /24s, one ASN (AS219329), one UA | 82 mails to targeted addresses (police, charities, universities) | no |
| joinjewels.com (mars) | registration | `POST /my-account/?action=register` | the RCN farm, below | ~45 mails a day since at least 11-15 | **no**: the steady rate became the baseline |
| greekdeli-hk.com (titan) | registration | same | RCN | 560 "account created" in 18 days against 4 orders | **no**: sent through SMTP-auth, which the script detector does not read |
| seretistravel.gr (titan) | newsletter | `POST /wp-admin/admin-ajax.php?action=tnp&na=s` | RCN | 288 confirm / welcome mails | no (SMTP-auth) |
| kinesiotherapy.gr, laura-flowers.gr (orion) | contact (CF7) | `POST /επικοινωνία/`, `/epikinonia/`, CF7 REST | RCN, ~200 POSTs a day each | unknown (no local mail: an external SMTP, or dropped) | no |
| jannis.gr (earth) | contact (AJAX) | `POST /wp-admin/admin-ajax.php` (action in the body) | a few datacenter IPs, ~4 a day | ~4 mails a day | no |

**The RCN farm:** AS6079, `74.82.105–107.0/24`, `9.232.112.0/24`,
`9.232.117.0/24`.
- One operation hitting at least 13 sites on titan, mars, orion and virgo.
- A real browser engine: it loads CSS and JS.
- Antique UAs (MSIE 6, BeOS, Gecko 1.8), a different one almost every POST.

**What held in every case:**
- **The endpoint's own baseline is about zero.** People register or write
  less than once a day per site, and the abused endpoints had no
  legitimate POST at all over the retained days. So any sustained POST
  rate on a form endpoint is the signal.
- **GET → POST in ≤ 3 s by the same client.** Median 1–5 s against 8 s and
  65 s for the legitimate controls. The bots load the page (for the form
  nonce), then post at once.
- **A fixed, minimal sequence:** GET form → POST → GET (the 302's target)
  and nothing else, with no browsing.
- **A few networks:** one or a few /24s, or one ASN.

**What did not hold:**
- **"POST without a page load"** is the inverse of the hope. The bots load
  the form page first, while legitimate AJAX POSTs often have no GET of
  the same path.
- **"No assets", "one UA".** The RCN farm loads assets and rotates UAs.
  Behind Cloudflare, assets can be served from its cache and never reach
  the edge.
- **A volume spike.** The slow farms (45 a day, 4 a day) never spike, which
  is why the mail alert missed them.

**False positives seen:**
- Self-pingbacks (`POST /xmlrpc.php` from the server's own address, after
  the owner published) tripped `mail_script_spike` on earth.
- Fast, assetless AJAX from crawler ranges (`wc-ajax` cart fragments) is
  normal and must never be keyed on.

## 2. The rules this plan keeps

The doctrine is challenge-arming.md §5.1. For forms it means:
- **Challenge, never block.** A person filling the form pays one
  challenge, which is the point of the feature.
- **Path-scoped.** The arm covers the form endpoint (and, for AJAX forms,
  the page that holds the form), never the whole vhost. Narrowing, never
  widening.
- **A single reading never arms.** A behaviour tell (fast GET→POST, the
  fixed sequence) **and** a concentration tell (few /24s, one ASN, one UA)
  together, on an endpoint whose own baseline is near zero.
- **GR/CY is never a criterion.** Country and ASN never arm alone. A
  network is a population.
- **Shadow first**, then a suggestion, then automatic, each step with a
  read, a kill switch and a D3 exit contract.
- **`admin-ajax.php?action=…` is never an edge key** (`docs/waf.md` FP case
  6). A form behind admin-ajax or a REST route is armed through the page
  that holds it, never through the endpoint itself.

## 3. Which paths are form endpoints

A "form endpoint" is a (vhost, path family) that receives POSTs. Two
sources:
- **Known.** The recipe's table (`REGISTER_PLATFORMS` in `rules-model.js`)
  for registration and password reset, plus a contact / newsletter table
  to add: CF7's REST `…/contact-forms/<id>/feedback`, the Newsletter
  plugin's `admin-ajax?action=tnp` (as a reading only, see §2), and
  `contact` / `epikoinonia` / `επικοινωνία` style page slugs.
- **Learned.** Any path family of a vhost whose POSTs are rare over the
  long window and whose responses are 200 / 302 to the form's own page.
  This catches localized slugs (`/ο-λογαριασμός-μου/`) and custom forms.

Learned endpoints are readings until a read shows they do not include
checkout, cart, login or API traffic. Login is the login ledger's (the
`login_*` rows), not this.

The path family is `familyOf` (challenge_groups.go): the decoded path with
query keys, never values.

## 4. The signal (F0, shadow)

Per (vhost, form endpoint), the daemon keeps:
- **POSTs** in a 10-minute window, a 24-hour window and the 7-day
  baseline;
- **distinct clients** (`ipkey.Client`), **/24s** (IPv6 /48) and **ASNs**;
- **`fast`**: the share of POSTs whose client GET the form page (the same
  path, or the page that led to it) ≤ 3 s before. This needs a small
  per-client "last page GET" memory, bounded and expiring in ~60 s;
- **`seq`**: the share of clients whose whole visit is GET → POST (→ GET);
- **the status mix** (200 / 302 / 4xx). A 302 to the account page is a
  success on WooCommerce registration;
- **`top_net`**: the share of the top /24 and top ASN.

The candidate rule:

| Reading | Proposed bar |
|---|---|
| 24 h POSTs | ≥ 10, and ≥ 5 × the 7-day daily baseline (a baseline of 0 counts as 1) |
| Clients | ≥ 3 distinct |
| Behaviour (`fast`) | ≥ 60 % |
| Concentration | top /24 or top ASN ≥ 50 %, or one UA ≥ 80 % |

The numbers are a starting point for the F0 read, not decided. A 10-minute
form of the same rule catches a burst, as on mrrizos.

**The line.** `cfm.abuse_shadow.log`:

```
[abuse-shadow] signal=form_abuse host=<h> path=<family> kind=register|contact|newsletter|learned posts10m= posts24h= base=<per day> clients= nets= asns= fast=<pct> seq=<pct> st=<200:n,302:n,4xx:n> top_net=<cidr>:<pct> top_asn=<asn>:<pct> would_arm=0|1 why=<rule terms>
```

Written at most once per (host, path) per 10 min. Behind it, a
`detection_history` row `form_abuse` per (host, path) per day, so the fleet
read and cfm-web see it.

**Joined with the mail side.** When `mail_script_spike` (or a future
SMTP-auth twin, §7) fires for a cPanel user, its vhosts' `form_abuse`
lines of the same 2 h are named in the finding: "the mails follow POSTs to
`/register/` on mrrizos.gr from 2.26.150.0/24". The finding then points at
the endpoint, not only the script directory.

## 5. The steps

- **F0, shadow** (the line, the history row, the surfaces in §6).
  - Read after a week, on two counts:
    - the incidents above, which must read `would_arm=1`;
    - people's forms: GR/CY clients with real input who post to a form
      endpoint that would arm.
  - Exit to F1 when the RCN / mrrizos / freedive class read `would_arm=1`
    and people's forms read 0.
- **F1, suggestion.** The vhost card in cfm-admin and the `form_abuse`
  finding offer one click: the #1998 recipe for that vhost's platform, or a
  path rule for a learned endpoint. The rule is created disabled, per the
  recipe policy, and enabled by the operator.
- **F2, automatic, path-scoped.**
  - **What.** A `challenge_v2` arm on the endpoint. For an AJAX or REST
    form, the arm goes on the page that holds the form instead, so the
    visitor has a clearance by the time they submit: a fetch cannot show
    a challenge page.
  - **Where it is booked.** In the arm ledger as `source=form_abuse`, a
    P8 segment whose segment is a path.
  - **Lifetime.** A TTL of 24 h, renewed while the signal holds, and
    lifted by the cooled read like the other automatic arms.
  - **Kill switch.** `CHALLENGE_V2_AUTO_FORM`, reserved and off until the
    F1 read.
  - **Scope.** Never the whole vhost, never a block. A Challenge exclude
    or a manual rule wins.

## 6. Where it shows

The point is that an operator sees "this vhost armed `/register/` by
itself" instead of a whole-vhost arm or a farm-specific one.
- **webtop:** a `forms` column or flag per vhost: the armed or would-arm
  endpoints and their 24 h POSTs.
- **cfm-admin:**
  - on the vhost card and the Web traffic page, a "Form arm: `/register/`
    (auto, since 14:02, 54 POSTs from 1 /24)" badge;
  - the arm ledger lists `source=form_abuse` rows with the path.
- **MCP:** `vhost_profile` carries the form endpoints and their readings.
  The `form_abuse` history rows come through `detection_history`.
- **The mail finding:** names the endpoint (§4).

## 7. The mail side (a separate track)

The read found four gaps in the Mail Monitor that the web signal does not
close:
- **SMTP-auth from the site itself.** A WordPress SMTP plugin logging in
  as `sales@…` from localhost (greekdeli, seretistravel) is invisible to
  `mail_script_spike`, which reads only `P=local`.
- **The drip.** A steady 45 "account created" a day (joinjewels) becomes
  the sender's baseline. A per-subject view would show it: the same
  template sent to many first-time recipients, against the site's orders.
- **Self-pingbacks** tripped `mail_script_spike` (earth, apochal). A
  `xmlrpc.php` POST from the server's own address followed by
  "[SITE] Pingback / Παράθεση" mails is the owner, not abuse.
- **External SMTP** (contact forms that send through a provider) is
  unknown to the node.

These belong in `docs/mail-abuse.md` and are planned there, not here.

## 8. Honest limits

- **Edge retention is days** (12-02 to 12-07 by node). The baseline needs
  the daemon's own counters, not a log read.
- **The edge logs carry no Referer and no body.** "The page that led to
  the POST" is the same client's last GET; what a 200 meant to the form is
  inferred, not known.
- **Behind Cloudflare** the client is the `CF-Connecting-IP` (a trusted
  proxy), as everywhere else. Assets may never reach the edge.
- **A farm that waits between GET and POST** defeats `fast`. A farm that
  spreads over many networks defeats the concentration tell. Then the arm
  stays off and the mail side is what is left.

## 9. Now, by hand

The sites on the RCN farm's list (titan, mars, orion, virgo) are
candidates for the #1998 recipe, or for a rule challenging AS6079 on the
form paths only. RCN is a US residential ISP, so this is a challenge, not
a block, and it is the operator's call.
