# Account takeover (`account_takeover`, shadow)

A stolen login is not a WAF matter: the thief is authenticated, and nothing
they send looks like an attack. What gives them away is **where they come
from** and **what they do first**. The `account_takeover` detector keeps one
history of where every login is used from, whatever it logs in to, and flags
a login from a country it was never used from together with what a thief does
next.

It is **shadow only**. A finding is a `detection_history` event and a
notifier alert. Nothing is blocked: the detector sends no alert to its
section's `BLOCK` policy, whatever that says.

| service | a finding is a login from a new country and | runs on |
|---|---|---|
| cPanel | a risky action within 15 minutes | nodes with cPanel's `access_log` |
| ssh | a password, or a key that login never used | any host |
| FTP | an executable file uploaded | any host with pure-ftpd |
| WordPress | code put on the site, a plugin installed or a user added, within an hour of the login | sites behind the edge |
| mail | nothing here: `mail_hijack` judges it (`docs/mail-abuse.md`) | |

Code:
- `internal/detectors/takeover`: the parsers of cPanel's logs, the history,
  the engine, the detector; `internal/detectors/account_takeover_register.go`:
  the section.
- `internal/logins`: the feed of successful ssh, FTP, mail and WordPress
  logins.
- `internal/webdetector/wp_admin_feed.go`: what reports the WordPress ones;
  `internal/detectors/takeover/wordpress.go`: their judgment.
- `internal/logingeo`: the geo lookup and the corporate-gateway list, shared
  with the mail hijack check.

## The incident behind it (December 2026)

A customer's billing-panel (WHMCS) login, with no 2FA, was used from a country
the account had never been used from:

1. "Login to cPanel" in the client area: WHMCS called WHM's
   `create_user_session`, and the visitor used the one-time
   `/cpsessN/login/?session=<user>:<id>:create_user_session,…` link a second
   later.
2. A mailbox's password was changed twice and its webmail opened.
3. Within 7 minutes a PHP mass mailer was uploaded through
   `POST /cpsessN/execute/Fileman/upload_files`.

Another product found the files afterwards. CFM saw nothing: `cfm_panel.lua`
reads no bodies on the panel ports, and an owner's session is not an attack.
The account had logged in to cPanel on 9 days in the year before.

## Where the logins come from

**ssh, FTP and mail** are reported by the readers that already parse those
logs, through `internal/logins`. No log is read a second time.

| service | reported by | the line |
|---|---|---|
| ssh | the `ssh_auth` detector | `sshd[…]` / `sshd-session[…]: Accepted <method> for <user> from <ip> port N ssh2[: <type> SHA256:…]` |
| FTP login | the `ftpd` detector | pure-ftpd `[INFO] <user> is now logged in`; ProFTPD `USER <user>: Login successful.`; vsftpd `[<user>] OK LOGIN: Client "<ip>"` (no node runs vsftpd: not measured) |
| FTP upload | the `ftpd` detector | pure-ftpd `(<user>@<ip>) [NOTICE] <path> uploaded  (<n> bytes, …)` |
| mail | `internal/mailtraffic` | Dovecot IMAP / POP3 logins, SMTP AUTH; not a provider fetching the mail (Gmail, Outlook.com) |

So a service is watched only while its reader runs: with `[ssh_auth]` or
`[ftpd]` off, its logins are not seen. Each line is matched from its start, so
a user name an attacker tried ("Invalid user Accepted password for root …")
never reads as a login. A line read from the journal keeps the journal's
time. The host's own logins (loopback, its own addresses)
are not taken.

**cPanel's sessions** are read here:

| log | what for |
|---|---|
| cPanel's `access_log` (`ACCESS_LOG`) | every panel request: the account or mailbox (3rd field), the client, the URI, the port. Behind the edge the first field is `127.0.0.1` and the client is the **last** `X-Forwarded-For` entry (the one the edge wrote; a client's own entries come before it and are never read); a request that reached cpsrvd directly, or a proxy subdomain line (`proxy`), carries the client in the first field |
| cPanel's `session_log` (`SESSION_LOG`) | who opened a session handed over by WHM: its `NEW` line names the creator (`root`, a reseller) and the method (`create_user_session`, `handle_auth_transfer` + `xfercpanel`) |
| cfm-edge's body facts (`BODY_FACTS_LOG`, `docs/edge-body-facts.md`) | what an upload was: each file part's extension, the class its bytes are and the markers found. Without body facts an upload is "a file", never "PHP" |
| cPanel's monthly archives (`ARCHIVE_DIR`, `access_log-MM-YYYY.gz`) | the first run only: the history |

WHM requests (ports 2086/2087: a reseller's or root's own session) are not
read.

A cPanel session is one `/cpsessN/` token. Its client and its place are its
first request's; a refused request (4xx/5xx) opens none. Calls with no token
(`/execute/…`, `/json-api/cpanel` with the password sent along, or a cPanel
API token) are one session per user and client. How it was opened is its **origin**, part of the finding:

| origin | seen as |
|---|---|
| `password` | cPanel's login form: a `POST /login/` naming the user from the same client (an IPv6 client is its /64) within 2 minutes before the token's first request |
| `api_session` | a `session=<user>:<id>:create_user_session` link: a session made through WHM's API. A billing panel's "Login to cPanel" (WHMCS), or any caller with a WHM API token; the creator is the token's owner (`root` for WHMCS) |
| `whm_transfer` | a `session=<user>:<id>,…` link whose `session_log` line says `handle_auth_transfer`, `xfercpanel`: opened from WHM by root or a reseller |
| `session_link` | a session link `session_log` did not explain |
| `api_call` | calls with no session. The log does not say whether a password or an API token was sent, so they are kept apart from the password's places, as an ssh key's are |
| `unknown` | the token was already open when the detector first saw it |

`session_log` may be read after the login line: a session link not explained
yet is explained when its line comes, and a finding on it waits up to a
minute for that. Once root's, a session stays root's, also after a pause or a
restart.

## The history

One entry per **login name**: a system user (a cPanel account, an ssh user and
an FTP user of one name share one password, so they are one entry), or an FTP
virtual user (`ftp:dev@example.gr`). Nothing in it needs a panel: `root` and
`deploy` on a plain server have entries like any account. When a panel's maps
(`internal/panelmap`) say which account owns a virtual user's or a mailbox's
domain, the finding is about that account, and the virtual user is judged
against its owner's places too.

An entry holds, per country (and, for the password, per ASN), the days it was
used from there, over `HISTORY_DAYS` (365). Countries and networks are kept,
never addresses. It is stored in `/var/lib/cfm/account_takeover.json` (0600),
with the logs' read positions, the sessions from a new place still open, and
the history rows not written yet. A store that does not parse is moved aside
(`….bad-<time>`) and said in the log, never overwritten; one that cannot be
read stops the judging until it can. Nothing is forgotten when the clock is
more than a month past the last login seen.

**Places are kept per credential.** What the password was used from and what
each ssh key was used from are apart. A deploy key run from a US build
service would otherwise make the US a usual place of the account's password,
which is the thief's.

**Who teaches a place:**

| login | teaches |
|---|---|
| cPanel session, ssh password, FTP as the account | the password's places |
| ssh key | that key's places (a login from an address with no country teaches it nothing) |
| calls with no session | their own places |
| FTP virtual user | its own places, never its owner's |
| webmail, IMAP, POP3, SMTP | nothing: a thief opens webmail too, as in the incident, and a mailbox's user abroad is not the account's owner |
| WordPress login that got an admin page | the site's places |
| `ALLOW_NETS`, root's own WHM transfer, the host itself | nothing, and is not judged |

- A session from a known place is learned when it starts, and on each further
  day it is used.
- One from a new place is learned once its window closed with no finding (the
  owner abroad), and is **known a day later**. A thief's first session may
  well be a quiet one: it must not make the next, an hour later, come from a
  usual place.
- A finding **takes its country back**: whatever a quiet session taught since
  it began is forgotten, and nothing is learned from there while the finding
  is fresh. A thief who comes back is still somewhere new.
- A new network in a known country is learned with its first finding: an owner
  who changes provider is told of once.
- An open session from a new place survives a restart, with what it did and
  its body facts: a config change or a log rotation rebuilds the detector.

**Building it.** cPanel's history is built on the first run: the monthly
archives modified within `HISTORY_DAYS`, oldest first, then the live
`access_log` from its start, learning only. Nothing is saved until it is
built, so a restart midway starts over, and the ssh and FTP logins wait for
it. An `access_log` that comes up only later is built from then. The old logs do not say who opened a session WHM handed over, so those
teach nothing (root's own transfers would make the operator's country every
account's usual place). A year is the default because a takeover's victim is
typically a rarely used account: the incident's had logged in on 2 days in
the last 90, 9 in the year.

**ssh keys** have no such archive: a key from a new country is only learned
for `LEARN_DAYS` (14) after the first key login seen, or every deploy key
already run from abroad would be "a key it never used" on day one. Passwords
are judged from the start.

## Judging a login

A login is judged against its history as it stood when the session started.
With fewer than `MIN_HISTORY_DAYS` (3) days of use from known places it is not
judged: there is no "usual" place yet. A **new country** is one the credential was not used
from within `HISTORY_DAYS`:

- the password: its own countries. An ssh or FTP password used on fewer than
  `MIN_HISTORY_DAYS` days (root, who logs in with keys) is judged against the
  keys' too, or it would not be judged at all;
- an ssh key, and calls with no session: the password's and any key's.

An address with no country (unknown to the database, or a corporate security
gateway, `logingeo.GatewayASN`) has none to judge, and no network either. For cPanel there is also
the **new network**: every remembered login came from one ASN, on
`ASN_MIN_DAYS` (14) days or more, and this one's is another.

A new place alone is **no finding** (travel, a VPN).

| service | what it did | new country | new network |
|---|---|---|---|
| cPanel | executable file uploaded | **critical** | warning |
| cPanel | any other risky action | warning | nothing |
| ssh | password, or a key never used | warning; root **critical** | |
| ssh | a key it used before | nothing; root warning | |
| FTP | executable file uploaded | **critical** | |
| FTP | anything else | nothing | |

- **Why the key matters.** A key's fingerprint tells theft from automation. A
  known key from somewhere else is its holder travelling, or a build service.
- An executable upload is a file whose extension a web server runs
  (`scriptExt`, the same list as WAF rule 419's in cfm-edge, whose `make test-rust`
  compares the two) or, for cPanel, whose bytes the edge classed
  `php`.
  cPanel's uploads and the edge's body facts are matched one to one, nearest
  in time first (within 2 minutes), so a refused upload counts for nothing.
- A critical finding and an ssh one are published at once; any other when the
  session's window has closed (plus a minute, for the body facts). An FTP
  session's window runs from its last activity (a client logs in again for
  every few files), for a day at most.

### Risky cPanel actions

Matched exactly as cPanel's `access_log` shows them (orion, Oct–Dec 2026). A
refused request (4xx/5xx) did nothing and does not count. Only the names are
kept: a query's values can carry a password or a cron command and are never
logged.

| kind | requests |
|---|---|
| upload | `/execute/Fileman/upload_files` |
| file save | `/execute/Fileman/save_file_content` |
| mailbox password | `/execute/Email/passwd_pop` |
| new mailbox | `/execute/Email/add_pop` |
| new FTP account | `/execute/Ftp/add_ftp` |
| SSH key | `/execute/SSH/import_key`; API 2 `SSH::importkey`, `SSH::authkey` |
| cron | API 2 `Cron::add_line`, `Cron::edit_line` (`json-api/cpanel?…` with the module in the query) |
| terminal | `/websocket/Shell`: cPanel's Terminal, a shell in the browser |

A `POST /json-api/cpanel` whose module and function sit in the body cannot be
told apart and is not counted. Add a request here only from a log line.

## WordPress

In December 2026 stolen WordPress passwords were used on about ten hosted
sites. The login is valid, so the WAF has nothing to refuse. Then came a
plugin upload, or WPCode installed through the REST API with a snippet that
wrote a PHP file. The second kind uploads nothing, so ClamAV has nothing to
scan either.

**What is read.** The edge's lines, in the webdetector: a `wp-login.php` POST
the site answered with its real logged-in cookie (`authOutcome` = ok), and for
an hour after it what the same client was answered on the same host. Without
a login seen the same requests prove nothing: a stranger's POST to
`user-new.php` is answered 302 too, to the login page.

| kind | requests (answered by the site) |
|---|---|
| plugin or theme uploaded | `POST …/wp-admin/update.php?action=upload-plugin` or `upload-theme`, 200 |
| plugin or theme installed | `update.php?action=install-plugin` or `install-theme`, 200; `POST /wp/v2/plugins` (REST, `/wp-json/` or `rest_route=`), 2xx |
| WPCode snippet saved | `POST …/wp-admin/admin.php?page=wpcode…` |
| file editor | `POST …/plugin-editor.php`, `theme-editor.php` |
| user added | `POST …/user-new.php`, 302; `POST /wp/v2/users`, 2xx |

**The history is the site's** (`wp:<host>`): the edge sees no user name. Only
a login that then got a staff page teaches a place: one of the wp-admin pages
WordPress refuses to a customer (`edit.php`, `plugins.php`, `users.php`,
`options-*.php` and so on, `wpStaffPages`). The dashboard, the profile page and
a plugin's own page (`admin.php?page=`) do not count, since a registered user
can open them: a shop's customers log in at the same form. The cPanel
account's own history is not used: that is another password.

**Judging.** New is a country none of the site's staff logged in from, except
`WORDPRESS_HOME` (GR, CY: the owners, their developers and the host).
`MIN_HISTORY_DAYS` does not apply: two of the sites abused in December had one
day of history. A login that is new and

- put code on the site (upload, snippet, editor): **critical** when the site
  has earlier admin logins, a warning when it has none. Published at once,
  also after a warning for the same login (WPCode installed, then a snippet);
- installed a plugin or added a user: a warning, once the client was quiet for
  `WINDOW`.

One account and country is one incident (`takeover:<account>:<CC>:wordpress`),
whichever of its sites: an owner of many sites logs in to all of them from the
same VPN. The alert names the first; look at the account's other sites too.

**Measured** on the origin logs (about six weeks to 2026-12-22; the sample
script counted a served admin page as history, not a login):

- rigel: ten site and country pairs, all ten thieves, on three sites; nine
  within an hour of a login.
- virgo: seven pairs after a login. Six are thieves, on three sites (four of
  the six with no history: warnings); one is a developer's test site.
- mars: one owner of a group of sites, travelling or on a VPN (four
  countries in a week): not a thief, and what a false alert will look like.
- orion: one developer's test site. titan, earth: none after a login.

**Not alerted: posts created through the REST API.** The same campaign wrote
spam posts that way on two sites, but so does a reseller's own publishing
tool, from a VPN, on ten of its sites. What tells them apart is the number of
countries (one, against more than fifty), not the request.

## The finding

**One account and one new country is one incident**, whichever services and
however many addresses it is seen from. What has a secret of its own has its
own: an ssh key, an FTP virtual user, calls with no session. It is
published again only when it is worse (a warning, then a PHP upload), or
after 7 days without it, or 30 days after it was first published. The alert is
sent once whether or not the history row could be written; the row waits (100
at most) until the history store takes it. The place of a finding is never
learned, so without this an owner behind a foreign VPN
would alert at every address it gives them (earth: 7 times in 4 weeks).

- `detection_history`: type `account_takeover`, key
  `takeover:<account>:<country>[:<ssh key>|:ftp:<user>|:api|:wordpress]`, or
  `takeover:<account>:AS<n>` for a new network; severity, the message.
- Notifier: kind `ACCOUNT/TAKEOVER` (category ACCOUNT in the alert log),
  section `account_takeover` (a `notify.conf` override on it mutes or routes
  it), the client as `SrcIP`, the actions as samples; `account`, `service`,
  `user`, `client` (the /64 for IPv6), `origin`, `creator`, `novelty`,
  `known_countries` and `also` in Extra.
- The daemon log: `[account_takeover] <severity> <message>`.

`also` is what else the same client did on the account in the last two hours
(`webmail info@…`, `ssh shop`), and the message names an open `mail_hijack`
on one of the account's mailboxes. The incident's session, replayed (its
address replaced):

```
critical <account>: cPanel session from 203.0.113.106 (US, AS64500), a country this account
was not used from in 365 days (it was from GR 9d); opened through WHM's
create_user_session API by root (a billing panel's or WHM's "log in to cPanel") at
<time> UTC; within 15 min it changed a mailbox password (2×), uploaded a file
(2×) — 1 executable file(s): .php php [b64_decode fput_contents php_tag sg_get sg_server];
the same client also: webmail <mailbox> — a likely account takeover (shadow: nothing was blocked)
```

## Config (`[account_takeover]` in detectors.conf)

| key | default | |
|---|---|---|
| `ENABLED` | `1` | |
| `EVERY` | `10s` | |
| `WINDOW` | `15m` | risky actions this long after the session's start count |
| `WATCH_SSH` / `WATCH_FTP` / `WATCH_MAIL` | `1` | take that service's logins |
| `WATCH_WORDPRESS` | `1` | take the WordPress sites' logins |
| `WORDPRESS_HOME` | `GR, CY` | countries a WordPress login is never new from; `none` = no such country |
| `LEARN_DAYS` | `14` | ssh keys are only learned this long after the first one seen |
| `ACCESS_LOG` | `/usr/local/cpanel/logs/access_log` | `none`, or absent, = no cPanel part |
| `SESSION_LOG` | `/usr/local/cpanel/logs/session_log` | `none` = not read (WHM transfers read as `session_link`, so root's own are judged) |
| `BODY_FACTS_LOG` | `/var/log/cfm-edge/body_facts.log` | `none` = not read (no cPanel upload is ever "executable") |
| `ARCHIVE_DIR` | `/usr/local/cpanel/logs/archive` | the first run's history; `none` = the live log only |
| `HISTORY_DAYS` | `365` | |
| `MIN_HISTORY_DAYS` | `3` | |
| `ASN_MIN_DAYS` | `14` | cPanel only; `0` = a new network is never novel |
| `SKIP_ROOT_TRANSFER` | `1` | root's "log in to cPanel" from WHM is the operator's own: neither judged nor learned |
| `ALLOW_NETS` | `""` | the operator's office: addresses or CIDRs, neither judged nor learned |

Every node runs the section, also when its `detectors.conf` has none
(`applyBuiltinAccountTakeover`, the same defaults, pinned to the reference
config by `TestAccountTakeoverDefaultsMatchReferenceConfig`); a written
section, `ENABLED = 0` included, is kept as written. There is one section: a
second one (`[account_takeover:x]`) is refused, since they would share one
login feed and one store.

## Limits

- **A billing-panel SSO is not the operator.** `create_user_session` by root
  is what WHMCS uses; it is judged like a password login. Only root's WHM
  transfer (`xfercpanel`) is the operator's own.
- **A local user can write a login line.** Where `ssh_auth` or `ftpd` reads a
  file (not the journal's unit), any local process can log as `sshd`; and a
  tenant's script calling `127.0.0.1:2083` can write an `X-Forwarded-For`. It
  can forge a finding, or teach an account a place. Nothing is enforced on it;
  that must be closed before anything is.
- **A thief who browses, and comes back days later, is known.** A session
  with nothing risky makes its place known the day after.
- **Under `MIN_HISTORY_DAYS` nothing is judged**, risky or not, and what was
  used from is learned.
- **WordPress: what the edge cannot see.** An action named only in the POST
  body (`admin-ajax.php`: a plugin installed from the plugins page, the newer
  file editor), another snippet plugin, a login page that does not answer at
  `wp-login.php`, a login that reached the site around the edge or through a
  client on the bypass list (QUIC.cloud). A thief in `WORDPRESS_HOME` is not
  seen. A restart of the daemon forgets who is logged in, so what they do next
  is not seen until their next login (a detector reload forgets nothing).
- **WordPress starts with no history.** For the first weeks after the upgrade
  a developer abroad is a warning the first time they change code on a site.
- **Same country, no finding.** A thief in the owner's country is not seen,
  but for the cPanel new-network case.
- **A stolen ssh key** used from a new country is a finding for root only.
- **FTP uploads are pure-ftpd's.** ProFTPD (orion) logs none to syslog, so FTP
  is never a finding there. A file uploaded under another name and renamed to
  `.php` is not seen: the fleet's logs hold no rename to match.
- **No body facts, no "PHP"** in a cPanel upload: a warning, never critical.
- **A stop loses a little.** The store is saved every 5 minutes, and at once
  for a finding or a login from a new place. The daemon's stop does not run
  the detector's shutdown, so up to 5 minutes of ssh and FTP days from known
  places go unlearned, and a login its reader reported in the last seconds is
  not judged.

## Replaying a node's logs

`TestReplayDir` (`internal/detectors/takeover/replay_test.go`) runs the engine
over a copy of a node's logs, as the daemon would have judged them:

```bash
CFM_TAKEOVER_REPLAY=/path/to/dir CFM_TAKEOVER_JUDGE_FROM=2026-12-21T00:00:00+02:00 \
  go test ./internal/detectors/takeover -run TestReplayDir -v
```

The directory holds `geo.txt` (`<ip> <CC or -> <ASN>` per client, e.g. from
`mmdblookup` on the node) and any of `access_log` (the archives' lines first;
a filtered copy is enough: the first line of each token per user per day, the
`/login/` lines and the risky ones), `session_log`, `body_facts.log`, `logins`
(the ssh and FTP daemons' lines from `secure`, `auth.log` or `messages`) and
`userdomains`. Everything before `JUDGE_FROM` only builds the history.
`CFM_TAKEOVER_LEARN_DAYS` and `CFM_TAKEOVER_MIN_DAYS` try other values. Set
`TZ` to the node's: a syslog line has none.

Measured, December 2026:

- **orion, all services** (cPanel's archives from January plus four weeks of
  ssh and FTP; cPanel judged from 2026-11-25 to 12-21: 615 sessions): four
  findings. The incident's, critical. Three warnings: a file uploaded from
  Germany by an account used from Greece on 29 days, and two ssh password
  logins of one account, 16 days apart, from rented servers in two countries.
  With a 90 day history the incident's account had 2 login days and was not
  judged.
- **ssh and FTP alone, six nodes** (orion, earth, mars, rigel, titan, virgo,
  the same four weeks; 1 138 ssh and 755 FTP sessions): two warnings, one
  customer's ssh password from a VPN's exits, 16 days apart. Without
  `LEARN_DAYS`, three more: keys first seen from two other countries.
- **Not measured:** ssh and FTP against cPanel's history anywhere but orion;
  the terminal action before 12-21 (the replayed copy of the older logs did
  not keep those lines); calls with no session (orion's log holds none);
  vsftpd.
