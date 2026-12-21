# cPanel account takeover (`panel_takeover`, shadow)

A stolen cPanel login is not a WAF matter: the thief holds an authenticated
owner session on the panel port, and nothing they send looks like an
attack. What gives them away is **where they come from** and **what they do
first**. The `panel_takeover` detector flags a cPanel session from a country
the account has not used before, followed within minutes by the things a
thief does first: a PHP file through the File Manager, a mailbox password
changed, a mailbox, FTP account, SSH key or cron job added.

It is **shadow only**. A finding is a `detection_history` event and a
notifier alert. Nothing is blocked: the detector sends no alert to its
section's `BLOCK` policy, whatever that says.

Code: `internal/detectors/paneltakeover` (parsers, history, engine, the
detector); `internal/detectors/panel_takeover_register.go` (the section);
`internal/logingeo` (the geo lookup and the corporate-gateway list, shared
with the mail hijack check, `docs/mail-abuse.md`).

## The incident behind it (2026-12-21, orion)

A customer's billing-panel (WHMCS) login, with no 2FA, was used from a US
residential address:

1. 19:31:51 EET: logged into the client area.
2. "Login to cPanel": WHMCS called WHM's `create_user_session`, and the
   visitor used the one-time `/cpsessN/login/?session=<user>:<id>:create_user_session,…`
   link a second later.
3. Changed a mailbox's password twice and opened its webmail.
4. 19:36 and 19:38: uploaded a PHP mass mailer through
   `POST /cpsessN/execute/Fileman/upload_files`.

Imunify found the files afterwards. CFM saw nothing: `cfm_panel.lua` reads
no bodies on the panel ports, and an owner's session is not an attack. The
account had logged in to cPanel on 9 days in the year before, all from a
Greek ISP.

## What it reads

| log | what for |
|---|---|
| cPanel's `access_log` (`ACCESS_LOG`) | every panel request: the account or mailbox (3rd field), the client, the URI, the port. Behind the edge the first field is `127.0.0.1` and the client is the **last** `X-Forwarded-For` entry (the one the edge wrote; a client's own entries come before it and are never read); a request that reached cpsrvd directly, or a proxy subdomain line (`proxy`), carries the client in the first field |
| cPanel's `session_log` (`SESSION_LOG`) | who opened a session handed over by WHM: its `NEW` line names the creator (`root`, a reseller) and the method (`create_user_session`, `handle_auth_transfer` + `xfercpanel`) |
| cfm-edge's body facts (`BODY_FACTS_LOG`, `docs/edge-body-facts.md`) | what an upload was: each file part's extension, the class its bytes are and the markers found (`F:file-0:.php:…:php:23269~av!php_tag+sg_server…`). Without body facts an upload is "a file", never "PHP" |
| cPanel's monthly archives (`ARCHIVE_DIR`, `access_log-MM-YYYY.gz`) | the first run only: the history |

WHM requests (ports 2086/2087: a reseller's or root's own session) are not
read.

## Sessions

A session is one `/cpsessN/` token of one login. Its client and its place
are its first request's. How it was opened is its **origin**, part of every
finding:

| origin | seen as |
|---|---|
| `password` | cPanel's login form: a `POST /login/` naming the user from the same client (an IPv6 client is its /64) within 2 minutes before the token's first request |
| `api_session` | a `session=<user>:<id>:create_user_session` link: a session made through WHM's API. A billing panel's "Login to cPanel" (WHMCS), or any caller with a WHM API token; the creator is the token's owner (`root` for WHMCS) |
| `whm_transfer` | a `session=<user>:<id>,…` link whose `session_log` line says `handle_auth_transfer`, `xfercpanel`: opened from WHM by root or a reseller |
| `session_link` | a session link `session_log` did not explain |
| `unknown` | the token was already open when the detector first saw it |

A mailbox's session (webmail, a user with `@`) belongs to the account that
owns its domain (`/etc/userdomains`, `internal/panelmap`). It is never
judged: only the account's own sessions can do the risky things.

## The history

Per account: the days it logged in on, and per country and per ASN the days
it logged in from there, over `HISTORY_DAYS` (365). Countries and networks
are kept, never addresses. Stored in `/var/lib/cfm/panel_takeover.json`
(0600, with the logs' read positions).

- A session that is not novel is learned when it starts, and on each further
  day it is used.
- A mailbox's session counts the day but **never teaches a new country or
  network**: the 2026-12-21 thief opened webmail too, and a mailbox's user
  abroad is not the account's owner.
- A novel session is learned only once its window closed with no finding
  (the owner abroad). A session that became a finding is **never** learned,
  so a thief who comes back is still somewhere new.
- Sessions from `ALLOW_NETS` and root's own WHM transfers are neither judged
  nor learned.
- The store also keeps each published finding's key for 48 h: a restart, or
  a config change that rebuilds the detector, inside a session's window
  never publishes it again.

**Building it.** With no store, the first run reads the monthly archives
modified within `HISTORY_DAYS`, oldest first, then the live `access_log` from
its start, learning only: nothing before the detector started is judged.
Nothing is saved until the history is built, so a restart midway starts
over. A year is the default because a takeover's victim is typically a
rarely used account: the 2026-12-21 one had logged in on 2 days in the last
90, 9 in the year.

## Judging a session

A session is judged against the account's history as it stood when the
session started:

- **Too little history:** fewer than `MIN_HISTORY_DAYS` (3) login days. Not
  judged: no "usual" place yet.
- **New country:** a country the account has not logged in from within
  `HISTORY_DAYS`. An address with no country (unknown to the database, or a
  corporate security gateway, `logingeo.GatewayASN`) has none to judge.
- **New network:** the account's every remembered login came from one ASN,
  on `ASN_MIN_DAYS` (14) days or more, and this session's is another. Weaker:
  see below.

A new place alone is **no finding** (travel, a VPN). Only a new place
followed, within `WINDOW` (15 min) of the session's start, by a risky action
is.

### Risky actions

Matched exactly as cPanel's `access_log` shows them (orion, Nov–Dec 2026).
A refused request (4xx/5xx) did nothing and does not count. Only the names
are kept: a query's values can carry a password or a cron command and are
never logged.

| kind | requests |
|---|---|
| upload | `/execute/Fileman/upload_files` |
| file save | `/execute/Fileman/save_file_content` |
| mailbox password | `/execute/Email/passwd_pop` |
| new mailbox | `/execute/Email/add_pop` |
| new FTP account | `/execute/Ftp/add_ftp` |
| SSH key | `/execute/SSH/import_key`; API 2 `SSH::importkey`, `SSH::authkey` |
| cron | API 2 `Cron::add_line`, `Cron::edit_line` (`json-api/cpanel?…` with the module in the query) |

A `POST /json-api/cpanel` whose module and function sit in the body cannot
be told apart and is not counted. Add a request here only from a log line.

### Severity

| | executable upload | any other risky action |
|---|---|---|
| new country | **critical** | warning |
| new network (known country) | warning | nothing (and learned) |

An executable upload is a file part whose extension a web server runs
(`scriptExt`, the same list as the WAF's `BF_SCRIPT_EXT`, pinned by
`TestScriptExtLuaParity`) or whose bytes the edge classed `php`. A new
network needs one: the December 2026 replay on orion had a customer between
two Greek ISPs uploading files twice in three weeks, the only two findings
of the kind. A critical finding is published at once; any other when the
session's window has closed (plus a minute, for the body facts).

## The finding

- `detection_history`: type `panel_takeover`, key
  `panel:takeover:<account>:<token>`, severity, the message.
- Notifier: kind `PANEL/TAKEOVER` (category PANEL in the alert log), section
  `panel_takeover` (a `notify.conf` override on it mutes or routes it),
  the client as `SrcIP`, the actions as samples, and `account`, `client` (the
  /64 for IPv6), `origin`, `creator`, `novelty`, `known_countries` in Extra.
- The daemon log: `[panel_takeover] <severity> <message>`.

The 2026-12-21 session, replayed:

```
critical <account>: cPanel session from 76.176.15.106 (US, AS20001), a country this account
has not logged in from in 365 days (it did from GR 9d, on 9 days); opened through WHM's
create_user_session API by root (a billing panel's or WHM's "log in to cPanel") at
2026-12-21 17:31:58 UTC; within 15 min it changed a mailbox password (2×), uploaded a file
(2×) — 1 executable file(s): .php php [b64_decode fput_contents php_tag sg_get sg_server]
— a likely account takeover (shadow: nothing was blocked)
```

## Config (`[panel_takeover]` in detectors.conf)

| key | default | |
|---|---|---|
| `ENABLED` | `1` | |
| `EVERY` | `10s` | |
| `WINDOW` | `15m` | risky actions this long after the session's start count |
| `ACCESS_LOG` | `/usr/local/cpanel/logs/access_log` | required: no file, no detector |
| `SESSION_LOG` | `/usr/local/cpanel/logs/session_log` | `""` = not read (WHM transfers read as `session_link`) |
| `BODY_FACTS_LOG` | `/var/log/cfm-edge/body_facts.log` | `""` = not read (no upload is ever "executable") |
| `ARCHIVE_DIR` | `/usr/local/cpanel/logs/archive` | the first run's history; `""` = the live log only |
| `HISTORY_DAYS` | `365` | |
| `MIN_HISTORY_DAYS` | `3` | |
| `ASN_MIN_DAYS` | `14` | `0` = a new network is never novel |
| `SKIP_ROOT_TRANSFER` | `1` | root's "log in to cPanel" from WHM is the operator's own: neither judged nor learned |
| `ALLOW_NETS` | `""` | the operator's office: addresses or CIDRs, neither judged nor learned |

A cPanel node (one with `/usr/local/cpanel/logs/access_log`) runs the
section even when its `detectors.conf` has none (`applyBuiltinPanelTakeover`,
the same defaults, pinned to the reference config by
`TestPanelTakeoverDefaultsMatchReferenceConfig`); a written section,
`ENABLED = 0` included, is kept as written.

## Limits

- **A billing-panel SSO is not the operator.** `create_user_session` by
  root is what WHMCS uses; it is judged like a password login. Only root's
  WHM transfer (`xfercpanel`) is the operator's own.
- **The client behind the edge is the edge's `X-Forwarded-For`.** A tenant's
  own script on the node calling `127.0.0.1:2083` could write one; it can
  only hide or forge a finding about its own account.
- **A thief who browses first is learned.** A novel session with nothing
  risky in its window is learned; a thief who comes back the next day and
  uploads then is from a known country.
- **No body facts, no "PHP".** On an edge without `ngx_cfm` or with
  `cfm edge body off`, an upload from a new country is a warning, never
  critical.
- **API 2 calls with the module in the POST body** are not seen.

## Replaying a node's logs

`TestReplayDir` (`internal/detectors/paneltakeover/replay_test.go`) runs the
engine over a copy of a node's logs, as the daemon would have judged them:

```bash
CFM_PANEL_TAKEOVER_REPLAY=/path/to/dir CFM_PANEL_TAKEOVER_JUDGE_FROM=2026-12-21T00:00:00+02:00 \
  go test ./internal/detectors/paneltakeover -run TestReplayDir -v
```

The directory holds `access_log` (the archives' lines first, then the live
log's; a filtered copy is enough: the first line of each token per user per
day, the `/login/` lines and the risky ones), `session_log`, `body_facts.log`,
`geo.txt` (`<ip> <CC or -> <ASN>` per client, e.g. from `mmdblookup` on the
node) and optionally `userdomains`. Everything before `JUDGE_FROM` only
builds the history.

Measured on orion (2026-12-21, the archives from January plus the live log,
58 k lines): from 2026-12-01 to the end of 2026-12-21, 442 cPanel sessions
judged and one finding, the incident's (critical). With a 90 day history the
incident's account had 2 login days and was not judged.
