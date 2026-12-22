# Mail deliverability findings (as built)

> Code: `internal/mailmeter/reputation.go` (the parsers),
> `internal/mailtraffic/reputation.go` (counters, view, findings),
> `internal/mailqueue` (`bounces` in the queue report). They ride the Mail
> Monitor and the mail abuse findings (`docs/mail-abuse.md`): same collector,
> same 5-minute evaluation, same path to cfm-web
> (`cfm-web:docs/fleet-alerting.md`). **Monitoring only**: nothing is deleted,
> held, re-routed or blocked, and no Exim/Postfix setting is changed.

## Why

2026-12-08..10: Outlook.com/Hotmail refused rigel (`550 5.7.1 … (S3150)`, the
IP on Microsoft's own block list) while Gmail (`421-4.7.28 … unusual rate of
unsolicited mail`) and Yahoo (`421 4.7.0 [TSS04]`) throttled it. Nobody noticed
for days. Most of the refused mail was not the customers' own: it was inbound
spam their **forwarders** relayed on to Hotmail/Gmail, plus **backscatter**:
bounces to forged senders retrying in the queue. The deliverability counters
the Mail Monitor already had summed every remote failure into one number.
Nothing said which provider, why, or whose forwarder.

## What it counts

Every remote delivery attempt in the exim mainlog / Postfix maillog (the
Mail Monitor's tail, every minute) is sorted by:

- **provider**, from the MX that answered (exim: the recipient's domain when
  no host is logged; Postfix: the `relay=` host only, so a deferral before
  any MX answered counts as `other`):
  - `microsoft_consumer` (Outlook.com / Hotmail: `*.olc.protection.outlook.com`,
    hotmail/outlook/live/msn domains);
  - `microsoft_365` (`*.mail.protection.outlook.com`: a company's tenant);
  - `google`, `yahoo_aol`, `apple`, `telstra`;
  - `other`, which sums every small domain together.
- **reason class** of the remote answer (`mailmeter.reasonTable`, first row
  first):

  | Class | Examples |
  |---|---|
  | `block` | S3150 / S3140, 5.7.511 banned sending IP, "blocked using", "listed at", Spamhaus, Barracuda, Telstra IB115 |
  | `throttle` | Gmail 4.7.28, Yahoo TSS04 / TSS09, Microsoft 4.7.650 / 4.7.500, "unusual rate", "user complaints" |
  | `auth` | Gmail's sender requirements 4.7.x / 5.7.x: 26 / 27 (SPF), 30 (DKIM), 32 (the `From:` header is not aligned), 40 (DMARC); a DMARC 5.7.1. Checked before `throttle`: Gmail words them "your email has been rate limited because…", which is one sender's wrong identity, not a limit on the server |
  | `recipient` | 5.1.1, user unknown |
  | `other` | anything else (and a domain-list hit, a Spamhaus DBL / URIBL / SURBL answer: that is a domain in the message, the sender's content, not this server's address) |
  | `delivered` | accepted |

- **forwarded or direct**: on exim, a `*forward*` transport is inbound mail a
  forwarder relays on. The forwarder is the local address in `<orig>` /
  `(parent)`.

Each hour bucket keeps two numbers: **attempts**, and **distinct messages**
(a message retried 300 times is one message, counted once per 24 h per
provider and class). For block / throttle / auth answers it also keeps **who**:

- the forwarder;
- the envelope sender (with the cPanel user from the `<=` line);
- `bounces` for null-sender mail;
- the DKIM domain Gmail names in its per-domain throttle;
- for `auth`, the `From:` address (`shopuser as parts@gmail.com`), read from
  the queued message's header file in exim's spool (the log has the envelope
  sender only), at most 50 a minute.

Each identity counts attempts and messages. For the big providers it also
keeps who the ACCEPTED mail is from (`senders` in the MCP view): the other half
of "why is Gmail limiting us". A refused message and its sender are kept in
`mail_rep_msg` for 72 h, so its retries after a daemon restart are neither new
messages nor from "(unknown)".

Each comes with the highest SpamAssassin score cPanel logged for that message.
The latest three remote answers per provider and class are kept as samples,
with local parts of addresses redacted. All of it lives in `mailtraffic.db`
(`mail_rep`, `mail_rep_ident`), 30 days, like the rest of the Mail Monitor.

The MCP `mail_traffic` tool (admin) shows it as `reputation`: per provider
its status over the last 2 h (`ok` / `throttled` / `blocked`), the classes,
the top identities and the samples. `mail_queue_summary` shows `bounces`.

## Findings

| Type | Severity | When |
|---|---|---|
| `mail_provider_blocked` | critical (big provider) / warning (Microsoft 365) | ≥ `MAIL_REP_BLOCK_MIN` (1) block answers from one provider in the last 2 h (this clock hour and the previous one: the counters are hourly). Stays open while there was one in the last 6 h. Microsoft 365 is a warning: one company's tenant refusing is not the whole of Microsoft. |
| `mail_provider_throttled` | warning | ≥ `MAIL_REP_THROTTLE_MSGS_24H` (20) distinct messages held back (`throttle` + `auth`) in 24 h, or ≥ `MAIL_REP_THROTTLE_PER_HOUR` (10) new ones in the last 2 h. Messages, never attempts: 276 attempts on rigel were 22 messages, one of them retried 88 times. A message refused in both ways is one, so the two reasons may add up to more than the total. Stays open down to half. |
| `mail_backscatter` | warning | ≥ `MAIL_REP_BACKSCATTER_STUCK` (30) bounces (`<>` / `MAILER-DAEMON`) **not frozen** and older than 1 h in the queue, from the `exim_queues` / `postfix_queues` listing. Stays open down to half. Frozen bounces are cPanel's normal state and are not counted (2026-12-11, whole fleet: 2–69 bounces per node, almost all frozen, 0–11 stuck). A stale or failed listing leaves an open finding as it is. |
| `mail_recovered` | info | the same key is over. |

`other` never alerts: it is every small domain summed, no one receiver's
verdict. `mail_rbl_listed` (public block lists) is its own finding
(`docs/mail-abuse.md`).

A message reads like:

```
microsoft_consumer refuses this server as blocked: 4 attempts in the last 2h, 31 (12 messages) in 24h (27 forwarded, 4 direct) · top: info@shop.gr (forward) [shopuser] ×20, bounces ×6 · «550 5.7.1 Unfortunately, messages from [84.54.49.205] weren't sent. … (S3150)»
```

```
google holds back mail from this server: 22 messages in 24h, 9 of them in the last 2h · wrong From/SPF/DKIM (8): shopuser as parts@gmail.com ×1 · rate limited: 14 · forwarders: info@shop.gr ×6, info@other.gr ×2 · most mail to google: news@big.gr ×40 · «421-4.7.28 Gmail has detected an unusual rate of unsolicited mail. …»
```

cfm-web shows each ` · ` part on its own line.

## What to do

The finding names the source. The remedy is the operator's. CFM never runs it.

- **Forwarders on top** (`(forward)`): the server relays inbound spam. Check
  that account's forwarders (cPanel → Forwarders). A forwarder to Gmail or
  Hotmail should not relay what SpamAssassin scored as spam: the score
  printed next to it shows how much of it was spam.
- **`bounces` on top / `mail_backscatter`**: the server bounces spam to forged
  senders. Inbound spam should be refused at SMTP time, never accepted and
  then bounced (cPanel: the spam-box / forward-spam action is blackhole, not
  bounce). To clear the stuck bounces on exim:
  `exiqgrep -i -f '^<>$' -o 3600 | xargs exim -Mrm` (printed in the finding,
  never run).
- **A sender on top** (`[user]` without `(forward)`): a hacked mailbox or
  site. See the `mail_*_spike` findings of the same window.
- **Wrong From/SPF/DKIM**: the server is fine, that sender is not. A site's
  form that sends *as the visitor's or the owner's gmail address* must send as
  its own domain (the visitor's address goes in `Reply-To`); a missing SPF or
  DKIM record is fixed in that domain's DNS.
- **DKIM domain** (Gmail): mail signed by that domain is being throttled.
  Usually a spam domain that our forwarders relayed.
- Then ask the provider to delist:
  - Microsoft consumer: <https://sender.office.com> and SNDS
    (<https://sendersupport.olc.protection.outlook.com/snds/>);
  - Gmail: Postmaster Tools (<https://postmaster.google.com>);
  - Yahoo: <https://senders.yahooinc.com>.

  Ask only after the source has stopped, or the IP is listed again.

## Knobs

`cfm.conf`, every one optional (0 / unset = the default); an edit applies
without a restart:

| Key | Default |
|---|---|
| `MAIL_REP_BLOCK_MIN` | 1 |
| `MAIL_REP_THROTTLE_PER_HOUR` | 10 (messages in the last 2 h; until 2026-12 it counted attempts, default 30) |
| `MAIL_REP_THROTTLE_MSGS_24H` | 20 |
| `MAIL_REP_BACKSCATTER_STUCK` | 30 |

`MAIL_ABUSE_ALERT = 0` turns these findings off with the rest. The counters
and the MCP view stay.

## Not covered yet

- The egress IP of a delivery (exim logs no `I=` on a successful `=>` line):
  a node with several sending IPs is judged as one.
- A smart host / relay (mailer1): what it is refused is in its own log, not
  this node's.
- Forward leaks and config drift as findings of their own.
