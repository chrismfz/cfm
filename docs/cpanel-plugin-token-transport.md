# cPanel plugin token transport

The cPanel plugin uses **postMessage** as the primary token delivery mechanism for the embedded WebUI iframe.

## Transport order

1. **Primary (required):** parent page sends scoped token to iframe using `postMessage`.
2. **Iframe ACK handling:** parent page expects a `cfmTokenAck` message from iframe. If ACK does not arrive before timeout, the plugin displays a user-visible warning banner and does **not** attempt URL token fallback.

## Expected origin injection

The cPanel plugin now appends `cfmExpectedOrigin=<parent_origin>` to the iframe URL before first load. The iframe auth context treats this value as the highest-priority expected `postMessage` origin (equivalent to injecting `window.__CFM_EXPECTED_ORIGIN__` or a `meta[name="cfm-expected-origin"]` value inside the iframe page).

If a token delivery message is rejected because of an origin mismatch, the iframe logs a debug warning that includes both the received origin and the expected origin.

## URL token transport status

URL token transport (`?token=<scoped_token>`) is **disabled by default** and **unsupported in production**.

- Parent-side plugin template no longer appends token query parameters as a fallback transport.
- Iframe-side auth context keeps URL parsing only behind a strict feature flag (`window.CFMFeatureFlags.enableLegacyUrlTokenTransport === true`) for backwards compatibility during controlled migrations.
- When the flag is enabled and URL token parsing is used, the iframe logs a deprecation warning.

Production deployments must keep URL token transport disabled because query parameters may be captured in access logs and intermediary tooling.

## A reseller in WHM

A WHM reseller can open the same page over all their accounts at once
(WHM > Plugins > CFM Security). It is part of the plugin: `install.sh` installs
it, and an upgrade adds it to a plugin that is older than the page
(`cpanel-plugin-refresh.sh`). It is one CGI (`cfm_whm_reseller.cgi`, run as
`nobody`) and one AppConfig entry (`/var/cpanel/apps/cfm_whm_reseller.conf`,
`acls=list-accts`); no feature list.

**What the server must not do**, for either would hand the reseller's token, over
all their customers, to someone else on it:

- Serve an account's files at `https://<server name>/~ACCOUNT/`. The page runs on
  that same name, so a script a customer puts there could use the CFM that the
  reseller, or root, has open. cPanel leaves it open by default. Closed on every
  cPanel node on 2026-12-31; on a new one, in WHM: Security Center > Apache
  mod_userdir Tweak, protection on, `DefaultHost` not excluded, then fetch a file
  of an account that way and expect a 403 or 404. Never with
  `userdata_update --reset`: that resets the settings of every account.
- Run a customer's PHP as `nobody` (DSO without suEXEC): that user runs the CGI
  and may ask the broker.

For the first reason the broker gives the token only where WHM was opened at the
server's own host name (`reseller_host` otherwise; the page says which address).
On a customer's domain (`https://customer.gr:2087`) the page would share its
origin with that customer's site.

The transport is the one above. What differs is who gets which token:

| | cPanel page | Reseller page |
|---|---|---|
| Asks the broker (`/var/run/cfm-auth.sock`) as panel | `cpanel` | `whm` |
| Session it must show | any of that user's | a **WHM login** (`app=whostmgrd` in the session file's `origin_as_string`, a login handed over by WHMCS included), finished (no `needs_auth`); their cPanel, webmail or webdav session is refused |
| Signed assertion | `sub` | `sub` + `scope=reseller` |
| Token covers | the account | every account the reseller owns in `/etc/trueuserowners`, and their own |
| Token label | `cpanel:<user>` | `whm-reseller:<user>` |

- **The list of accounts is cPanel's** (`panelmap.ResellerAccounts`). Nothing in
  the request names an account or widens the scope: `/api/v1/cpanel/user-info`
  goes by the signed claim, which only the broker writes.
- It fails closed: no token for `root` (who has the admin login), for a user not
  in `/var/cpanel/resellers`, or when either file cannot be read. An account of
  an account (a reseller under a reseller) is not included, as in WHM. The `all`
  privilege adds nothing.
- The token is a `viewer` token like the tenant's, for 4 hours: on those sites
  the reseller sees and changes what each account could. An account moved to
  another owner stays in a token already minted until it ends.
- What a token over many accounts changes in the pages: forms start with no site
  filled in, a path exclude must name its sites (`400` otherwise), and the WAF
  excludes limit is per account. A customer's own limit counts what is on their
  sites, whoever wrote it.
- Tokens already out end by themselves
  (or: cfm-admin > API tokens).
