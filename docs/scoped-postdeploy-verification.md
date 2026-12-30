# Scoped mode post-deploy verification (test environment)

Use this checklist immediately after deploying to test. It verifies scoped/admin session separation, page rendering, token identity, and late-token behavior.

## Preconditions

- Test deployment is reachable.
- You have:
  - One admin credential for `/cfm-admin/`.
  - One scoped cPanel user able to open the plugin.
- Browser devtools available.
- Use **two tabs** in the same browser profile:
  - **Tab A** = admin session.
  - **Tab B** = scoped cPanel plugin session.

## 1) Establish both auth contexts

1. In **Tab A**, sign in as admin and open:
   - `/cfm-admin/webdetector/`
2. In **Tab B**, open the cPanel plugin as the scoped user.

Expected:
- Tab A is in admin context.
- Tab B is in scoped context.

## 2) Verify scoped UI visibility across subpages

In **Tab B**, open each page and confirm it renders and shows scoped mode badge:

- `/cfm-admin/webdetector/controls/`
- `/cfm-admin/webdetector/vhost/`
- `/cfm-admin/webdetector/protection/` (WAF log, Events, Overview; no Tools tab for a scoped user)
- `/cfm-admin/webdetector/exceptions/`
- `/cfm-admin/webdetector/waf/`, `/forensics/` and `/challenge-access/`: each redirects to its new place, keeping the query

Expected:
- Page loads without redirect loops or blank state.
- Scoped badge remains visible on each page.
- The menu lists only what a scoped user can open: Protection, Vhosts,
  WebDetector, Vhost controls, Traffic rules, Exceptions, Site cache, ClamAV,
  Mail, MySQL governor. No Dashboard / Health / Alerts / Traffic / Firewall /
  Detectors / Notifier / API tokens / Settings / Debug, and no "Overview"
  heading (`ADMIN_ONLY_NAV_PATHS`; the quick search offers the same pages).

Then, still in **Tab B**, open an admin-only page by URL: `/cfm-admin/`,
`/cfm-admin/alerts/`, `/cfm-admin/webdetector/bots/`. Expected: each one
lands on `/cfm-admin/webdetector/controls/` (a `303` from the daemon,
`scopedAdminOnlyPages` in `internal/apiserver/scoped_page_redirect.go`), never
a page of empty cards saying "admin token required". In **Tab A (admin)** the
same URLs open normally, and must keep doing so from every admin route:
hostname, the direct port, the edge proxy and WHM SSO.

## 3) Verify token identity via API

Open devtools Network in each tab and inspect `GET /cfm-admin/api/v1/tokens/me`.

Expected payload semantics:

- **Tab A (admin):** response indicates non-scoped/admin context (`scoped:false`).
- **Tab B (plugin scoped user):** response indicates scoped context (`scoped:true`).
- **Tab B `vhosts`:** each of the account's domains appears with its `www.`
  name and its cPanel ServerAlias names (`trimel.gr`, `www.trimel.gr`,
  `mail.trimel.gr`). A site's traffic is logged under the Host asked for,
  nearly always `www.`: a token holding only `trimel.gr` saw 13 of 41 907
  requests (qualityweb, 2026-11-09). A token minted before this change keeps
  its old list until the user reopens CFM from cPanel (scoped token TTL 4h).

## 4) Verify authorization boundaries

From **Tab B (scoped)**, attempt known admin-only actions/endpoints used by WebDetector controls.

Expected:
- Admin-only writes/actions are blocked (403/denied behavior).
- Scoped-safe read endpoints continue to return successful responses.

From **Tab A (admin)**, confirm admin operations still function normally.

## 5) Reload race check (late-token behavior)

1. Hard reload once in both tabs.
2. Repeat checks from sections 2–4.

Expected:
- No transient mode flip after reload.
- Scoped badge and `tokens/me` scoped state remain consistent with tab context.
- No delayed token race causing scoped tab to momentarily gain admin capabilities.

## 5b) A reseller in WHM (where `reseller.sh on`)

As the reseller in WHM, open Plugins > CFM Security:

- the bar gives their user, how many accounts and how many host names;
- `tokens/me` is `scoped:true`, and its `vhosts` hold a domain of each of their
  accounts, and none of an account of root's or another reseller's;
- sections 2 and 4 hold as for a cPanel user;
- at a customer's domain (`https://<customer>:2087`) it refuses and names the
  server's address; `https://<server>/~<account>/<a file of theirs>` is a 404;
- the same user's **cPanel** CFM still shows their own account only;
- root sees the entry too and is sent to the CFM Admin page.

`grep whm-reseller /var/log/cfm/cfm.log` shows each token minted, with its count
of vhosts.

## 6) Pass/fail outcome template

- **PASS** if all expectations above hold in both initial load and post-reload cycle.
- **FAIL** if any of the following occur:
  - Scoped page missing scoped badge.
  - `tokens/me` scoped bit mismatches tab context.
  - Scoped user can execute admin-only write/action.
  - Reload introduces temporary auth-state mismatch.

## Optional evidence capture

Capture and attach:

- Screenshot per subpage showing scoped badge (Tab B).
- Network capture snippets for `tokens/me` in Tab A and Tab B.
- Any failing request/response pair for auth-boundary regressions.
