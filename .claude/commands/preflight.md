---
description: Run all CFM CI gates locally before pushing (mirrors security.yml)
---
Run the full CFM preflight, mirroring `.github/workflows/security.yml`, and
report a concise pass/fail summary. Run each step; if one fails, show the
relevant output and stop (don't keep going past a hard failure).

1. `go vet ./...`
2. `go build ./...`
3. `./scripts/tests/check_test_isolation.sh arm` (records CFM's system dirs —
   `/var/lib/cfm`, `/run/cfm`, `/etc/cfm`, `/var/log/cfm`. If one is missing it
   prints the one-time `sudo install -d …`, for a host without CFM. If one
   exists but isn't writable by you it fails without offering to re-own it —
   never do that on a CFM host. CI seeds them like a packaged node first:
   `ci_seed_cfm_dirs.sh`, CI-only)
4. `go test -race ./...`
5. `./scripts/tests/check_test_isolation.sh verify` (fails if the Go tests wrote
   any of them; on a CFM node the running daemon's writes show up too)
6. `make lua`
7. `make test-lua`
8. `make test-js`
9. `./scripts/tests/check_cli_transport.sh`
10. `./scripts/tests/check_cfm_clearance_require.sh`
11. `./scripts/tests/check_bypass_list.sh`
12. `./scripts/tests/check_logrotate_coverage.sh`
13. `./scripts/tests/check_origin_ka_config.sh` (the origin's connections in
   cfm-edge.conf: 443 never kept, `keepalive 0` and `proxy_ssl_session_reuse off` on
   every 443 origin location; 80 kept for less than Apache does)
14. `./scripts/tests/check_edge_peer_header.sh` (every edge `proxy_pass`
   block sets `X-CFM-Peer $realip_remote_addr`, so a client's own is never
   passed through to the origin)
15. `./scripts/tests/check_nginx_cfm_realip.sh` (`configs/nginx-cfm.conf`'s TSV
   log takes `X-Real-IP` only from the edge on loopback; runs a real nginx)
16. `./scripts/tests/check_shared_lua_layout.sh`
17. `./scripts/tests/check_package_lua_delivery.sh`
18. `./scripts/tests/check_package_proxy_config_deploy.sh` (the package upgrade tests
   new edge sidecars staged; a failed run leaves the live dir untouched)
19. `./scripts/tests/check_edge_listen_v6.sh` (edge IPv6 listen: script and confs
   agree on ports and glob includes; the EDGE_LISTEN_V6 decision (default auto); the deploy hook)
20. `./scripts/tests/check_install_edge.sh` (install-edge.sh prepares only: no
   systemctl switch, no `cfm dnat`; adoption line = the deploy's; `-t` before install)
21. `./scripts/tests/check_rpm_spec_macros.sh`
22. `./scripts/tests/check_deb_config_seed.sh` (the .deb ships no dpkg conffile:
   postinst seeds /etc/cfm from packaging/etc-cfm-files.list, the same set as the rpm's `%config(noreplace)`)
23. `./scripts/tests/check_cpanel_reseller_page.sh` (the resellers' page in WHM
    comes with the plugin, on an upgrade too)
24. `./scripts/tests/check_site_cache_config.sh` (Site Cache bypass-by-default:
   every `proxy_cache` location gated on `$cfm_cache_skip`)
25. `./scripts/tests/stamp_changelog_test.sh`
26. `./scripts/tests/release_notes_test.sh`
27. `python3 scripts/tests/waf_rule_ledger_test.py`
28. `./scripts/tests/check_preflight_parity.sh` (this list and the CLAUDE.md §3
   block == the commands `security.yml` runs)
29. `./scripts/tests/check_changelog_entry.sh` (CHANGELOG structure; the per-PR
   "code changed → needs a `[Unreleased]` entry" leg only runs in CI)

Keep this list in sync with `security.yml`. It drifted twice — once silently
dropping seven gates, later missing `check_site_cache_config.sh` — the same
false-confidence failure the guardrails exist to prevent; step 27 now fails CI
on any difference, in either direction.

If everything passes, say so explicitly. If something fails, summarize what
broke and the most likely fix. Do not commit or push.
