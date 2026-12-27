#!/usr/bin/env bash
# Asserts the invariants the Lua delivery chain depends on.
#
# Lua modules ship ONLY as /var/lib/cfm/lua/*, owned by the package, so that an
# upgrade installs new modules, refreshes changed ones and REMOVES the ones a
# release dropped. Every link is load-bearing and none of it had a test — which
# is how an unfiltered `cp -a configs` shipped a duplicate copy of every module
# inside each rpm for months, feeding a postinst loop that re-copied it over the
# files rpm had just installed correctly.
#
# Static assertions on the build definitions: they cannot replace a real package
# build (no rpmbuild/fakeroot in CI), but they pin the mistakes that have
# actually happened here. Each one below was verified by reintroducing its
# failure mode and confirming this script rejects it.
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }

MK=Makefile
SPEC=packaging/rpm/SPECS/cfm.spec
POSTINST=packaging/debian/DEBIAN/postinst

# rpm/shell comments must never satisfy an assertion — an earlier version of
# this file passed on a commented-out %files entry.
#
# Match the stripped text via a MATERIALISED variable + here-string, never
# `uncommented "$F" | grep -q …`: under `set -o pipefail`, a `grep -q` that hits
# closes the pipe on the first match, the upstream `sed` racing to write the
# rest of the file takes SIGPIPE ("sed: couldn't flush stdout: Broken pipe"),
# and pipefail then fails the pipeline even though the pattern WAS found — a
# scheduling-dependent false FAIL that slipped past local runs and bit on CI.
# Capturing `sed`/`awk` output first lets the producer finish before grep reads.
uncommented() { sed 's/[[:space:]]*#.*$//' "$1"; }

SPEC_NC="$(uncommented "$SPEC")"

# ── 1. Every rsync into the Lua payload uses --delete ──────────────────────
# This is THE guarantee that a module deleted from the repo leaves the package
# (the deb target additionally wipes PKGROOT first; stage-pkgroot, which the
# rpm path uses, does not — so --delete is what both rely on).
mapfile -t lua_rsyncs < <(grep -nE 'rsync .*\$\(PKGROOT\)/var/lib/cfm/lua/' "$MK" || true)
[ "${#lua_rsyncs[@]}" -gt 0 ] || fail \
  "no rsync stages \$(CONFIG_DIR)/lua/ into \$(PKGROOT)/var/lib/cfm/lua/ — the Lua payload would ship stale or empty"
for line in "${lua_rsyncs[@]}"; do
  case "$line" in
    *--delete*) ;;
    *) fail "Makefile:${line%%:*} stages the Lua payload without --delete — a module deleted from the repo would survive in the package" ;;
  esac
done

# ── 2. Every rsync into the reference-config tree excludes lua/ ────────────
# A second copy there is what the retired postinst loop used to copy FROM.
mapfile -t cfg_rsyncs < <(grep -nE 'rsync .*\$\(PKGROOT\)/usr/share/cfm/configs/' "$MK" || true)
[ "${#cfg_rsyncs[@]}" -gt 0 ] || fail "no rsync stages the reference configs — check the Makefile"
for line in "${cfg_rsyncs[@]}"; do
  case "$line" in
    *'--exclude "lua/"'*) ;;
    *) fail "Makefile:${line%%:*} copies configs/ into usr/share/cfm/configs/ WITHOUT --exclude \"lua/\" — that ships a duplicate copy of every Lua module" ;;
  esac
done

# ── 3. The rpm %install must not undo rule 2 ───────────────────────────────
# %install re-copies %{projectroot}/configs over the staged tree, unfiltered.
# Required unconditionally: harmless if that copy is ever removed, and NOT
# gated on matching the copy's exact quoting (which made this check vacuous).
grep -qE 'rm -rf .*\{buildroot\}.*(_datadir\}|/usr/share)/cfm/configs/lua' <<<"$SPEC_NC" || fail \
  "%install must rm -rf the Lua tree under the buildroot's cfm/configs — its unfiltered cp -a of configs/ otherwise ships every module a second time"

# ── 4. The rpm takes /var from the staged tree (where --delete applied) ────
grep -qE 'cp -a .*\{pkgroot\}/var' <<<"$SPEC_NC" || fail \
  "%install must populate /var from %{pkgroot} — that is the only tree where the --delete staging applied"

# ── 5. %files OWNS each Lua file — this is what removes dropped modules ────
# Body lines start with file-attribute directives (%attr/%dir/%config), so the
# section can only end on a real section keyword.
files_body="$(awk '/^%files([[:space:]]|$)/{f=1;next}
         f&&/^%(package|description|prep|build|install|check|clean|pre|post|preun|postun|posttrans|triggerin|changelog)([[:space:]]|$)/{f=0}
         f' <<<"$SPEC_NC")"
grep -qE '(^|[[:space:]])(/var/lib/cfm/lua/\*|%\{_sharedstatedir\}/cfm/lua/\*)[[:space:]]*$' <<<"$files_body" \
  || fail "the %files section must own /var/lib/cfm/lua/* — unowned files are never removed on upgrade, so a retired module lingers on every node forever"

# ── 6. Nothing reintroduces a second delivery path ────────────────────────
# The postinst loop that copied from /usr/share/cfm/configs/lua was removed
# 2026-09-22. No shipped script may read that path again, in any spelling.
for f in "$POSTINST" "$SPEC" scripts/package-proxy-config-deploy.sh \
         scripts/install-edge.sh; do
  [ -f "$f" ] || continue
  # A line that DELETES the path is the fix, not the failure — only reads count.
  # grep -vE reads every line (no early close), so this inner pipe can't SIGPIPE;
  # the final match is a here-string, so grep -q can't close a pipe on sed either.
  reads="$(uncommented "$f" | grep -vE '(^|[[:space:]])rm[[:space:]]+-[rf]' || true)"
  if grep -qE '(share/cfm/configs/lua|share/cfm/lua|\{_datadir\}/cfm/configs/lua)' <<<"$reads"; then
    fail "$f reads a packaged Lua source path outside a comment — Lua has exactly one delivery path (/var/lib/cfm/lua, via the package manager)"
  fi
done

# ── 7. A failed edge reload after the upgrade is loud, never silent ──────
# The delivered Lua is live only once the edge reloads. On rigel (2026-12-08)
# every reload failed (status=226/NAMESPACE) and `systemctl reload … || true`
# let the upgrade succeed in silence: the edge ran the old Lua for 8 hours.
# The package's reload names the failure and the check that will keep warning
# (edge_health edge-reload-stale), and never falls back to a HUP of the master,
# which would hide a unit that cannot reload.
for f in "$POSTINST" "$SPEC"; do
  body="$(uncommented "$f")"
  grep -qE 'systemctl reload "\$svc"[[:space:]]*\|\|[[:space:]]*true' <<<"$body" \
    && fail "$f swallows a failed edge reload (systemctl reload ... || true): print the warning instead"
  grep -qE 'if ! systemctl reload "\$svc"; then' <<<"$body" \
    || fail "$f must check the edge reload's exit status (if ! systemctl reload \"\$svc\"; then)"
  grep -qF 'edge-reload-stale' <<<"$body" \
    || fail "$f's failed-reload warning must name the check that keeps warning (edge-reload-stale)"
  grep -qE 'kill[[:space:]]+-(HUP|1|s[[:space:]]*HUP)' <<<"$body" \
    && fail "$f HUPs a process: a failed reload must stay visible, never be worked around"
done

# ── 8. A refused deploy never leaves an edge without its certificate Lua ──
# sslcollector.lua left the package (edge-native/0002-certificate-store). rpm
# erases it after %post and dpkg before postinst. An upgrade never refuses a
# node for it: %pre / preinst keep a copy, and cfm-lua-certs-settle.sh puts it
# back only when the live config still loads it.
PREINST=packaging/debian/DEBIAN/preinst
SETTLE=scripts/cfm-lua-certs-settle.sh
keep_of() { sed -n '/^# cfm-lua-certs-keep: begin/,/^# cfm-lua-certs-keep: end/p' "$1"; }
keep="$(keep_of "$SPEC")"
[ -n "$keep" ] || fail "$SPEC has no cfm-lua-certs-keep"
[ "$keep" = "$(keep_of "$PREINST")" ] || fail "cfm-lua-certs-keep differs between $SPEC and $PREINST"
[ "$(grep -c '^cfm_lua_certs_keep$' <<<"$keep")" = 1 ] || fail "cfm-lua-certs-keep is not called"
section() { awk -v s="%$1" '$0==s{f=1;next} /^%(prep|build|install|pre|post|preun|postun|posttrans|triggerpostun|files|changelog)([[:space:]]|$)/{f=0} f' "$SPEC"; }
grep -qF 'cfm-lua-certs-keep: begin' <<<"$(section pre)" || fail "$SPEC: cfm-lua-certs-keep is not in %pre"
grep -qF '/usr/share/cfm/scripts/cfm-lua-certs-settle.sh || true' <<<"$(section "triggerpostun -- cfm")" \
  || fail "$SPEC: %triggerpostun -- cfm must run cfm-lua-certs-settle.sh (rpm erases the file after %post; cfm-edge's %posttrans may restart the edge before ours)"
[ -x "$SETTLE" ] || fail "$SETTLE is not executable: its callers would skip it"
# the packages call both with no argument: the defaults are the real paths
for want in '${1:-/etc/cfm-edge}' '${2:-/var/lib/cfm/lua}/sslcollector.lua' '${3:-/var/lib/cfm/sslcollector.lua.kept}'; do
  grep -qF "$want" <<<"$keep" && grep -qF "$want" "$SETTLE" || fail "cfm-lua-certs-keep and $SETTLE must both default to $want"
done
grep -B99 -m1 'cfm-lua-certs-keep: begin' "$PREINST" | grep -qE '^[[:space:]]*exit' && fail "$PREINST exits before cfm-lua-certs-keep"
line_of() { grep -nF "$1" "$POSTINST" | tail -1 | cut -d: -f1; }
d="$(line_of '/usr/share/cfm/scripts/package-proxy-config-deploy.sh || true')"
t="$(line_of '/usr/share/cfm/scripts/cfm-lua-certs-settle.sh || true')"
r="$(line_of 'if ! systemctl reload "$svc"; then')"
[ -n "$d" ] && [ -n "$t" ] && [ -n "$r" ] && [ "$d" -lt "$t" ] && [ "$t" -lt "$r" ] \
  || fail "$POSTINST must run cfm-lua-certs-settle.sh after the config deploy and before the edge reload"
G="$(mktemp -d)"; trap 'rm -rf "$G"' EXIT
grep -v '^cfm_lua_certs_keep$' <<<"$keep" >"$G/keep.sh"
mkdir "$G/bin"; printf '#!/bin/sh\necho "$1" >"%s/owner"\n' "$G" >"$G/bin/chown"; chmod +x "$G/bin/chown"
mkdir "$G/noread"; printf '#!/bin/sh\nexit 2\n' >"$G/noread/grep"; chmod +x "$G/noread/grep"
LUA_CONF='    ssl_certificate_by_lua_block { local sc = require "sslcollector"; sc.set_cert() }'
NEW_CONF='    cfm_certs_shadow /x/dump.json own=on; # no "sslcollector"'
# settle_case WANT(gone|back|lost) WHAT OLD-MAIN MAIN-AFTER PANEL-AFTER [nolua|kept|stays|nocopy|badcopy|noread]
# OLD-MAIN: the live config at %pre. nolua: no file then; kept: only the copy of
# an upgrade cut short; stays: the package manager does not erase it (one put
# back by an earlier upgrade is nobody's); nocopy: the copy is gone too; badcopy: it cannot be read;
# noread: the live config cannot be read.
settle_case() {
  local C got=gone P="$G/bin:$PATH"
  C="$(mktemp -d "$G/case.XXXXXX")"; mkdir "$C/etc" "$C/lua"
  case "${6:-}" in nolua) ;; kept) echo store >"$C/kept" ;; *) echo store >"$C/lua/sslcollector.lua" ;; esac
  [ "$3" = - ] || printf '%s\n' "$3" >"$C/etc/nginx.conf"
  PATH="$G/bin:$PATH" sh -ec ". '$G/keep.sh'; cfm_lua_certs_keep '$C/etc' '$C/lua' '$C/kept'" || fail "cfm-lua-certs-keep: $2: it stopped the upgrade"
  [ "${6:-}" = stays ] || rm -f "$C/lua/sslcollector.lua"
  case "${6:-}" in nocopy) rm -f "$C/kept" ;; badcopy) rm -f "$C/kept"; mkdir "$C/kept" ;; noread) P="$G/noread:$G/bin:$PATH" ;; esac
  [ "$4" = - ] || printf '%s\n' "$4" >"$C/etc/nginx.conf"
  [ "$5" = - ] || printf '%s\n' "$5" >"$C/etc/cfm-panel-listeners.conf"
  PATH="$P" sh "$SETTLE" "$C/etc" "$C/lua" "$C/kept" >"$C/out" 2>&1 || fail "$SETTLE: $2: it failed the upgrade"
  [ ! -e "$C/lua/sslcollector.lua" ] || got=back
  [ "$got" = "${1/lost/gone}" ] || fail "$SETTLE: $2: got $got, want $1 ($(cat "$C/out"))"
  case "$1" in
    back) grep -qx store "$C/lua/sslcollector.lua" || fail "$SETTLE: $2: not the kept file"
          [ "${6:-}" = stays ] || [ "$(stat -c %a "$C/lua/sslcollector.lua") $(cat "$G/owner")" = "640 root:cfm" ] || fail "$SETTLE: $2: the edge workers (group cfm) cannot read it"
          grep -q 'package-proxy-config-deploy.sh' "$C/out" || fail "$SETTLE: $2: it does not say what to do" ;;
    lost) grep -q 'systemctl reload' "$C/out" && fail "$SETTLE: $2: it must not offer a reload"
          grep -q 'do NOT reload' "$C/out" || fail "$SETTLE: $2: it must say that the file is missing" ;;
    gone) [ ! -e "$C/kept" ] || fail "$SETTLE: $2: the copy is left behind"
          [ ! -s "$C/out" ] || fail "$SETTLE: $2: a normal upgrade must say nothing ($(cat "$C/out"))" ;;
  esac
}
settle_case gone "a new node"                               -           -           -           nolua
settle_case gone "a node on this config already"            "$NEW_CONF" "$NEW_CONF" -           nolua
settle_case gone "no edge config"                           -           -           -
settle_case gone "from the Lua store, deployed"             "$LUA_CONF" "$NEW_CONF" "$NEW_CONF"
settle_case back "from the Lua store, the deploy refused"   "$LUA_CONF" "$LUA_CONF" -
settle_case back "only the panel file is still the old one" "$LUA_CONF" "$NEW_CONF" "$LUA_CONF"
settle_case back "refused, and refused again"               "$LUA_CONF" "$LUA_CONF" -           stays
settle_case gone "refused before, deployed now"             "$LUA_CONF" "$NEW_CONF" -           stays
settle_case back "cut short, then refused"                  "$LUA_CONF" "$LUA_CONF" -           kept
settle_case gone "cut short, then deployed"                 "$LUA_CONF" "$NEW_CONF" -           kept
settle_case lost "refused, and no copy"                     "$LUA_CONF" "$LUA_CONF" -           nocopy
settle_case lost "refused, and the copy cannot be read"     "$LUA_CONF" "$LUA_CONF" -           badcopy
settle_case back "the live config cannot be read"           "$LUA_CONF" "$NEW_CONF" -           noread

echo "OK: package Lua delivery invariants hold"
