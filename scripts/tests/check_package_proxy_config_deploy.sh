#!/usr/bin/env bash
set -euo pipefail

# A guardrail that cannot run its own matcher must FAIL, never report OK.
# check_cli_transport.sh used to pipe `rg ... || true`, so on a runner without
# ripgrep it read zero matches and printed success while a real violation sat
# in the tree (found 2026-09-22).
command -v rg >/dev/null 2>&1 || {
  echo "FAIL: ripgrep (rg) is required by $(basename "$0") and is not installed" >&2
  exit 1
}


tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# The helper stages inside the engine's own config dir, never under TMPDIR:
# point TMPDIR at a directory that does not exist to prove it.
export TMPDIR="$tmp/no-such-tmpdir"

configs="$tmp/configs"
edge2_conf="$tmp/edge2-conf"
cfmedge_conf="$tmp/cfmedge-sidecars"
edge2_dst_dir="$tmp/edge2-dst"
cfmedge_dst_dir="$tmp/cfmedge-dst"
bin_dir="$tmp/bin"
mkdir -p "$configs" "$edge2_conf" "$cfmedge_conf" "$edge2_dst_dir" "$cfmedge_dst_dir" "$bin_dir"
# The deploy runs `cfm edge body default` for an adopted cfm-edge: never the
# real cfm here (it would write the live /etc/cfm-edge), a no-op stub. Where
# the deploy calls it is checked structurally below (the adopted branch,
# before process_engine, never failing the deploy).
cat >"$bin_dir/cfm-body-default-stub" <<'STUB'
#!/bin/sh
exit 0
STUB
chmod +x "$bin_dir/cfm-body-default-stub"
CFM_BODY_DEFAULT_CLI="$bin_dir/cfm-body-default-stub"
export CFM_BODY_DEFAULT_CLI

cat >"$configs/edge2.conf" <<'CONF'
events {}
http { include challenge_waf_bypass.conf; }
CONF
cat >"$configs/cfm-edge.conf" <<'CONF'
events {}
http { include trusted_proxies.conf; }
CONF
cat >"$configs/trusted_proxies.conf" <<'CONF'
127.0.0.1/32 1;
CONF
cat >"$configs/challenge_waf_bypass.conf" <<'CONF'
4.150.142.218/32 1;
CONF
cat >"$configs/cfm-panel-listeners.conf.in" <<'CONF'
# @ENGINE@ listener template
# Install path: @LISTENER_DEST@
CONF

# Fake engines (process_engine is engine-agnostic, so most cases below run it
# for a test-only engine "edge2" with fake-engine): -T = test + print "# configuration file PATH:" for the main
# config and each file it includes (one simple `include PATH;` per line,
# relative to the -c file's dir, globs expanded), failing on a missing file or
# one marked BROKEN. The include FORMS a real engine resolves (globs in the
# live dir, //, ./, comments, two-line includes...) are tested against a REAL
# nginx further down, not against this.
cat >"$bin_dir/fake-dump.sh" <<'EOF_FD'
fake_dump() { # MAIN RECORD
  fd_dir=$(dirname "$1")
  printf '# configuration file %s:\n' "$1"
  sed -n 's/^[[:space:]]*include[[:space:]][[:space:]]*\([^;]*\);.*$/\1/p' "$1" | while read -r inc; do
    case "$inc" in /*) ;; *) inc=$fd_dir/$inc ;; esac
    for f in $inc; do
      printf 'include %s\n' "$f" >> "$2"
      [ -f "$f" ] || exit 1
      ! grep -q BROKEN "$f" || exit 1
      printf '# configuration file %s:\n' "$f"
    done
  done
}
EOF_FD

cat >"$bin_dir/fake-engine" <<'EOF_FAKE'
#!/bin/sh
. "$(dirname "$0")/fake-dump.sh"
[ "$1" = "-h" ] && { echo "  -T            : test configuration, dump it and exit"; exit 0; }
printf '%s\n' "$*" >> "$FAKE_ENGINE_ARGS"
[ "$1" = "-T" ] && [ "$2" = "-c" ] && [ -f "$3" ] || exit 1
fake_dump "$3" "$FAKE_ENGINE_ARGS.includes" || exit 1
[ "${FAKE_ENGINE_FAIL:-0}" = "1" ] && exit 1
exit 0
EOF_FAKE
chmod 0755 "$bin_dir/fake-engine"

cat >"$bin_dir/fake-cfmedge" <<'EOF_FAKE'
#!/bin/sh
. "$(dirname "$0")/fake-dump.sh"
[ "$1" = "-h" ] && { echo "  -T            : test configuration, dump it and exit"; exit 0; }
printf '%s\n' "$*" >> "$FAKE_CFMEDGE_ARGS"
[ "$1" = "-T" ] && [ "$2" = "-c" ] && [ -f "$3" ] || exit 1
fake_dump "$3" "$FAKE_CFMEDGE_ARGS.includes" || exit 1
EOF_FAKE
chmod 0755 "$bin_dir/fake-cfmedge"

# An engine that passes the test but prints no file list (a dump write that
# failed silently, e.g. on a full disk), and one too old to have -T.
cat >"$bin_dir/fake-nolist" <<'EOF_FAKE'
#!/bin/sh
[ "$1" = "-h" ] && { echo "  -T            : test configuration, dump it and exit"; exit 0; }
exit 0
EOF_FAKE
cat >"$bin_dir/fake-old" <<'EOF_FAKE'
#!/bin/sh
[ "$1" = "-h" ] && { echo "  -t            : test configuration and exit"; exit 0; }
[ "$1" = "-t" ] && exit 0
echo "nginx: invalid option: \"$1\"" >&2; exit 1
EOF_FAKE
chmod 0755 "$bin_dir/fake-nolist" "$bin_dir/fake-old"

# A REAL nginx (CI installs it): the one engine whose include resolution the
# helper's `-T` check must agree with. Wrapped so it logs to stderr and uses a
# scratch prefix and pid path (Ubuntu's build compiles in /run/nginx.pid,
# which -t opens), so it runs unprivileged and touches nothing on the host.
# A guardrail that cannot run its matcher must FAIL (CLAUDE.md §5).
command -v nginx >/dev/null 2>&1 || { echo "FAIL: nginx is required by $(basename "$0") (CI: apt-get install nginx)" >&2; exit 1; }
mkdir -p "$tmp/nginx-prefix/logs"
cat >"$bin_dir/real-nginx" <<EOF_RN
#!/bin/sh
exec $(command -v nginx) -e stderr -p "$tmp/nginx-prefix" -g "pid $tmp/nginx-prefix/nginx.pid;" "\$@"
EOF_RN
chmod 0755 "$bin_dir/real-nginx"

cat >"$bin_dir/systemctl" <<'EOF_SYSTEMCTL'
#!/bin/sh
case "$1 $2 $3" in
  "is-active --quiet edge2.service") [ "${FAKE_ENGINE_ACTIVE:-0}" = "1" ] && exit 0 || exit 3 ;;
  "is-active --quiet cfm-edge.service") [ "${FAKE_CFMEDGE_ACTIVE:-0}" = "1" ] && exit 0 || exit 3 ;;
  "is-active cfm-edge.service ")
    st=${FAKE_CFMEDGE_STATE:-}
    [ -n "$st" ] || { [ "${FAKE_CFMEDGE_ACTIVE:-0}" = "1" ] && st=active || st=inactive; }
    printf '%s\n' "$st"; [ "$st" = active ] && exit 0 || exit 3 ;;
  "list-unit-files edge2.service --no-legend") printf '%s\n' "edge2.service enabled"; exit 0 ;;
  "list-unit-files cfm-edge.service --no-legend") printf '%s\n' "cfm-edge.service disabled"; exit 0 ;;
esac
exit 1
EOF_SYSTEMCTL
chmod 0755 "$bin_dir/systemctl"
# pgrep shim: a running cfm-edge process only when FAKE_CFMEDGE_PROC=1 (the
# host's own processes must never decide a test).
cat >"$bin_dir/pgrep" <<'EOF_PGREP'
#!/bin/sh
[ "$*" = "-x cfm-edge" ] && [ "${FAKE_CFMEDGE_PROC:-0}" = "1" ] && exit 0
exit 1
EOF_PGREP
chmod 0755 "$bin_dir/pgrep"

cat >"$bin_dir/openssl" <<'EOF_OPENSSL'
#!/bin/sh
key_file=
cert_file=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -keyout)
      shift
      key_file=$1
      ;;
    -out)
      shift
      cert_file=$1
      ;;
  esac
  shift
done
[ -n "$key_file" ] || exit 1
[ -n "$cert_file" ] || exit 1
mkdir -p "$(dirname "$key_file")" "$(dirname "$cert_file")"
printf '%s\n' 'fake key' >"$key_file"
printf '%s\n' 'fake cert' >"$cert_file"
exit 0
EOF_OPENSSL
chmod 0755 "$bin_dir/openssl"

cat >"$bin_dir/chown" <<'EOF_CHOWN'
#!/bin/sh
exit 0
EOF_CHOWN
chmod 0755 "$bin_dir/chown"

# mv shim: fail a rename whose target ends in $FAKE_MV_FAIL (to exercise the
# rollback), otherwise the real mv. With FAKE_MV_ONCE set to a path, only the
# first such rename fails (the rollback's rename to the same name works).
real_mv=$(command -v mv)
cat >"$bin_dir/mv" <<EOF_MV
#!/bin/sh
for last do :; done
# FAKE_MV_FAIL_FROM: fail a rename whose SOURCE contains it (only when the
# target is a live name, i.e. not *.cfm-restore-failed.*, unless
# FAKE_MV_FAIL_KEEP is also set).
if [ -n "\${FAKE_MV_FAIL_FROM:-}" ]; then
  for a do
    case "\$a" in *"\$FAKE_MV_FAIL_FROM"*)
      [ "\$a" = "\$last" ] && continue
      case "\$last" in *.cfm-restore-failed.*) [ -n "\${FAKE_MV_FAIL_KEEP:-}" ] && exit 1 ;; *) exit 1 ;; esac ;;
    esac
  done
fi
if [ -n "\${FAKE_MV_FAIL:-}" ]; then
  case "\$last" in
    *"\$FAKE_MV_FAIL")
      if [ -z "\${FAKE_MV_ONCE:-}" ] || [ ! -e "\$FAKE_MV_ONCE" ]; then
        [ -n "\${FAKE_MV_ONCE:-}" ] && : >"\$FAKE_MV_ONCE"
        exit 1
      fi ;;
  esac
fi
$real_mv "\$@" || exit \$?
# FAKE_MV_KILL_AFTER: after a rename whose target ends in it, TERM the helper
# (every time; with FAKE_MV_KILL_ONCE set to a path, only the first time).
if [ -n "\${FAKE_MV_KILL_AFTER:-}" ]; then
  case "\$last" in *"\$FAKE_MV_KILL_AFTER")
    if [ -z "\${FAKE_MV_KILL_ONCE:-}" ] || [ ! -e "\$FAKE_MV_KILL_ONCE" ]; then
      [ -n "\${FAKE_MV_KILL_ONCE:-}" ] && : >"\$FAKE_MV_KILL_ONCE"
      kill -TERM "\$PPID"
    fi ;;
  esac
fi
exit 0
EOF_MV
chmod 0755 "$bin_dir/mv"

# cp shim: FAKE_CP_KILL_AFTER - after a copy whose target contains it, TERM
# the helper (a signal landing right after the main config's backup).
real_cp=$(command -v cp)
cat >"$bin_dir/cp" <<EOF_CP
#!/bin/sh
for last do :; done
$real_cp "\$@" || exit \$?
if [ -n "\${FAKE_CP_KILL_AFTER:-}" ]; then
  case "\$last" in *"\$FAKE_CP_KILL_AFTER"*) kill -TERM "\$PPID" ;; esac
fi
exit 0
EOF_CP
chmod 0755 "$bin_dir/cp"

# install shim: drop -o/-g so the test also runs unprivileged (the CI runner is
# not root); everything else goes to the real install.
real_install=$(command -v install)
cat >"$bin_dir/install" <<EOF_INSTALL
#!/bin/sh
# FAKE_INSTALL_FAIL: fail an install whose target contains it.
for last do :; done
if [ -n "\${FAKE_INSTALL_FAIL:-}" ]; then
  case "\$last" in *"\$FAKE_INSTALL_FAIL"*) exit 1 ;; esac
fi
n=\$#
while [ "\$n" -gt 0 ]; do
  a=\$1; shift; n=\$((n - 1))
  case "\$a" in
    -o|-g) shift; n=\$((n - 1)) ;;
    *) set -- "\$@" "\$a" ;;
  esac
done
exec $real_install "\$@"
EOF_INSTALL
chmod 0755 "$bin_dir/install"
real_rm=$(command -v rm)
cat >"$bin_dir/rm" <<EOF_RM
#!/bin/sh
# FAKE_RM_FAIL: refuse to remove a path containing it (an immutable file).
if [ -n "\${FAKE_RM_FAIL:-}" ]; then
  for a do case "\$a" in *"\$FAKE_RM_FAIL"*) echo "rm: cannot remove '\$a': Operation not permitted" >&2; exit 1 ;; esac; done
fi
exec $real_rm "\$@"
EOF_RM
chmod 0755 "$bin_dir/rm"

# Load only helper functions so this test can pass temp destinations without
# touching system edge paths. The helper's top-level
# `deploy_logrotate_config` call is dropped too: run as root it would deploy
# the packaged logrotate config onto the live system (CLAUDE.md §5).
# Only the definitions: cut at the first top-level statement, so sourcing
# functions.sh never runs the live logrotate deploy or takes the live lock.
awk '/^deploy_logrotate_config$/{exit} {print}' scripts/package-proxy-config-deploy.sh >"$tmp/functions.sh"
if rg -q '^(if |trap |acquire_deploy_lock |process_engine |(ensure_fallback_cert_if_missing|deploy_logrotate_config|print_proxy_config_summary)$)' "$tmp/functions.sh"; then
  echo "FAIL: functions.sh runs top-level statements; the cut point moved" >&2; exit 1
fi
rg -q '^deploy_logrotate_config$' "$tmp/functions.sh" && { echo "FAIL: functions.sh still calls deploy_logrotate_config" >&2; exit 1; }

# The fallback cert, via the function: running the whole script here would
# find a real cfm-edge on a host that has one (find_first_executable also
# looks in /usr/sbin) and deploy into its live dirs.
fallback_cert_dir="$tmp/fallback-certs"
fallback_output=$(
  PATH="$bin_dir:/usr/bin:/bin" \
  CFM_CONFIG_DIR="$configs" \
  CFM_FALLBACK_CERT_DIR="$fallback_cert_dir" \
  sh -c '. "$1"; ensure_fallback_cert_if_missing' sh "$tmp/functions.sh"
)

if ! printf '%s\n' "$fallback_output" | rg -q "CFM proxy config: created self-signed fallback cert: $fallback_cert_dir/fullchain\.pem"; then
  echo "FAIL: expected fallback certificate creation log" >&2
  printf '%s\n' "$fallback_output" >&2
  exit 1
fi

for f in "$fallback_cert_dir/fullchain.pem" "$fallback_cert_dir/privkey.pem"; do
  [ -s "$f" ] || { echo "FAIL: expected fallback cert file missing or empty: $f" >&2; exit 1; }
  mode="$(stat -c %a "$f")"
  if [ "$mode" != "640" ]; then
    echo "FAIL: expected fallback cert mode 640 for $f, got $mode" >&2
    exit 1
  fi
done

active_cfmedge_output=$(
  PATH="$bin_dir:$PATH" \
  CFM_CONFIG_DIR="$configs" \
  FAKE_CFMEDGE_ACTIVE=1 \
  FAKE_CFMEDGE_ARGS="$tmp/cfmedge-t.args" \
  sh -c '. "$1";
    process_engine cfm-edge "$2" "$3" "$4" "$5" cfm-edge.service "systemctl reload cfm-edge";
    print_proxy_config_summary' sh \
    "$tmp/functions.sh" \
    "$bin_dir/fake-cfmedge" \
    "$configs/cfm-edge.conf" \
    "$cfmedge_dst_dir/nginx.conf" \
    "$cfmedge_conf"
)

if ! printf '%s\n' "$active_cfmedge_output" | rg -q 'CFM proxy config: testing cfm-edge config with: .*/fake-cfmedge -T -c .*/\.cfm-proxy-stage\.[^/]+/main\.conf \(packaged .*/configs/cfm-edge\.conf \+ new sidecars\)'; then
  echo "FAIL: expected cfm-edge main config test command in output" >&2
  printf '%s\n' "$active_cfmedge_output" >&2
  exit 1
fi

if ! printf '%s\n' "$active_cfmedge_output" | rg -q 'CFM proxy config: cfm-edge service is active: cfm-edge.service'; then
  echo "FAIL: expected active cfm-edge service status in output" >&2
  printf '%s\n' "$active_cfmedge_output" >&2
  exit 1
fi

if printf '%s\n' "$active_cfmedge_output" | rg -q 'deployed cfm-edge config; reload with:'; then
  echo "FAIL: cfm-edge must not receive per-engine reload guidance before summary" >&2
  printf '%s\n' "$active_cfmedge_output" >&2
  exit 1
fi

for want in 'cfm-edge: detected, active, config deployed' \
    'Active edge: cfm-edge' 'Reload active edge with: systemctl reload cfm-edge'; do
  if ! printf '%s\n' "$active_cfmedge_output" | rg -qF "$want"; then
    echo "FAIL: cfm-edge summary lacks: $want" >&2
    printf '%s\n' "$active_cfmedge_output" >&2
    exit 1
  fi
done

actual_args="$(cat "$tmp/cfmedge-t.args")"
case "$actual_args" in
  "-T -c "*/.cfm-proxy-stage.*/main.conf) ;;
  *) echo "FAIL: expected fake cfm-edge args '-T -c <stage>/main.conf', got '$actual_args'" >&2; exit 1 ;;
esac
if ls -A "$cfmedge_conf" | rg -q 'cfm-proxy-stage'; then
  echo "FAIL: staging dir left behind in $cfmedge_conf:" >&2; ls -A "$cfmedge_conf" >&2; exit 1
fi

if printf '%s\n' "$active_cfmedge_output" | rg -q -- '-c .*((trusted_proxies|challenge_waf_bypass)\.conf|cfm-panel-listeners\.conf)'; then
  echo "FAIL: helper output must not test sidecar include files with -c" >&2
  printf '%s\n' "$active_cfmedge_output" >&2
  exit 1
fi

for f in \
  "$cfmedge_conf/trusted_proxies.conf" \
  "$cfmedge_conf/challenge_waf_bypass.conf" \
  "$cfmedge_conf/cfm-panel-listeners.conf" \
  "$cfmedge_dst_dir/nginx.conf"; do
  [ -f "$f" ] || { echo "FAIL: expected deployed file missing: $f" >&2; exit 1; }
done

inactive_output=$(
  PATH="$bin_dir:$PATH" \
  CFM_CONFIG_DIR="$configs" \
  FAKE_CFMEDGE_ACTIVE=0 \
  FAKE_CFMEDGE_ARGS="$tmp/cfmedge-inactive.args" \
  sh -c '. "$1";
    process_engine cfm-edge "$2" "$3" "$4" "$5" cfm-edge.service "systemctl reload cfm-edge";
    print_proxy_config_summary' sh \
    "$tmp/functions.sh" \
    "$bin_dir/fake-cfmedge" \
    "$configs/cfm-edge.conf" \
    "$tmp/inactive-cfmedge-dst/nginx.conf" \
    "$tmp/inactive-cfmedge-conf"
)

if ! printf '%s\n' "$active_cfmedge_output$inactive_output" | rg -q 'CFM proxy config: cfm-edge service is installed but not active: cfm-edge.service'; then
  echo "FAIL: expected installed-but-inactive cfm-edge service status in output" >&2
  printf '%s\n' "$inactive_output" >&2
  exit 1
fi

if ! printf '%s\n' "$inactive_output" | rg -q 'Active edge: none detected'; then
  echo "FAIL: expected inactive-services summary to report no active edge" >&2
  printf '%s\n' "$inactive_output" >&2
  exit 1
fi

if ! printf '%s\n' "$inactive_output" | rg -q 'No active edge reload needed'; then
  echo "FAIL: expected inactive-services summary to skip reload guidance" >&2
  printf '%s\n' "$inactive_output" >&2
  exit 1
fi

# OpenResty and Angie are no longer deployed to (2026-12-13): the top level
# names each loudly when it is still installed or running, never silently.
for old in 'warn_unsupported_edge Angie angie.service angie ' 'warn_unsupported_edge OpenResty openresty.service openresty '; do
  rg -qF "$old" scripts/package-proxy-config-deploy.sh || { echo "FAIL: the deploy no longer warns about a leftover edge: $old" >&2; exit 1; }
done
if [ "$(rg -c '^    process_engine \\$' scripts/package-proxy-config-deploy.sh)" != 1 ]; then
  echo "FAIL: the deploy must call process_engine for cfm-edge only" >&2; exit 1
fi
warn_out=$(PATH="$bin_dir:$PATH" sh -c '. "$1"; '"$(awk '/^warn_unsupported_edge\(\)/,/^}/' scripts/package-proxy-config-deploy.sh)"'
  warn_unsupported_edge OpenResty openresty.service no-such-openresty "$2"; echo ---' sh "$tmp/functions.sh" "$bin_dir/fake-cfmedge")
printf '%s\n' "$warn_out" | rg -qF 'WARNING: CFM proxy config: OpenResty found' \
  || { echo "FAIL: a leftover OpenResty binary must be warned about" >&2; printf '%s\n' "$warn_out" >&2; exit 1; }
warn_out=$(PATH="$bin_dir:$PATH" sh -c '. "$1"; '"$(awk '/^warn_unsupported_edge\(\)/,/^}/' scripts/package-proxy-config-deploy.sh)"'
  warn_unsupported_edge OpenResty openresty.service no-such-openresty /nonexistent/openresty; echo ---' sh "$tmp/functions.sh")
[ "$warn_out" = "---" ] || { echo "FAIL: no OpenResty (no binary, unit inactive) must print nothing" >&2; printf '%s\n' "$warn_out" >&2; exit 1; }

# Only an ADOPTED cfm-edge is deployed: its live nginx.conf must carry the
# adoption token line. The package's placeholder (or a missing file) is left
# alone. The token is pinned to its exact text: every adopted node's live
# config holds it, so a new text would silently un-adopt them all. Never
# "fix" this check by changing the expected line.
marker=$(sed -n "s/^CFMEDGE_ADOPT_MARKER='\(.*\)'$/\1/p" scripts/package-proxy-config-deploy.sh)
[ "$marker" = '# cfm-edge-adopted-by: cfm' ] || { echo "FAIL: CFMEDGE_ADOPT_MARKER changed (or is missing): got '$marker'; it must stay '# cfm-edge-adopted-by: cfm' forever" >&2; exit 1; }
rg -qxF "$marker" configs/cfm-edge.conf || { echo "FAIL: configs/cfm-edge.conf lacks the adoption token line" >&2; exit 1; }
printf '# cfm-edge placeholder\nevents {}\n' >"$tmp/placeholder.conf"
adopt_out=$(sh -c '. "$1"; cfmedge_adopted "$2" && echo adopted; cfmedge_adopted "$3" && echo adopted; cfmedge_adopted "$4" && echo adopted; echo done' sh \
  "$tmp/functions.sh" "$tmp/placeholder.conf" "$tmp/no-such.conf" configs/cfm-edge.conf)
[ "$adopt_out" = "$(printf 'adopted\ndone')" ] || { echo "FAIL: cfmedge_adopted: placeholder/missing must be no, the shipped conf yes; got: $adopt_out" >&2; exit 1; }
# The top-level cfm-edge call (not run by these tests, which source only the
# functions) must gate on adoption and deploy to cfm-edge's own paths.
rg -qF 'if [ -n "$CFMEDGE_BIN" ] && ! cfmedge_adopted /etc/cfm-edge/nginx.conf; then' scripts/package-proxy-config-deploy.sh \
  || { echo "FAIL: the cfm-edge deploy is not gated on adoption" >&2; exit 1; }
# The whole call, in argument order (engine, bin, src, dst, sidecar dir, unit):
# a swapped src/dst would deploy the package's file over CFM's template.
rg -qUF 'process_engine \
        cfm-edge \
        "$CFMEDGE_BIN" \
        "$CFM_CONFIG_DIR/cfm-edge.conf" \
        /etc/cfm-edge/nginx.conf \
        /etc/cfm-edge \
        cfm-edge.service \' scripts/package-proxy-config-deploy.sh \
  || { echo "FAIL: the cfm-edge process_engine call is not engine, bin, cfm-edge.conf, /etc/cfm-edge/nginx.conf, /etc/cfm-edge, cfm-edge.service in that order" >&2; exit 1; }

failure_output=$(
  PATH="$bin_dir:$PATH" \
  CFM_CONFIG_DIR="$configs" \
  FAKE_ENGINE_ARGS="$tmp/engine-fail.args" \
  FAKE_ENGINE_FAIL=1 \
  sh -c '. "$1"; process_engine cfm-edge "$2" "$3" "$4" "$5" cfm-edge.service "systemctl reload cfm-edge"; print_proxy_config_summary' sh \
    "$tmp/functions.sh" \
    "$bin_dir/fake-engine" \
    "$configs/edge2.conf" \
    "$tmp/fail-dst/nginx.conf" \
    "$tmp/fail-conf"
)

if ! printf '%s\n' "$failure_output" | rg -q 'leaving existing sidecars and nginx\.conf unchanged'; then
  echo "FAIL: expected a failed config test to leave nginx.conf unchanged" >&2
  printf '%s\n' "$failure_output" >&2
  exit 1
fi

if printf '%s\n' "$failure_output" | rg -q 'leaving existing cfm-panel-listeners\.conf unchanged'; then
  echo "FAIL: a main config failure must not mention leaving cfm-panel-listeners.conf unchanged" >&2
  printf '%s\n' "$failure_output" >&2
  exit 1
fi

if [ -f "$tmp/fail-dst/nginx.conf" ]; then
  echo "FAIL: the main config should not be deployed after validation failure" >&2
  exit 1
fi

if ! printf '%s\n' "$failure_output" | rg -q 'cfm-edge: detected, inactive, config deploy failed'; then
  echo "FAIL: expected failed cfm-edge deployment state in final summary" >&2
  printf '%s\n' "$failure_output" >&2
  exit 1
fi

if rg -n -- '-t[[:space:]]+-c[[:space:]]+.*(trusted_proxies|challenge_waf_bypass|cfm-panel-listeners)\.conf' scripts/package-proxy-config-deploy.sh >/dev/null; then
  echo "FAIL: package proxy helper must not test sidecar include files as standalone configs" >&2
  exit 1
fi

if rg -n 'skipping deploy because another CFM proxy service is active' scripts/package-proxy-config-deploy.sh >/dev/null; then
  echo "FAIL: package proxy helper must deploy all detected engine configs regardless of active service" >&2
  exit 1
fi

if ! rg -q '/usr/share/cfm/scripts/package-proxy-config-deploy\.sh' packaging/debian/DEBIAN/postinst; then
  echo "FAIL: Debian postinst must call package proxy config deploy helper" >&2
  exit 1
fi

if ! rg -q '/usr/share/cfm/scripts/package-proxy-config-deploy\.sh' packaging/rpm/SPECS/cfm.spec; then
  echo "FAIL: RPM spec must call package proxy config deploy helper" >&2
  exit 1
fi

# ── The live dir is never changed by a failed run ────────────────────────────
# The sidecars are included by the main config. They used to be written into
# the live dir BEFORE the engine test, so a failed test (or main deploy) left
# them live next to the OLD main config and the next edge restart failed on
# them. Now they are staged, tested through a staged main, and renamed in only
# after the test passes.

# mk_pkg DIR LIVE: a packaged config set whose main config includes the three
# sidecars by absolute LIVE path, as the real cfm-edge.conf / edge2.conf do.
mk_pkg() {
  mkdir -p "$1"
  cat >"$1/edge2.conf" <<CONF
events {}
http {
    include $2/trusted_proxies.conf;
    geo \$x {
        include $2/challenge_waf_bypass.conf;
    }
    include $2/cfm-panel-listeners.conf;
}
CONF
  printf '%s\n' 'NEW trusted' >"$1/trusted_proxies.conf"
  printf '%s\n' 'NEW bypass' >"$1/challenge_waf_bypass.conf"
  cp "$configs/cfm-panel-listeners.conf.in" "$1/"
}

# seed_live DIR: previous sidecars + main config (panel listeners absent).
seed_live() {
  mkdir -p "$1"
  printf '%s\n' 'OLD trusted' >"$1/trusted_proxies.conf"
  printf '%s\n' 'OLD bypass' >"$1/challenge_waf_bypass.conf"
  printf '%s\n' 'OLD main' >"$1/nginx.conf"
}

snapshot() { (cd "$1" && for f in $(ls -A | sort); do printf '%s:' "$f"; cksum <"$f"; done); }

run_or() { # PKG LIVE [FAIL]   (env: FAKE_MV_FAIL, FAKE_INSTALL_FAIL)
  PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$1" \
  FAKE_ENGINE_ARGS="$tmp/or-$(basename "$2").args" \
  FAKE_ENGINE_FAIL="${3:-0}" \
  sh -c '. "$1"; process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
    "$tmp/functions.sh" "$bin_dir/fake-engine" "$1/edge2.conf" "$2/nginx.conf" "$2" 2>&1
}

assert_untouched() { # LIVE BEFORE WHAT
  [ "$(snapshot "$1")" = "$2" ] || { echo "FAIL: $3: live dir changed" >&2; ls -la "$1" >&2; exit 1; }
}

# 1. A broken NEW sidecar fails the engine test -> live dir byte-identical.
pkg="$tmp/pkg-broken"; live="$tmp/live-broken"
mk_pkg "$pkg" "$live"; printf '%s\n' 'BROKEN bypass' >"$pkg/challenge_waf_bypass.conf"
seed_live "$live"; before=$(snapshot "$live")
out=$(run_or "$pkg" "$live")
assert_untouched "$live" "$before" "broken new sidecar"
printf '%s\n' "$out" | rg -q 'config test failed; leaving existing sidecars and nginx\.conf unchanged' \
  || { echo "FAIL: broken sidecar must be reported" >&2; printf '%s\n' "$out" >&2; exit 1; }
# ...and the test really read the NEW sidecars from the stage, not the live ones.
rg -q "include .*/\.cfm-proxy-stage\.[^/]+/challenge_waf_bypass\.conf" "$tmp/or-live-broken.args.includes" \
  || { echo "FAIL: the engine test must read the staged sidecars" >&2; cat "$tmp/or-live-broken.args.includes" >&2; exit 1; }
if rg -q "^include $live/[a-z_-]+\\.conf\$" "$tmp/or-live-broken.args.includes"; then
  echo "FAIL: the engine test read a LIVE sidecar" >&2; exit 1
fi

# 2. Engine test itself fails -> live dir byte-identical.
pkg="$tmp/pkg-testfail"; live="$tmp/live-testfail"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
run_or "$pkg" "$live" 1 >/dev/null
assert_untouched "$live" "$before" "failed engine test"

# 2b. The config needs cfm-edge's own certificate store and the binary has no
#     own=: refused before the engine is even asked, live dir byte-identical,
#     and the words say what to upgrade. The symbol present: deployed.
pkg="$tmp/pkg-own"; live="$tmp/live-own"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
printf '%s\n' '    cfm_certs_shadow /x/dump.json blob=on own=on; # c' >>"$pkg/edge2.conf"
rm -f "$tmp/or-live-own.args"
out=$(run_or "$pkg" "$live")
assert_untouched "$live" "$before" "cfm-edge without own="
printf '%s\n' "$out" | rg -q 'too old for this CFM' && printf '%s\n' "$out" | rg -q 'Upgrade cfm-edge, then run:' \
  || { echo "FAIL: an old cfm-edge must be named" >&2; printf '%s\n' "$out" >&2; exit 1; }
[ ! -s "$tmp/or-live-own.args" ] || { echo "FAIL: an old cfm-edge: the engine was asked" >&2; exit 1; }
cp "$bin_dir/fake-engine" "$tmp/fake-engine.keep"
printf '%s\n' '# cfm_certs_own_v1' >>"$bin_dir/fake-engine"
out=$(run_or "$pkg" "$live")
cat "$tmp/fake-engine.keep" >"$bin_dir/fake-engine"
rg -q 'cfm_certs_shadow' "$live/nginx.conf" \
  || { echo "FAIL: a cfm-edge with own= must get the config" >&2; printf '%s\n' "$out" >&2; exit 1; }
printf '%s\n' "$out" | rg -q "cannot check CFM's clearance cookie" \
  || { echo "FAIL: a cfm-edge without cfm_clear_check_v1 must be named" >&2; printf '%s\n' "$out" >&2; exit 1; }
printf '%s\n' '# cfm_certs_own_v1 cfm_clear_check_v1' >>"$bin_dir/fake-engine"
out=$(run_or "$pkg" "$live")
cat "$tmp/fake-engine.keep" >"$bin_dir/fake-engine"
! printf '%s\n' "$out" | rg -q "clearance cookie" \
  || { echo "FAIL: a cfm-edge with it must not be" >&2; printf '%s\n' "$out" >&2; exit 1; }
# a commented directive asks for nothing
pkg="$tmp/pkg-own2"; live="$tmp/live-own2"
mk_pkg "$pkg" "$live"; seed_live "$live"
printf '%s\n' '    # cfm_certs_shadow /x/dump.json own=on;' >>"$pkg/edge2.conf"
run_or "$pkg" "$live" >/dev/null
rg -q 'cfm_certs_shadow' "$live/nginx.conf" || { echo "FAIL: a commented directive was taken for one" >&2; exit 1; }
# the same for the guard of the challenge's cookies
pkg="$tmp/pkg-guard"; live="$tmp/live-guard"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
printf '%s\n' '    cfm_clear_guard on;' >>"$pkg/edge2.conf"
out=$(run_or "$pkg" "$live")
assert_untouched "$live" "$before" "cfm-edge without cfm_clear_guard"
printf '%s\n' "$out" | rg -q 'no cfm_clear_guard' \
  || { echo "FAIL: a cfm-edge without cfm_clear_guard must be named" >&2; printf '%s\n' "$out" >&2; exit 1; }
printf '%s\n' '# cfm_clear_guard' >>"$bin_dir/fake-engine"
run_or "$pkg" "$live" >/dev/null
cat "$tmp/fake-engine.keep" >"$bin_dir/fake-engine"
rg -q 'cfm_clear_guard' "$live/nginx.conf" || { echo "FAIL: a cfm-edge with cfm_clear_guard must get the config" >&2; exit 1; }
# and for the throttles' counters
pkg="$tmp/pkg-throttle"; live="$tmp/live-throttle"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
printf '%s\n' '    cfm_throttle on;' >>"$pkg/edge2.conf"
out=$(run_or "$pkg" "$live")
assert_untouched "$live" "$before" "cfm-edge without cfm_throttle"
printf '%s\n' "$out" | rg -q 'no cfm_throttle' \
  || { echo "FAIL: a cfm-edge without cfm_throttle must be named" >&2; printf '%s\n' "$out" >&2; exit 1; }
printf '%s\n' '# cfm_throttle' >>"$bin_dir/fake-engine"
run_or "$pkg" "$live" >/dev/null
cat "$tmp/fake-engine.keep" >"$bin_dir/fake-engine"
rg -q 'cfm_throttle' "$live/nginx.conf" || { echo "FAIL: a cfm-edge with cfm_throttle must get the config" >&2; exit 1; }
# and for the line of each request
pkg="$tmp/pkg-log"; live="$tmp/live-log"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
printf '%s\n' 'cfm_log /run/cfm/ingest.sock;' >>"$pkg/edge2.conf"
out=$(run_or "$pkg" "$live")
assert_untouched "$live" "$before" "cfm-edge without cfm_log"
printf '%s\n' "$out" | rg -q 'no cfm_log' \
  || { echo "FAIL: a cfm-edge without cfm_log must be named" >&2; printf '%s\n' "$out" >&2; exit 1; }
printf '%s\n' '# a line of each request to' >>"$bin_dir/fake-engine"
run_or "$pkg" "$live" >/dev/null
cat "$tmp/fake-engine.keep" >"$bin_dir/fake-engine"
rg -q 'cfm_log' "$live/nginx.conf" || { echo "FAIL: a cfm-edge with cfm_log must get the config" >&2; exit 1; }
# and for what the edge does now
pkg="$tmp/pkg-stats"; live="$tmp/live-stats"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
printf '%s\n' '    cfm_stats;' >>"$pkg/edge2.conf"
out=$(run_or "$pkg" "$live")
assert_untouched "$live" "$before" "cfm-edge without cfm_stats"
printf '%s\n' "$out" | rg -q 'no cfm_stats' \
  || { echo "FAIL: a cfm-edge without cfm_stats must be named" >&2; printf '%s\n' "$out" >&2; exit 1; }
printf '%s\n' '# cfm_stats' >>"$bin_dir/fake-engine"
run_or "$pkg" "$live" >/dev/null
cat "$tmp/fake-engine.keep" >"$bin_dir/fake-engine"
rg -q 'cfm_stats' "$live/nginx.conf" || { echo "FAIL: a cfm-edge with cfm_stats must get the config" >&2; exit 1; }
# and for what the daemon is told with a solved challenge
pkg="$tmp/pkg-stamp"; live="$tmp/live-stamp"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
printf '%s\n' '    proxy_set_header X-CFM-TLS $cfm_tls_stamp;' >>"$pkg/edge2.conf"
out=$(run_or "$pkg" "$live")
assert_untouched "$live" "$before" "cfm-edge without cfm_tls_stamp"
printf '%s\n' "$out" | rg -q 'no cfm_tls_stamp' \
  || { echo "FAIL: a cfm-edge without cfm_tls_stamp must be named" >&2; printf '%s\n' "$out" >&2; exit 1; }
printf '%s\n' '# cfm_tls_stamp' >>"$bin_dir/fake-engine"
run_or "$pkg" "$live" >/dev/null
cat "$tmp/fake-engine.keep" >"$bin_dir/fake-engine"
rg -q 'cfm_tls_stamp' "$live/nginx.conf" || { echo "FAIL: a cfm-edge with cfm_tls_stamp must get the config" >&2; exit 1; }
# and for cPanel's ports, whose file is the listeners'
pkg="$tmp/pkg-panel"; live="$tmp/live-panel"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
printf '%s\n' '    cfm_flow panel 2083 $cfm_panel_mode;' >>"$pkg/cfm-panel-listeners.conf.in"
out=$(run_or "$pkg" "$live")
assert_untouched "$live" "$before" "cfm-edge without cfm_flow panel"
printf '%s\n' "$out" | rg -q 'no cfm_flow panel' \
  || { echo "FAIL: a cfm-edge without cfm_flow panel must be named" >&2; printf '%s\n' "$out" >&2; exit 1; }
printf '%s\n' '# cfm_panel_solved_v1' >>"$bin_dir/fake-engine"
run_or "$pkg" "$live" >/dev/null
cat "$tmp/fake-engine.keep" >"$bin_dir/fake-engine"
rg -q 'cfm_flow panel' "$live/cfm-panel-listeners.conf" || { echo "FAIL: a cfm-edge with cfm_flow panel must get the listeners" >&2; exit 1; }
# and the shipped config is one the helper recognises
sh -c '. "$1"; wants_own_store "$2"' sh "$tmp/functions.sh" configs/cfm-edge.conf \
  || { echo "FAIL: wants_own_store does not see configs/cfm-edge.conf's directive" >&2; exit 1; }

# 3. A packaged sidecar missing -> live dir byte-identical.
pkg="$tmp/pkg-missing"; live="$tmp/live-missing"
mk_pkg "$pkg" "$live"; rm -f "$pkg/challenge_waf_bypass.conf"
seed_live "$live"; before=$(snapshot "$live")
out=$(run_or "$pkg" "$live")
assert_untouched "$live" "$before" "missing packaged sidecar"
printf '%s\n' "$out" | rg -q 'sidecar staging failed' || { echo "FAIL: missing sidecar must be reported" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 4. The main config can't be written (its dir is a file) -> sidecars untouched.
pkg="$tmp/pkg-maindir"; live="$tmp/live-maindir"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
: >"$tmp/not-a-dir"
PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$pkg" FAKE_ENGINE_ARGS="$tmp/or-maindir.args" \
  sh -c '. "$1"; process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/fake-engine" "$pkg/edge2.conf" "$tmp/not-a-dir/nginx.conf" "$live" >/dev/null 2>&1
assert_untouched "$live" "$before" "unwritable main config"

# 5. A main config that includes a sidecar in a form the helper can't redirect
#    (here `LIVE/./name`) is refused rather than tested against the OLD file.
pkg="$tmp/pkg-relative"; live="$tmp/live-relative"
mk_pkg "$pkg" "$live"; sed -i "s|include $live/trusted_proxies.conf;|include $live/./trusted_proxies.conf;|" "$pkg/edge2.conf"
seed_live "$live"; before=$(snapshot "$live")
out=$(run_or "$pkg" "$live")
assert_untouched "$live" "$before" "unredirectable include"
printf '%s\n' "$out" | rg -q 'test read a sidecar other than the new one' \
  || { echo "FAIL: an unredirectable include must be refused" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 6. Success -> new sidecars and main live, byte-identical to the package, the
#    listener header names the LIVE path, and no temp/stage file is left.
pkg="$tmp/pkg-ok"; live="$tmp/live-ok"
mk_pkg "$pkg" "$live"; seed_live "$live"
run_or "$pkg" "$live" >/dev/null
cmp -s "$live/trusted_proxies.conf" "$pkg/trusted_proxies.conf" || { echo "FAIL: new trusted_proxies.conf not live" >&2; exit 1; }
cmp -s "$live/challenge_waf_bypass.conf" "$pkg/challenge_waf_bypass.conf" || { echo "FAIL: new challenge_waf_bypass.conf not live" >&2; exit 1; }
cmp -s "$live/nginx.conf" "$pkg/edge2.conf" || { echo "FAIL: new main config not live" >&2; exit 1; }
rg -q "Install path: $live/cfm-panel-listeners\.conf" "$live/cfm-panel-listeners.conf" \
  || { echo "FAIL: listener header must name the live path" >&2; cat "$live/cfm-panel-listeners.conf" >&2; exit 1; }
got=$(ls -A "$live" | sed 's/\.cfm-prepkg\.[0-9]*$/.cfm-prepkg.TS/' | sort | tr '\n' ' ')
want="cfm-panel-listeners.conf challenge_waf_bypass.conf nginx.conf nginx.conf.cfm-prepkg.TS trusted_proxies.conf "
[ "$got" = "$want" ] || { echo "FAIL: after a deploy the live dir must hold exactly: $want; got: $got" >&2; exit 1; }

# 7. The staged main is the packaged one with ONLY the sidecar include paths
#    moved (a tab-separated include is redirected too).
pkg="$tmp/pkg-same"; live="$tmp/live-same"
mk_pkg "$pkg" "$live"; sed -i "s|    include $live/trusted_proxies.conf;|    include\t$live/trusted_proxies.conf;|" "$pkg/edge2.conf"
seed_live "$live"
st=$(mktemp -d "$tmp/st.XXXXXX"); CFM_CONFIG_DIR="$pkg" sh -c '. "$1"; stage_main_config "$2" "$3" "$4"' sh "$tmp/functions.sh" "$pkg/edge2.conf" "$st" "$live" \
  || { echo "FAIL: a tab-separated include must be redirected, not refused" >&2; exit 1; }
diff <(sed "s|$live/|STAGE/|" "$pkg/edge2.conf") <(sed "s|$st/|STAGE/|" "$st/main.conf") >/dev/null \
  || { echo "FAIL: staged main differs from the packaged one beyond the include paths" >&2; diff "$pkg/edge2.conf" "$st/main.conf" >&2; exit 1; }
rm -rf "$st"

# 8. The main-config rename fails after the sidecars went in -> the sidecars
#    are put back (and one that did not exist before is removed again).
pkg="$tmp/pkg-mainmv"; live="$tmp/live-mainmv"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
out=$(FAKE_MV_FAIL=/nginx.conf FAKE_MV_ONCE="$tmp/mv-once-8" run_or "$pkg" "$live")
[ "$(snapshot "$live")" = "$before" ] || { echo "FAIL: failed main rename must roll the sidecars back" >&2; ls -la "$live" >&2; printf '%s\n' "$out" >&2; exit 1; }
printf '%s\n' "$out" | rg -q 'failed to deploy .*nginx\.conf; restoring the previous sidecars' || { echo "FAIL: failed main rename must be reported" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 9. The 2nd sidecar rename fails -> the 1st is put back.
pkg="$tmp/pkg-sidemv"; live="$tmp/live-sidemv"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
FAKE_MV_FAIL=/challenge_waf_bypass.conf FAKE_MV_ONCE="$tmp/mv-once-9" run_or "$pkg" "$live" >/dev/null
[ "$(snapshot "$live")" = "$before" ] || { echo "FAIL: failed sidecar rename must roll the earlier ones back" >&2; ls -la "$live" >&2; exit 1; }

# 9b. ...and if putting a renamed-in sidecar back fails too, its previous copy
#     is kept under a name cleanup never removes, and the operator is told.
#     (The 3rd rename fails; restoring the 2nd, challenge_waf_bypass.conf, fails.)
pkg="$tmp/pkg-norestore"; live="$tmp/live-norestore"
mk_pkg "$pkg" "$live"; seed_live "$live"
out=$(FAKE_MV_FAIL=/cfm-panel-listeners.conf FAKE_MV_ONCE="$tmp/mv-once-9b" \
      FAKE_MV_FAIL_FROM=.challenge_waf_bypass.conf.cfm-old run_or "$pkg" "$live")
kept=$(ls "$live" | rg 'challenge_waf_bypass\.conf\.cfm-restore-failed\.' || true)
[ -n "$kept" ] && [ "$(cat "$live/$kept")" = "OLD bypass" ] || { echo "FAIL: an unrestorable sidecar's previous copy must be kept" >&2; ls -la "$live" >&2; exit 1; }
printf '%s\n' "$out" | rg -q "previous copy is .*$kept" || { echo "FAIL: the kept copy must be named in the warning" >&2; printf '%s\n' "$out" >&2; exit 1; }
printf '%s\n' "$out" | rg -q 'a sidecar could not be restored' || { echo "FAIL: the summary must not claim the sidecars were left unchanged" >&2; printf '%s\n' "$out" >&2; exit 1; }
if printf '%s\n' "$out" | rg -q 'leaving existing sidecars'; then echo "FAIL: false 'leaving existing sidecars' after a failed restore" >&2; exit 1; fi
[ "$(cat "$live/trusted_proxies.conf")" = "OLD trusted" ] || { echo "FAIL: the restorable sidecar must still be put back" >&2; exit 1; }

# 9d. A sidecar whose rename failed was never renamed in (live still holds its
#     previous version): it is not "restored", so a failing restore of it can't
#     produce a false "could not restore" alarm.
pkg="$tmp/pkg-notin"; live="$tmp/live-notin"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
out=$(FAKE_MV_FAIL=/challenge_waf_bypass.conf FAKE_MV_ONCE="$tmp/mv-once-9d" \
      FAKE_MV_FAIL_FROM=.challenge_waf_bypass.conf.cfm-old run_or "$pkg" "$live")
assert_untouched "$live" "$before" "sidecar that was never renamed in"
if printf '%s\n' "$out" | rg -q 'could not restore'; then echo "FAIL: false 'could not restore' for a sidecar never renamed in" >&2; printf '%s\n' "$out" >&2; exit 1; fi

# 9c. ...and if even keeping it under that name fails, the .cfm-old copy stays
#     (cleanup must not delete the only good copy) and is the one named.
pkg="$tmp/pkg-keepold"; live="$tmp/live-keepold"
mk_pkg "$pkg" "$live"; seed_live "$live"
out=$(FAKE_MV_FAIL=/cfm-panel-listeners.conf FAKE_MV_ONCE="$tmp/mv-once-9c" \
      FAKE_MV_FAIL_FROM=.challenge_waf_bypass.conf.cfm-old FAKE_MV_FAIL_KEEP=1 run_or "$pkg" "$live")
kept=$(ls -A "$live" | rg '^\.challenge_waf_bypass\.conf\.cfm-old\.' || true)
[ -n "$kept" ] && [ "$(cat "$live/$kept")" = "OLD bypass" ] || { echo "FAIL: cleanup deleted the only good copy" >&2; ls -la "$live" >&2; exit 1; }
printf '%s\n' "$out" | rg -q "previous copy is .*$kept" || { echo "FAIL: the kept .cfm-old copy must be named" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 10. The main-config temp can't be written after the sidecar temps were ->
#     live dir byte-identical, no temp / marker / backup / stage left.
pkg="$tmp/pkg-maintmp"; live="$tmp/live-maintmp"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
FAKE_INSTALL_FAIL=/.nginx.conf.cfm-new run_or "$pkg" "$live" >/dev/null
assert_untouched "$live" "$before" "main temp write failed after the sidecar temps"

# 12. A signal that lands after the main config was renamed in (commit done,
#     flag not yet cleared) must NOT roll the sidecars back under the new main.
live="$tmp/live-latesig"; mkdir -p "$live"
printf '%s\n' NEW >"$live/trusted_proxies.conf"; printf '%s\n' NEW >"$live/challenge_waf_bypass.conf"
printf '%s\n' NEW >"$live/cfm-panel-listeners.conf"; printf '%s\n' NEWMAIN >"$live/nginx.conf"
sh -c '. "$1"
  for n in $CFM_SIDECARS; do printf "%s\n" OLD >"$2/.$n.cfm-old.$$"; done
  CFM_COMMIT_LIVE=$2; CFM_COMMIT_MAIN_TMP=$2/.nginx.conf.cfm-new.$$; CFM_COMMITTING=1
  cleanup_proxy_deploy' sh "$tmp/functions.sh" "$live"
for n in trusted_proxies.conf challenge_waf_bypass.conf cfm-panel-listeners.conf; do
  [ "$(cat "$live/$n")" = NEW ] || { echo "FAIL: a completed commit was rolled back ($n)" >&2; exit 1; }
done
if ls -A "$live" | rg -q 'cfm-old'; then echo "FAIL: backups left after a completed commit" >&2; ls -A "$live" >&2; exit 1; fi

# 13. A failed commit removes the .cfm-prepkg backup it made (the live dir is
#     exactly as it was), while a successful one keeps it (case 6).
pkg="$tmp/pkg-nobak"; live="$tmp/live-nobak"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
FAKE_MV_FAIL=/nginx.conf FAKE_MV_ONCE="$tmp/mv-once-13" run_or "$pkg" "$live" >/dev/null
assert_untouched "$live" "$before" "rolled-back commit (incl. its backup)"

# 14. The SHIPPED configs stage cleanly: exactly their three sidecar includes
#     move, nothing else.
for e in cfm-edge:/etc/cfm-edge; do
  n=${e%%:*}; d=${e#*:}
  st=$(mktemp -d "$tmp/real.XXXXXX")
  sh -c '. "$1"; stage_main_config "$2" "$3" "$4"' sh "$tmp/functions.sh" "configs/$n.conf" "$st" "$d" \
    || { echo "FAIL: shipped configs/$n.conf must stage" >&2; exit 1; }
  [ "$(diff "configs/$n.conf" "$st/main.conf" | rg -c '^>')" = 3 ] \
    || { echo "FAIL: staging configs/$n.conf must change exactly 3 lines" >&2; diff "configs/$n.conf" "$st/main.conf" >&2; exit 1; }
  diff <(sed "s#$d/\(trusted_proxies\|challenge_waf_bypass\|cfm-panel-listeners\)\.conf;#STAGE/\1.conf;#" "configs/$n.conf") \
       <(sed "s|$st/|STAGE/|" "$st/main.conf") >/dev/null \
    || { echo "FAIL: staged configs/$n.conf differs beyond the sidecar includes" >&2; exit 1; }
done

# 15. With a REAL nginx: whatever form the packaged main includes a sidecar
#     in, the deploy happens only if the engine test read the NEW (staged)
#     copies; if it read a live one (glob in the live dir, //, ./, a form the
#     rewrite skips), nothing is deployed. The engine resolves the includes;
#     the helper only reads its -T file list.
#     Sidecars valid for nginx: a comment, a geo list, a comment. (No test
#     config has a server{} block: as root, nginx -t would then create
#     /var/lib/nginx/* temp dirs on the host.)
nx_case() { # NAME EXPECT(deploy|refuse) <http{} body, @L@ = live dir>
  nx_pkg="$tmp/nx-pkg-$1"; nx_live="$tmp/nx-live-$1"; rm -rf "$nx_pkg" "$nx_live"
  mkdir -p "$nx_pkg" "$nx_live"
  printf 'events {}\nhttp {\n%s\n}\n' "$(printf '%s\n' "$3" | sed "s|@L@|$nx_live|g")" >"$nx_pkg/edge2.conf"
  printf '%s\n' '# new trusted' >"$nx_pkg/trusted_proxies.conf"
  printf '%s\n' '192.0.2.1/32 1;' >"$nx_pkg/challenge_waf_bypass.conf"
  cp "$configs/cfm-panel-listeners.conf.in" "$nx_pkg/"
  printf '%s\n' '# OLD trusted' >"$nx_live/trusted_proxies.conf"
  printf '%s\n' '198.51.100.1/32 1;' >"$nx_live/challenge_waf_bypass.conf"
  printf '%s\n' 'OLD main' >"$nx_live/nginx.conf"
  printf '%s\n' '# OLD listeners' >"$nx_live/cfm-panel-listeners.conf"
  nx_before=$(snapshot "$nx_live")
  nx_out=$(PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$nx_pkg" \
    sh -c '. "$1"; process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
    "$tmp/functions.sh" "$bin_dir/real-nginx" "$nx_pkg/edge2.conf" "$nx_live/nginx.conf" "$nx_live" 2>&1)
  if [ "$2" = deploy ]; then
    cmp -s "$nx_live/nginx.conf" "$nx_pkg/edge2.conf" && cmp -s "$nx_live/trusted_proxies.conf" "$nx_pkg/trusted_proxies.conf" \
      || { echo "FAIL: real nginx, $1: expected a deploy" >&2; printf '%s\n' "$nx_out" >&2; exit 1; }
  else
    [ "$(snapshot "$nx_live")" = "$nx_before" ] || { echo "FAIL: real nginx, $1: the live dir changed" >&2; printf '%s\n' "$nx_out" >&2; exit 1; }
    printf '%s\n' "$nx_out" | rg -q 'test read a sidecar other than the new one' \
      || { echo "FAIL: real nginx, $1: expected 'read a sidecar other than the new one'" >&2; printf '%s\n' "$nx_out" >&2; exit 1; }
  fi
}
G='geo $cfm_x {
    default 0;
    include @L@/challenge_waf_bypass.conf;
}'
nx_case plain deploy "include @L@/trusted_proxies.conf;
$G"
nx_case comment deploy "# operators on plain nginx: include /etc/nginx/trusted_proxies.conf; instead
include @L@/trusted_proxies.conf;  # trailing comment
$G"
# A commented-out sidecar include is not read, so it isn't in -T's list: that
# must not count as "the list is incomplete".
nx_case commented-listeners deploy "include @L@/trusted_proxies.conf;
$G
# include @L@/cfm-panel-listeners.conf;"
nx_case tab deploy "include	@L@/trusted_proxies.conf;
$G"
nx_case relative deploy "include trusted_proxies.conf;
$G"
nx_case glob-live refuse "include @L@/*_proxies.conf;
$G"
nx_case double-slash refuse "include @L@//trusted_proxies.conf;
$G"
nx_case dot-slash refuse "include @L@/./trusted_proxies.conf;
$G"
nx_case twoline-live deploy "include
    @L@/trusted_proxies.conf;
$G"
nx_case bypass-live refuse "include @L@/trusted_proxies.conf;
geo \$cfm_x {
    default 0;
    include @L@//challenge_waf_bypass.conf;
}"
nx_case listeners-live refuse "include @L@/trusted_proxies.conf;
$G
include @L@/./cfm-panel-listeners.conf;"
nx_case semicolon-include refuse "include @L@/trusted_proxies.conf;include @L@/../nx-live-semicolon-include/trusted_proxies.conf;
$G"
# A broken NEW sidecar: the real engine rejects it; live dir unchanged.
nx_pkg="$tmp/nx-pkg-broken"; nx_live="$tmp/nx-live-broken"; rm -rf "$nx_pkg" "$nx_live"; mkdir -p "$nx_pkg" "$nx_live"
printf 'events {}\nhttp {\ninclude %s/trusted_proxies.conf;\n%s\n}\n' "$nx_live" "$(printf '%s\n' "$G" | sed "s|@L@|$nx_live|g")" >"$nx_pkg/edge2.conf"
printf '%s\n' 'this_is_not_a_directive;' >"$nx_pkg/trusted_proxies.conf"
printf '%s\n' '192.0.2.1/32 1;' >"$nx_pkg/challenge_waf_bypass.conf"; cp "$configs/cfm-panel-listeners.conf.in" "$nx_pkg/"
printf '%s\n' '# OLD trusted' >"$nx_live/trusted_proxies.conf"; printf '%s\n' '198.51.100.1/32 1;' >"$nx_live/challenge_waf_bypass.conf"
nx_before=$(snapshot "$nx_live")
PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$nx_pkg" sh -c '. "$1"; process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/real-nginx" "$nx_pkg/edge2.conf" "$nx_live/nginx.conf" "$nx_live" >/dev/null 2>&1
[ "$(snapshot "$nx_live")" = "$nx_before" ] || { echo "FAIL: real nginx: a broken new sidecar must leave the live dir unchanged" >&2; exit 1; }

# The script's own trap lines (not a copy), for the signal cases below.
# Exactly the EXIT trap, the signal trap and the PIPE-ignore lines: anything else
# in the extract (e.g. the rest of the script, if a line changed shape) must
# never be eval'd here - it would run the real deploy.
TRAPS=$(awk '/^trap cleanup_on_exit EXIT$/{f=1} f&&!/^#/{print; n++} f&&n==3{exit}' scripts/package-proxy-config-deploy.sh)
printf '%s\n' "$TRAPS" | awk 'NR==1&&$0!="trap cleanup_on_exit EXIT"{bad=1} NR==2&&$0!~/^trap .* HUP INT TERM$/{bad=1} NR==3&&$0!="trap '"''"' PIPE"{bad=1} END{exit (bad||NR!=3)}' \
  || { echo "FAIL: could not find the script's three trap lines (not eval'ing anything else):" >&2; printf '%s\n' "$TRAPS" >&2; exit 1; }

# 16. A TERM during the renames rolls back (the exit trap, as in the script),
#     and a second TERM while the rollback runs doesn't cut it short (the shim
#     TERMs again on the rollback's own rename to that name).
pkg="$tmp/pkg-term"; live="$tmp/live-term"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$pkg" FAKE_ENGINE_ARGS="$tmp/or-term.args" \
  FAKE_MV_KILL_AFTER=/challenge_waf_bypass.conf \
  TRAPS="$TRAPS" sh -c '. "$1"; eval "$TRAPS"
    process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/fake-engine" "$pkg/edge2.conf" "$live/nginx.conf" "$live" >/dev/null 2>&1 || true   # the helper exits 1 on TERM, as the script does
assert_untouched "$live" "$before" "TERM during the renames"

# 17. A TERM after the backup, before any rename: nothing deployed, so no
#     .cfm-prepkg backup (or anything else) is left.
pkg="$tmp/pkg-termbak"; live="$tmp/live-termbak"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$pkg" FAKE_ENGINE_ARGS="$tmp/or-termbak.args" \
  FAKE_CP_KILL_AFTER=.cfm-prepkg. \
  TRAPS="$TRAPS" sh -c '. "$1"; eval "$TRAPS"
    process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/fake-engine" "$pkg/edge2.conf" "$live/nginx.conf" "$live" >/dev/null 2>&1 || true   # the helper exits 1 on TERM, as the script does
assert_untouched "$live" "$before" "TERM between the backup and the renames"

# 18. Leftovers of a run killed hard (no trap) are cleared by the next run:
#     a stage dir and .cfm-new temps go; a .cfm-old copy (maybe the only good
#     one) stays.
pkg="$tmp/pkg-stale"; live="$tmp/live-stale"
mk_pkg "$pkg" "$live"; seed_live "$live"
mkdir -p "$live/.cfm-proxy-stage.OLD1"; : >"$live/.cfm-proxy-stage.OLD1/main.conf"
: >"$live/.trusted_proxies.conf.cfm-new.99999"; : >"$live/.cfm-panel-listeners.conf.cfm-absent.99999"
printf '%s\n' keep >"$live/.trusted_proxies.conf.cfm-old.99999"
run_or "$pkg" "$live" >/dev/null
[ ! -e "$live/.cfm-proxy-stage.OLD1" ] && [ ! -e "$live/.trusted_proxies.conf.cfm-new.99999" ] \
  && [ ! -e "$live/.cfm-panel-listeners.conf.cfm-absent.99999" ] \
  || { echo "FAIL: a hard-killed run's stage dir / temps must be cleared" >&2; ls -A "$live" >&2; exit 1; }
[ "$(cat "$live/.trusted_proxies.conf.cfm-old.99999")" = keep ] || { echo "FAIL: a .cfm-old copy must never be removed by the stale sweep" >&2; exit 1; }

# 19. Two engines in one run: the first one's failed-restore state must not
#     leak into the second (a stray .cfm-old left, or a false alarm).
pkgA="$tmp/pkg-twoA"; liveA="$tmp/live-twoA"; pkgB="$tmp/pkg-twoB"; liveB="$tmp/live-twoB"
mk_pkg "$pkgA" "$liveA"; seed_live "$liveA"; mk_pkg "$pkgB" "$liveB"; seed_live "$liveB"
out=$(PATH="$bin_dir:$PATH" FAKE_ENGINE_ARGS="$tmp/or-two.args" \
  FAKE_MV_FAIL=/cfm-panel-listeners.conf FAKE_MV_ONCE="$tmp/mv-once-19" \
  FAKE_MV_FAIL_FROM="$liveA/.challenge_waf_bypass.conf.cfm-old" FAKE_MV_FAIL_KEEP=1 \
  sh -c '. "$1"
    CFM_CONFIG_DIR=$4; process_engine edge2 "$2" "$4/edge2.conf" "$3/nginx.conf" "$3" edge2.service x
    CFM_CONFIG_DIR=$6; process_engine edge2 "$2" "$6/edge2.conf" "$5/nginx.conf" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/fake-engine" "$liveA" "$pkgA" "$liveB" "$pkgB" 2>&1)
cmp -s "$liveB/nginx.conf" "$pkgB/edge2.conf" || { echo "FAIL: the second engine must deploy" >&2; printf '%s\n' "$out" >&2; exit 1; }
if ls -A "$liveB" | rg -q 'cfm-old|cfm-new|cfm-absent'; then echo "FAIL: the first engine's state leaked into the second's cleanup" >&2; ls -A "$liveB" >&2; exit 1; fi
[ "$(printf '%s\n' "$out" | rg -c 'a sidecar could not be restored')" = 1 ] || { echo "FAIL: exactly one engine may report a failed restore" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 20. A direct cleanup (between engines) leaves the signal traps armed: a
#     TERM during the NEXT engine still stops the run (only the exit trap
#     ignores signals).
armed=$(TRAPS="$TRAPS" sh -c '. "$1"; eval "$TRAPS"; cleanup_proxy_deploy; trap' sh "$tmp/functions.sh")
for sig in HUP INT TERM; do
  # the trap line FOR this signal (dash: "... TERM", bash: "... SIGTERM") must
  # carry the exit-1 handler, not '' (ignored)
  printf '%s\n' "$armed" | rg -q "exit 1'? (SIG)?$sig\$" \
    || { echo "FAIL: the $sig trap must stay armed after a direct cleanup; got: $armed" >&2; exit 1; }
done

# 21. Two engines, the first with a failed restore, the second failing
#     harmlessly: the second must say "leaving existing sidecars", not repeat
#     the first one's "could not be restored".
pkgA="$tmp/pkg-r21A"; liveA="$tmp/live-r21A"; pkgB="$tmp/pkg-r21B"; liveB="$tmp/live-r21B"
mk_pkg "$pkgA" "$liveA"; seed_live "$liveA"; mk_pkg "$pkgB" "$liveB"; seed_live "$liveB"
out=$(PATH="$bin_dir:$PATH" FAKE_ENGINE_ARGS="$tmp/or-21.args" \
  FAKE_MV_FAIL=/cfm-panel-listeners.conf FAKE_MV_ONCE="$tmp/mv-once-21" \
  FAKE_MV_FAIL_FROM="$liveA/.challenge_waf_bypass.conf.cfm-old" \
  FAKE_INSTALL_FAIL="$liveB/.nginx.conf.cfm-new" \
  sh -c '. "$1"
    CFM_CONFIG_DIR=$4; process_engine edge2 "$2" "$4/edge2.conf" "$3/nginx.conf" "$3" edge2.service x
    echo ===B===
    CFM_CONFIG_DIR=$6; process_engine edge2 "$2" "$6/edge2.conf" "$5/nginx.conf" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/fake-engine" "$liveA" "$pkgA" "$liveB" "$pkgB" 2>&1)
outB=${out#*===B===}
printf '%s\n' "$outB" | rg -q 'leaving existing sidecars' && ! printf '%s\n' "$outB" | rg -q 'could not be restored' \
  || { echo "FAIL: the second engine's message must not inherit the first one's failed restore" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 22. A .cfm-old copy left by an earlier hard-killed run under the SAME PID is
#     never overwritten: the deploy is refused and the file kept.
pkg="$tmp/pkg-pid"; live="$tmp/live-pid"
mk_pkg "$pkg" "$live"; seed_live "$live"
out=$(PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$pkg" FAKE_ENGINE_ARGS="$tmp/or-pid.args" \
  sh -c '. "$1"; printf "%s\n" precious >"$5/.trusted_proxies.conf.cfm-old.$$"
    process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/fake-engine" "$pkg/edge2.conf" "$live/nginx.conf" "$live" 2>&1)
kept=$(ls -A "$live" | rg '^\.trusted_proxies\.conf\.cfm-old\.' || true)
[ -n "$kept" ] && [ "$(cat "$live/$kept")" = precious ] || { echo "FAIL: a same-PID .cfm-old copy must be kept" >&2; ls -A "$live" >&2; exit 1; }
[ "$(cat "$live/trusted_proxies.conf")" = "OLD trusted" ] || { echo "FAIL: a same-PID .cfm-old copy must block the deploy" >&2; exit 1; }
printf '%s\n' "$out" | rg -q 'already exists \(from an interrupted earlier run' || { echo "FAIL: the same-PID refusal must be explained" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 23. An engine that passes but lists no files (a dump write that failed
#     silently), or lists only some: nothing deployed - the guard can't see.
pkg="$tmp/pkg-nolist"; live="$tmp/live-nolist"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
out=$(PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$pkg" sh -c '. "$1"; process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/fake-nolist" "$pkg/edge2.conf" "$live/nginx.conf" "$live" 2>&1)
assert_untouched "$live" "$before" "engine that listed no files"
printf '%s\n' "$out" | rg -q 'did not list .*; cannot confirm' || { echo "FAIL: a missing file list must be reported" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 24. An engine without -T (too old): nothing deployed, said plainly.
pkg="$tmp/pkg-old"; live="$tmp/live-old"
mk_pkg "$pkg" "$live"; seed_live "$live"; before=$(snapshot "$live")
out=$(PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$pkg" sh -c '. "$1"; process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/fake-old" "$pkg/edge2.conf" "$live/nginx.conf" "$live" 2>&1)
assert_untouched "$live" "$before" "engine without -T"
printf '%s\n' "$out" | rg -q 'has no -T option' || { echo "FAIL: an engine without -T must be reported" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 25. Same-PID .cfm-old copies for SEVERAL sidecars: all kept (not only the
#     first one found).
pkg="$tmp/pkg-pid2"; live="$tmp/live-pid2"
mk_pkg "$pkg" "$live"; seed_live "$live"
PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$pkg" FAKE_ENGINE_ARGS="$tmp/or-pid2.args" \
  sh -c '. "$1"; for n in trusted_proxies.conf challenge_waf_bypass.conf; do printf "%s\n" "precious $n" >"$5/.$n.cfm-old.$$"; done
    process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/fake-engine" "$pkg/edge2.conf" "$live/nginx.conf" "$live" >/dev/null 2>&1
[ "$(ls -A "$live" | rg -c '\.cfm-old\.')" = 2 ] || { echo "FAIL: every same-PID .cfm-old copy must be kept" >&2; ls -A "$live" >&2; exit 1; }

# 26. The run lock: a second run waits, and gives up (no deploy) if the lock
#     stays held.
if command -v flock >/dev/null 2>&1; then
  lk="$tmp/deploy.lock"
  ( flock 8; : >"$lk.held"; exec sleep 30 ) 8>"$lk" &
  holder=$!
  i=0; while [ ! -e "$lk.held" ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
  [ -e "$lk.held" ] || { echo "FAIL: lock holder never took the lock" >&2; kill "$holder" 2>/dev/null; exit 1; }
  rc=0; sh -c '. "$1"; acquire_deploy_lock "$2" 1' sh "$tmp/functions.sh" "$lk" || rc=$?
  if [ "$rc" != 1 ]; then
    echo "FAIL: the lock must not be taken while another run holds it (rc=$rc, want 1)" >&2; kill "$holder" 2>/dev/null; exit 1
  fi
  kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null || true
  sh -c '. "$1"; acquire_deploy_lock "$2" 1' sh "$tmp/functions.sh" "$lk" \
    || { echo "FAIL: a free lock must be taken" >&2; exit 1; }
fi

# 27. A lock file that cannot be opened: carry on without the lock. exec is a
#     special builtin, so a bare failed "exec 9>" would exit dash right there.
if command -v flock >/dev/null 2>&1; then
  out=$(sh -c '. "$1"; acquire_deploy_lock "$2" 1; echo "still-running rc=$?"' sh "$tmp/functions.sh" "$tmp/functions.sh/no.lock" 2>&1) || true
  case "$out" in
    *"still-running rc=2"*) ;;
    *) echo "FAIL: an unopenable lock file must not end the run: $out" >&2; exit 1 ;;
  esac
fi

# 28. The default lock is in a root-only dir, never world-writable /run/lock
#     (any user could hold it to block every upgrade, or plant a symlink).
rg -q '^CFM_DEPLOY_LOCK=\$\{CFM_DEPLOY_LOCK:-/run/cfm-proxy-config-deploy\.lock\}$' scripts/package-proxy-config-deploy.sh \
  || { echo "FAIL: the default deploy lock must be /run/cfm-proxy-config-deploy.lock" >&2; exit 1; }

# 29. A rollback puts back the very file (same inode, so hard links, xattrs
#     and the SELinux label survive), not a copy of it.
pkg="$tmp/pkg-inode"; live="$tmp/live-inode"
mk_pkg "$pkg" "$live"; seed_live "$live"; ln "$live/trusted_proxies.conf" "$tmp/inode-other-link"
ino=$(stat -c %i "$live/trusted_proxies.conf"); before=$(snapshot "$live")
FAKE_MV_FAIL=/nginx.conf FAKE_MV_ONCE="$tmp/mv-once-29" run_or "$pkg" "$live" >/dev/null
assert_untouched "$live" "$before" "rollback (inode case)"
[ "$(stat -c %i "$live/trusted_proxies.conf")" = "$ino" ] && [ "$(stat -c %h "$live/trusted_proxies.conf")" = 2 ] \
  || { echo "FAIL: a rollback must restore the original file (inode $ino, 2 links), not a copy" >&2; stat "$live/trusted_proxies.conf" >&2; exit 1; }

# 30. A live dir whose path has a sed-special & still deploys (the stage path
#     is the sed replacement). (A space can't work either way: nginx splits an
#     unquoted include on it.)
pkg="$tmp/pkg-amp"; live="$tmp/live&amp"
mk_pkg "$pkg" "$live"; seed_live "$live"
out=$(run_or "$pkg" "$live")
cmp -s "$live/trusted_proxies.conf" "$pkg/trusted_proxies.conf" && cmp -s "$live/nginx.conf" "$pkg/edge2.conf" \
  || { echo "FAIL: a live dir with & in its path must deploy" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 31. The real script ignores SIGPIPE, and its children inherit that: a reader
#     that stops early (grep -q) made the writer print "Broken pipe" instead of
#     exiting quietly (seen on a live upgrade: `sed: couldn't write N items to
#     stdout: Broken pipe`). A large main config, the include near the top, the
#     real engine, SIGPIPE ignored as in the script: no such noise.
pp_pkg="$tmp/pp-pkg"; pp_live="$tmp/pp-live"; rm -rf "$pp_pkg" "$pp_live"; mkdir -p "$pp_pkg" "$pp_live"
{
  printf 'events {}\nhttp {\ninclude %s/trusted_proxies.conf;\ngeo $cfm_x {\n    default 0;\n    include %s/challenge_waf_bypass.conf;\n}\ninclude %s/cfm-panel-listeners.conf;\n' "$pp_live" "$pp_live" "$pp_live"
  i=0; while [ "$i" -lt 60000 ]; do printf '    # padding line %s\n' "$i"; i=$((i + 1)); done
  printf '}\n'
} >"$pp_pkg/edge2.conf"
printf '%s\n' '# new trusted' >"$pp_pkg/trusted_proxies.conf"; printf '%s\n' '192.0.2.1/32 1;' >"$pp_pkg/challenge_waf_bypass.conf"
cp "$configs/cfm-panel-listeners.conf.in" "$pp_pkg/"
pp_out=$(PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$pp_pkg" \
  sh -c 'trap "" PIPE; . "$1"; process_engine edge2 "$2" "$3" "$4" "$5" edge2.service x' sh \
  "$tmp/functions.sh" "$bin_dir/real-nginx" "$pp_pkg/edge2.conf" "$pp_live/nginx.conf" "$pp_live" 2>&1)
cmp -s "$pp_live/nginx.conf" "$pp_pkg/edge2.conf" || { echo "FAIL: the large-config deploy must succeed" >&2; printf '%s\n' "$pp_out" >&2; exit 1; }
if printf '%s\n' "$pp_out" | rg -qi 'broken pipe|couldn.t write|write error'; then
  echo "FAIL: a deploy with SIGPIPE ignored printed broken-pipe noise:" >&2; printf '%s\n' "$pp_out" | rg -i 'broken pipe|couldn.t write|write error' >&2; exit 1
fi

# 32. Old .cfm-prepkg backups are pruned after a successful deploy: the newest
#     CFM_PREPKG_KEEP (default 10) stay, counting the one this run made; a name
#     that isn't exactly NAME.cfm-prepkg.<14 digits>, or a symlink, is never touched.
pkg="$tmp/pkg-prune"; live="$tmp/live-prune"
mk_pkg "$pkg" "$live"; seed_live "$live"
i=1; while [ "$i" -le 13 ]; do printf 'old %s\n' "$i" >"$live/nginx.conf.cfm-prepkg.202601$(printf '%02d' "$i")120000"; i=$((i + 1)); done
printf 'mine\n' >"$live/nginx.conf.cfm-prepkg.manual"
printf 'short\n' >"$live/nginx.conf.cfm-prepkg.2026"
ln -s /nonexistent "$live/nginx.conf.cfm-prepkg.20250101000000"
printf 'target\n' >"$tmp/prune-link-target"; ln -s "$tmp/prune-link-target" "$live/nginx.conf.cfm-prepkg.20250102000000"
printf 'x\n' >"$live/nginx.conf.cfm-prepkg.20250103000000x"; printf 'bak\n' >"$live/nginx.conf.cfm-prepkg.20250104000000.bak"
rc=0; out=$(run_or "$pkg" "$live") || rc=$?
[ "$rc" = 0 ] || { echo "FAIL: prune: the helper died (rc=$rc)" >&2; printf '%s\n' "$out" >&2; exit 1; }
kept=$(ls -A "$live" | rg -c '^nginx\.conf\.cfm-prepkg\.[0-9]{14}$' || true)
[ "$kept" = 12 ] || { echo "FAIL: prune must keep 10 backups (+ the 2 untouched symlinks = 12 matching names), got $kept" >&2; ls -A "$live" >&2; exit 1; }
for gone in 01 02 03 04; do
  [ ! -e "$live/nginx.conf.cfm-prepkg.202601${gone}120000" ] || { echo "FAIL: the oldest backups must go (202601${gone})" >&2; exit 1; }
done
[ -e "$live/nginx.conf.cfm-prepkg.20260105120000" ] || { echo "FAIL: the 9 newest old backups must stay" >&2; ls -A "$live" >&2; exit 1; }
[ -f "$live/nginx.conf.cfm-prepkg.manual" ] && [ -f "$live/nginx.conf.cfm-prepkg.2026" ] && [ -L "$live/nginx.conf.cfm-prepkg.20250101000000" ] \
  && [ -L "$live/nginx.conf.cfm-prepkg.20250102000000" ] && [ -f "$tmp/prune-link-target" ] \
  && [ -f "$live/nginx.conf.cfm-prepkg.20250103000000x" ] && [ -f "$live/nginx.conf.cfm-prepkg.20250104000000.bak" ] \
  || { echo "FAIL: a hand-made copy, a short name or a symlink must never be pruned" >&2; ls -A "$live" >&2; exit 1; }
printf '%s\n' "$out" | rg -q 'removed 4 old backup\(s\)' || { echo "FAIL: the prune must be reported" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 33. CFM_PREPKG_KEEP=0 keeps every backup.
pkg="$tmp/pkg-keepall"; live="$tmp/live-keepall"
mk_pkg "$pkg" "$live"; seed_live "$live"
i=1; while [ "$i" -le 13 ]; do : >"$live/nginx.conf.cfm-prepkg.202601$(printf '%02d' "$i")120000"; i=$((i + 1)); done
CFM_PREPKG_KEEP=0 run_or "$pkg" "$live" >/dev/null
[ "$(ls -A "$live" | rg -c '^nginx\.conf\.cfm-prepkg\.[0-9]{14}$')" = 14 ] || { echo "FAIL: CFM_PREPKG_KEEP=0 must keep all backups" >&2; ls -A "$live" >&2; exit 1; }

# 33b. A leading-zero CFM_PREPKG_KEEP is decimal (shell arithmetic reads 08 as
#      octal and dies mid-run), and the backup this run made is never pruned,
#      even when older backups carry later timestamps (a clock that was ahead).
for kv in 08:8 010:10 18446744073709551615:14 99999999999999999999:14; do
  k=${kv%%:*}; want=${kv#*:}
  pkg="$tmp/pkg-keep$k"; live="$tmp/live-keep$k"
  mk_pkg "$pkg" "$live"; seed_live "$live"
  i=1; while [ "$i" -le 13 ]; do : >"$live/nginx.conf.cfm-prepkg.202601$(printf '%02d' "$i")120000"; i=$((i + 1)); done
  rc=0; out=$(CFM_PREPKG_KEEP=$k run_or "$pkg" "$live") || rc=$?
  [ "$rc" = 0 ] || { echo "FAIL: CFM_PREPKG_KEEP=$k: the helper died (rc=$rc)" >&2; printf '%s\n' "$out" >&2; exit 1; }
  cmp -s "$live/nginx.conf" "$pkg/edge2.conf" || { echo "FAIL: CFM_PREPKG_KEEP=$k must not break the deploy" >&2; printf '%s\n' "$out" >&2; exit 1; }
  got=$(ls -A "$live" | rg -c '^nginx\.conf\.cfm-prepkg\.[0-9]{14}$')
  [ "$got" = "$want" ] || { echo "FAIL: CFM_PREPKG_KEEP=$k must keep $want backups (decimal), got $got" >&2; exit 1; }
done
pkg="$tmp/pkg-skew"; live="$tmp/live-skew"
mk_pkg "$pkg" "$live"; seed_live "$live"
i=1; while [ "$i" -le 12 ]; do : >"$live/nginx.conf.cfm-prepkg.2099$(printf '%02d' "$i")01000000"; i=$((i + 1)); done
rc=0; out=$(run_or "$pkg" "$live") || rc=$?
[ "$rc" = 0 ] || { echo "FAIL: skewed clocks: the helper died (rc=$rc)" >&2; printf '%s\n' "$out" >&2; exit 1; }
cur=$(printf '%s\n' "$out" | sed -n 's/.*backed up .* to \(.*\)$/\1/p' | head -n1)
[ -n "$cur" ] && [ -f "$cur" ] || { echo "FAIL: the backup this run made must survive the prune (got '$cur')" >&2; printf '%s\n' "$out" >&2; ls -A "$live" >&2; exit 1; }
[ "$(ls -A "$live" | rg -c '^nginx\.conf\.cfm-prepkg\.[0-9]{14}$')" = 10 ] || { echo "FAIL: skewed clocks: still 10 backups kept" >&2; ls -A "$live" >&2; exit 1; }

# 33c. An old backup that can't be removed is left, and no NEWER one is removed
#      in its place; the failure is reported.
pkg="$tmp/pkg-rmfail"; live="$tmp/live-rmfail"
mk_pkg "$pkg" "$live"; seed_live "$live"
i=1; while [ "$i" -le 13 ]; do : >"$live/nginx.conf.cfm-prepkg.202601$(printf '%02d' "$i")120000"; i=$((i + 1)); done
rc=0; out=$(FAKE_RM_FAIL=.cfm-prepkg.20260101120000 run_or "$pkg" "$live") || rc=$?
[ "$rc" = 0 ] || { echo "FAIL: rm failure: the helper died (rc=$rc)" >&2; printf '%s\n' "$out" >&2; exit 1; }
[ -e "$live/nginx.conf.cfm-prepkg.20260101120000" ] || { echo "FAIL: the unremovable backup is still there" >&2; exit 1; }
[ ! -e "$live/nginx.conf.cfm-prepkg.20260104120000" ] && [ -e "$live/nginx.conf.cfm-prepkg.20260105120000" ] \
  || { echo "FAIL: an unremovable old backup must not make a newer one go in its place" >&2; ls -A "$live" >&2; exit 1; }
printf '%s\n' "$out" | rg -q 'removed 3 old backup' && printf '%s\n' "$out" | rg -q 'could not remove 1 old backup' \
  || { echo "FAIL: the prune must report 3 removed and 1 failed" >&2; printf '%s\n' "$out" >&2; exit 1; }

# 34. A failed deploy prunes nothing (the live dir stays exactly as it was).
pkg="$tmp/pkg-noprune"; live="$tmp/live-noprune"
mk_pkg "$pkg" "$live"; seed_live "$live"
i=1; while [ "$i" -le 13 ]; do : >"$live/nginx.conf.cfm-prepkg.202601$(printf '%02d' "$i")120000"; i=$((i + 1)); done
before=$(snapshot "$live")
run_or "$pkg" "$live" 1 >/dev/null
assert_untouched "$live" "$before" "failed deploy with old backups"

# 35. The logrotate.service drop-in older packages installed for the OpenResty
# logs (OpenResty support was removed 2026-12-13): removed with one systemd
# reload, nothing (no reload) when it is not there, and never a reason to fail.
dropin="$tmp/systemd/logrotate.service.d/cfm-edge2.conf"
reloads="$tmp/systemctl.calls"
cat >"$bin_dir/fake-systemctl" <<EOF_SC
#!/bin/sh
echo "\$*" >>"$reloads"
EOF_SC
chmod 0755 "$bin_dir/fake-systemctl"
run_dropin() {
  CFM_CONFIG_DIR="$configs" CFM_LOGROTATE_DROPIN_DST="$dropin" CFM_SYSTEMCTL="$bin_dir/fake-systemctl" \
    sh -c '. "$1"; remove_logrotate_dropin' sh "$tmp/functions.sh"
}
out=$(run_dropin)
[ ! -e "$reloads" ] && [ -z "$out" ] || { echo "FAIL: no drop-in: nothing to say, no reload" >&2; printf '%s\n' "$out" >&2; exit 1; }
mkdir -p "$(dirname "$dropin")"
printf '[Service]\nReadWritePaths=-/usr/local/openresty/nginx/logs\n' >"$dropin"
out=$(run_dropin)
[ ! -e "$dropin" ] && [ ! -d "$(dirname "$dropin")" ] || { echo "FAIL: the stale drop-in (and its empty dir) was not removed" >&2; printf '%s\n' "$out" >&2; exit 1; }
[ "$(cat "$reloads" 2>/dev/null)" = "daemon-reload" ] || { echo "FAIL: removing the drop-in must reload systemd once" >&2; cat "$reloads" >&2; exit 1; }
run_dropin >/dev/null
[ "$(wc -l <"$reloads")" -eq 1 ] || { echo "FAIL: a second run must not reload systemd again" >&2; exit 1; }
awk '/^deploy_logrotate_cron\(\)/,/^}/' "$tmp/functions.sh" | rg -q '^ *remove_logrotate_dropin$' \
  || { echo "FAIL: the package deploy no longer removes the stale drop-in (deploy_logrotate_cron calls it)" >&2; exit 1; }
rg -q 'deploy_logrotate_dropin|cfm-logrotate-systemd' scripts/package-proxy-config-deploy.sh \
  && { echo "FAIL: the deploy still installs the OpenResty logrotate drop-in" >&2; exit 1; }

# 16. The cfm-edge config tests create its log files (nginx -t opens every
#     access_log/error_log it names). On a node whose live edge is not
#     cfm-edge yet, the EMPTY files they created must go again, or edgelog
#     (newest mtime wins) reads cfm-edge's empty logs instead of the live
#     edge's. Files that were there before, files with content, and anything
#     while cfm-edge.service is active are kept.
el="$tmp/cfmedge-logs"
el_reset() {
  rm -rf "$el"; mkdir -p "$el"
  : >"$el/old-empty.log"; printf 'old\n' >"$el/old-full.log"
}
el_run() { # FAKE_CFMEDGE_ACTIVE, then the shell body run between snapshot and drop
  PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$configs" CFM_CFMEDGE_LOG_DIR="$el" FAKE_CFMEDGE_ACTIVE="$1" \
    FAKE_ENGINE_ARGS="$tmp/el.args" \
    sh -c '. "$1"; snapshot_cfmedge_logs; eval "$2"; drop_test_created_cfmedge_logs' sh "$tmp/functions.sh" "$2" 2>&1
}
el_list() { (cd "$el" && find . -maxdepth 1 -type f | sort | tr '\n' ' '); }
el_reset
el_out=$(el_run 0 ': >"$CFM_CFMEDGE_LOG_DIR/error.log"; : >"$CFM_CFMEDGE_LOG_DIR/access.log"; printf x >"$CFM_CFMEDGE_LOG_DIR/written.log"')
[ "$(el_list)" = "./old-empty.log ./old-full.log ./written.log " ] \
  || { echo "FAIL: cfm-edge inactive: expected only the test-created EMPTY logs removed; left: $(el_list)" >&2; printf '%s\n' "$el_out" >&2; exit 1; }
printf '%s\n' "$el_out" | rg -qF "removed $el/error.log (empty, created by the cfm-edge config test" \
  || { echo "FAIL: the removal is not reported" >&2; printf '%s\n' "$el_out" >&2; exit 1; }
el_reset
el_run 1 ': >"$CFM_CFMEDGE_LOG_DIR/error.log"' >/dev/null
[ "$(el_list)" = "./error.log ./old-empty.log ./old-full.log " ] \
  || { echo "FAIL: cfm-edge ACTIVE: its empty log is the live one and must be kept; left: $(el_list)" >&2; exit 1; }
# A unit still starting (is-active --quiet says no) or a cfm-edge process
# outside systemd: the new empty logs may be held open by it, so they stay.
for el_case in "FAKE_CFMEDGE_STATE=activating" "FAKE_CFMEDGE_STATE=reloading" "FAKE_CFMEDGE_PROC=1"; do
  el_reset
  env "$el_case" sh -c 'PATH="$1:$PATH" CFM_CFMEDGE_LOG_DIR="$2" sh -c ". \"\$1\"; snapshot_cfmedge_logs; : >\"\$2/error.log\"; drop_test_created_cfmedge_logs" sh "$3" "$2"' sh \
    "$bin_dir" "$el" "$tmp/functions.sh" >/dev/null
  [ -f "$el/error.log" ] || { echo "FAIL: $el_case: a cfm-edge that may be running lost its new empty log" >&2; exit 1; }
done
# A symlinked log dir (moved to a bigger disk) is cleaned like a plain one.
el_reset; rm -rf "$el.real"; mv "$el" "$el.real"; ln -s "$el.real" "$el"
el_run 0 ': >"$CFM_CFMEDGE_LOG_DIR/error.log"' >/dev/null
[ ! -e "$el.real/error.log" ] && [ -f "$el.real/old-empty.log" ] \
  || { echo "FAIL: a symlinked cfm-edge log dir: the test-created log was not removed (or an old one was)" >&2; ls -la "$el.real" >&2; exit 1; }
rm -f "$el"; rm -rf "$el.real"
# No snapshot (a run that never reached the cfm-edge section): nothing goes;
# and a second drop after the first (the EXIT trap) removes nothing new.
el_reset; : >"$el/error.log"
PATH="$bin_dir:$PATH" CFM_CFMEDGE_LOG_DIR="$el" FAKE_CFMEDGE_ACTIVE=0 \
  sh -c '. "$1"; drop_test_created_cfmedge_logs' sh "$tmp/functions.sh" >/dev/null
[ -f "$el/error.log" ] || { echo "FAIL: a drop without a snapshot removed a log" >&2; exit 1; }
el_reset
el_run 0 'drop_test_created_cfmedge_logs; : >"$CFM_CFMEDGE_LOG_DIR/error.log"' >/dev/null
[ -f "$el/error.log" ] || { echo "FAIL: a second drop (the EXIT trap) must be a no-op" >&2; exit 1; }
# A missing log dir: no error, nothing created.
rm -rf "$el"
el_out=$(PATH="$bin_dir:$PATH" CFM_CFMEDGE_LOG_DIR="$el" sh -c '. "$1"; snapshot_cfmedge_logs; drop_test_created_cfmedge_logs; echo rc=$?' sh "$tmp/functions.sh" 2>&1)
[ "$el_out" = "rc=0" ] && [ ! -e "$el" ] || { echo "FAIL: a missing cfm-edge log dir: $el_out" >&2; exit 1; }
# With a REAL nginx through process_engine: the premise (the test creates
# the logs) and the cleanup, end to end.
el_reset
el_pkg="$tmp/el-pkg"; el_live="$tmp/el-live"; rm -rf "$el_pkg" "$el_live"; mkdir -p "$el_pkg" "$el_live"
printf 'error_log %s/error.log;\nevents {}\nhttp {\naccess_log %s/access.log;\ninclude %s/trusted_proxies.conf;\n}\n' "$el" "$el" "$el_live" >"$el_pkg/cfm-edge.conf"
printf '%s\n' '# trusted' >"$el_pkg/trusted_proxies.conf"
printf '%s\n' '192.0.2.1/32 1;' >"$el_pkg/challenge_waf_bypass.conf"
cp "$configs/cfm-panel-listeners.conf.in" "$el_pkg/"
el_out=$(PATH="$bin_dir:$PATH" CFM_CONFIG_DIR="$el_pkg" CFM_CFMEDGE_LOG_DIR="$el" FAKE_CFMEDGE_ACTIVE=0 \
  sh -c '. "$1"; snapshot_cfmedge_logs; process_engine cfm-edge "$2" "$3" "$4" "$5" cfm-edge.service x;
    ls "$CFM_CFMEDGE_LOG_DIR" | tr "\n" " "; echo; drop_test_created_cfmedge_logs' sh \
  "$tmp/functions.sh" "$bin_dir/real-nginx" "$el_pkg/cfm-edge.conf" "$el_live/nginx.conf" "$el_live" 2>&1)
printf '%s\n' "$el_out" | rg -q 'config test passed' && printf '%s\n' "$el_out" | rg -q '^access.log error.log old-empty.log old-full.log $' \
  || { echo "FAIL: real nginx: expected the cfm-edge config test to pass and to create access.log/error.log (the premise)" >&2; printf '%s\n' "$el_out" >&2; exit 1; }
[ "$(el_list)" = "./old-empty.log ./old-full.log " ] \
  || { echo "FAIL: real nginx: the test-created logs were not removed; left: $(el_list)" >&2; printf '%s\n' "$el_out" >&2; exit 1; }
# The top level (not run here): snapshot before the first cfm-edge test (the
# cfm-edge section), drop after the last (the IPv6 listen deploy also tests
# cfm-edge), and again from the EXIT trap.
el_main=$(awk '/^deploy_logrotate_config$/{f=1} f' scripts/package-proxy-config-deploy.sh)
el_snap=$(printf '%s\n' "$el_main" | rg -n '^snapshot_cfmedge_logs$' | cut -d: -f1 || true)
el_bin=$(printf '%s\n' "$el_main" | rg -n '^CFMEDGE_BIN=' | cut -d: -f1 || true)
el_v6=$(printf '%s\n' "$el_main" | rg -n '^deploy_edge_listen_v6$' | cut -d: -f1 || true)
el_drop=$(printf '%s\n' "$el_main" | rg -n '^drop_test_created_cfmedge_logs$' | cut -d: -f1 || true)
[ -n "$el_snap" ] && [ -n "$el_bin" ] && [ -n "$el_v6" ] && [ -n "$el_drop" ] \
  && [ "$el_snap" -lt "$el_bin" ] && [ "$el_v6" -lt "$el_drop" ] \
  || { echo "FAIL: the deploy must snapshot the cfm-edge logs before its cfm-edge section and drop the test-created ones after deploy_edge_listen_v6" >&2; exit 1; }
# The native WAF guard runs before the first cfm-edge config test (a drop-in
# an older cfm-edge cannot read would fail every test and reload).
el_proc=$(printf '%s\n' "$el_main" | rg -n '^    process_engine' | cut -d: -f1 | head -1 || true)
el_wguard=$(printf '%s\n' "$el_main" | rg -n 'sh "\$waf_guard_script" deploy' | cut -d: -f1 || true)
[ -n "$el_wguard" ] && [ -n "$el_proc" ] && [ "$el_bin" -lt "$el_wguard" ] && [ "$el_wguard" -lt "$el_proc" ] \
  || { echo "FAIL: the deploy must run cfm-edge-waf-guard.sh deploy before process_engine tests cfm-edge" >&2; exit 1; }
# Body facts' default runs for an ADOPTED cfm-edge only (the elif branch),
# before process_engine, and never fails the deploy.
el_body=$(printf '%s\n' "$el_main" | rg -n '"\$body_cli" edge body default' | cut -d: -f1 || true)
el_adopt=$(printf '%s\n' "$el_main" | rg -n '^elif \[ -n "\$CFMEDGE_BIN" \]; then$' | cut -d: -f1 || true)
[ -n "$el_body" ] && [ -n "$el_adopt" ] && [ "$el_adopt" -lt "$el_body" ] && [ "$el_body" -lt "$el_proc" ] \
  || { echo "FAIL: the deploy must run cfm edge body default in the adopted cfm-edge branch, before process_engine" >&2; exit 1; }
printf '%s\n' "$el_main" | rg -q -A1 '"\$body_cli" edge body default \|\|$' \
  || { echo "FAIL: a failed cfm edge body default must not fail the deploy (|| WARNING)" >&2; exit 1; }
# The geo table's default, right after it: the same two rules.
el_geo=$(printf '%s\n' "$el_main" | rg -n '"\$body_cli" edge geo default \|\|$' | cut -d: -f1 || true)
[ -n "$el_geo" ] && [ "$el_body" -lt "$el_geo" ] && [ "$el_geo" -lt "$el_proc" ] \
  || { echo "FAIL: the deploy must run cfm edge geo default (|| WARNING) after body default, before process_engine" >&2; exit 1; }
# The native WAF engine's, after both.
el_waf=$(printf '%s\n' "$el_main" | rg -n '"\$body_cli" edge waf default \|\|$' | cut -d: -f1 || true)
[ -n "$el_waf" ] && [ "$el_geo" -lt "$el_waf" ] && [ "$el_waf" -lt "$el_proc" ] \
  || { echo "FAIL: the deploy must run cfm edge waf default (|| WARNING) after geo default, before process_engine" >&2; exit 1; }
awk '/^cleanup_on_exit\(\)/,/^}/' "$tmp/functions.sh" | rg -q '^ *drop_test_created_cfmedge_logs$' \
  || { echo "FAIL: cleanup_on_exit does not drop the test-created cfm-edge logs" >&2; exit 1; }

echo "OK: package proxy deploy helper tests only the main engine configs, with the new sidecars staged; a failed run leaves the live dir untouched"
